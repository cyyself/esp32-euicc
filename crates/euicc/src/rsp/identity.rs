//! The eUICC identity: the credential sets the card authenticates with (per
//! set: CI certificate, EUM certificate, eUICC certificate and the eUICC
//! private key, all on one curve) and the EID, which is the subject
//! serialNumber of the eUICC certificates.
//!
//! The SGP.26 test identity is built in ([`crate::rsp::sgp26_certs`]).  A
//! provisioned identity is stored as one blob ("idn") and replaces it as a
//! whole; it is validated before it is stored and again when it is loaded:
//!   - CI self-signed, EUM signed by the CI, eUICC signed by the EUM, one curve;
//!   - the eUICC certificate carries id-rspRole-euicc and the EUM certificate
//!     id-rspRole-eum (when they carry a policy at all);
//!   - the private key matches the eUICC certificate;
//!   - the EID is 32 digits with valid check digits and the same in every set;
//!   - no two sets share a CI.
//!
//! Changing the identity needs an empty card (no profiles, no notifications):
//! profiles and notifications refer to the credential set they were made with.
//!
//! Blob: "EID1" | n | n x (curve | sk[32] | len_ci[2] | len_eum[2] | len_euicc[2]
//!        | ci | eum | euicc), lengths big-endian.
//!
//! A credential set is referred to by its index in [`Identity::credentials`].
//! The texts of [`IdentityError`] are those the console shows.

use alloc::borrow::Cow;
use alloc::vec::Vec;
use core::fmt;

use crate::crypto::{self, Curve};
use crate::layout::{Reader, Writer};
use crate::platform::{plat, storage_get};
use crate::rsp::cert::{Cert, RspRole};
use crate::rsp::sgp26_certs::{DEFAULT_EID, SGP26_CREDS};
use crate::{loge, logi, Euicc};

/// credential sets of an identity
const MAX_SETS: usize = 4;
/// largest certificate of a provisioned set
const MAX_CERT_LEN: usize = 1024;
/// an eUICC private key (P-256 scalar)
const SECRET_KEY_LEN: usize = 32;
/// a CI's subjectKeyIdentifier (SHA-1)
const SKI_LEN: usize = 20;
/// the EID: 32 digits, BCD
const EID_DIGITS: usize = 32;
const KEY: &str = "idn";
const MAGIC: &[u8; 4] = b"EID1";
/// the blob before the sets: magic and the number of sets
const BLOB_HEADER: usize = MAGIC.len() + 1;
/// a set's header in the blob: curve, private key, three certificate lengths
const SET_HEADER: usize = 1 + SECRET_KEY_LEN + 3 * 2;
/// the curve octet of a set without one (a checked set always has a curve)
const CURVE_UNKNOWN: u8 = 0xFF;

/// Overwrite secret bytes (`black_box` keeps the compiler from dropping the writes).
fn wipe(b: &mut [u8]) {
    b.fill(0);
    core::hint::black_box(b);
}

/// The certificates of a credential set, in the order of the blob.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CertKind {
    Ci = 0,
    Eum = 1,
    Euicc = 2,
}

impl fmt::Display for CertKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            CertKind::Ci => "CI",
            CertKind::Eum => "EUM",
            CertKind::Euicc => "eUICC",
        })
    }
}

/// What the console provisions into a staged set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ProvisioningField {
    /// a certificate (DER, appended)
    Certificate(CertKind),
    /// the eUICC private key (32 bytes)
    PrivateKey,
}

impl ProvisioningField {
    /// The fields in the order of the console's `prov put` names (ci, eum, euicc, sk).
    pub(crate) const ALL: [ProvisioningField; 4] = [
        ProvisioningField::Certificate(CertKind::Ci),
        ProvisioningField::Certificate(CertKind::Eum),
        ProvisioningField::Certificate(CertKind::Euicc),
        ProvisioningField::PrivateKey,
    ];
}

/// Why a credential set fails its checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SetProblem {
    CertificateMissing(CertKind),
    CertificateUnparsable(CertKind),
    WrongCurve(CertKind),
    PrivateKeyMissing,
    CiNotSelfSigned,
    EumNotSignedByCi,
    EuiccNotSignedByEum,
    WrongPolicy,
    CiWithoutSki,
    PrivateKeyMismatch,
    InvalidEid,
    EidDiffers,
    CiReused,
}

/// Why an identity operation failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum IdentityError {
    NotProvisioning,
    BadSetIndex,
    BadPrivateKeyLength,
    CertificateTooLarge,
    OutOfMemory,
    KeyGenerationFailed,
    SetsNotContiguous,
    ProfilesInstalled,
    NotificationsPending,
    StorageWriteFailed,
    StorageEraseFailed,
    /// a stored identity that is not a blob of this format
    Malformed,
    NoCredentialSet,
    InvalidSet {
        set: usize,
        problem: SetProblem,
    },
    /// no such credential set, or the signature could not be made
    SigningFailed,
}

impl fmt::Display for IdentityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        use IdentityError::*;
        match self {
            NotProvisioning => f.write_str("no provisioning in progress (prov begin)"),
            BadSetIndex => write!(f, "set must be 0..{}", MAX_SETS - 1),
            BadPrivateKeyLength => write!(f, "private key must be {} bytes", SECRET_KEY_LEN),
            CertificateTooLarge => write!(f, "certificate too large (max {} bytes)", MAX_CERT_LEN),
            OutOfMemory => f.write_str("out of memory"),
            KeyGenerationFailed => f.write_str("key generation failed"),
            SetsNotContiguous => f.write_str("sets must be numbered from 0 without gaps"),
            ProfilesInstalled => f.write_str("profiles are installed: delete them or run factory-reset first"),
            NotificationsPending => f.write_str("notifications are pending: send them or run factory-reset first"),
            StorageWriteFailed => f.write_str("storage write failed"),
            StorageEraseFailed => f.write_str("storage erase failed"),
            Malformed => f.write_str("malformed"),
            NoCredentialSet => f.write_str("no credential set"),
            SigningFailed => f.write_str("signing failed"),
            InvalidSet { set, problem } => {
                write!(f, "set {}: ", set)?;
                match problem {
                    SetProblem::CertificateMissing(k) => write!(f, "{} certificate missing", k),
                    SetProblem::CertificateUnparsable(k) => write!(f, "{} certificate does not parse", k),
                    SetProblem::WrongCurve(k) => {
                        write!(f, "{} certificate: curve must be NIST P-256 or brainpoolP256r1, one per set", k)
                    }
                    SetProblem::PrivateKeyMissing => f.write_str("eUICC private key missing"),
                    SetProblem::CiNotSelfSigned => f.write_str("CI certificate is not self-signed"),
                    SetProblem::EumNotSignedByCi => f.write_str("EUM certificate is not signed by the CI"),
                    SetProblem::EuiccNotSignedByEum => f.write_str("eUICC certificate is not signed by the EUM"),
                    SetProblem::WrongPolicy => f.write_str("EUM/eUICC: wrong certificate policy (role)"),
                    SetProblem::CiWithoutSki => f.write_str("CI certificate needs a 20-byte subjectKeyIdentifier"),
                    SetProblem::PrivateKeyMismatch => f.write_str("eUICC private key does not match the certificate"),
                    SetProblem::InvalidEid => {
                        f.write_str("eUICC certificate: subject serialNumber is not a valid 32-digit EID")
                    }
                    SetProblem::EidDiffers => f.write_str("EID differs from set 0"),
                    SetProblem::CiReused => f.write_str("CI already used by another set"),
                }
            }
        }
    }
}

/// One credential set.  The built-in SGP.26 sets borrow the `'static` tables
/// of [`crate::rsp::sgp26_certs`] (`Cow::Borrowed`); provisioned sets own
/// their certificates (`Cow::Owned`).  The private key is a copy, wiped when
/// the set is dropped.
#[derive(Clone)]
pub(crate) struct CredentialSet {
    pub(crate) curve: Curve,
    pub(crate) ci_cert: Cow<'static, [u8]>,
    pub(crate) ci_ski: [u8; SKI_LEN],
    pub(crate) eum_cert: Cow<'static, [u8]>,
    pub(crate) euicc_cert: Cow<'static, [u8]>,
    secret_key: [u8; SECRET_KEY_LEN],
}

impl CredentialSet {
    /// A set over static tables (the generated `sgp26_certs`).
    pub(crate) const fn builtin(
        curve: Curve,
        ci_cert: &'static [u8],
        ci_ski: &'static [u8; SKI_LEN],
        eum_cert: &'static [u8],
        euicc_cert: &'static [u8],
        secret_key: &'static [u8; SECRET_KEY_LEN],
    ) -> CredentialSet {
        CredentialSet {
            curve,
            ci_cert: Cow::Borrowed(ci_cert),
            ci_ski: *ci_ski,
            eum_cert: Cow::Borrowed(eum_cert),
            euicc_cert: Cow::Borrowed(euicc_cert),
            secret_key: *secret_key,
        }
    }

    /// A set that owns its certificates.
    pub(crate) fn new(
        curve: Curve,
        ci_cert: Vec<u8>,
        ci_ski: [u8; SKI_LEN],
        eum_cert: Vec<u8>,
        euicc_cert: Vec<u8>,
        secret_key: [u8; SECRET_KEY_LEN],
    ) -> CredentialSet {
        CredentialSet {
            curve,
            ci_cert: Cow::Owned(ci_cert),
            ci_ski,
            eum_cert: Cow::Owned(eum_cert),
            euicc_cert: Cow::Owned(euicc_cert),
            secret_key,
        }
    }

    /// ECDSA (r || s, SHA-256) with the eUICC key of this set.
    pub(crate) fn sign(&self, m: &[u8]) -> Result<[u8; 64], IdentityError> {
        crypto::ecdsa_sign(self.curve, &self.secret_key, m).ok_or(IdentityError::SigningFailed)
    }

    /// ECDSA over `m1 || m2` with the eUICC key of this set.
    pub(crate) fn sign_concat(&self, m1: &[u8], m2: &[u8]) -> Result<[u8; 64], IdentityError> {
        crypto::ecdsa_sign_2(self.curve, &self.secret_key, m1, m2).ok_or(IdentityError::SigningFailed)
    }

    /// The eUICC public key (tests check signatures with it).
    #[cfg(test)]
    pub(crate) fn public_key(&self) -> Option<[u8; 65]> {
        crypto::ec_public_key(self.curve, &self.secret_key)
    }
}

impl Drop for CredentialSet {
    fn drop(&mut self) {
        wipe(&mut self.secret_key);
    }
}

impl fmt::Debug for CredentialSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CredentialSet")
            .field("curve", &self.curve)
            .field("ci_ski", &format_args!("{}", crate::platform::Hex(&self.ci_ski)))
            .finish_non_exhaustive()
    }
}

/// A set being provisioned or loaded.
#[derive(Default)]
struct StagedSet {
    /// the certificates in [`CertKind`] order
    certs: [Vec<u8>; 3],
    secret_key: [u8; SECRET_KEY_LEN],
    has_secret_key: bool,
    /// found by [`StagedSet::check`]
    curve: Option<Curve>,
    ci_ski: [u8; SKI_LEN],
}

impl Drop for StagedSet {
    fn drop(&mut self) {
        wipe(&mut self.secret_key);
    }
}

/// The EID of a 32-digit text with valid check digits (ISO 7064 MOD 97-10:
/// the value mod 97 is 1).  `t` is the text with its NUL terminator (a text
/// ends at the first NUL).
fn eid_from_text(t: &[u8]) -> Option<[u8; 16]> {
    let digits = t.get(..EID_DIGITS)?;
    if !digits.iter().all(u8::is_ascii_digit) || t.get(EID_DIGITS) != Some(&0) {
        return None;
    }
    let rem = digits.iter().fold(0u32, |r, &c| (r * 10 + u32::from(c - b'0')) % 97);
    if rem != 1 {
        return None;
    }
    let mut eid = [0u8; 16];
    for (e, pair) in eid.iter_mut().zip(digits.chunks(2)) {
        *e = (pair[0] - b'0') << 4 | (pair[1] - b'0');
    }
    Some(eid)
}

/// No policy, or that of `role`.
fn policy_allows(c: &Cert<'_>, role: RspRole) -> bool {
    c.policy().is_none() || c.has_role(role)
}

impl StagedSet {
    /// a field was given (the sets of a commit are counted this way)
    fn any(&self) -> bool {
        self.certs.iter().any(|d| !d.is_empty()) || self.has_secret_key
    }

    /// The certificate of `kind`, parsed; on the curve `curve` (that of the CI) if given.
    fn cert(&self, kind: CertKind, set: usize, curve: Option<Option<Curve>>) -> Result<Cert<'_>, IdentityError> {
        let fail = |problem| IdentityError::InvalidSet { set, problem };
        let der = &self.certs[kind as usize];
        if der.is_empty() {
            return Err(fail(SetProblem::CertificateMissing(kind)));
        }
        let c = Cert::parse(der)
            .ok()
            .filter(|c| c.der().len() == der.len())
            .ok_or(fail(SetProblem::CertificateUnparsable(kind)))?;
        if c.curve().is_none() || curve.is_some_and(|ci| c.curve() != ci) {
            return Err(fail(SetProblem::WrongCurve(kind)));
        }
        Ok(c)
    }

    /// Validate the set (number `set`) and note its curve and CI; the EID.
    /// `full`: also the signatures and the private key (at commit; a stored
    /// identity passed them, and the ECC operations would delay the boot by
    /// seconds).
    fn check(&mut self, set: usize, full: bool) -> Result<[u8; 16], IdentityError> {
        let fail = |problem| IdentityError::InvalidSet { set, problem };
        let ci = self.cert(CertKind::Ci, set, None)?;
        let eum = self.cert(CertKind::Eum, set, Some(ci.curve()))?;
        let eu = self.cert(CertKind::Euicc, set, Some(ci.curve()))?;
        if !self.has_secret_key {
            return Err(fail(SetProblem::PrivateKeyMissing));
        }
        if full {
            if !ci.is_signed_by(&ci) {
                return Err(fail(SetProblem::CiNotSelfSigned));
            }
            if !eum.is_signed_by(&ci) {
                return Err(fail(SetProblem::EumNotSignedByCi));
            }
            if !eu.is_signed_by(&eum) {
                return Err(fail(SetProblem::EuiccNotSignedByEum));
            }
        }
        if !policy_allows(&eum, RspRole::Eum) || !policy_allows(&eu, RspRole::Euicc) {
            return Err(fail(SetProblem::WrongPolicy));
        }
        let ski: [u8; SKI_LEN] =
            ci.subject_key_id().and_then(|k| k.try_into().ok()).ok_or(fail(SetProblem::CiWithoutSki))?;
        let curve = ci.curve();
        if let (true, Some(curve)) = (full, curve) {
            const MSG: &[u8] = b"esp32-euicc key check\0"; // signed and verified with the key pair
            let matches = crypto::ecdsa_sign(curve, &self.secret_key, MSG)
                .is_some_and(|sig| crypto::ecdsa_verify(curve, eu.public_key(), MSG, &sig));
            if !matches {
                return Err(fail(SetProblem::PrivateKeyMismatch));
            }
        }
        // the serialNumber is the EID: exactly its 32 digits (a value with more
        // after a NUL is not the EID, though the text up to the NUL would be)
        let eid = eu.subject_serial().filter(|v| v.len() == EID_DIGITS).and_then(|v| {
            let mut t = [0u8; EID_DIGITS + 1];
            t[..EID_DIGITS].copy_from_slice(v);
            eid_from_text(&t)
        });
        let eid = eid.ok_or(fail(SetProblem::InvalidEid))?;
        self.curve = curve;
        self.ci_ski = ski;
        Ok(eid)
    }
}

/// Validate the sets: the EID they share.
fn check_sets(sets: &mut [StagedSet], full: bool) -> Result<[u8; 16], IdentityError> {
    if sets.is_empty() {
        return Err(IdentityError::NoCredentialSet);
    }
    let mut eid = [0u8; 16];
    for i in 0..sets.len() {
        let set_eid = sets[i].check(i, full)?;
        if i > 0 && set_eid != eid {
            return Err(IdentityError::InvalidSet { set: i, problem: SetProblem::EidDiffers });
        }
        eid = set_eid;
        if sets[..i].iter().any(|s| s.ci_ski == sets[i].ci_ski) {
            return Err(IdentityError::InvalidSet { set: i, problem: SetProblem::CiReused });
        }
    }
    Ok(eid)
}

fn blob_size(sets: &[StagedSet]) -> usize {
    BLOB_HEADER + sets.iter().map(|s| SET_HEADER + s.certs.iter().map(Vec::len).sum::<usize>()).sum::<usize>()
}

/// The stored blob: the magic, the number of sets, then each set: its curve,
/// its secret key, the lengths of its certificates (big-endian), the
/// certificates.
fn serialize(sets: &[StagedSet]) -> Option<Vec<u8>> {
    let mut w = Writer::try_with_capacity(blob_size(sets))?;
    w.bytes(MAGIC).u8(u8::try_from(sets.len()).ok()?);
    for s in sets {
        w.u8(s.curve.map_or(CURVE_UNKNOWN, |c| c as u8)).bytes(&s.secret_key);
        for d in &s.certs {
            w.u16_be(u16::try_from(d.len()).ok()?);
        }
        for d in &s.certs {
            w.bytes(d);
        }
    }
    Some(w.into_vec())
}

/// The sets of a stored blob (the curve octet is not used: the check takes
/// the curve from the certificates).
fn deserialize(b: &[u8]) -> Option<Vec<StagedSet>> {
    let mut r = Reader::new(b);
    let (magic, n) = (r.bytes(MAGIC.len())?, usize::from(r.u8()?));
    if magic != MAGIC || n == 0 || n > MAX_SETS {
        return None;
    }
    let mut sets: Vec<StagedSet> = Vec::with_capacity(n);
    for _ in 0..n {
        let mut s = StagedSet::default();
        r.u8()?; // the curve
        s.has_secret_key = true;
        s.secret_key.copy_from_slice(r.bytes(SECRET_KEY_LEN)?); // (no copy of the key elsewhere)
        let mut lens = [0usize; 3];
        for len in &mut lens {
            *len = usize::from(r.u16_be()?);
        }
        for (cert, len) in s.certs.iter_mut().zip(lens) {
            if len == 0 || len > MAX_CERT_LEN {
                return None;
            }
            let der = r.bytes(len)?;
            cert.try_reserve_exact(len).ok()?;
            cert.extend_from_slice(der);
        }
        sets.push(s);
    }
    r.rest().is_empty().then_some(sets)
}

/// The credential sets and the EID of the card, and an identity being
/// provisioned.
#[derive(Default)]
pub(crate) struct Identity {
    credentials: Vec<CredentialSet>,
    eid: [u8; 16],
    provisioned: bool,
    stage: [StagedSet; MAX_SETS],
    staging: bool,
}

impl Identity {
    /// The stored identity, or the SGP.26 test identity.
    pub(crate) fn load(&mut self) {
        let mut b = storage_get(KEY);
        match b.as_deref() {
            Some(raw) if !raw.is_empty() => {
                let r = deserialize(raw)
                    .ok_or(IdentityError::Malformed)
                    .and_then(|mut sets| check_sets(&mut sets, false).map(|eid| (sets, eid)));
                match r {
                    Ok((mut sets, eid)) => {
                        self.use_sets(&mut sets, eid);
                        logi!("identity: provisioned, {} credential set(s)", sets.len());
                    }
                    Err(e) => {
                        loge!("identity: stored identity rejected ({}), using the SGP.26 test identity", e);
                        self.use_builtin();
                    }
                }
            }
            _ => self.use_builtin(),
        }
        if let Some(b) = b.as_mut() {
            wipe(b);
        }
    }

    /// A provisioned identity is active (not the SGP.26 test identity).
    pub(crate) fn is_provisioned(&self) -> bool {
        self.provisioned
    }

    /// The EID of the active identity.
    pub(crate) fn eid(&self) -> [u8; 16] {
        self.eid
    }

    /// The active credential sets.
    pub(crate) fn credentials(&self) -> &[CredentialSet] {
        &self.credentials
    }

    /// The set whose CI has this subjectKeyIdentifier.
    pub(crate) fn find_by_ci_ski(&self, ski: &[u8]) -> Option<usize> {
        if ski.len() != SKI_LEN {
            return None;
        }
        self.credentials.iter().position(|c| c.ci_ski == ski)
    }

    /// The index of a set; the first for none or a stale one.
    pub(crate) fn credential_index(&self, index: Option<usize>) -> usize {
        index.filter(|&i| i < self.credentials.len()).unwrap_or(0)
    }

    /// Sign with the eUICC key of set `index`.
    pub(crate) fn sign(&self, index: usize, m: &[u8]) -> Result<[u8; 64], IdentityError> {
        self.credentials.get(index).ok_or(IdentityError::SigningFailed)?.sign(m)
    }

    /// The SGP.26 test identity.
    pub(crate) fn use_builtin(&mut self) {
        self.credentials = SGP26_CREDS.iter().take(MAX_SETS).cloned().collect();
        self.eid = DEFAULT_EID;
        self.provisioned = false;
    }

    /// Tests: other credential sets (e.g. the CIs of a test PKI).
    #[cfg(test)]
    pub(crate) fn set_credentials(&mut self, credentials: Vec<CredentialSet>) {
        self.credentials = credentials;
    }

    /// Tests: the active sets, to damage one.
    #[cfg(test)]
    pub(crate) fn credentials_mut(&mut self) -> &mut [CredentialSet] {
        &mut self.credentials
    }

    /// Takes the (checked) sets.
    fn use_sets(&mut self, sets: &mut [StagedSet], eid: [u8; 16]) {
        self.credentials = sets
            .iter_mut()
            .map(|s| {
                let [ci, eum, euicc] = core::mem::take(&mut s.certs);
                let c = CredentialSet::new(s.curve.unwrap_or(Curve::NistP256), ci, s.ci_ski, eum, euicc, s.secret_key);
                wipe(&mut s.secret_key);
                s.has_secret_key = false;
                c
            })
            .collect();
        self.eid = eid;
        self.provisioned = true;
    }

    fn clear_stage(&mut self) {
        self.stage = Default::default();
        self.staging = false;
    }

    // ------------------------------------------------------------ provisioning

    /// Start a new identity (staged in RAM).
    pub(crate) fn begin_provisioning(&mut self) {
        self.clear_stage();
        self.staging = true;
    }

    /// Drop the staged identity.
    pub(crate) fn abort_provisioning(&mut self) {
        self.clear_stage();
    }

    /// A field of staged set `set`: certificate data is appended.
    pub(crate) fn stage(&mut self, set: usize, field: ProvisioningField, d: &[u8]) -> Result<(), IdentityError> {
        if !self.staging {
            return Err(IdentityError::NotProvisioning);
        }
        let s = self.stage.get_mut(set).ok_or(IdentityError::BadSetIndex)?;
        match field {
            ProvisioningField::PrivateKey => {
                s.secret_key = d.try_into().map_err(|_| IdentityError::BadPrivateKeyLength)?;
                s.has_secret_key = true;
            }
            ProvisioningField::Certificate(kind) => {
                let cert = &mut s.certs[kind as usize];
                if cert.len() + d.len() > MAX_CERT_LEN {
                    return Err(IdentityError::CertificateTooLarge);
                }
                cert.try_reserve(d.len()).map_err(|_| IdentityError::OutOfMemory)?;
                cert.extend_from_slice(d);
            }
        }
        Ok(())
    }

    /// Generate the private key of staged set `set` on the card: the public
    /// key (uncompressed point).
    pub(crate) fn generate_key(&mut self, set: usize, curve: Curve) -> Result<[u8; 65], IdentityError> {
        if !self.staging {
            return Err(IdentityError::NotProvisioning);
        }
        let s = self.stage.get_mut(set).ok_or(IdentityError::BadSetIndex)?;
        let (mut sk, pk) = crypto::ec_keygen(curve).ok_or(IdentityError::KeyGenerationFailed)?;
        s.secret_key = sk;
        s.has_secret_key = true;
        wipe(&mut sk);
        Ok(pk)
    }

    /// The number of staged sets (numbered from 0).  A field staged after a
    /// gap is an error, not dropped.
    fn staged_count(&self) -> Result<usize, IdentityError> {
        if !self.staging {
            return Err(IdentityError::NotProvisioning);
        }
        let n = self.stage.iter().take_while(|s| s.any()).count();
        if self.stage[n..].iter().any(StagedSet::any) {
            return Err(IdentityError::SetsNotContiguous);
        }
        Ok(n)
    }

    /// Validate and store the first `n` staged sets: their EID.
    fn store_staged(&mut self, n: usize) -> Result<[u8; 16], IdentityError> {
        let eid = check_sets(&mut self.stage[..n], true)?;
        let mut b = serialize(&self.stage[..n]).ok_or(IdentityError::OutOfMemory)?;
        let written = plat().storage_write(KEY, &b);
        wipe(&mut b);
        written.map_err(|_| IdentityError::StorageWriteFailed)?;
        Ok(eid)
    }

    /// The stored sets become the identity.
    fn activate_staged(&mut self, n: usize, eid: [u8; 16]) {
        let mut sets = core::mem::take(&mut self.stage);
        self.use_sets(&mut sets[..n], eid);
        self.clear_stage();
        logi!("identity: provisioned, {} credential set(s)", n);
    }
}

impl Euicc {
    /// The identity may change: no profile and no notification refers to it.
    fn check_card_empty(&self) -> Result<(), IdentityError> {
        if self.profiles.any_used() {
            return Err(IdentityError::ProfilesInstalled);
        }
        if !self.notif.is_empty() {
            return Err(IdentityError::NotificationsPending);
        }
        Ok(())
    }

    /// Validate, store and activate the staged identity.
    pub(crate) fn commit_identity(&mut self) -> Result<(), IdentityError> {
        let n = self.identity.staged_count()?;
        self.check_card_empty()?;
        let eid = self.identity.store_staged(n)?;
        self.rsp_session_reset();
        self.identity.activate_staged(n, eid);
        Ok(())
    }

    /// Back to the built-in SGP.26 identity.
    pub(crate) fn use_builtin_identity(&mut self) -> Result<(), IdentityError> {
        self.check_card_empty()?;
        plat().storage_erase(KEY).map_err(|_| IdentityError::StorageEraseFailed)?;
        self.rsp_session_reset();
        self.identity.use_builtin();
        self.identity.clear_stage();
        logi!("identity: back to the SGP.26 test identity");
        Ok(())
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::tlv::Tlv;
    use alloc::string::{String, ToString};
    use std::sync::Mutex;

    /// Tests that use the "idn" key of the shared test storage run one at a time.
    pub(crate) static IDN_LOCK: Mutex<()> = Mutex::new(());

    fn td(name: &str) -> Vec<u8> {
        std::fs::read(std::format!("{}/testdata/identity/{}", env!("CARGO_MANIFEST_DIR"), name)).unwrap()
    }

    fn card() -> Euicc {
        crate::platform::testing::init();
        Euicc::default()
    }

    #[test]
    fn builtin_identity() {
        let _g = IDN_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut e = card();
        plat().storage_erase(KEY).unwrap();
        assert!(e.identity.credentials().is_empty());
        assert_eq!(e.identity.credential_index(Some(0)), 0);
        e.identity.load();
        assert!(!e.identity.is_provisioned());
        assert_eq!(e.identity.credentials().len(), 2);
        assert_eq!(hex::encode(e.identity.eid()), "89049032123451234512345678901235");
        // the generated tables are the files of certs/sgp26-v1.5
        let files = crate::rsp::cert::tests::certs();
        let id = &e.identity;
        for (i, c) in id.credentials().iter().enumerate() {
            assert_eq!(&*c.ci_cert, files[i].1);
            assert_eq!(&*c.eum_cert, files[2 + i].1);
            assert_eq!(&*c.euicc_cert, files[4 + i].1);
            assert!(matches!(c.ci_cert, Cow::Borrowed(_)));
            let ci = Cert::parse(&c.ci_cert).unwrap();
            assert_eq!(ci.subject_key_id().unwrap(), &c.ci_ski);
            assert_eq!(ci.curve(), Some(c.curve));
            assert_eq!(id.find_by_ci_ski(&c.ci_ski), Some(i));
            assert_eq!(id.credential_index(Some(i)), i);
            // the key pair matches the certificate
            let eu = Cert::parse(&c.euicc_cert).unwrap();
            let sig = id.sign(i, b"SGP.26 test\0").unwrap();
            assert!(crypto::ecdsa_verify(c.curve, eu.public_key(), b"SGP.26 test\0", &sig));
            let mut bad = sig;
            bad[5] ^= 1;
            assert!(!crypto::ecdsa_verify(c.curve, eu.public_key(), b"SGP.26 test\0", &bad));
        }
        assert_eq!(id.credentials()[0].curve, Curve::NistP256);
        assert_eq!(id.credentials()[1].curve, Curve::BrpP256);
        assert_eq!(id.find_by_ci_ski(&[0; 20]), None);
        assert_eq!(id.find_by_ci_ski(&id.credentials()[0].ci_ski[..19]), None);
        assert_eq!(id.credential_index(None), 0);
        assert_eq!(id.credential_index(Some(7)), 0);
        assert_eq!(id.sign(2, b"x"), Err(IdentityError::SigningFailed));
    }

    #[test]
    fn eid_text() {
        let ok = b"89049032123451234512345678901235\0";
        assert_eq!(hex::encode(eid_from_text(ok).unwrap()), "89049032123451234512345678901235");
        assert!(eid_from_text(b"89049032123451234512345678901234\0").is_none()); // check digits
        assert!(eid_from_text(b"8904903212345123451234567890123\0").is_none()); // 31 digits
        assert!(eid_from_text(b"890490321234512345123456789012350\0").is_none()); // 33 digits
        assert!(eid_from_text(b"89049032123451234512345678901235").is_none()); // no NUL
        assert!(eid_from_text(b"8904903212345123451234567890123x\0").is_none());
        // the text ends at the first NUL
        assert!(eid_from_text(b"89049032123451234512345678901235\0junk").is_some());
    }

    /// `der` with the primitive value `old` replaced by `new`, the lengths of
    /// the TLVs around it adjusted (a test certificate with another field)
    fn replace_value(t: &Tlv<'_>, old: &[u8], new: &[u8]) -> Vec<u8> {
        const CONSTRUCTED: u8 = 0x20;
        if t.raw[0] & CONSTRUCTED != 0 {
            let val: Vec<u8> = t.children().flat_map(|c| replace_value(&c, old, new)).collect();
            crate::tlv::tlv(t.tag, &val)
        } else if t.val == old {
            crate::tlv::tlv(t.tag, new)
        } else {
            t.raw.to_vec()
        }
    }

    /// review: the subject serialNumber is the EID itself, not a text that
    /// has it before a NUL
    #[test]
    fn eid_is_the_whole_serial_number() {
        crate::platform::testing::init();
        let mut s = StagedSet { certs: [td("ci0.der"), td("eum0.der"), td("eu0.der")], ..Default::default() };
        s.has_secret_key = true;
        assert!(s.check(0, false).is_ok());
        let digits = b"89999000000000000219902444859876";
        let eu = td("eu0.der");
        let longer = replace_value(&Tlv::parse(&eu).unwrap(), digits, &[&digits[..], b"\0junk"].concat());
        assert_eq!(longer.len(), eu.len() + 5);
        s.certs[CertKind::Euicc as usize] = longer;
        let invalid = IdentityError::InvalidSet { set: 0, problem: SetProblem::InvalidEid };
        assert_eq!(s.check(0, false).err(), Some(invalid));
    }

    /// review: a field staged after a gap fails the commit (it was dropped)
    #[test]
    fn field_after_a_gap() {
        let _g = IDN_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut e = card();
        plat().storage_erase(KEY).unwrap();
        e.identity.load();
        e.identity.begin_provisioning();
        for (field, name) in ProvisioningField::ALL.iter().zip(["ci0.der", "eum0.der", "eu0.der"]) {
            e.identity.stage(0, *field, &td(name)).unwrap();
        }
        let sk = hex::decode("b77c6f84b3bbe8afb75ff3fa3e7b63e242ba2fc206078678691209d6173e4fbd").unwrap();
        e.identity.stage(0, ProvisioningField::PrivateKey, &sk).unwrap();
        // set 1 empty, an EUM certificate for set 2
        e.identity.stage(2, ProvisioningField::Certificate(CertKind::Eum), &td("eum1.der")).unwrap();
        assert_eq!(e.commit_identity(), Err(IdentityError::SetsNotContiguous));
        assert_eq!(storage_get(KEY), None);
        assert!(!e.identity.is_provisioned());
        e.identity.abort_provisioning();
    }

    /// Run a provisioning script made with the C console by
    /// testdata/gen_c_vectors.py: every result (ok / the error text) matches.
    fn run_script(e: &mut Euicc, name: &str) {
        let txt = String::from_utf8(td(name)).unwrap();
        for line in txt.lines().filter(|l| !l.is_empty() && !l.starts_with('#')) {
            let (op, exp) = line.split_once(" | ").unwrap();
            let f: Vec<&str> = op.split(' ').collect();
            let r: Result<(), IdentityError> = match f[0] {
                "begin" => {
                    e.identity.begin_provisioning();
                    Ok(())
                }
                "abort" => {
                    e.identity.abort_provisioning();
                    Ok(())
                }
                "commit" => e.commit_identity(),
                "default" => e.use_builtin_identity(),
                "put" => {
                    let field = ["ci", "eum", "euicc"].iter().position(|x| *x == f[2]).unwrap();
                    let d = td(f[3]);
                    let (o, l): (usize, usize) = (f[4].parse().unwrap(), f[5].parse().unwrap());
                    e.identity.stage(f[1].parse().unwrap(), ProvisioningField::ALL[field], &d[o..o + l])
                }
                "sk" => {
                    let sk = hex::decode(f[2]).unwrap();
                    e.identity.stage(f[1].parse().unwrap(), ProvisioningField::PrivateKey, &sk)
                }
                "keygen" => {
                    let c = if f[2] == "nist" { Curve::NistP256 } else { Curve::BrpP256 };
                    e.identity.generate_key(f[1].parse().unwrap(), c).map(|pk| {
                        assert_eq!(pk[0], 4);
                    })
                }
                "eid" => {
                    assert_eq!(hex::encode(e.identity.eid()), f[1], "{line}");
                    assert_eq!(e.identity.is_provisioned(), f[2] == "custom", "{line}");
                    Ok(())
                }
                "blob" => {
                    assert_eq!(storage_get(KEY), if f[1] == "-" { None } else { Some(td(f[1])) }, "{line}");
                    Ok(())
                }
                op => panic!("{op}"),
            };
            let got = match r {
                Ok(()) => "ok".to_string(),
                Err(m) => std::format!("ERR {m}"),
            };
            assert_eq!(got, exp, "{name}: {op}");
        }
    }

    #[test]
    fn provisioning_like_c() {
        let _g = IDN_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut e = card();
        plat().storage_erase(KEY).unwrap();
        e.identity.load();
        run_script(&mut e, "errors.txt");
        // the successful commit: the stored blob is the one the C code wrote
        run_script(&mut e, "commit.txt");
        let blob = td("idn.bin");
        assert_eq!(storage_get(KEY).unwrap(), blob);
        assert!(e.identity.is_provisioned());
        assert_eq!(e.identity.credentials().len(), 3);
        let ci2 = Cert::parse(&e.identity.credentials()[2].ci_cert).unwrap();
        assert_eq!(e.identity.find_by_ci_ski(ci2.subject_key_id().unwrap()), Some(2));
        assert!(matches!(e.identity.credentials()[0].ci_cert, Cow::Owned(_)));
        // reloaded (boot)
        let mut e2 = card();
        e2.identity.load();
        assert!(e2.identity.is_provisioned());
        assert_eq!(e2.identity.eid(), e.identity.eid());
        for (a, b) in e.identity.credentials().iter().zip(e2.identity.credentials()) {
            assert_eq!((a.curve, a.ci_ski, a.secret_key), (b.curve, b.ci_ski, b.secret_key));
            assert_eq!((&a.ci_cert, &a.eum_cert, &a.euicc_cert), (&b.ci_cert, &b.eum_cert, &b.euicc_cert));
        }
        // signatures with a provisioned key
        let eu = Cert::parse(&e2.identity.credentials()[1].euicc_cert).unwrap();
        let sig = e2.identity.sign(1, b"m").unwrap();
        assert!(crypto::ecdsa_verify(Curve::BrpP256, eu.public_key(), b"m", &sig));
        // and back
        run_script(&mut e2, "default.txt");
        assert_eq!(storage_get(KEY), None);
    }

    /// Loading stored blobs: the C result (provisioned or not, EID, the
    /// rejection reason) for each.
    #[test]
    fn load_like_c() {
        let _g = IDN_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let txt = String::from_utf8(td("load.txt")).unwrap();
        let mut n = 0;
        for line in txt.lines().filter(|l| !l.is_empty() && !l.starts_with('#')) {
            // name | custom|builtin EID | reason
            let f: Vec<&str> = line.split(" | ").collect();
            let blob = td(f[0]);
            plat().storage_write(KEY, &blob).unwrap();
            let mut e = card();
            e.identity.load();
            let got = std::format!(
                "{} {}",
                if e.identity.is_provisioned() { "custom" } else { "builtin" },
                hex::encode(e.identity.eid())
            );
            assert_eq!(got, f[1], "{}", f[0]);
            let reason = match deserialize(&blob) {
                _ if blob.is_empty() => String::from("-"), // not read as an identity at all
                None => IdentityError::Malformed.to_string(),
                Some(mut sets) => match check_sets(&mut sets, false) {
                    Ok(_) => String::from("-"),
                    Err(m) => m.to_string(),
                },
            };
            assert_eq!(reason, f[2], "{}", f[0]);
            n += 1;
        }
        assert!(n >= 10);
        plat().storage_erase(KEY).unwrap();
    }
}

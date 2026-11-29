//! The RSP session (SGP.22 3.1.3): ES10b.GetEUICCChallenge (5.7.7),
//! AuthenticateServer (5.7.13, with the v3.1 Device Change and Profile
//! Recovery contexts), PrepareDownload (5.7.5) and CancelSession (5.7.14).
//!
//! [`Session`] is the session's state machine.  LoadBoundProfilePackage
//! ([`super::bpp`]) and Device Change ([`super::dc`]) continue it, and the
//! ProfileInstallationResult notification keeps its credential set.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use super::{
    build_response, finish_response, transaction_error, verify_chained, Es10Result, Function, CC_REQUIRED_FLAG,
    HASH_CC_LEN, OTPK, POINT_LEN, RESPONSE_OK, SIGNATURE_LEN, TRANSACTION_ID, TRANSACTION_ID_MAX,
};
use crate::apdu::Sw;
use crate::crypto::{self, Curve};
use crate::rsp::cert::{Cert, RspRole};
use crate::rsp::profiles::ICCID_LEN;
use crate::rsp::{der, tag};
use crate::tlv::{Tag, Tlv, TlvBuilder};
use crate::transport::Interface;
use crate::{logi, logw, Euicc};

/// euiccChallenge and serverChallenge: Octet16
const CHALLENGE_LEN: usize = 16;
/// the longest SM-DP+ OID the session keeps
const SMDP_OID_MAX: usize = 32;
/// the serverAddress the session keeps: at most 255 bytes, up to a NUL
const SERVER_ADDRESS_MAX: usize = 255;
/// a private key of the session
const PRIVATE_KEY_LEN: usize = 32;

/// euiccChallenge [0] of GetEuiccChallengeResponse
const EUICC_CHALLENGE: Tag = Tag(0x80);

/// AuthenticateServerRequest, serverSigned1 and euiccSigned1 (5.7.13)
mod authenticate {
    use crate::tlv::Tag;
    /// euiccChallenge [1] of serverSigned1
    pub(super) const EUICC_CHALLENGE: Tag = Tag(0x81);
    /// serverAddress [3]
    pub(super) const SERVER_ADDRESS: Tag = Tag(0x83);
    /// serverChallenge [4]
    pub(super) const SERVER_CHALLENGE: Tag = Tag(0x84);
    /// ctxParams1: ctxParamsForCommonAuthentication [0],
    /// ctxParamsForDeviceChange [1], ctxParamsForProfileRecovery [2]
    pub(super) const CTX_COMMON: Tag = Tag(0xA0);
    pub(super) const CTX_DEVICE_CHANGE: Tag = Tag(0xA1);
    pub(super) const CTX_PROFILE_RECOVERY: Tag = Tag(0xA2);
}

/// CancelSessionRequest, euiccCancelSessionSigned and the response (5.7.14)
mod cancel {
    use crate::tlv::Tag;
    /// reason [1] of the request
    pub(super) const REASON: Tag = Tag(0x81);
    /// smdpOid [1] and reason [2] of euiccCancelSessionSigned
    pub(super) const SIGNED_SMDP_OID: Tag = Tag(0x81);
    pub(super) const SIGNED_REASON: Tag = Tag(0x82);
    /// cancelSessionResponseError [1] INTEGER
    pub(super) const ERROR: Tag = Tag(0x81);
    /// cancelSessionResponseError invalidTransactionId
    pub(super) const INVALID_TRANSACTION_ID: u32 = 5;
}

/// AuthenticateErrorCode (SGP.22 v3.1 5.7.13)
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
enum AuthenticateError {
    InvalidCertificate = 1,
    InvalidSignature = 2,
    UnsupportedCurve = 3,
    /// no GetEUICCChallenge before
    NoSessionContext = 4,
    /// the certificate is neither CERT.DPauth.SIG nor CERT.DSauth.SIG
    InvalidOid = 5,
    EuiccChallengeMismatch = 6,
    CiPkUnknown = 7,
    /// ctxParamsForDeviceChange for a profile that is not on the card
    InvalidIccid = 14,
}

impl fmt::Display for AuthenticateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", *self as u8)
    }
}

/// DownloadErrorCode of PrepareDownload (SGP.22 5.7.5)
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
enum DownloadError {
    InvalidCertificate = 1,
    InvalidSignature = 2,
    UnsupportedCurve = 3,
    NoSessionContext = 4,
    InvalidTransactionId = 5,
}

impl fmt::Display for DownloadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", *self as u8)
    }
}

/// A byte string of at most `N` (< 256) bytes, kept inline.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct InlineBytes<const N: usize> {
    len: u8,
    bytes: [u8; N],
}

impl<const N: usize> InlineBytes<N> {
    /// `value`; None if it is longer than `N` bytes.
    fn new(value: &[u8]) -> Option<Self> {
        let mut bytes = [0; N];
        bytes.get_mut(..value.len())?.copy_from_slice(value);
        Some(InlineBytes { len: u8::try_from(value.len()).ok()?, bytes })
    }

    fn as_slice(&self) -> &[u8] {
        &self.bytes[..usize::from(self.len)]
    }
}

/// A private key of the session, overwritten when dropped.  It lives on the
/// heap: a change of the session's state moves the pointer, never the key, so
/// no copy of it stays behind in the session.
pub(super) struct PrivateKey(Box<[u8; PRIVATE_KEY_LEN]>);

impl PrivateKey {
    /// The key in `secret`, which is overwritten.
    pub(super) fn take(secret: &mut [u8; PRIVATE_KEY_LEN]) -> Self {
        let mut key = Box::new([0; PRIVATE_KEY_LEN]);
        key.copy_from_slice(secret);
        secret.fill(0);
        core::hint::black_box(secret);
        PrivateKey(key)
    }

    pub(super) fn secret(&self) -> &[u8; PRIVATE_KEY_LEN] {
        &self.0
    }
}

impl Clone for PrivateKey {
    fn clone(&self) -> Self {
        let mut key = Box::new([0; PRIVATE_KEY_LEN]);
        key.copy_from_slice(&self.0[..]);
        PrivateKey(key)
    }
}

impl Drop for PrivateKey {
    fn drop(&mut self) {
        self.0.fill(0);
        core::hint::black_box(&mut *self.0);
    }
}

/// ctxParams1 of AuthenticateServer (SGP.22 v3.1 5.7.13): what the session
/// is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Context {
    /// ctxParamsForCommonAuthentication: a profile download (or an SM-DS
    /// event retrieval)
    Common,
    /// ctxParamsForDeviceChange: the profile with this ICCID moves to a new device
    DeviceChange { iccid: [u8; ICCID_LEN] },
    /// ctxParamsForProfileRecovery
    ProfileRecovery { iccid: [u8; ICCID_LEN] },
}

/// The RSP server that AuthenticateServer authenticated, and what the
/// session agreed with it (SGP.22 5.7.13).
pub(super) struct Server {
    transaction_id: InlineBytes<TRANSACTION_ID_MAX>,
    /// the eUICC's credential set (an index into the identity's) the session uses
    credential: usize,
    /// CERT.DPauth.SIG (an SM-DP+) or CERT.DSauth.SIG (an SM-DS)
    role: RspRole,
    context: Context,
    /// the SM-DP+ OID of the server's certificate (None: none, or one longer
    /// than this card keeps)
    smdp_oid: Option<InlineBytes<SMDP_OID_MAX>>,
    /// serverAddress
    address: Vec<u8>,
    /// euiccSignature1, which the next SM-DP+ signatures cover
    euicc_signature1: [u8; SIGNATURE_LEN],
    /// the curve of the session's credential set, which the server's key is on
    curve: Curve,
    /// PK.DPauth.SIG (for the v3 functions it signs): an uncompressed point,
    /// or None for a key of another form
    key: Option<[u8; POINT_LEN]>,
}

impl Server {
    /// the session's transactionId
    pub(super) fn transaction_id(&self) -> &[u8] {
        self.transaction_id.as_slice()
    }

    pub(super) fn credential(&self) -> usize {
        self.credential
    }

    /// The server is an SM-DP+ (not an SM-DS).
    pub(super) fn is_smdp(&self) -> bool {
        self.role == RspRole::DpAuth
    }

    pub(super) fn context(&self) -> Context {
        self.context
    }

    pub(super) fn smdp_oid(&self) -> Option<&[u8]> {
        self.smdp_oid.as_ref().map(InlineBytes::as_slice)
    }

    /// the serverAddress
    pub(super) fn address(&self) -> &[u8] {
        &self.address
    }

    pub(super) fn euicc_signature1(&self) -> &[u8; SIGNATURE_LEN] {
        &self.euicc_signature1
    }

    /// the curve of the server's key (and of the session's credential set)
    pub(super) fn curve(&self) -> Curve {
        self.curve
    }

    /// `signature` (smdpSignatureN) is the server's over `signed`
    /// (smdpSignedN) followed by the eUICC's `previous` signature.
    pub(super) fn verify(&self, signed: &Tlv<'_>, signature: &Tlv<'_>, previous: &[u8; SIGNATURE_LEN]) -> bool {
        self.key.as_ref().is_some_and(|key| verify_chained(self.curve, key, signed, signature, previous))
    }
}

/// What PrepareDownload bound the package to (5.7.5): the SM-DP+'s
/// CERT.DPpb.ECDSA key and the eUICC's one-time key pair.
pub(super) struct Binding {
    /// the curve of CERT.DPpb.ECDSA and of the one-time key pair
    pub(super) curve: Curve,
    /// PK.DPpb.ECDSA
    pub(super) dppb_key: [u8; POINT_LEN],
    /// otSK.EUICC.ECKA
    pub(super) one_time_secret: PrivateKey,
    /// otPK.EUICC.ECKA
    pub(super) one_time_public: [u8; POINT_LEN],
}

impl Binding {
    /// The one-time key pair may serve a new PrepareDownload (5.7.5): the
    /// SM-DP+ bound the package to its public key already (bppEuiccOtpk), and
    /// the key is on the curve of the new CERT.DPpb.ECDSA.
    fn is_reusable(&self, bpp_otpk: Option<&[u8]>, curve: Curve) -> bool {
        bpp_otpk == Some(&self.one_time_public[..]) && self.curve == curve
    }
}

/// What PrepareDeviceChange issued (SGP.22 v3.1 5.7.26).
pub(super) struct DeviceChangeKeys {
    /// euiccSignature3, which smdpSignature5 covers
    pub(super) euicc_signature3: [u8; SIGNATURE_LEN],
    /// otSK.EUICC.KAeac, the key of encrypted Device Change data.  It stays
    /// until the session ends: after profileNotInDisabledState the LPA
    /// retries the same request.
    pub(super) eac_secret: PrivateKey,
}

/// Where the session is.
#[derive(Default)]
enum State {
    #[default]
    Idle,
    /// GetEUICCChallenge answered with this euiccChallenge
    Challenged { challenge: [u8; CHALLENGE_LEN] },
    /// AuthenticateServer answered
    Authenticated { server: Server },
    /// PrepareDownload answered (it may come again)
    Prepared { server: Server, binding: Binding },
    /// a Bound Profile Package is being loaded: the time of its last segment
    Loading { server: Server, last_segment_ms: u32 },
    /// PrepareDeviceChange answered
    DeviceChangePrepared { server: Server, device_change: DeviceChangeKeys },
}

/// The RSP session (SGP.22 3.1.3): GetEUICCChallenge opens it on an
/// interface and AuthenticateServer authenticates the server; a download
/// (PrepareDownload, LoadBoundProfilePackage) or a Device Change follows.
/// An error, CancelSession or the next GetEUICCChallenge ends it.
pub(crate) struct Session {
    /// the interface that opened the session (not used while idle)
    interface: Interface,
    state: State,
}

impl Default for Session {
    fn default() -> Self {
        Session { interface: Interface::Terminal, state: State::Idle }
    }
}

impl Session {
    /// The interface of the open session; None: no session.
    pub(crate) fn interface(&self) -> Option<Interface> {
        (!matches!(self.state, State::Idle)).then_some(self.interface)
    }

    /// The credential set of the authenticated session.
    pub(crate) fn credential(&self) -> Option<usize> {
        self.server().map(Server::credential)
    }

    /// The server, in each state after AuthenticateServer.
    pub(super) fn server(&self) -> Option<&Server> {
        match &self.state {
            State::Idle | State::Challenged { .. } => None,
            State::Authenticated { server }
            | State::Prepared { server, .. }
            | State::Loading { server, .. }
            | State::DeviceChangePrepared { server, .. } => Some(server),
        }
    }

    /// The server while AuthenticateServer is the last step done.
    pub(super) fn authenticated(&self) -> Option<&Server> {
        match &self.state {
            State::Authenticated { server } => Some(server),
            _ => None,
        }
    }

    /// The server while PrepareDownload may come: authenticated, or prepared.
    fn preparable(&self) -> Option<&Server> {
        match &self.state {
            State::Authenticated { server } | State::Prepared { server, .. } => Some(server),
            _ => None,
        }
    }

    /// The server and the keys of a prepared Device Change.
    pub(super) fn device_change(&self) -> Option<(&Server, &DeviceChangeKeys)> {
        match &self.state {
            State::DeviceChangePrepared { server, device_change } => Some((server, device_change)),
            _ => None,
        }
    }

    fn binding(&self) -> Option<&Binding> {
        match &self.state {
            State::Prepared { binding, .. } => Some(binding),
            _ => None,
        }
    }

    /// The euiccChallenge of a session that GetEUICCChallenge opened.
    fn challenge(&self) -> Option<&[u8; CHALLENGE_LEN]> {
        match &self.state {
            State::Challenged { challenge } => Some(challenge),
            _ => None,
        }
    }

    /// GetEUICCChallenge is the last step done.
    pub(super) fn is_challenged(&self) -> bool {
        self.challenge().is_some()
    }

    /// A Bound Profile Package is being loaded.
    pub(super) fn is_loading(&self) -> bool {
        self.last_segment_ms().is_some()
    }

    /// The time of the last segment of the package being loaded.
    pub(super) fn last_segment_ms(&self) -> Option<u32> {
        match self.state {
            State::Loading { last_segment_ms, .. } => Some(last_segment_ms),
            _ => None,
        }
    }

    /// GetEUICCChallenge: a new session on `interface`.
    fn open(&mut self, interface: Interface, challenge: [u8; CHALLENGE_LEN]) {
        *self = Session { interface, state: State::Challenged { challenge } };
    }

    /// AuthenticateServer succeeded.
    fn authenticate(&mut self, server: Server) {
        self.state = State::Authenticated { server };
    }

    /// PrepareDownload succeeded (again).
    fn prepare(&mut self, binding: Binding) {
        self.state = match core::mem::take(&mut self.state) {
            State::Authenticated { server } | State::Prepared { server, .. } => State::Prepared { server, binding },
            other => other,
        };
    }

    /// The package's first segment arrived after PrepareDownload: the binding,
    /// for the secure channel (the one-time key is not used again).  None: no
    /// download was prepared.
    pub(super) fn start_loading(&mut self, now_ms: u32) -> Option<Binding> {
        match core::mem::take(&mut self.state) {
            State::Prepared { server, binding } => {
                self.state = State::Loading { server, last_segment_ms: now_ms };
                Some(binding)
            }
            other => {
                self.state = other;
                None
            }
        }
    }

    /// A segment of the package being loaded arrived.
    pub(super) fn segment_received(&mut self, now_ms: u32) {
        if let State::Loading { last_segment_ms, .. } = &mut self.state {
            *last_segment_ms = now_ms;
        }
    }

    /// PrepareDeviceChange succeeded.
    pub(super) fn prepare_device_change(&mut self, device_change: DeviceChangeKeys) {
        self.state = match core::mem::take(&mut self.state) {
            State::Authenticated { server } => State::DeviceChangePrepared { server, device_change },
            other => other,
        };
    }
}

/// AuthenticateServerRequest (SGP.22 5.7.13).
struct AuthenticateServerRequest<'a> {
    /// serverSigned1, as signed
    signed1: Tlv<'a>,
    /// serverSignature1
    signature1: Tlv<'a>,
    /// euiccCiPKIdToBeUsed
    ci_pkid: &'a [u8],
    /// serverCertificate
    certificate: &'a [u8],
    /// ctxParams1, as euiccSigned1 repeats it
    ctx_params: &'a [u8],
    context: Context,
    transaction_id: InlineBytes<TRANSACTION_ID_MAX>,
    euicc_challenge: &'a [u8],
    server_address: &'a [u8],
    server_challenge: &'a [u8],
}

impl<'a> AuthenticateServerRequest<'a> {
    fn parse(req: &Tlv<'a>) -> Result<Self, Sw> {
        use authenticate::*;
        let mut fields = req.children();
        let mut next = |tag| fields.next().filter(|t| t.tag == tag);
        let (Some(signed1), Some(signature1), Some(ci_pkid), Some(certificate)) =
            (next(der::SEQUENCE), next(tag::EUICC_SIGNATURE), next(der::OCTET_STRING), next(der::SEQUENCE))
        else {
            return Err(Sw::WRONG_DATA);
        };
        let ctx = fields.next().ok_or(Sw::WRONG_DATA)?;
        // v3: ctxParamsForDeviceChange / ctxParamsForProfileRecovery name a profile
        let iccid = || ctx.find(tag::ICCID).and_then(|t| t.val.try_into().ok()).ok_or(Sw::WRONG_DATA);
        let context = match ctx.tag {
            CTX_COMMON => Context::Common,
            CTX_DEVICE_CHANGE => Context::DeviceChange { iccid: iccid()? },
            CTX_PROFILE_RECOVERY => Context::ProfileRecovery { iccid: iccid()? },
            _ => return Err(Sw::WRONG_DATA),
        };
        let field = |tag| signed1.find(tag).map(|t| t.val).ok_or(Sw::WRONG_DATA);
        let (transaction_id, euicc_challenge) = (field(TRANSACTION_ID)?, field(EUICC_CHALLENGE)?);
        let (server_address, server_challenge) = (field(SERVER_ADDRESS)?, field(SERVER_CHALLENGE)?);
        if transaction_id.is_empty()
            || euicc_challenge.len() != CHALLENGE_LEN
            || server_challenge.len() != CHALLENGE_LEN
        {
            return Err(Sw::WRONG_DATA);
        }
        Ok(AuthenticateServerRequest {
            signed1,
            signature1,
            ci_pkid: ci_pkid.val,
            certificate: certificate.raw,
            ctx_params: ctx.raw,
            context,
            transaction_id: InlineBytes::new(transaction_id).ok_or(Sw::WRONG_DATA)?,
            euicc_challenge,
            server_address,
            server_challenge,
        })
    }
}

/// PrepareDownloadRequest (SGP.22 5.7.5).
struct PrepareDownloadRequest<'a> {
    /// smdpSigned2, as signed
    signed2: Tlv<'a>,
    /// smdpSignature2
    signature2: Tlv<'a>,
    /// hashCc
    hash_cc: Option<&'a [u8]>,
    /// smdpCertificate (CERT.DPpb.ECDSA)
    certificate: &'a [u8],
    transaction_id: &'a [u8],
    /// ccRequiredFlag
    cc_required: bool,
    /// bppEuiccOtpk: the one-time key a package was bound to already
    bpp_otpk: Option<&'a [u8]>,
}

impl<'a> PrepareDownloadRequest<'a> {
    fn parse(req: &Tlv<'a>) -> Result<Self, Sw> {
        let mut fields = req.children();
        let (Some(signed2), Some(signature2), Some(mut t)) = (
            fields.next().filter(|t| t.tag == der::SEQUENCE),
            fields.next().filter(|t| t.tag == tag::EUICC_SIGNATURE),
            fields.next(),
        ) else {
            return Err(Sw::WRONG_DATA);
        };
        let mut hash_cc = None;
        if t.tag == der::OCTET_STRING {
            if t.len() != HASH_CC_LEN {
                return Err(Sw::WRONG_DATA);
            }
            hash_cc = Some(t.val);
            t = fields.next().ok_or(Sw::WRONG_DATA)?;
        }
        if t.tag != der::SEQUENCE {
            return Err(Sw::WRONG_DATA);
        }
        let (Some(transaction_id), Some(cc_required)) = (signed2.find(TRANSACTION_ID), signed2.find(CC_REQUIRED_FLAG))
        else {
            return Err(Sw::WRONG_DATA);
        };
        if transaction_id.len() > TRANSACTION_ID_MAX {
            return Err(Sw::WRONG_DATA);
        }
        Ok(PrepareDownloadRequest {
            signed2,
            signature2,
            hash_cc,
            certificate: t.raw,
            transaction_id: transaction_id.val,
            cc_required: matches!(cc_required.val, [flag] if *flag != 0),
            bpp_otpk: signed2.find(OTPK).map(|t| t.val),
        })
    }
}

impl Euicc {
    /// End the RSP session (and drop a package being loaded).
    pub(crate) fn rsp_session_reset(&mut self) {
        self.bpp_abort();
        *self.rsp_session = Session::default();
    }

    /// ES10b.GetEUICCChallenge (BF2E, SGP.22 5.7.7): a new session.
    pub(super) fn get_euicc_challenge(&mut self, max: usize) -> Es10Result {
        if self.download.in_progress() {
            logw!("GetEuiccChallenge during BPP: aborting previous session");
            self.bpp_abort();
        }
        self.rsp_session_reset();
        let mut challenge = [0; CHALLENGE_LEN];
        crypto::random(&mut challenge).map_err(|_| Sw::UNKNOWN)?;
        let interface = self.command_interface();
        self.rsp_session.open(interface, challenge);
        build_response(max, Function::GetEuiccChallenge.tag(), |b| b.put(EUICC_CHALLENGE, &challenge))
    }

    /// The checks of AuthenticateServer: the credential set to use and the
    /// server's certificate.
    fn verify_server<'a>(&self, req: &AuthenticateServerRequest<'a>) -> Result<(usize, Cert<'a>), AuthenticateError> {
        use AuthenticateError::*;
        let credential = self.identity.find_by_ci_ski(req.ci_pkid).ok_or(CiPkUnknown)?;
        let set = &self.identity.credentials()[credential];
        let (Ok(cert), Ok(ci)) = (Cert::parse(req.certificate), Cert::parse(&set.ci_cert)) else {
            return Err(InvalidCertificate);
        };
        if cert.curve() != Some(set.curve) {
            return Err(UnsupportedCurve);
        }
        // a certificate revoked by a loaded CRL is invalid too
        if !cert.is_signed_by(&ci) || self.crl.is_revoked(&cert) {
            return Err(InvalidCertificate);
        }
        if !cert.has_role(RspRole::DpAuth) && !cert.has_role(RspRole::DsAuth) {
            return Err(InvalidOid);
        }
        if req.signature1.len() != SIGNATURE_LEN
            || !crypto::ecdsa_verify(set.curve, cert.public_key(), req.signed1.raw, req.signature1.val)
        {
            return Err(InvalidSignature);
        }
        if self.rsp_session.interface().is_none() && !crate::c_compat() {
            return Err(NoSessionContext); // no GetEUICCChallenge before
        }
        if self.rsp_session.challenge().is_none_or(|c| req.euicc_challenge != c) {
            return Err(EuiccChallengeMismatch);
        }
        if let Context::DeviceChange { iccid } = req.context {
            self.profiles.find_by_iccid(&iccid).ok_or(InvalidIccid)?;
        }
        Ok((credential, cert))
    }

    /// ES10b.AuthenticateServer (BF38, SGP.22 5.7.13)
    pub(super) fn authenticate_server(&mut self, req: &Tlv<'_>, max: usize) -> Es10Result {
        use authenticate::*;
        let req = AuthenticateServerRequest::parse(req)?;
        logi!("AuthenticateServer: server {}", String::from_utf8_lossy(req.server_address));
        let tid = req.transaction_id.as_slice();
        let (credential, cert) = match self.verify_server(&req) {
            Ok(verified) => verified,
            Err(error) => {
                logw!("AuthenticateServer error {}", error);
                // 5.7.13: "Upon any error ... the eUICC SHALL terminate the RSP
                // Session" (the C core kept the challenge after a mismatch)
                if !(crate::c_compat() && error == AuthenticateError::EuiccChallengeMismatch) {
                    self.rsp_session_reset();
                }
                return finish_response(transaction_error(max, Function::AuthenticateServer, tid, error as u8));
            }
        };

        // euiccSigned1, built in place inside the response
        let mut b = TlvBuilder::new(max);
        let m = b.open(Function::AuthenticateServer.tag());
        let ok = b.open(RESPONSE_OK);
        let start = b.len();
        let signed = b.open(der::SEQUENCE);
        b.put(TRANSACTION_ID, tid);
        b.put(SERVER_ADDRESS, req.server_address);
        b.put(SERVER_CHALLENGE, req.server_challenge);
        self.put_euicc_info2(&mut b);
        b.put_raw(req.ctx_params);
        b.close(signed);
        b.check().map_err(|_| Sw::NOT_ENOUGH_MEMORY)?;
        let signature = self.identity.sign(credential, &b.as_bytes()[start..]).map_err(|_| Sw::UNKNOWN)?;
        let set = &self.identity.credentials()[credential];
        b.put(tag::EUICC_SIGNATURE, &signature);
        b.put_raw(&set.euicc_cert);
        b.put_raw(&set.eum_cert);
        b.close(ok);
        b.close(m);

        let address = &req.server_address[..req.server_address.len().min(SERVER_ADDRESS_MAX)];
        let address = address.split(|&c| c == 0).next().unwrap_or_default();
        let server = Server {
            transaction_id: req.transaction_id,
            credential,
            role: if cert.has_role(RspRole::DpAuth) { RspRole::DpAuth } else { RspRole::DsAuth },
            context: req.context,
            smdp_oid: cert.registered_id().filter(|oid| !oid.is_empty()).and_then(InlineBytes::new),
            address: address.to_vec(),
            euicc_signature1: signature,
            curve: set.curve,
            key: cert.public_key().try_into().ok(),
        };
        // the session moves on with the response only: one that does not fit
        // leaves it as it was
        let response = finish_response(b)?;
        self.rsp_session.authenticate(server);
        Ok(response)
    }

    /// The checks of PrepareDownload: the credential set, CERT.DPpb.ECDSA and
    /// the curve of its key.
    fn verify_dppb<'a>(&self, req: &PrepareDownloadRequest<'a>) -> Result<(usize, Cert<'a>, Curve), DownloadError> {
        use DownloadError::*;
        let server = self.rsp_session.preparable().filter(|s| s.context() == Context::Common && s.is_smdp());
        let session = server.and_then(|s| Some((s, self.identity.credentials().get(s.credential())?)));
        let Some((server, set)) = session else { return Err(NoSessionContext) };
        let (Ok(cert), Ok(ci)) = (Cert::parse(req.certificate), Cert::parse(&set.ci_cert)) else {
            return Err(InvalidCertificate);
        };
        let curve = cert.curve().ok_or(UnsupportedCurve)?;
        if !cert.is_signed_by(&ci) || self.crl.is_revoked(&cert) || !cert.has_role(RspRole::DpPb) {
            return Err(InvalidCertificate);
        }
        // 5.7.5: the SM-DP+ OID of CERT.DPpb equals that of CERT.DPauth; a
        // DPauth without one (or with one this card could not keep) does not pass
        if server.smdp_oid().is_none() || cert.registered_id() != server.smdp_oid() {
            return Err(InvalidCertificate);
        }
        // smdpSignature2 is over smdpSigned2 || euiccSignature1
        if !verify_chained(curve, cert.public_key(), &req.signed2, &req.signature2, server.euicc_signature1()) {
            return Err(InvalidSignature);
        }
        if req.transaction_id != server.transaction_id() {
            return Err(InvalidTransactionId);
        }
        Ok((server.credential(), cert, curve))
    }

    /// ES10b.PrepareDownload (BF21, SGP.22 5.7.5)
    pub(super) fn prepare_download(&mut self, req: &Tlv<'_>, max: usize) -> Es10Result {
        let req = PrepareDownloadRequest::parse(req)?;
        let (credential, cert, curve) = match self.verify_dppb(&req) {
            Ok(verified) => verified,
            Err(error) => {
                logw!("PrepareDownload error {}", error);
                // 5.7.5: the error carries the transactionId of the AuthenticateServer request
                let tid = match self.rsp_session.server() {
                    Some(server) if error == DownloadError::InvalidTransactionId => server.transaction_id(),
                    _ => req.transaction_id,
                };
                let b = transaction_error(max, Function::PrepareDownload, tid, error as u8);
                // 5.7.5: "Upon any error returned in these verifications, the eUICC
                // SHALL terminate the RSP Session" (the response is built already)
                self.rsp_session_reset();
                return finish_response(b);
            }
        };
        if req.cc_required && req.hash_cc.is_none() {
            logw!("PrepareDownload: confirmation code required but no hashCc provided");
        }

        // the one-time key pair: re-used if the SM-DP+ bound the package to it already
        let bound = self.rsp_session.binding().filter(|b| b.is_reusable(req.bpp_otpk, curve));
        let (one_time_secret, one_time_public) = match bound {
            Some(b) => (b.one_time_secret.clone(), b.one_time_public),
            None => {
                let (mut secret, public) = crypto::ec_keygen(curve).ok_or(Sw::UNKNOWN)?;
                (PrivateKey::take(&mut secret), public)
            }
        };
        let dppb_key = cert.public_key().try_into().map_err(|_| Sw::WRONG_DATA)?;
        let binding = Binding { curve, dppb_key, one_time_secret, one_time_public };

        let mut b = TlvBuilder::new(max);
        let m = b.open(Function::PrepareDownload.tag());
        let ok = b.open(RESPONSE_OK);
        let start = b.len();
        let signed = b.open(der::SEQUENCE);
        b.put(TRANSACTION_ID, req.transaction_id);
        b.put(OTPK, &binding.one_time_public);
        if let Some(hash_cc) = req.hash_cc {
            b.put(der::OCTET_STRING, hash_cc);
        }
        b.close(signed);
        b.check().map_err(|_| Sw::NOT_ENOUGH_MEMORY)?;
        // euiccSignature2 over euiccSigned2 || smdpSignature2
        let set = &self.identity.credentials()[credential];
        let signature = set.sign_concat(&b.as_bytes()[start..], req.signature2.raw).map_err(|_| Sw::UNKNOWN)?;
        b.put(tag::EUICC_SIGNATURE, &signature);
        b.close(ok);
        b.close(m);
        let response = finish_response(b)?;
        self.rsp_session.prepare(binding);
        Ok(response)
    }

    /// ES10b.CancelSession (BF41, SGP.22 5.7.14).  The eUICC passes the
    /// reason (CancelSessionReason) on as the LPA gives it.
    pub(super) fn cancel_session(&mut self, req: &Tlv<'_>, max: usize) -> Es10Result {
        let (Some(tid), Some(reason)) = (req.find(TRANSACTION_ID), req.find(cancel::REASON)) else {
            return Err(Sw::WRONG_DATA);
        };
        let reason = reason.uint().ok_or(Sw::WRONG_DATA)?;
        let mut b = TlvBuilder::new(max);
        let m = b.open(Function::CancelSession.tag());
        let server = self.rsp_session.server().filter(|s| s.transaction_id() == tid.val);
        let Some(server) = server.filter(|s| s.credential() < self.identity.credentials().len()) else {
            if self.rsp_session.is_challenged() {
                self.rsp_session_reset(); // nothing authenticated yet: just discard it
            }
            b.put_uint(cancel::ERROR, cancel::INVALID_TRANSACTION_ID);
            b.close(m);
            return finish_response(b);
        };
        let ok = b.open(RESPONSE_OK);
        let start = b.len();
        let signed = b.open(der::SEQUENCE);
        b.put(TRANSACTION_ID, tid.val);
        b.put(cancel::SIGNED_SMDP_OID, server.smdp_oid().unwrap_or_default());
        b.put_uint(cancel::SIGNED_REASON, reason);
        b.close(signed);
        b.check().map_err(|_| Sw::NOT_ENOUGH_MEMORY)?;
        let signature = self.identity.sign(server.credential(), &b.as_bytes()[start..]).map_err(|_| Sw::UNKNOWN)?;
        b.put(tag::EUICC_SIGNATURE, &signature);
        b.close(ok);
        b.close(m);
        logi!("CancelSession (reason {})", reason);
        let response = finish_response(b)?;
        self.rsp_session_reset();
        Ok(response)
    }
}

#[cfg(test)]
impl Session {
    /// tests: a value the C core's vectors put into the session (`S` records)
    pub(super) fn set_for_test(&mut self, name: &str, value: &[u8]) {
        let copy = |to: &mut [u8]| to.copy_from_slice(value);
        match (&mut self.state, name) {
            (State::Challenged { challenge }, "challenge") => copy(challenge),
            (State::Prepared { binding, .. }, "ot_sk") => copy(&mut binding.one_time_secret.0[..]),
            (State::Prepared { binding, .. }, "ot_pk") => copy(&mut binding.one_time_public),
            (State::DeviceChangePrepared { device_change, .. }, "eac_sk") => copy(&mut device_change.eac_secret.0[..]),
            (State::DeviceChangePrepared { device_change, .. }, "euicc_sig3") => {
                copy(&mut device_change.euicc_signature3)
            }
            _ => panic!("{name}: not in this state of the session"),
        }
    }

    /// tests: the curve and the one-time key pair of a prepared download
    pub(super) fn binding_for_test(&self) -> (Curve, [u8; PRIVATE_KEY_LEN], [u8; POINT_LEN]) {
        let b = self.binding().expect("a prepared download");
        (b.curve, *b.one_time_secret.secret(), b.one_time_public)
    }

    /// tests: the curve, otSK.EUICC.KAeac and euiccSignature3 of a prepared
    /// Device Change
    pub(super) fn device_change_for_test(&self) -> (Curve, [u8; PRIVATE_KEY_LEN], [u8; SIGNATURE_LEN]) {
        let (server, keys) = self.device_change().expect("a prepared Device Change");
        (server.curve, *keys.eac_secret.secret(), keys.euicc_signature3)
    }

    /// tests: a session of `interface` loading a package
    pub(super) fn loading_for_test(interface: Interface, last_segment_ms: u32) -> Session {
        let server = Server {
            transaction_id: InlineBytes::new(&[1]).unwrap(),
            credential: 0,
            role: RspRole::DpAuth,
            context: Context::Common,
            smdp_oid: None,
            address: Vec::new(),
            euicc_signature1: [0; SIGNATURE_LEN],
            curve: Curve::NistP256,
            key: None,
        };
        Session { interface, state: State::Loading { server, last_segment_ms } }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A one-time key pair serves again only for its public key and on the
    /// curve of the new CERT.DPpb (5.7.5)
    #[test]
    fn binding_reuse() {
        let mut secret = [7; PRIVATE_KEY_LEN];
        let b = Binding {
            curve: Curve::NistP256,
            dppb_key: [4; POINT_LEN],
            one_time_secret: PrivateKey::take(&mut secret),
            one_time_public: [5; POINT_LEN],
        };
        assert_eq!(secret, [0; PRIVATE_KEY_LEN]);
        assert_eq!(b.one_time_secret.clone().secret(), &[7; PRIVATE_KEY_LEN]);
        assert!(b.is_reusable(Some(&[5; POINT_LEN]), Curve::NistP256));
        assert!(!b.is_reusable(Some(&[5; POINT_LEN]), Curve::BrpP256));
        assert!(!b.is_reusable(Some(&[6; POINT_LEN]), Curve::NistP256));
        assert!(!b.is_reusable(None, Curve::NistP256));
    }
}

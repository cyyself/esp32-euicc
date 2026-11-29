//! A minimal X.509 certificate parser for the GSMA RSP PKI (SGP.22 4.5.2):
//! the fields the RSP functions use, the signature check against an issuer
//! certificate, and the EID in an eUICC certificate.
//!
//! [`Cert`] borrows from the DER it was parsed from.  The revocation check is
//! [`crate::rsp::crl::CrlStore::is_revoked`].

use core::fmt;

use crate::crypto::{self, Curve};
use crate::rsp::der;
use crate::tlv::{Tag, Tlv, TlvIter};

/// Object identifiers (content octets) of the certificate fields read here.
pub(crate) mod oid {
    /// id-ecPublicKey 1.2.840.10045.2.1
    pub(super) const EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
    /// prime256v1 (NIST P-256) 1.2.840.10045.3.1.7
    pub(super) const NIST_P256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
    /// brainpoolP256r1 1.3.36.3.3.2.8.1.1.7
    pub(super) const BRAINPOOL_P256R1: &[u8] = &[0x2b, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x07];
    /// id-ce-subjectKeyIdentifier 2.5.29.14
    pub(super) const SUBJECT_KEY_ID: &[u8] = &[0x55, 0x1d, 0x0e];
    /// id-ce-authorityKeyIdentifier 2.5.29.35
    pub(crate) const AUTHORITY_KEY_ID: &[u8] = &[0x55, 0x1d, 0x23];
    /// id-ce-subjectAltName 2.5.29.17
    pub(super) const SUBJECT_ALT_NAME: &[u8] = &[0x55, 0x1d, 0x11];
    /// id-ce-certificatePolicies 2.5.29.32
    pub(super) const CERTIFICATE_POLICIES: &[u8] = &[0x55, 0x1d, 0x20];
    /// id-at-serialNumber 2.5.4.5
    pub(super) const SERIAL_NUMBER: &[u8] = &[0x55, 0x04, 0x05];
}

/// TBSCertificate `[0] EXPLICIT Version`
const TAG_VERSION: Tag = Tag(0xA0);
/// TBSCertificate `[3] EXPLICIT Extensions`
const TAG_EXTENSIONS: Tag = Tag(0xA3);
/// AuthorityKeyIdentifier `keyIdentifier [0]`
const TAG_KEY_IDENTIFIER: Tag = Tag(0x80);
/// GeneralName `registeredID [8]`
const TAG_REGISTERED_ID: Tag = Tag(0x88);

/// The position of a TBSCertificate field after the optional version
/// (RFC 5280 4.1): serialNumber, signature, issuer, validity, subject,
/// subjectPublicKeyInfo.
const TBS_SERIAL_NUMBER: usize = 0;
const TBS_SUBJECT: usize = 4;
const TBS_SUBJECT_PUBLIC_KEY_INFO: usize = 5;

/// The RSP roles (SGP.22 4.5.2.1.0.1): certificate policies
/// id-rspRole-x = 2.23.146.1.2.1.x (SGP.22 v3 calls them id-rspRole-x-v2,
/// those of the Variant O certificates; the roles of its other variants,
/// under 2.23.146.1.2.1.0.0, come with SubCA certificates, which this card
/// does not verify).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum RspRole {
    Euicc = 1,
    Eum = 2,
    DpAuth = 4,
    DpPb = 5,
    DsAuth = 7,
}

impl RspRole {
    /// id-rspRole 2.23.146.1.2.1 (content octets)
    const ARC: [u8; 6] = [0x67, 0x81, 0x12, 0x01, 0x02, 0x01];

    /// The policy OID of the role (content octets).
    pub(crate) fn oid(self) -> [u8; 7] {
        let mut oid = [0; 7];
        oid[..Self::ARC.len()].copy_from_slice(&Self::ARC);
        oid[Self::ARC.len()] = self as u8;
        oid
    }
}

/// The input is not a certificate this parser reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CertError {
    Malformed,
}

impl fmt::Display for CertError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CertError::Malformed => f.write_str("malformed certificate"),
        }
    }
}

/// A certificate: slices into its DER.  The optional fields are `None` when
/// the certificate does not have them (a present but empty value is
/// `Some(&[])`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Cert<'a> {
    der: &'a [u8],
    /// the TBSCertificate TLV: the signed data
    tbs: &'a [u8],
    /// the DER Ecdsa-Sig-Value (the signatureValue BIT STRING without its unused-bits octet)
    signature: &'a [u8],
    public_key: &'a [u8],
    curve: Option<Curve>,
    subject_key_id: Option<&'a [u8]>,
    authority_key_id: Option<&'a [u8]>,
    registered_id: Option<&'a [u8]>,
    /// the first certificate policy
    policy: Option<&'a [u8]>,
    /// the certificatePolicies' PolicyInformation entries
    policies: &'a [u8],
    subject: Option<&'a [u8]>,
    serial_number: Option<&'a [u8]>,
}

fn is_oid(t: &Tlv<'_>, oid: &[u8]) -> bool {
    t.tag == der::OBJECT_IDENTIFIER && t.val == oid
}

/// The next TLV of `it`: None at the end or on a malformed TLV.
fn next<'a>(it: &mut TlvIter<'a>) -> Option<Tlv<'a>> {
    it.next_tlv().ok().flatten()
}

/// A BIT STRING's content without its unused-bits octet (at least one bit).
fn bit_string<'a>(t: Option<Tlv<'a>>) -> Option<&'a [u8]> {
    t.filter(|t| t.tag == der::BIT_STRING && t.len() >= 2).map(|t| &t.val[1..])
}

/// SubjectPublicKeyInfo: the curve (None: neither NIST P-256 nor
/// brainpoolP256r1) and the public key (the EC point).
fn parse_spki<'a>(spki: &Tlv<'a>) -> Option<(Option<Curve>, &'a [u8])> {
    let mut it = spki.children();
    let alg = next(&mut it).filter(|t| t.tag == der::SEQUENCE)?;
    let key = bit_string(next(&mut it))?;
    let mut ai = alg.children();
    if !is_oid(&next(&mut ai)?, oid::EC_PUBLIC_KEY) {
        return None;
    }
    let params = next(&mut ai)?;
    let curve = if is_oid(&params, oid::NIST_P256) {
        Some(Curve::NistP256)
    } else if is_oid(&params, oid::BRAINPOOL_P256R1) {
        Some(Curve::BrpP256)
    } else {
        None
    };
    Some((curve, key))
}

impl<'a> Cert<'a> {
    /// The certificate at the start of `der`.  Trailing data is allowed:
    /// compare the length of [`Cert::der`].
    pub(crate) fn parse(der: &'a [u8]) -> Result<Cert<'a>, CertError> {
        Self::parse_fields(der).ok_or(CertError::Malformed)
    }

    fn parse_fields(input: &'a [u8]) -> Option<Cert<'a>> {
        let crt = Tlv::parse(input).filter(|t| t.tag == der::SEQUENCE)?;
        let mut it = crt.children();
        let tbs = next(&mut it).filter(|t| t.tag == der::SEQUENCE)?;
        let _signature_algorithm = next(&mut it)?;
        let signature = bit_string(next(&mut it))?;
        let mut c = Cert {
            der: crt.raw,
            tbs: tbs.raw,
            signature,
            public_key: &[],
            curve: None,
            subject_key_id: None,
            authority_key_id: None,
            registered_id: None,
            policy: None,
            policies: &[],
            subject: None,
            serial_number: None,
        };
        let mut have_public_key = false;

        // TBSCertificate: [0] version, the fields of TBS_*, [1], [2], [3] extensions
        let mut it = tbs.children();
        let mut position = 0;
        while let Some(t) = next(&mut it) {
            if position == 0 && t.tag == TAG_VERSION {
                continue;
            }
            match position {
                TBS_SERIAL_NUMBER if t.tag == der::INTEGER => c.serial_number = Some(t.val),
                TBS_SUBJECT if t.tag == der::SEQUENCE => c.subject = Some(t.raw),
                TBS_SUBJECT_PUBLIC_KEY_INFO => {
                    if t.tag != der::SEQUENCE {
                        return None;
                    }
                    (c.curve, c.public_key) = parse_spki(&t)?;
                    have_public_key = true;
                }
                _ => {}
            }
            if t.tag == TAG_EXTENSIONS {
                let exts = Tlv::parse(t.val).filter(|e| e.tag == der::SEQUENCE)?;
                let mut ei = exts.children();
                while let Some(ext) = next(&mut ei) {
                    let mut xi = ext.children();
                    let oid = next(&mut xi)?;
                    let mut value = next(&mut xi)?;
                    if value.tag == der::BOOLEAN {
                        value = next(&mut xi)?; // critical
                    }
                    c.take_extension(&oid, &value);
                }
            }
            position += 1;
        }
        have_public_key.then_some(c)
    }

    /// One extension (its extnID and extnValue OCTET STRING): the fields of
    /// the extensions this parser knows.
    fn take_extension(&mut self, ext_oid: &Tlv<'a>, value: &Tlv<'a>) {
        if value.tag != der::OCTET_STRING {
            return;
        }
        let Some(inner) = Tlv::parse(value.val) else { return };
        if is_oid(ext_oid, oid::SUBJECT_KEY_ID) {
            if inner.tag == der::OCTET_STRING {
                self.subject_key_id = Some(inner.val);
            }
        } else if is_oid(ext_oid, oid::AUTHORITY_KEY_ID) {
            if inner.tag == der::SEQUENCE {
                if let Some(t) = inner.find(TAG_KEY_IDENTIFIER) {
                    self.authority_key_id = Some(t.val);
                }
            }
        } else if is_oid(ext_oid, oid::SUBJECT_ALT_NAME) {
            if inner.tag == der::SEQUENCE {
                if let Some(t) = inner.find(TAG_REGISTERED_ID) {
                    self.registered_id = Some(t.val);
                }
            }
        } else if is_oid(ext_oid, oid::CERTIFICATE_POLICIES) && inner.tag == der::SEQUENCE {
            // the first PolicyInformation's policyIdentifier, and all of them for the role
            if let Some(policy) = inner.find(der::SEQUENCE).and_then(|pi| pi.find(der::OBJECT_IDENTIFIER)) {
                self.policy = Some(policy.val);
            }
            self.policies = inner.val;
        }
    }

    /// The whole certificate TLV (the input may go on after it).
    pub(crate) fn der(&self) -> &'a [u8] {
        self.der
    }

    /// The uncompressed EC point (the subjectPublicKey BIT STRING without its
    /// unused-bits octet).
    pub(crate) fn public_key(&self) -> &'a [u8] {
        self.public_key
    }

    /// The curve of the public key; None: neither NIST P-256 nor brainpoolP256r1.
    pub(crate) fn curve(&self) -> Option<Curve> {
        self.curve
    }

    /// The subjectKeyIdentifier.
    pub(crate) fn subject_key_id(&self) -> Option<&'a [u8]> {
        self.subject_key_id
    }

    /// The authorityKeyIdentifier's keyIdentifier.
    pub(crate) fn authority_key_id(&self) -> Option<&'a [u8]> {
        self.authority_key_id
    }

    /// The subjectAltName registeredID (OID content octets): the SM-DP+ OID
    /// of an SM-DP+ certificate.
    pub(crate) fn registered_id(&self) -> Option<&'a [u8]> {
        self.registered_id
    }

    /// The first certificate policy (OID content octets).
    pub(crate) fn policy(&self) -> Option<&'a [u8]> {
        self.policy
    }

    /// The serialNumber INTEGER's content.
    pub(crate) fn serial_number(&self) -> Option<&'a [u8]> {
        self.serial_number
    }

    /// The certificate is one of `role`: one of its certificate policies
    /// (PolicyInformation's policyIdentifier, RFC 5280 4.2.1.4) is the role's
    /// OID.
    pub(crate) fn has_role(&self, role: RspRole) -> bool {
        let oid = role.oid();
        TlvIter::new(self.policies)
            .filter(|pi| pi.tag == der::SEQUENCE)
            .any(|pi| pi.find(der::OBJECT_IDENTIFIER).is_some_and(|id| id.val == oid))
    }

    /// The subject serialNumber (2.5.4.5) value: the EID in an eUICC certificate.
    pub(crate) fn subject_serial(&self) -> Option<&'a [u8]> {
        let name = Tlv::parse(self.subject?)?;
        // Name: SEQUENCE OF RelativeDistinguishedName (SET OF AttributeTypeAndValue)
        name.children().flat_map(|rdn| rdn.children()).find_map(|atv| {
            let mut ai = atv.children();
            let (oid, value) = (next(&mut ai)?, next(&mut ai)?);
            is_oid(&oid, oid::SERIAL_NUMBER).then_some(value.val)
        })
    }

    /// The certificate was signed with the key of `issuer`.  Below the root
    /// (a CI checks itself), the certificate's authorityKeyIdentifier must be
    /// there and equal the issuer's subjectKeyIdentifier (SGP.22 4.5.2: every
    /// RSP certificate carries both): the CRL lookup finds a certificate's CI
    /// by it, so one without it would never be found revoked.
    pub(crate) fn is_signed_by(&self, issuer: &Cert<'_>) -> bool {
        let Some(curve) = issuer.curve else { return false };
        match (self.authority_key_id, issuer.subject_key_id) {
            (Some(aki), Some(ski)) if aki == ski => {}
            (Some(_), Some(_)) => return false, // contradicting identifiers, the root's too
            _ if self.der != issuer.der => return false,
            _ => {}
        }
        crypto::ecdsa_verify_der(curve, issuer.public_key, self.tbs, self.signature)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use alloc::string::String;
    use alloc::vec::Vec;
    use core::fmt::Write;

    macro_rules! td {
        ($p:literal) => {
            include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/cert/", $p)).as_slice()
        };
    }

    /// the test certificates, in the order of testdata/cert/fields.txt
    pub(crate) fn certs() -> Vec<(&'static str, &'static [u8])> {
        alloc::vec![
            ("CERT_CI_ECDSA_NIST.der", td!("CERT_CI_ECDSA_NIST.der")),
            ("CERT_CI_ECDSA_BRP.der", td!("CERT_CI_ECDSA_BRP.der")),
            ("CERT_EUM_ECDSA_NIST.der", td!("CERT_EUM_ECDSA_NIST.der")),
            ("CERT_EUM_ECDSA_BRP.der", td!("CERT_EUM_ECDSA_BRP.der")),
            ("CERT_EUICC_ECDSA_NIST.der", td!("CERT_EUICC_ECDSA_NIST.der")),
            ("CERT_EUICC_ECDSA_BRP.der", td!("CERT_EUICC_ECDSA_BRP.der")),
            ("CERT_S_SM_DPauth_ECDSA_NIST.der", td!("CERT_S_SM_DPauth_ECDSA_NIST.der")),
            ("CERT_S_SM_DPauth_ECDSA_BRP.der", td!("CERT_S_SM_DPauth_ECDSA_BRP.der")),
            ("CERT_S_SM_DPpb_ECDSA_NIST.der", td!("CERT_S_SM_DPpb_ECDSA_NIST.der")),
            ("CERT_S_SM_DPpb_ECDSA_BRP.der", td!("CERT_S_SM_DPpb_ECDSA_BRP.der")),
        ]
    }

    fn off(base: &[u8], s: &[u8]) -> usize {
        s.as_ptr() as usize - base.as_ptr() as usize
    }

    /// The parse result in the format of the C dump (testdata/gen_c_vectors.py):
    /// "-" or curve raw_len tbs sig pubkey ski aki rid policy subject serial,
    /// each field as offset:length into the input, "-" for none.
    fn describe(der: &[u8]) -> String {
        let Ok(c) = Cert::parse(der) else { return String::from("-") };
        let mut s = String::new();
        let curve = match c.curve() {
            Some(Curve::NistP256) => 0,
            Some(Curve::BrpP256) => 1,
            None => -1,
        };
        write!(s, "{} {}", curve, c.der().len()).unwrap();
        for f in [c.tbs, c.signature, c.public_key()] {
            write!(s, " {}:{}", off(der, f), f.len()).unwrap();
        }
        let optional =
            [c.subject_key_id(), c.authority_key_id(), c.registered_id(), c.policy(), c.subject, c.serial_number()];
        for f in optional {
            match f {
                Some(f) => write!(s, " {}:{}", off(der, f), f.len()).unwrap(),
                None => s.push_str(" -"),
            }
        }
        match c.subject_serial() {
            Some(v) if v.len() < 64 => write!(s, " {}", hex::encode(v)).unwrap(),
            Some(_) => s.push_str(" long"),
            None => s.push_str(" -"),
        }
        s
    }

    #[test]
    fn sgp26_chain() {
        crate::platform::testing::init();
        let all = certs();
        let p: Vec<Cert<'_>> = all.iter().map(|(_, d)| Cert::parse(d).unwrap()).collect();
        for (i, (name, der)) in all.iter().enumerate() {
            assert_eq!(p[i].der().len(), der.len(), "{name}");
            assert_eq!(p[i].public_key().len(), 65, "{name}");
            assert_eq!(p[i].public_key()[0], 4, "{name}");
        }
        for k in 0..2 {
            let (ci, eum, eu) = (&p[k], &p[2 + k], &p[4 + k]);
            let curve = Some(if k == 0 { Curve::NistP256 } else { Curve::BrpP256 });
            assert_eq!((ci.curve(), eum.curve(), eu.curve()), (curve, curve, curve));
            assert!(ci.is_signed_by(ci));
            assert!(eum.is_signed_by(ci));
            assert!(eu.is_signed_by(eum));
            assert!(!eu.is_signed_by(ci)); // AKI != SKI
            assert!(!eum.is_signed_by(&p[1 - k])); // the other curve's CI
            assert_eq!(ci.subject_key_id().unwrap().len(), 20);
            assert_eq!(eum.authority_key_id(), ci.subject_key_id());
            assert!(eu.has_role(RspRole::Euicc));
            assert!(eum.has_role(RspRole::Eum));
            assert_eq!(eu.subject_serial().unwrap(), b"89049032123451234512345678901235");
            assert_eq!(eum.subject_serial(), None);
            // the SM-DP+ certificates chain to the same CI
            for (j, role) in [(6, RspRole::DpAuth), (8, RspRole::DpPb)] {
                let dp = &p[j + k];
                assert!(dp.is_signed_by(ci));
                assert!(dp.registered_id().is_some());
                assert!(dp.has_role(role));
            }
        }
        // a modified signed part / signature
        let mut bad = all[6].1.to_vec();
        let tbs_at = off(all[6].1, p[6].tbs) + 20;
        let sig_end = bad.len() - 1;
        bad[tbs_at] ^= 1;
        assert!(!Cert::parse(&bad).unwrap().is_signed_by(&p[0]));
        bad[tbs_at] ^= 1;
        bad[sig_end] ^= 1;
        assert!(!Cert::parse(&bad).unwrap().is_signed_by(&p[0]));
    }

    /// review: the role is any of the certificatePolicies' PolicyInformation
    /// entries, not only the first (an SM-DP+ certificate may name a CPS
    /// policy before its role); policy() stays the first one
    #[test]
    fn role_among_the_policies() {
        let all = certs();
        let mut dp = Cert::parse(all[6].1).unwrap();
        let policy = |oid: &[u8]| crate::tlv::tlv(der::SEQUENCE, &crate::tlv::tlv(der::OBJECT_IDENTIFIER, oid));
        let other = [0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37]; // 1.3.6.1.4.1.311
        let list = crate::tlv::tlv(der::SEQUENCE, &[policy(&other), policy(&RspRole::DpAuth.oid())].concat());
        let ext_oid = crate::tlv::tlv(der::OBJECT_IDENTIFIER, oid::CERTIFICATE_POLICIES);
        let value = crate::tlv::tlv(der::OCTET_STRING, &list);
        dp.take_extension(&Tlv::parse(&ext_oid).unwrap(), &Tlv::parse(&value).unwrap());
        assert_eq!(dp.policy(), Some(&other[..]));
        assert!(dp.has_role(RspRole::DpAuth));
        assert!(!dp.has_role(RspRole::DpPb));
    }

    /// The C cert_parse / cert_subject_serial results for the certificates and
    /// for single-byte modifications and truncations of them
    /// (testdata/cert/fields.txt, made with the C library).
    #[test]
    fn differential_c() {
        let all = certs();
        let txt = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/cert/fields.txt"));
        let mut n = 0;
        for line in txt.lines().filter(|l| !l.is_empty() && !l.starts_with('#')) {
            // cert-index op arg | expected
            let (input, exp) = line.split_once(" | ").unwrap();
            let f: Vec<&str> = input.split(' ').collect();
            let base = all[f[0].parse::<usize>().unwrap()].1;
            let mut der = base.to_vec();
            match f[1] {
                "orig" => {}
                "trunc" => der.truncate(f[2].parse().unwrap()),
                "set" => {
                    let (o, v) = f[2].split_once('=').unwrap();
                    der[o.parse::<usize>().unwrap()] = u8::from_str_radix(v, 16).unwrap();
                }
                "ins" => {
                    let (o, v) = f[2].split_once('=').unwrap();
                    der.insert(o.parse().unwrap(), u8::from_str_radix(v, 16).unwrap());
                }
                op => panic!("{op}"),
            }
            assert_eq!(describe(&der), exp, "{input}");
            n += 1;
        }
        assert!(n > 1000, "{n}");
    }
}

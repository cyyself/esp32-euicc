//! On-target self test of the eUICC core: exercises crypto, MILENAGE, the SAIP
//! interpreter, the APDU / T=0 layer and persistent storage on the real CPU
//! (alignment, stack, heap), without touching installed profiles.  Must be
//! run while no card session is active.

use alloc::format;
use alloc::vec::Vec;
use core::fmt;

use crate::apdu::{Response, Sw};
use crate::card::selftest_profile::SELFTEST_UPP;
use crate::crypto::{self, Curve};
use crate::platform::plat;
use crate::rsp::cert::Cert;
use crate::transport::t0::{self, SW1_BYTES_AVAILABLE};
use crate::uicc::fs::{FileType, FID_INT_AKA};
use crate::uicc::naa::{milenage, AkaParams};
use crate::{loge, logi, Euicc};

/// What is signed, derived from and encrypted (with a trailing NUL).
const MESSAGE: &[u8] = b"esp32-euicc self test.\0";
/// The storage key the storage check writes and erases.
const STORAGE_KEY: &str = "selftest";
/// The size of the value the storage check writes.
const STORAGE_LEN: usize = 600;
/// The room for each response APDU of the APDU check.
const RESPONSE_MAX: usize = 256;

/// SELECT the MF by its FID, FCP requested (ETSI TS 102 221 11.1.1).
const SELECT_MF: &str = "00A40004023F00";
/// MANAGE CHANNEL: open channel 1.
const OPEN_CHANNEL_1: &str = "0070000001";
/// SELECT the ISD-R by its AID on channel 1 (SGP.22 2.2.3).
const SELECT_ISDR: &str = "01A4040010A0000005591010FFFFFFFF8900000100";
/// ES10c GetEID on channel 1 (SGP.22 5.7.20), and its answer by GET RESPONSE.
const GET_EID: &str = "81E2910006BF3E035C015A";
const GET_EID_RESPONSE: &str = "81C0000015";
/// The GetEID answer before the EID: BF3E 12 5A 10 (SGP.22 5.7.20).
const EID_ANSWER_HEADER: [u8; 5] = [0xBF, 0x3E, 0x12, 0x5A, 0x10];
/// MANAGE CHANNEL: close channel 1.
const CLOSE_CHANNEL_1: &str = "0070800100";
/// The FCP template tag (ETSI TS 102 221 11.1.1.3).
const TAG_FCP: u8 = 0x62;

/// MILENAGE test set 1 (3GPP TS 35.208 4.3): K, OPc, RAND, SQN, AMF and the
/// MAC-A and RES expected.
const MILENAGE_K: &str = "465b5ce8b199b49faa5f0a2ee238a6bc";
const MILENAGE_OPC: &str = "cd63cb71954a9f4e48a5994e37a02baf";
const MILENAGE_RAND: &str = "23553cbe9637a89d218ae64dae47bf35";
const MILENAGE_SQN: &str = "ff9bb4d0b607";
const MILENAGE_AMF: &str = "b9b9";
const MILENAGE_MAC_A: &str = "4a9ffac354dfafb3";
const MILENAGE_RES: &str = "a54211d5e3ba50bf";

/// The self test failed: the number of failed checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SelftestFailed(pub usize);

impl fmt::Display for SelftestFailed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} check(s) FAILED", self.0)
    }
}

/// The bytes of hex text (the constants of the checks).
fn unhex(s: &str) -> Vec<u8> {
    let digit = |c: u8| char::from(c).to_digit(16).unwrap_or(0) as u8;
    s.as_bytes().chunks_exact(2).map(|p| digit(p[0]) << 4 | digit(p[1])).collect()
}

fn arr<const N: usize>(s: &str) -> [u8; N] {
    let mut a = [0u8; N];
    let v = unhex(s);
    let n = v.len().min(N);
    a[..n].copy_from_slice(&v[..n]);
    a
}

fn millis() -> u32 {
    plat().millis()
}

/// A run of the self test on a card: the checks failed so far.
struct Run<'a> {
    card: &'a mut Euicc,
    failed: usize,
}

impl Run<'_> {
    fn check(&mut self, ok: bool, what: &str, ms: u32) {
        if ok {
            logi!("selftest: {:<34} ok ({} ms)", what, ms);
        } else {
            loge!("selftest: {:<34} FAILED", what);
            self.failed += 1;
        }
    }

    /// 1. credentials: the certificate chain and ECDSA with every SGP.26 key
    fn credentials(&mut self) {
        for i in 0..self.card.identity.credentials().len() {
            let c = self.card.identity.credentials()[i].clone();
            let t = millis();
            let (ci, eum, eu) = (Cert::parse(&c.ci_cert), Cert::parse(&c.eum_cert), Cert::parse(&c.euicc_cert));
            let ok = match (&ci, &eum, &eu) {
                (Ok(ci), Ok(eum), Ok(eu)) => eum.is_signed_by(ci) && eu.is_signed_by(eum),
                _ => false,
            };
            let nist = c.curve == Curve::NistP256;
            self.check(ok, if nist { "cert chain (NIST)" } else { "cert chain (BRP)" }, millis().wrapping_sub(t));
            let t = millis();
            let sig = self.card.identity.sign(i, MESSAGE);
            let sign_ms = millis().wrapping_sub(t);
            let ok = match (&sig, &eu) {
                (Ok(sig), Ok(eu)) => crypto::ecdsa_verify(c.curve, eu.public_key(), MESSAGE, sig),
                _ => false,
            };
            self.check(
                ok,
                if nist { "ECDSA sign+verify (NIST)" } else { "ECDSA sign+verify (BRP)" },
                millis().wrapping_sub(t),
            );
            logi!("selftest:   (sign alone {} ms)", sign_ms);
        }
    }

    /// 2. ECKA, the KDF, AES / CMAC and 3DES as used for the BPP and OTA
    fn key_agreement(&mut self) {
        let t = millis();
        let mut ok = false;
        let k1 = crypto::ec_keygen(Curve::NistP256);
        let k2 = crypto::ec_keygen(Curve::NistP256);
        // S-ENC || S-MAC after 16 bytes that keep the 3DES key
        let mut keys = [0u8; 48];
        if let (Some((sk1, pk1)), Some((sk2, pk2))) = (k1, k2) {
            let z1 = crypto::ecdh(Curve::NistP256, &sk1, &pk2);
            let z2 = crypto::ecdh(Curve::NistP256, &sk2, &pk1);
            if let (Some(z1), Some(z2)) = (z1, z2) {
                if z1 == z2 {
                    keys = crypto::kdf_x963(&z1, MESSAGE);
                    ok = true;
                }
            }
        }
        let text = MESSAGE.strip_suffix(&[0]).unwrap_or(MESSAGE);
        let mut pt = [0u8; 32];
        pt[..text.len()].copy_from_slice(text);
        let (des_key, aes_keys) = keys.split_at(16);
        let (k_enc, k_mac) = aes_keys.split_at(16);
        let k_enc: [u8; 16] = k_enc.try_into().unwrap_or_default();
        let k_mac: [u8; 16] = k_mac.try_into().unwrap_or_default();
        let mut ct = pt;
        ok = ok && crypto::aes_cbc_encrypt(&k_enc, &mut [0u8; 16], &mut ct).is_ok();
        let mut back = ct;
        ok = ok && crypto::aes_cbc_decrypt(&k_enc, &mut [0u8; 16], &mut back).is_ok() && back == pt;
        let _mac = crypto::aes_cmac(&k_mac, &ct);
        let mut des = [0u8; 16];
        des.copy_from_slice(&pt[..16]);
        ok = ok
            && crypto::des_cbc(des_key, true, &mut des).is_ok()
            && crypto::des_cbc(des_key, false, &mut des).is_ok()
            && des[..] == pt[..16];
        self.check(ok, "ECDH, X9.63 KDF, AES, CMAC, 3DES", millis().wrapping_sub(t));
    }

    /// 3. MILENAGE, 3GPP TS 35.208 test set 1
    fn milenage(&mut self) {
        let mut p = AkaParams::default();
        milenage::default_constants(&mut p);
        p.k[..16].copy_from_slice(&arr::<16>(MILENAGE_K));
        p.opc[..16].copy_from_slice(&arr::<16>(MILENAGE_OPC));
        p.klen = 16;
        let rand = arr::<16>(MILENAGE_RAND);
        let t = millis();
        let (mac_a, _) = milenage::f1(&p, &rand, &arr::<6>(MILENAGE_SQN), &arr::<2>(MILENAGE_AMF));
        let f = milenage::f2345(&p, &rand);
        let ok = mac_a == arr::<8>(MILENAGE_MAC_A) && f.res == arr::<8>(MILENAGE_RES);
        self.check(ok, "MILENAGE (TS 35.208 set 1)", millis().wrapping_sub(t));
    }

    /// 4. the SAIP interpreter on an embedded profile (GFM, link files, PINs, AKA)
    fn saip(&mut self) {
        let t = millis();
        let ok = match crate::saip::build_fs(&SELFTEST_UPP, None) {
            Ok(im) => {
                let adf = im.nodes.iter().filter(|x| x.typ == FileType::Adf).count();
                let aka = im.nodes.iter().filter(|x| x.typ == FileType::Internal && x.fid == FID_INT_AKA).count();
                logi!("selftest:   profile -> {} files, {} bytes", im.len(), im.image_size());
                im.len() > 20 && adf >= 1 && aka >= 1
            }
            Err(_) => false,
        };
        self.check(ok, "SAIP profile -> file system", millis().wrapping_sub(t));
    }

    /// A command APDU through the T=0 reader emulation.
    fn xfer(&mut self, capdu: &str) -> Response {
        t0::transceive(self.card, &unhex(capdu), RESPONSE_MAX).unwrap_or(Response::status(Sw::UNKNOWN))
    }

    /// 5. the APDU / T=0 layer against the active file system and the ISD-R
    fn apdus(&mut self) {
        let t = millis();
        self.card.card_reset();
        let mut ok = true;
        let r = self.xfer(SELECT_MF);
        ok &= r.data.is_empty() && r.sw.sw1() == SW1_BYTES_AVAILABLE;
        let r = self.xfer(&format!("00C00000{:02X}", r.sw.sw2()));
        ok &= r.data.first() == Some(&TAG_FCP) && r.sw.is_ok();
        let r = self.xfer(OPEN_CHANNEL_1);
        ok &= r.data == [1] && r.sw.is_ok();
        let r = self.xfer(SELECT_ISDR);
        ok &= r.data.is_empty() && (r.sw.sw1() == SW1_BYTES_AVAILABLE || r.sw.is_ok());
        let r = self.xfer(GET_EID);
        ok &= r.data.is_empty() && r.sw.sw1() == SW1_BYTES_AVAILABLE;
        let r = self.xfer(GET_EID_RESPONSE);
        let eid = self.card.identity.eid();
        ok &= r.sw.is_ok() && r.data.strip_prefix(&EID_ANSWER_HEADER) == Some(&eid[..]);
        let r = self.xfer(CLOSE_CHANNEL_1);
        ok &= r.data.is_empty() && r.sw.is_ok();
        self.card.card_reset();
        self.check(ok, "APDUs: SELECT/GET RESPONSE/ISD-R GetEID", millis().wrapping_sub(t));
    }

    /// 6. persistent storage: write, read back, erase
    fn storage(&mut self) {
        let w: Vec<u8> = (0..STORAGE_LEN).map(|i| (i * 7 + 3) as u8).collect();
        let mut rb = [0u8; STORAGE_LEN];
        let t = millis();
        let p = plat();
        let mut ok = p.storage_write(STORAGE_KEY, &w).is_ok()
            && p.storage_read(STORAGE_KEY, &mut rb) == Some(w.len())
            && rb[..] == w[..];
        let _ = p.storage_erase(STORAGE_KEY);
        ok = ok && p.storage_read(STORAGE_KEY, &mut rb).is_none();
        self.check(ok, "storage write/read/erase", millis().wrapping_sub(t));
    }
}

impl Euicc {
    /// The on-target self test; Err: how many checks failed.
    pub fn selftest(&mut self) -> Result<(), SelftestFailed> {
        let mut run = Run { card: self, failed: 0 };
        run.credentials();
        run.key_agreement();
        run.milenage();
        run.saip();
        run.apdus();
        run.storage();
        if run.failed != 0 {
            let failed = SelftestFailed(run.failed);
            loge!("selftest: {}", failed);
            return Err(failed);
        }
        logi!("selftest: core PASSED");
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::SelftestFailed;
    use crate::Euicc;

    #[test]
    fn passes() {
        let _l = crate::uicc::ota::tests::locks();
        crate::uicc::ota::tests::erase_all();
        let mut e = Euicc::new(crate::Config::default());
        assert_eq!(e.selftest(), Ok(()));
        assert!(!crate::platform::storage_exists("selftest"));
        // a failing check is counted: a CI certificate that does not parse
        e.identity.credentials_mut()[0].ci_cert = alloc::borrow::Cow::Owned(alloc::vec![0x30, 0x00]);
        assert_eq!(e.selftest(), Err(SelftestFailed(1)));
        crate::uicc::ota::tests::erase_all();
    }
}

//! Cryptographic primitives of the core, on the RustCrypto crates:
//! SHA-1 / SHA-256, ECDSA and ECKA-DH on NIST P-256 and
//! brainpoolP256r1, the X9.63 KDF, AES (ECB, CBC, CMAC, CCM), DES / 3DES,
//! HMAC-SHA256 and the SUCI ECIES schemes (TS 33.501 Annex C).
//!
//! ECDSA signatures are plain r || s (64 bytes, BSI TR-03111) as in SGP.22;
//! signing is deterministic (RFC 6979).

use alloc::vec::Vec;

use aes::cipher::{BlockCipherDecrypt, BlockCipherEncrypt, KeyInit};
use hmac::{Hmac, Mac};
#[cfg(test)]
use sha1::Sha1;
use sha2::{Digest, Sha256};

use crate::platform::{plat, RandomError};
use crate::tlv::{Tag, Tlv, TlvIter};

/// The elliptic curves of SGP.22 (2.6.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(i8)]
pub(crate) enum Curve {
    NistP256 = 0,
    BrpP256 = 1,
}

/// A block cipher refused its input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CipherError {
    /// The data is not a whole number of blocks.
    DataLength,
    /// The key has a length the cipher does not take.
    KeyLength,
}

impl core::fmt::Display for CipherError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            CipherError::DataLength => "data not a whole number of blocks",
            CipherError::KeyLength => "invalid key length",
        })
    }
}

#[cfg(all(test, javacard))]
impl Curve {
    /// The curve of its number (0 NIST P-256, 1 brainpoolP256r1).
    pub(crate) fn from_i8(v: i8) -> Option<Curve> {
        match v {
            0 => Some(Curve::NistP256),
            1 => Some(Curve::BrpP256),
            _ => None,
        }
    }
}

/// Fill `buf` with random bytes of the platform.
pub(crate) fn random(buf: &mut [u8]) -> Result<(), RandomError> {
    plat().random(buf)
}

/// SHA-256 (FIPS 180-4).
pub(crate) fn sha256(d: &[u8]) -> [u8; 32] {
    Sha256::digest(d).into()
}

/// SHA-256 over a || b.
pub(crate) fn sha256_2(a: &[u8], b: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(a);
    h.update(b);
    h.finalize().into()
}

/// SHA-1 (FIPS 180-4).
#[cfg(test)]
pub(crate) fn sha1(d: &[u8]) -> [u8; 20] {
    Sha1::digest(d).into()
}

// ------------------------------------------------------------------ ECDSA

macro_rules! curve_impl {
    ($m:ident, $c:ty) => {
        mod $m {
            use ecdsa::signature::hazmat::{PrehashSigner, PrehashVerifier};
            pub(super) type C = $c;

            pub(super) fn sign_hash(sk: &[u8; 32], hash: &[u8; 32]) -> Option<[u8; 64]> {
                let key = ecdsa::SigningKey::<C>::from_slice(sk).ok()?;
                let sig: ecdsa::Signature<C> = key.sign_prehash(hash).ok()?;
                let mut out = [0u8; 64];
                out.copy_from_slice(&sig.to_bytes());
                Some(out)
            }

            pub(super) fn verify_hash(pk: &[u8], hash: &[u8; 32], r: &[u8; 32], s: &[u8; 32]) -> bool {
                let Ok(key) = ecdsa::VerifyingKey::<C>::from_sec1_bytes(pk) else { return false };
                let mut rs = [0u8; 64];
                rs[..32].copy_from_slice(r);
                rs[32..].copy_from_slice(s);
                let Ok(sig) = ecdsa::Signature::<C>::from_slice(&rs) else { return false };
                key.verify_prehash(hash, &sig).is_ok()
            }

            pub(super) fn keygen() -> Option<([u8; 32], [u8; 65])> {
                for _ in 0..16 {
                    let mut d = [0u8; 32];
                    super::random(&mut d).ok()?;
                    if let Ok(sk) = elliptic_curve::SecretKey::<C>::from_slice(&d) {
                        let pk = sk.public_key();
                        let enc = elliptic_curve::sec1::ToSec1Point::to_sec1_point(&pk, false);
                        let mut out = [0u8; 65];
                        out.copy_from_slice(enc.as_bytes());
                        return Some((d, out));
                    }
                }
                None
            }

            #[cfg(test)]
            pub(super) fn public_key(sk: &[u8; 32]) -> Option<[u8; 65]> {
                let sk = elliptic_curve::SecretKey::<C>::from_slice(sk).ok()?;
                let enc = elliptic_curve::sec1::ToSec1Point::to_sec1_point(&sk.public_key(), false);
                let mut out = [0u8; 65];
                out.copy_from_slice(enc.as_bytes());
                Some(out)
            }

            pub(super) fn ecdh(sk: &[u8; 32], peer: &[u8]) -> Option<[u8; 32]> {
                let sk = elliptic_curve::SecretKey::<C>::from_slice(sk).ok()?;
                let pk = elliptic_curve::PublicKey::<C>::from_sec1_bytes(peer).ok()?;
                let z = elliptic_curve::ecdh::diffie_hellman(sk.to_nonzero_scalar(), pk.as_affine());
                let mut out = [0u8; 32];
                out.copy_from_slice(z.raw_secret_bytes());
                Some(out)
            }

            #[cfg(test)]
            pub(super) fn valid_point(pk: &[u8]) -> bool {
                elliptic_curve::PublicKey::<C>::from_sec1_bytes(pk).is_ok()
            }
        }
    };
}

curve_impl!(nist, p256::NistP256);
curve_impl!(brp, bp256::BrainpoolP256r1);

fn ecc_done() {
    plat().yield_now(); // ECC operations are long: let the idle task run
}

/// ECDSA signature r || s of a SHA-256 hash.
pub(crate) fn ecdsa_sign_hash(c: Curve, sk: &[u8; 32], hash: &[u8; 32]) -> Option<[u8; 64]> {
    let r = match c {
        Curve::NistP256 => nist::sign_hash(sk, hash),
        Curve::BrpP256 => brp::sign_hash(sk, hash),
    };
    ecc_done();
    r
}

/// ECDSA signature r || s of `msg` (SHA-256).
pub(crate) fn ecdsa_sign(c: Curve, sk: &[u8; 32], msg: &[u8]) -> Option<[u8; 64]> {
    ecdsa_sign_hash(c, sk, &sha256(msg))
}

/// ECDSA signature r || s of m1 || m2 (SHA-256).
pub(crate) fn ecdsa_sign_2(c: Curve, sk: &[u8; 32], m1: &[u8], m2: &[u8]) -> Option<[u8; 64]> {
    ecdsa_sign_hash(c, sk, &sha256_2(m1, m2))
}

fn verify_rs(c: Curve, pk: &[u8], hash: &[u8; 32], r: &[u8], s: &[u8]) -> bool {
    let (Some(r), Some(s)) = (fixed32(r), fixed32(s)) else { return false };
    let ok = match c {
        Curve::NistP256 => nist::verify_hash(pk, hash, &r, &s),
        Curve::BrpP256 => brp::verify_hash(pk, hash, &r, &s),
    };
    ecc_done();
    ok
}

/// a big-endian integer of at most 32 significant bytes, left-padded
fn fixed32(v: &[u8]) -> Option<[u8; 32]> {
    let mut v = v;
    while v.len() > 1 && v[0] == 0 {
        v = &v[1..];
    }
    if v.len() > 32 {
        return None;
    }
    let mut out = [0u8; 32];
    out[32 - v.len()..].copy_from_slice(v);
    Some(out)
}

/// pk: uncompressed point (04 || X || Y); sig: r || s
pub(crate) fn ecdsa_verify(c: Curve, pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    sig.len() == 64 && verify_rs(c, pk, &sha256(msg), &sig[..32], &sig[32..])
}

/// [`ecdsa_verify`] of m1 || m2.
pub(crate) fn ecdsa_verify_2(c: Curve, pk: &[u8], m1: &[u8], m2: &[u8], sig: &[u8]) -> bool {
    sig.len() == 64 && verify_rs(c, pk, &sha256_2(m1, m2), &sig[..32], &sig[32..])
}

/// sig as a DER Ecdsa-Sig-Value (X.509 certificates, RFC 5480): SEQUENCE {
/// r INTEGER, s INTEGER } and nothing else, in the sequence or after it
/// (another encoding of the same signature is no signature).
pub(crate) fn ecdsa_verify_der(c: Curve, pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    const SEQUENCE: Tag = Tag(0x30);
    const INTEGER: Tag = Tag(0x02);
    /// tag and a short length: an INTEGER of r or s has at most 33 bytes
    const INTEGER_HEADER: usize = 2;
    let Some(seq) = Tlv::parse_exact(sig).filter(|t| t.tag == SEQUENCE) else { return false };
    let mut integers = TlvIter::new(seq.val);
    let (Ok(Some(r)), Ok(Some(s)), Ok(None)) = (integers.next_tlv(), integers.next_tlv(), integers.next_tlv()) else {
        return false;
    };
    let integer = |t: &Tlv<'_>| t.tag == INTEGER && t.raw.len() == INTEGER_HEADER + t.len();
    integer(&r) && integer(&s) && verify_rs(c, pk, &sha256(msg), r.val, s.val)
}

/// a key pair: (private key, uncompressed public key)
pub(crate) fn ec_keygen(c: Curve) -> Option<([u8; 32], [u8; 65])> {
    let r = match c {
        Curve::NistP256 => nist::keygen(),
        Curve::BrpP256 => brp::keygen(),
    };
    ecc_done();
    r
}

/// The uncompressed public key of a private key.
#[cfg(test)]
pub(crate) fn ec_public_key(c: Curve, sk: &[u8; 32]) -> Option<[u8; 65]> {
    match c {
        Curve::NistP256 => nist::public_key(sk),
        Curve::BrpP256 => brp::public_key(sk),
    }
}

/// `pk` is a point of the curve (SEC 1 encoding).
#[cfg(test)]
pub(crate) fn ec_valid_point(c: Curve, pk: &[u8]) -> bool {
    match c {
        Curve::NistP256 => nist::valid_point(pk),
        Curve::BrpP256 => brp::valid_point(pk),
    }
}

/// ECKA-DH: the x coordinate of the shared point
pub(crate) fn ecdh(c: Curve, sk: &[u8; 32], peer: &[u8]) -> Option<[u8; 32]> {
    let r = match c {
        Curve::NistP256 => nist::ecdh(sk, peer),
        Curve::BrpP256 => brp::ecdh(sk, peer),
    };
    ecc_done();
    r
}

/// ANSI X9.63 KDF with SHA-256: `N` bytes of key data from the shared
/// secret `z` and the SharedInfo `info`.
pub(crate) fn kdf_x963<const N: usize>(z: &[u8], info: &[u8]) -> [u8; N] {
    let mut out = [0u8; N];
    let mut counter: u32 = 1;
    for chunk in out.chunks_mut(32) {
        let mut h = Sha256::new();
        h.update(z);
        h.update(counter.to_be_bytes());
        h.update(info);
        let d = h.finalize();
        chunk.copy_from_slice(&d[..chunk.len()]);
        counter += 1;
    }
    out
}

// ------------------------------------------------------------------ AES

/// AES-128/192/256 of a 16/24/32-byte key
pub(crate) enum AesKey {
    A128(aes::Aes128),
    A192(aes::Aes192),
    A256(aes::Aes256),
}

impl AesKey {
    /// The key of its bytes; None for another length than 16, 24 or 32.
    pub(crate) fn new(key: &[u8]) -> Option<AesKey> {
        Some(match key.len() {
            16 => AesKey::A128(aes::Aes128::new_from_slice(key).ok()?),
            24 => AesKey::A192(aes::Aes192::new_from_slice(key).ok()?),
            32 => AesKey::A256(aes::Aes256::new_from_slice(key).ok()?),
            _ => return None,
        })
    }

    /// Encrypt one block in place.
    pub(crate) fn encrypt_block(&self, b: &mut [u8; 16]) {
        let blk: &mut aes::Block = b.into();
        match self {
            AesKey::A128(k) => k.encrypt_block(blk),
            AesKey::A192(k) => k.encrypt_block(blk),
            AesKey::A256(k) => k.encrypt_block(blk),
        }
    }

    /// Decrypt one block in place.
    pub(crate) fn decrypt_block(&self, b: &mut [u8; 16]) {
        let blk: &mut aes::Block = b.into();
        match self {
            AesKey::A128(k) => k.decrypt_block(blk),
            AesKey::A192(k) => k.decrypt_block(blk),
            AesKey::A256(k) => k.decrypt_block(blk),
        }
    }

    /// CBC in place; `iv` becomes the chaining value for a next call.
    pub(crate) fn cbc_encrypt(&self, iv: &mut [u8; 16], data: &mut [u8]) -> Result<(), CipherError> {
        if data.len() % 16 != 0 {
            return Err(CipherError::DataLength);
        }
        for blk in data.chunks_exact_mut(16) {
            let mut b = [0u8; 16];
            for i in 0..16 {
                b[i] = blk[i] ^ iv[i];
            }
            self.encrypt_block(&mut b);
            blk.copy_from_slice(&b);
            *iv = b;
        }
        Ok(())
    }

    /// CBC decryption in place; `iv` becomes the chaining value for a next call.
    pub(crate) fn cbc_decrypt(&self, iv: &mut [u8; 16], data: &mut [u8]) -> Result<(), CipherError> {
        if data.len() % 16 != 0 {
            return Err(CipherError::DataLength);
        }
        for blk in data.chunks_exact_mut(16) {
            let mut c = [0u8; 16];
            c.copy_from_slice(blk);
            let mut b = c;
            self.decrypt_block(&mut b);
            for i in 0..16 {
                blk[i] = b[i] ^ iv[i];
            }
            *iv = c;
        }
        Ok(())
    }
}

/// AES-128 of one block.
pub(crate) fn aes_ecb_encrypt(key: &[u8; 16], block: &[u8; 16]) -> [u8; 16] {
    let mut b = *block;
    AesKey::new(key).expect("16-byte key").encrypt_block(&mut b);
    b
}

/// AES-128 CBC in place (`iv` updated).
pub(crate) fn aes_cbc_encrypt(key: &[u8; 16], iv: &mut [u8; 16], data: &mut [u8]) -> Result<(), CipherError> {
    AesKey::new(key).expect("16-byte key").cbc_encrypt(iv, data)
}

/// AES-128 CBC decryption in place (`iv` updated).
pub(crate) fn aes_cbc_decrypt(key: &[u8; 16], iv: &mut [u8; 16], data: &mut [u8]) -> Result<(), CipherError> {
    AesKey::new(key).expect("16-byte key").cbc_decrypt(iv, data)
}

/// AES-128 CBC with a zero IV, in place.
pub(crate) fn aes_cbc_zero_iv(key: &[u8; 16], encrypt: bool, data: &mut [u8]) -> Result<(), CipherError> {
    let mut iv = [0u8; 16];
    if encrypt {
        aes_cbc_encrypt(key, &mut iv, data)
    } else {
        aes_cbc_decrypt(key, &mut iv, data)
    }
}

/// AES-128 CMAC (NIST SP 800-38B).
pub(crate) fn aes_cmac(key: &[u8; 16], d: &[u8]) -> [u8; 16] {
    aes_cmac_2(key, d, &[])
}

/// AES-128 CMAC over a || b
pub(crate) fn aes_cmac_2(key: &[u8; 16], a: &[u8], b: &[u8]) -> [u8; 16] {
    let mut m = <cmac::Cmac<aes::Aes128> as KeyInit>::new_from_slice(key).expect("16-byte key");
    m.update(a);
    m.update(b);
    m.finalize().into_bytes().into()
}

/// AES-128 CTR (big-endian counter over the whole block)
pub(crate) fn aes_ctr(key: &[u8; 16], icb: &[u8; 16], data: &mut [u8]) {
    let k = AesKey::new(key).expect("16-byte key");
    let mut ctr = *icb;
    for chunk in data.chunks_mut(16) {
        let mut ks = ctr;
        k.encrypt_block(&mut ks);
        for (d, s) in chunk.iter_mut().zip(ks.iter()) {
            *d ^= s;
        }
        for i in (0..16).rev() {
            ctr[i] = ctr[i].wrapping_add(1);
            if ctr[i] != 0 {
                break;
            }
        }
    }
}

/// AES-128-CCM with a 12-byte nonce and a 4-byte tag: ciphertext || tag
pub(crate) fn aes_ccm_seal(key: &[u8; 16], nonce: &[u8; 12], aad: &[u8], pt: &[u8]) -> Vec<u8> {
    use ccm::aead::{AeadInOut, KeyInit as _};
    type C = ccm::Ccm<aes::Aes128, ccm::consts::U4, ccm::consts::U12>;
    let c = C::new_from_slice(key).expect("16-byte key");
    let mut buf = pt.to_vec();
    let tag = c.encrypt_inout_detached(nonce.into(), aad, buf.as_mut_slice().into()).expect("CCM lengths");
    buf.extend_from_slice(&tag);
    buf
}

/// The plaintext of ciphertext || tag, None if the tag does not verify.
pub(crate) fn aes_ccm_open(key: &[u8; 16], nonce: &[u8; 12], aad: &[u8], ct: &[u8]) -> Option<Vec<u8>> {
    use ccm::aead::{AeadInOut, KeyInit as _};
    type C = ccm::Ccm<aes::Aes128, ccm::consts::U4, ccm::consts::U12>;
    if ct.len() < 4 {
        return None;
    }
    let c = C::new_from_slice(key).expect("16-byte key");
    let (body, tag) = ct.split_at(ct.len() - 4);
    let mut buf = body.to_vec();
    c.decrypt_inout_detached(nonce.into(), aad, buf.as_mut_slice().into(), tag.try_into().ok()?).ok()?;
    Some(buf)
}

// ------------------------------------------------------------------ DES

/// DES (8-byte key) or 3DES (16 or 24 bytes) CBC with a zero IV, in place.
pub(crate) fn des_cbc(key: &[u8], encrypt: bool, data: &mut [u8]) -> Result<(), CipherError> {
    use des::cipher::KeyInit as _;
    fn run<C: BlockCipherEncrypt + BlockCipherDecrypt<BlockSize = des::cipher::consts::U8>>(
        c: &C,
        encrypt: bool,
        data: &mut [u8],
    ) {
        let mut iv = [0u8; 8];
        for blk in data.chunks_exact_mut(8) {
            if encrypt {
                for i in 0..8 {
                    blk[i] ^= iv[i];
                }
                c.encrypt_block(<&mut des::cipher::Block<C>>::try_from(&mut *blk).unwrap());
                iv.copy_from_slice(blk);
            } else {
                let mut save = [0u8; 8];
                save.copy_from_slice(blk);
                c.decrypt_block(<&mut des::cipher::Block<C>>::try_from(&mut *blk).unwrap());
                for i in 0..8 {
                    blk[i] ^= iv[i];
                }
                iv = save;
            }
        }
    }
    if data.len() % 8 != 0 {
        return Err(CipherError::DataLength);
    }
    match key.len() {
        8 => run(&des::Des::new_from_slice(key).unwrap(), encrypt, data),
        16 => run(&des::TdesEde2::new_from_slice(key).unwrap(), encrypt, data),
        24 => run(&des::TdesEde3::new_from_slice(key).unwrap(), encrypt, data),
        _ => return Err(CipherError::KeyLength),
    }
    Ok(())
}

// ------------------------------------------------------------------ HMAC

/// HMAC-SHA256 over m1 || m2
pub(crate) fn hmac_sha256(key: &[u8], m1: &[u8], m2: &[u8]) -> [u8; 32] {
    let mut m = <Hmac<Sha256> as KeyInit>::new_from_slice(key).expect("any key length");
    m.update(m1);
    m.update(m2);
    m.finalize().into_bytes().into()
}

// ------------------------------------------------------------------ SUCI

/// The ECIES profiles of the SUCI protection schemes (TS 33.501 C.3.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum EciesProfile {
    /// profile A: X25519
    A,
    /// profile B: P-256
    B,
}

/// SUCI concealment (TS 33.501 C.3) with ECIES `profile`: ephemeral public
/// key || ciphertext || MAC tag (8 bytes).
pub(crate) fn suci_ecies(profile: EciesProfile, hn_pub: &[u8], pt: &[u8]) -> Option<Vec<u8>> {
    let (eph, mut z) = if profile == EciesProfile::A {
        if hn_pub.len() != 32 {
            return None;
        }
        let mut d = [0u8; 32];
        random(&mut d).ok()?;
        let sk = x25519_dalek::StaticSecret::from(d);
        let pk = x25519_dalek::PublicKey::from(&sk);
        let mut hn = [0u8; 32];
        hn.copy_from_slice(hn_pub);
        let shared = sk.diffie_hellman(&x25519_dalek::PublicKey::from(hn));
        if !shared.was_contributory() {
            return None;
        }
        (pk.as_bytes().to_vec(), *shared.as_bytes())
    } else {
        if hn_pub.len() != 33 && hn_pub.len() != 65 {
            return None;
        }
        let peer = p256::PublicKey::from_sec1_bytes(hn_pub).ok()?;
        let (sk, _) = nist::keygen()?;
        let sk = p256::SecretKey::from_slice(&sk).ok()?;
        let eph = elliptic_curve::sec1::ToSec1Point::to_sec1_point(&sk.public_key(), true);
        let z = elliptic_curve::ecdh::diffie_hellman(sk.to_nonzero_scalar(), peer.as_affine());
        let mut zb = [0u8; 32];
        zb.copy_from_slice(z.raw_secret_bytes());
        (eph.as_bytes().to_vec(), zb)
    };
    // X9.63 KDF (SharedInfo = the ephemeral public key): encryption key, ICB, MAC key
    let mut k: [u8; 64] = kdf_x963(&z, &eph);
    let mut out = eph;
    let el = out.len();
    out.extend_from_slice(pt);
    let (ek, rest) = k.split_at(16);
    let (icb, mk) = rest.split_at(16);
    aes_ctr(ek.try_into().unwrap(), icb.try_into().unwrap(), &mut out[el..]);
    let tag = hmac_sha256(mk, &out[el..], &[]);
    out.extend_from_slice(&tag[..8]);
    z.fill(0);
    k.fill(0);
    plat().yield_now();
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(s: &str) -> Vec<u8> {
        hex::decode(s.replace(' ', "")).unwrap()
    }

    #[test]
    fn hashes_and_macs() {
        crate::platform::testing::init();
        assert_eq!(sha256(b"abc").to_vec(), h("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));
        assert_eq!(sha1(b"abc").to_vec(), h("a9993e364706816aba3e25717850c26c9cd0d89d"));
        // RFC 4493 example 2
        let k: [u8; 16] = h("2b7e151628aed2a6abf7158809cf4f3c").try_into().unwrap();
        assert_eq!(
            aes_cmac(&k, &h("6bc1bee22e409f96e93d7e117393172a")).to_vec(),
            h("070a16b46b4d4144f79bdd9dd04a287c")
        );
        assert_eq!(
            aes_cmac_2(&k, &h("6bc1bee2"), &h("2e409f96e93d7e117393172a")).to_vec(),
            h("070a16b46b4d4144f79bdd9dd04a287c")
        );
        // FIPS 197 C.1
        let k: [u8; 16] = h("000102030405060708090a0b0c0d0e0f").try_into().unwrap();
        let pt: [u8; 16] = h("00112233445566778899aabbccddeeff").try_into().unwrap();
        assert_eq!(aes_ecb_encrypt(&k, &pt).to_vec(), h("69c4e0d86a7b0430d8cdb78070b4c55a"));
        let k256 = AesKey::new(&h("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")).unwrap();
        let mut b = pt;
        k256.encrypt_block(&mut b);
        assert_eq!(b.to_vec(), h("8ea2b7ca516745bfeafc49904b496089"));
        // RFC 4231 test case 2
        assert_eq!(
            hmac_sha256(b"Jefe", b"what do ya want ", b"for nothing?").to_vec(),
            h("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843")
        );
        let mut d = *b"12345678abcdefgh";
        assert_eq!(des_cbc(&h("0123456789abcdeffedcba9876543210"), true, &mut d), Ok(()));
        assert_ne!(&d, b"12345678abcdefgh");
        assert_eq!(des_cbc(&h("0123456789abcdeffedcba9876543210"), false, &mut d), Ok(()));
        assert_eq!(&d, b"12345678abcdefgh");
        let n = [7u8; 12];
        let ct = aes_ccm_seal(&k, &n, b"aad", b"hello");
        assert_eq!(ct.len(), 9);
        assert_eq!(aes_ccm_open(&k, &n, b"aad", &ct).unwrap(), b"hello");
        assert!(aes_ccm_open(&k, &n, b"aaD", &ct).is_none());
    }

    #[test]
    fn ecdsa_ecdh_both_curves() {
        crate::platform::testing::init();
        for c in [Curve::NistP256, Curve::BrpP256] {
            let (sk, pk) = ec_keygen(c).unwrap();
            assert_eq!(ec_public_key(c, &sk).unwrap(), pk);
            let sig = ecdsa_sign(c, &sk, b"message").unwrap();
            assert!(ecdsa_verify(c, &pk, b"message", &sig));
            assert!(ecdsa_verify_2(c, &pk, b"mess", b"age", &sig));
            assert!(!ecdsa_verify(c, &pk, b"messagf", &sig));
            // DER form with leading zeros
            let mut der = alloc::vec![0x30, 0x46, 0x02, 0x21, 0x00];
            der.extend_from_slice(&sig[..32]);
            der.extend_from_slice(&[0x02, 0x21, 0x00]);
            der.extend_from_slice(&sig[32..]);
            assert!(ecdsa_verify_der(c, &pk, b"message", &der));
            // review: other encodings of the same signature are none
            let mut appended = der.clone();
            appended.push(0x00);
            assert!(!ecdsa_verify_der(c, &pk, b"message", &appended), "a byte after the SEQUENCE");
            let mut inside = der.clone();
            inside[1] += 2;
            inside.extend_from_slice(&[0x05, 0x00]);
            assert!(!ecdsa_verify_der(c, &pk, b"message", &inside), "a third element");
            let mut long_form = alloc::vec![0x30, 0x81, 0x46];
            long_form.extend_from_slice(&der[2..]);
            assert!(ecdsa_verify_der(c, &pk, b"message", &long_form), "a SEQUENCE length in the long form (as before)");
            let (sk2, pk2) = ec_keygen(c).unwrap();
            assert_eq!(ecdh(c, &sk, &pk2).unwrap(), ecdh(c, &sk2, &pk).unwrap());
            assert!(!ec_valid_point(c, &[4u8; 65]));
        }
    }

    #[test]
    fn x963() {
        // ANSI X9.63: SHA-256 over Z || 32-bit counter from 1 || SharedInfo
        let out: [u8; 40] = kdf_x963(&[1, 2, 3], &[9]);
        let first = sha256_2(&[1, 2, 3, 0, 0, 0, 1], &[9]);
        assert_eq!(&out[..32], &first);
        let second = sha256_2(&[1, 2, 3, 0, 0, 0, 2], &[9]);
        assert_eq!(&out[32..], &second[..8]);
    }
}

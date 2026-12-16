//! The cryptographic primitives of the board's own features (the BLE
//! protocols, the console), on the RustCrypto crates; the card's own are
//! freeEUICC's.

use alloc::vec::Vec;

use aes::cipher::{BlockCipherDecrypt, BlockCipherEncrypt, KeyInit};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

use crate::platform::{plat, RandomError};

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

/// HMAC-SHA256 over m1 || m2
pub(crate) fn hmac_sha256(key: &[u8], m1: &[u8], m2: &[u8]) -> [u8; 32] {
    let mut m = <Hmac<Sha256> as KeyInit>::new_from_slice(key).expect("any key length");
    m.update(m1);
    m.update(m2);
    m.finalize().into_bytes().into()
}

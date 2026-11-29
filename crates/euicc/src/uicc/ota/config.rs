//! The OTA configuration of the presented profile: its SCP80 keys, RFM
//! instances and counters, the MF's internal file
//! [`FID_INT_OTA`](crate::uicc::fs::FID_INT_OTA) that the profile
//! installation writes ([`crate::saip`]), read and updated here in place.
//!
//! ```text
//! key count(1) RFM instance count(1) RFU(2)
//! keys[16]          key set (KVN), key identifier, key type, length, value(32)
//! RFM instances[8]  TARs(4 x 3), TAR count, minimum security level, ADP, ADF AID length, ADF AID(16)
//! counters[16]      the last counter accepted per key set (5 bytes)
//! ADD[8]            the Access Domain Data of the RFM instances (3 bytes)
//! ```

use core::fmt;
use core::ops::Range;

use super::packet::{CommandSecurity, Counter, KeyIndicator, Tar};
use crate::crypto;
use crate::saip::OTA_CFG_SIZE;
use crate::uicc::fs::{FileType, Image, NodeId, FID_INT_OTA};

/// Keys of a profile at most.
pub(crate) const OTA_MAX_KEYS: usize = 16;
/// RFM instances of a profile at most.
pub(crate) const OTA_MAX_RFM: usize = 8;

pub(super) const OFF_KEYS: usize = 4;
/// A stored key: key set, key identifier, type, length, value.
pub(super) const KEY_SIZE: usize = 4 + KEY_VALUE_SIZE;
const KEY_VALUE_SIZE: usize = 32;
/// An AES key (AES-128).
const AES_KEY_LEN: u8 = 16;
/// An ADF's AID at most.
const AID_MAX: usize = 16;
pub(super) const OFF_RFM: usize = OFF_KEYS + OTA_MAX_KEYS * KEY_SIZE;
pub(super) const RFM_SIZE: usize = 32;
pub(super) const OFF_COUNTERS: usize = OFF_RFM + OTA_MAX_RFM * RFM_SIZE;
const COUNTER_SIZE: usize = 5;
/// The size of a configuration stored before the Access Domain Data was kept.
pub(crate) const OTA_CFG_V1_SIZE: usize = OFF_COUNTERS + KEY_SETS as usize * COUNTER_SIZE;
pub(super) const OFF_ADD: usize = OTA_CFG_V1_SIZE;
const ADD_SIZE: usize = 3;
/// TARs kept per RFM instance.
const RFM_TARS: usize = 4;
/// Key sets (KVN 0..15), each with a counter.
const KEY_SETS: u8 = 16;

/// What a stored key is for: its key identifier (TS 102 226 / SAIP keyIdentifier).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub(super) enum KeyUsage {
    /// KIc: ciphering
    Kic = 1,
    /// KID: the cryptographic checksum
    Kid = 2,
}

/// The type of a stored key (GlobalPlatform key type '88': AES, '80': DES);
/// a key of any other type is used as DES.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum KeyType {
    Des,
    Aes,
}

impl KeyType {
    const AES_CODE: u8 = 0x88;

    fn from_code(code: u8) -> KeyType {
        if code == KeyType::AES_CODE {
            KeyType::Aes
        } else {
            KeyType::Des
        }
    }
}

/// The block cipher of a secured packet (TS 102 225 5.1.2, 5.1.3).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Algorithm {
    /// DES or triple DES (the key's length tells which): CBC, CBC-MAC
    Des,
    /// AES-128: CBC, CMAC
    Aes,
}

impl Algorithm {
    pub(super) fn block_size(self) -> usize {
        match self {
            Algorithm::Des => 8,
            Algorithm::Aes => 16,
        }
    }
}

/// Why a key cannot secure a packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum KeyError {
    /// the KIc / KID names no algorithm of the key (proprietary, reserved,
    /// DES in ECB mode, or not the key's type)
    Algorithm,
    /// the key's length does not fit the algorithm
    KeyLength,
    /// the data is not a whole number of blocks
    DataLength,
    /// no memory for the checksum's input
    OutOfMemory,
}

impl fmt::Display for KeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            KeyError::Algorithm => "no algorithm of the key",
            KeyError::KeyLength => "wrong key length",
            KeyError::DataLength => "not a whole number of blocks",
            KeyError::OutOfMemory => "out of memory",
        })
    }
}

/// A stored key.
#[derive(Clone, Copy, Debug)]
pub(super) struct Key {
    pub(super) key_type: KeyType,
    pub(super) len: u8,
    pub(super) value: [u8; KEY_VALUE_SIZE],
}

impl Key {
    /// A stored key (36 bytes: key set, key identifier, type, length, value).
    fn decode(b: &[u8]) -> Key {
        let mut value = [0u8; KEY_VALUE_SIZE];
        value.copy_from_slice(&b[KEY_SIZE - KEY_VALUE_SIZE..KEY_SIZE]);
        Key { key_type: KeyType::from_code(b[2]), len: b[3], value }
    }

    /// The key: longer than its array only in a damaged image, which no
    /// algorithm accepts.
    fn bytes(&self) -> &[u8] {
        &self.value[..usize::from(self.len).min(self.value.len())]
    }

    fn aes_key(&self) -> Result<&[u8; 16], KeyError> {
        self.value.first_chunk().filter(|_| self.len == AES_KEY_LEN).ok_or(KeyError::KeyLength)
    }

    /// The algorithm a KIc / KID names for this key: b2b1 '00' the key's type,
    /// '01' DES (b4b3: DES, 3DES 2 keys, 3DES 3 keys; the key's length decides,
    /// as common OTA platforms do), '10' AES (b4b3 '00').
    /// An AES key is never run as 3DES, a DES key not as AES.
    pub(super) fn algorithm(&self, indicator: KeyIndicator) -> Result<Algorithm, KeyError> {
        use super::packet::AlgorithmFamily as F;
        let own = match self.key_type {
            KeyType::Aes => Algorithm::Aes,
            KeyType::Des => Algorithm::Des,
        };
        if crate::c_compat() {
            // the C firmware: AES for '2', the key's type for '0', DES otherwise
            return Ok(match (indicator.family(), indicator.mode()) {
                (F::Implicit, 0) => own,
                (F::Aes, 0) => Algorithm::Aes,
                _ => Algorithm::Des,
            });
        }
        match (indicator.family(), indicator.mode()) {
            (F::Implicit, _) => Ok(own),
            (F::Des, mode) if own == Algorithm::Des && mode != KeyIndicator::DES_ECB => Ok(Algorithm::Des),
            (F::Aes, KeyIndicator::AES_STANDARD) if own == Algorithm::Aes && self.len == AES_KEY_LEN => {
                Ok(Algorithm::Aes)
            }
            _ => Err(KeyError::Algorithm),
        }
    }

    /// Enciphers `data` in place (CBC, zero IV).
    pub(super) fn encipher(&self, kic: KeyIndicator, data: &mut [u8]) -> Result<(), KeyError> {
        self.cipher(kic, true, data)
    }

    /// Deciphers `data` in place (CBC, zero IV).
    pub(super) fn decipher(&self, kic: KeyIndicator, data: &mut [u8]) -> Result<(), KeyError> {
        self.cipher(kic, false, data)
    }

    fn cipher(&self, kic: KeyIndicator, encrypt: bool, data: &mut [u8]) -> Result<(), KeyError> {
        let algorithm = self.algorithm(kic)?;
        if algorithm == Algorithm::Aes {
            let key = self.aes_key()?;
            return crypto::aes_cbc_zero_iv(key, encrypt, data).map_err(|_| KeyError::DataLength);
        }
        if data.len() % algorithm.block_size() != 0 {
            return Err(KeyError::DataLength);
        }
        crypto::des_cbc(self.bytes(), encrypt, data).map_err(|_| KeyError::KeyLength)
    }

    /// The cryptographic checksum of `a || b` (TS 102 225 5.1.3): the first 8
    /// bytes of the AES CMAC, or the last block of the DES / 3DES CBC-MAC with
    /// zero padding.
    pub(super) fn checksum(&self, kid: KeyIndicator, a: &[u8], b: &[u8]) -> Result<[u8; CC_LEN], KeyError> {
        let mut cc = [0u8; CC_LEN];
        if self.algorithm(kid)? == Algorithm::Aes {
            let mac = crypto::aes_cmac_2(self.aes_key()?, a, b);
            cc.copy_from_slice(&mac[..CC_LEN]);
            return Ok(cc);
        }
        let padded = (a.len() + b.len()).div_ceil(8).max(1) * 8;
        let mut input = alloc::vec::Vec::new();
        input.try_reserve_exact(padded).map_err(|_| KeyError::OutOfMemory)?;
        input.extend_from_slice(a);
        input.extend_from_slice(b);
        input.resize(padded, 0);
        crypto::des_cbc(self.bytes(), true, &mut input).map_err(|_| KeyError::KeyLength)?;
        cc.copy_from_slice(&input[padded - CC_LEN..]);
        Ok(cc)
    }
}

/// The length of a cryptographic checksum in a packet (TS 102 225 5.1.3).
pub(super) const CC_LEN: usize = 8;

/// An RFM instance (TS 102 226 8.2.1.3.2.4, the SAIP RFM PE).
#[derive(Clone, Copy, Debug)]
pub(super) struct RfmInstance {
    tars: [Tar; RFM_TARS],
    tar_count: u8,
    /// the minimum security level, coded like SPI octet 1
    pub(super) minimum_security: CommandSecurity,
    /// uiccAccessDomain's Access Domain Parameter: '00' full access, 'FF' none
    pub(super) access_domain: u8,
    adf_aid_len: u8,
    /// the default ADF of the instance (adfRFMAccess)
    adf_aid: [u8; AID_MAX],
}

impl RfmInstance {
    /// A stored instance (32 bytes).
    pub(super) fn decode(b: &[u8]) -> RfmInstance {
        let tar = |k: usize| Tar([b[3 * k], b[3 * k + 1], b[3 * k + 2]]);
        let mut adf_aid = [0u8; AID_MAX];
        adf_aid.copy_from_slice(&b[RFM_SIZE - AID_MAX..RFM_SIZE]);
        RfmInstance {
            tars: [tar(0), tar(1), tar(2), tar(3)],
            tar_count: b[12],
            minimum_security: CommandSecurity(b[13]),
            access_domain: b[14],
            adf_aid_len: b[15],
            adf_aid,
        }
    }

    fn has_tar(&self, tar: Tar) -> bool {
        self.tars.iter().take(usize::from(self.tar_count).min(RFM_TARS)).any(|&t| t == tar)
    }

    /// The default ADF's AID (empty: the MF; an AID length beyond the array,
    /// in a damaged image, finds no ADF either).
    pub(super) fn adf_aid(&self) -> &[u8] {
        self.adf_aid.get(..usize::from(self.adf_aid_len)).unwrap_or(&[])
    }
}

/// An RFM instance a command packet is for.
#[derive(Clone, Copy, Debug)]
pub(super) struct Rfm {
    pub(super) instance: RfmInstance,
    /// the Access Domain Data of ADP '02' (none in an image stored before it
    /// was kept: nothing is granted)
    pub(super) access_domain_data: [u8; ADD_SIZE],
}

/// What the configuration holds for a command packet: the RFM instance of
/// its TAR, the keys of its key sets, the counter of its KID's key set.
pub(super) struct PacketConfig {
    pub(super) node: NodeId,
    pub(super) rfm: Option<Rfm>,
    pub(super) cipher_key: Option<Key>,
    pub(super) checksum_key: Option<Key>,
    /// the last counter accepted
    pub(super) counter: Counter,
}

/// The stored configuration of the presented profile.
pub(super) struct StoredConfig<'a> {
    node: NodeId,
    bytes: &'a [u8],
}

impl<'a> StoredConfig<'a> {
    /// The configuration in a file system (none if absent, or too short:
    /// damaged).
    pub(super) fn find(fs: &'a Image) -> Option<StoredConfig<'a>> {
        let node =
            fs.find(|x| x.typ == FileType::Internal && x.fid == FID_INT_OTA && x.size as usize >= OTA_CFG_V1_SIZE)?;
        let bytes = fs.content(node);
        (bytes.len() >= OTA_CFG_V1_SIZE).then_some(StoredConfig { node, bytes })
    }

    /// The key of key set `set` for `usage`.
    pub(super) fn key(&self, set: u8, usage: KeyUsage) -> Option<Key> {
        let count = usize::from(self.bytes[0]).min(OTA_MAX_KEYS); // a count beyond the table: a damaged image
        self.bytes[OFF_KEYS..OFF_RFM]
            .chunks_exact(KEY_SIZE)
            .take(count)
            .find(|k| k[0] == set && k[1] == usage as u8)
            .map(Key::decode)
    }

    /// The RFM instance with this TAR.
    fn rfm(&self, tar: Tar) -> Option<Rfm> {
        let count = usize::from(self.bytes[1]).min(OTA_MAX_RFM);
        let records = self.bytes[OFF_RFM..OFF_COUNTERS].chunks_exact(RFM_SIZE).take(count);
        let (index, instance) = records.map(RfmInstance::decode).enumerate().find(|(_, r)| r.has_tar(tar))?;
        // images stored before the ADD was kept: ADP '02' grants nothing
        let access_domain_data = match self.bytes.get(OFF_ADD + ADD_SIZE * index..OFF_ADD + ADD_SIZE * (index + 1)) {
            Some(&[a, b, c]) if self.bytes.len() >= OTA_CFG_SIZE => [a, b, c],
            _ => [0; ADD_SIZE],
        };
        Some(Rfm { instance, access_domain_data })
    }

    /// The last counter accepted with key set `set`.
    fn counter(&self, set: u8) -> Counter {
        let mut c = Counter::default();
        c.0.copy_from_slice(&self.bytes[counter_range(set)]);
        c
    }

    /// What it holds for a command packet with this TAR and these key sets.
    pub(super) fn packet_config(&self, tar: Tar, kic: KeyIndicator, kid: KeyIndicator) -> PacketConfig {
        PacketConfig {
            node: self.node,
            rfm: self.rfm(tar),
            cipher_key: self.key(kic.key_set(), KeyUsage::Kic),
            checksum_key: self.key(kid.key_set(), KeyUsage::Kid),
            counter: self.counter(kid.key_set()),
        }
    }
}

/// Where the counter of key set `set` is stored.
pub(super) fn counter_range(set: u8) -> Range<usize> {
    let at = OFF_COUNTERS + COUNTER_SIZE * usize::from(set % KEY_SETS);
    at..at + COUNTER_SIZE
}

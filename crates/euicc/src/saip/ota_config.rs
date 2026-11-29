//! The OTA configuration of a profile (its SCP80 key sets and RFM instances),
//! stored as the internal file [`FID_INT_OTA`](crate::uicc::fs::FID_INT_OTA)
//! of the MF and read by [`crate::uicc::ota`].

use crate::layout::Writer;
use crate::uicc::ota::{OTA_CFG_V1_SIZE, OTA_MAX_KEYS, OTA_MAX_RFM};

/// The size of the stored configuration.
pub(crate) const OTA_CFG_SIZE: usize = 940;

/// A stored key and RFM instance, and the Access Domain Data of one.
const KEY_SIZE: usize = 36;
const RFM_SIZE: usize = 32;
const ADD_SIZE: usize = 3;
/// The counters of the key sets (before the Access Domain Data).
const COUNTERS_SIZE: usize = OTA_CFG_V1_SIZE - (4 + OTA_MAX_KEYS * KEY_SIZE + OTA_MAX_RFM * RFM_SIZE);
/// TARs kept per RFM instance.
pub(super) const RFM_MAX_TARS: usize = 4;

/// An OTA key (36 bytes).
#[derive(Clone, Copy, Default)]
pub(super) struct OtaKey {
    /// key version number = the key set (KIc / KID high nibble)
    pub(super) kvn: u8,
    /// key identifier: 1 = KIc, 2 = KID, 3 = DEK
    pub(super) kid: u8,
    /// the key type (GlobalPlatform: DES, AES)
    pub(super) typ: u8,
    pub(super) len: u8,
    pub(super) key: [u8; 32],
}

/// An RFM instance (32 bytes).
#[derive(Clone, Copy, Default)]
pub(super) struct OtaRfm {
    pub(super) tars: [[u8; 3]; RFM_MAX_TARS],
    pub(super) tar_count: u8,
    /// minimum security level, coded like SPI octet 1
    pub(super) msl: u8,
    /// uiccAccessDomain[0]: the Access Domain Parameter ('00' full access, 'FF' none)
    pub(super) access: u8,
    pub(super) adf_aid_len: u8,
    /// the default ADF of the RFM instance (adfRFMAccess)
    pub(super) adf_aid: [u8; 16],
}

/// The OTA configuration (the counters are zero in a new profile).
#[derive(Clone, Copy, Default)]
pub(super) struct OtaConfig {
    pub(super) key_count: u8,
    pub(super) rfm_count: u8,
    pub(super) keys: [OtaKey; OTA_MAX_KEYS],
    pub(super) rfm: [OtaRfm; OTA_MAX_RFM],
    /// the Access Domain Data of ADP '02' per RFM instance
    pub(super) rfm_add: [[u8; ADD_SIZE]; OTA_MAX_RFM],
}

impl OtaConfig {
    /// The stored configuration: the key count, the RFM instance count, 2
    /// reserved bytes, the keys (key set, key identifier, type, length,
    /// value), the RFM instances (TARs, their count, the minimum security
    /// level, the access domain, the ADF's AID length and AID), the counters
    /// (zero in a new profile), the Access Domain Data of the RFM instances.
    pub(super) fn encode(&self) -> [u8; OTA_CFG_SIZE] {
        let mut w = Writer::with_capacity(OTA_CFG_SIZE);
        w.u8(self.key_count).u8(self.rfm_count).bytes(&[0; 2]);
        for k in &self.keys {
            w.u8(k.kvn).u8(k.kid).u8(k.typ).u8(k.len).bytes(&k.key);
        }
        for r in &self.rfm {
            for tar in &r.tars {
                w.bytes(tar);
            }
            w.u8(r.tar_count).u8(r.msl).u8(r.access).u8(r.adf_aid_len).bytes(&r.adf_aid);
        }
        w.bytes(&[0; COUNTERS_SIZE]);
        for add in &self.rfm_add {
            w.bytes(add);
        }
        w.into_array()
    }
}

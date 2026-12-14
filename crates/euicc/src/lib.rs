//! The board's eUICC: the standard card of freeEUICC ([`freeeuicc`]: the UICC
//! with USIM and ISIM, Remote SIM Provisioning, OTA, the Java Card runtime)
//! with what this board adds to it ([`board`]: the SIM Toolkit board menu,
//! ARA-M, the dummy profile; [`ble`]: the BLE management protocols;
//! [`console`]: the provisioning console) and the transports that carry its
//! APDUs ([`transport`]: ISO/IEC 7816-3 T=0 / T=1 on the SIM contacts, the USB
//! CCID reader, the relay).
//!
//! `no_std` + `alloc`; the platform's services come through [`platform`].
#![no_std]
#![allow(clippy::too_many_arguments)]

extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

pub(crate) mod crypto;
pub mod platform;

pub mod ble;
pub mod board;
pub mod console;
pub mod transport;

#[cfg(test)]
pub(crate) mod testing;

pub use board::{new, BoardCard, Config, StkMenu};
/// The standard card's configuration ([`Config::card`]).
pub use freeeuicc::Config as CardConfig;
pub use freeeuicc::{
    apdu, card, extension, identity, profiles, tlv, toolkit, Curve, Euicc, EUICC_MAX_PROFILES, HAS_JAVACARD,
};

/// the log macros of the board's code (`loge!` .. `logd!`)
#[allow(unused_imports)]
pub(crate) use platform::{logd, loge, logi, logw};

/// The version of the build: the commits of esp32-euicc, freeEUICC and rjcvm
/// (if the build has the Java Card runtime), "-dirty" for one with changes:
/// "esp32-euicc 9b8ab4e0c1d2, freeEUICC 6439baf1a2b3, rjcvm c7229574def3".
pub fn version() -> alloc::string::String {
    let mut v =
        alloc::format!("esp32-euicc {}, freeEUICC {}", env!("EUICC_VERSION_MAIN"), env!("EUICC_VERSION_FREEEUICC"));
    if HAS_JAVACARD {
        v.push_str(", rjcvm ");
        v.push_str(env!("EUICC_VERSION_RJCVM"));
    }
    v
}

/// The transmit power levels of the ESP32-S3 controller (dBm).
pub const ESP32S3_TX_DBM: [i8; 16] = [-24, -21, -18, -15, -12, -9, -6, -3, 0, 3, 6, 9, 12, 15, 18, 20];

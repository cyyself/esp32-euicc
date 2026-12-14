//! SGP.22 eUICC core with the SGP.26 test credentials: UICC / USIM / ISIM,
//! Remote SIM Provisioning (ES10), OTA (SCP80, RFM, RAM), the SIM Toolkit menu,
//! a Java Card VM for profile applets, and the transports (T=0, USB CCID, BLE).
//!
//! `no_std` + `alloc`; everything platform dependent goes through
//! [`platform::Platform`].  The stored data formats are those of the C
//! firmware this core replaced, so a board keeps its profiles across the
//! switch.
#![no_std]
#![allow(clippy::too_many_arguments)]

extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

pub mod apdu;
pub(crate) mod crypto;
pub(crate) mod layout;
pub mod platform;
pub(crate) mod tlv;

pub mod ble;
pub mod card;
pub(crate) mod es10;
pub(crate) mod rsp;
pub(crate) mod saip;
pub mod transport;
pub(crate) mod uicc;
/// Built with the Java Card runtime (the rjcvm/ submodule; see build.rs).
pub const HAS_JAVACARD: bool = cfg!(javacard);

/// the hooks into the Java Card runtime (the `rjcvm` crate) and the card as its host
pub(crate) mod javacard;

/// the log macros of the core (`loge!` .. `logd!`)
pub(crate) use platform::{logd, loge, logi, logw};
pub use rsp::profiles::EUICC_MAX_PROFILES;

// The C core's test vectors (images, FCPs, sessions, toolkit natives) were recorded
// with some of its behaviour that this core corrects (review 2026-11-26: GFM EFs
// without '88' got no SFI, an RFM without access domain got full access, an explicit
// USIM AID never passed SUCIRegistry, ...).  A unit test replaying them turns the C
// behaviour on with `let _c = crate::CCompat::on();`; every other test, and every
// build, has the corrected behaviour (thread local: tests run in parallel).
#[cfg(test)]
std::thread_local! {
    static C_COMPAT: core::cell::Cell<bool> = const { core::cell::Cell::new(false) };
}

/// tests: the C core's behaviour for the life of the guard
#[cfg(test)]
pub(crate) struct CCompat(bool);

#[cfg(test)]
impl CCompat {
    pub(crate) fn on() -> CCompat {
        CCompat(C_COMPAT.with(|c| c.replace(true)))
    }
}

#[cfg(test)]
impl Drop for CCompat {
    fn drop(&mut self) {
        let prev = self.0;
        C_COMPAT.with(|c| c.set(prev));
    }
}

/// the C core's behaviour wanted (unit tests replaying C vectors only)
#[inline]
pub(crate) fn c_compat() -> bool {
    #[cfg(test)]
    {
        C_COMPAT.with(|c| c.get())
    }
    #[cfg(not(test))]
    {
        false
    }
}

/// The items of the SIM Toolkit menu, a set of flags ([`Config::stk_menu`]);
/// empty: no menu.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StkMenu(u8);

impl StkMenu {
    /// No menu.
    pub const NONE: StkMenu = StkMenu(0);
    /// "Switch profile": the installed profiles.
    pub const PROFILES: StkMenu = StkMenu(0x01);
    /// "Bluetooth": the BLE settings.
    pub const BLE: StkMenu = StkMenu(0x02);
    /// "Debug": the platform's APDU trace and Wi-Fi ([`platform::Platform::trace_state`],
    /// [`platform::Platform::wifi_state`]), if it has them.
    pub const DEBUG: StkMenu = StkMenu(0x04);

    /// The menu of these bits (`PROFILES` 0x01, `BLE` 0x02, `DEBUG` 0x04).
    pub const fn from_bits(bits: u8) -> StkMenu {
        StkMenu(bits)
    }

    /// The bits of the menu.
    pub const fn bits(self) -> u8 {
        self.0
    }

    /// Every item of `items` is in the menu.
    pub(crate) const fn contains(self, items: StkMenu) -> bool {
        self.0 & items.0 == items.0
    }

    /// No menu.
    pub(crate) const fn is_empty(self) -> bool {
        self.0 == 0
    }
}

impl core::ops::BitOr for StkMenu {
    type Output = StkMenu;

    fn bitor(self, other: StkMenu) -> StkMenu {
        StkMenu(self.0 | other.0)
    }
}

/// The build configuration of the card.
#[derive(Clone, Debug)]
pub struct Config {
    /// TA1 of the ATR: the Fi and Di offered (ISO/IEC 7816-3 8.3)
    pub ta1: u8,
    /// The ATR of the SIM contacts offers T=1 as well as T=0 (the terminal
    /// chooses with a PPS).
    pub t1: bool,
    /// TA of T=15 in the ATR: the class indicator (clock stop, voltage
    /// classes; ETSI TS 102 221)
    pub class_indicator: u8,
    /// UICC characteristics byte of the MF FCP (tag 80 inside A5)
    pub uicc_char: u8,
    /// The root SM-DS address.
    pub root_ds_address: alloc::string::String,
    /// The initial default SM-DP+ address.
    pub default_dp_address: alloc::string::String,
    /// ARA-M: certificate hashes (hex, comma separated), "*" (all apps), "community"
    pub aram_hashes: alloc::string::String,
    /// BLE: 6 hex digits of the BT address for the default names
    pub ble_address_suffix: alloc::string::String,
    /// BLE: the protocol advertised until one is chosen
    pub ble_default_protocol: ble::Proto,
    /// The SIM Toolkit menu (empty: no menu).
    pub stk_menu: StkMenu,
    /// Present the dummy profile while no profile is enabled (only with the menu on).
    pub dummy_profile: bool,
    /// BLE transmit power levels of the radio (dBm, ascending; empty: no
    /// transmit power setting)
    pub ble_tx_dbm: alloc::vec::Vec<i8>,
    /// The default transmit power level (dBm).
    pub ble_tx_dbm_default: i8,
    /// PIN / PUK checks spend the attempt first: the retry counter is decremented and
    /// stored before the value is compared, and restored when it matches.  A power cut
    /// at any point can then not give a wrong attempt back (one storage write per
    /// VERIFY).  Off: only a wrong attempt is stored, before the answer.
    pub pin_counter_first: bool,
}

/// The transmit power levels of the ESP32-S3 controller (dBm).
pub const ESP32S3_TX_DBM: [i8; 16] = [-24, -21, -18, -15, -12, -9, -6, -3, 0, 3, 6, 9, 12, 15, 18, 20];

impl Default for Config {
    fn default() -> Self {
        Config {
            ta1: 0x96,                                 // Fi=512, Di=32
            t1: true,                                  // T=0 and T=1 offered
            class_indicator: 0x02,                     // class B (3 V) only, clock stop not supported
            uicc_char: 0x20,                           // clock stop not allowed, class B
            root_ds_address: "lpa.ds.gsma.com".into(), // as commercial SGP.26 test eUICCs
            default_dp_address: "".into(),
            aram_hashes: "*,community".into(), // all apps (OMAPI), the open LPA apps' keys
            ble_address_suffix: "".into(),
            ble_default_protocol: ble::Proto::NineEsim, // unless the firmware sets one
            stk_menu: StkMenu::PROFILES | StkMenu::BLE,
            dummy_profile: true,
            ble_tx_dbm: ESP32S3_TX_DBM.to_vec(),
            ble_tx_dbm_default: -24, // the lowest: the card sits next to the phone
            pin_counter_first: false,
        }
    }
}

/// The card: the state of every subsystem.  The large states are boxed, so
/// a card can be created on a task's stack.
#[derive(Default)]
pub struct Euicc {
    pub(crate) cfg: Config,
    pub(crate) crl: alloc::boxed::Box<rsp::crl::CrlStore>,
    pub(crate) identity: alloc::boxed::Box<rsp::identity::Identity>,
    pub(crate) fs: uicc::fs::State,
    pub(crate) saip: saip::State,
    pub(crate) uicc: alloc::boxed::Box<uicc::State>,
    pub(crate) naa: uicc::naa::State,
    pub(crate) access: uicc::access::State,
    pub(crate) aram: uicc::aram::State,
    pub(crate) profiles: alloc::boxed::Box<rsp::profiles::ProfileTable>,
    pub(crate) notif: rsp::notif::Notifications,
    pub(crate) rsp_session: alloc::boxed::Box<es10::Session>,
    pub(crate) download: es10::Download,
    pub(crate) ota: uicc::ota::State,
    pub(crate) stk: uicc::stk::State,
    /// The BLE settings (the firmware's BLE service reads and changes them).
    pub blecfg: alloc::boxed::Box<ble::SettingsStore>,
    #[cfg(javacard)]
    pub(crate) jc: javacard::Slot,
    /// GET RESPONSE contexts of the interfaces (T=0 reader semantics)
    pub(crate) t0: transport::t0::State,
    /// a terminal is active on the SIM contacts
    pub(crate) terminal_active: bool,
    /// the T=0 lazy-receive hook of the command being processed
    pub(crate) fetch: card::FetchSlot,
}

//! The top level of the card: start-up, card reset and ATR, the host
//! management interfaces (USB CCID, BLE) with their own channels, storage
//! flushing, status, factory reset, and the interfaces the transport engines
//! use ([`T0Card`], [`CardPort`]).

pub mod console;
pub(crate) mod selftest;
pub(crate) mod selftest_profile;

pub use selftest::SelftestFailed;

use alloc::string::String;
use alloc::vec::Vec;

use crate::apdu::Response;
use crate::javacard::NotReceived;
use crate::platform::{plat, Hex};
use crate::transport::t0::{self, CommandData, DataFetch, Header, T0Card};
use crate::transport::t1;
use crate::transport::{CardPort, Interface};
use crate::{logd, loge, logi, logw, Config, Euicc};

/// Changes to the file systems are written this long after the first one.
pub(crate) const FLUSH_DELAY_MS: u32 = 3000;

/// The historical bytes of the ATR (ISO/IEC 7816-4 8.1.1): category '80'
/// (COMPACT-TLV objects follow), card service data 'E0' (selection by full and
/// partial DF name, BER-TLV objects in EF.DIR), card capabilities 'FE 21 1F',
/// status indicator '9000'.
const HISTORICAL_BYTES: [u8; 10] = [0x80, 0x31, 0xE0, 0x73, 0xFE, 0x21, 0x1F, 0x82, 0x90, 0x00];
/// TS: direct convention (ISO/IEC 7816-3 8).
const TS_DIRECT: u8 = 0x3B;
/// T0: TA1 and TD1 follow; the low nibble is the number of historical bytes.
const T0_TA1_TD1: u8 = 0x90;
/// TD1: TD2 follows, protocol T=0 (the first offered: the protocol without a PPS).
const TD1_TD2_T0: u8 = 0x80;
/// TD2 of the ATR with T=1: TA3, TB3 and TD3 follow, T=1 (TA3 the IFSC, TB3
/// BWI and CWI; no TC3: the LRC).
const TD2_TA3_TB3_TD3_T1: u8 = 0xB1;
/// The last TD: TA and TB follow, T=15 (global interface bytes: the class
/// indicator, the eUICC byte).
const TD_TA_TB_T15: u8 = 0x3F;
/// TB of T=15: b8 'eUICC-related functions supported' (ETSI TS 102 221).
const TB_EUICC: u8 = 0x82;

/// Storage keys of other modules that the factory reset erases: the Java
/// Card runtime's state, the SIM Toolkit menu setting, the card state.
const KEY_JAVACARD_STATE: &str = "jcs";
const KEY_STK: &str = "stk";
const KEY_CARD_STATE: &str = "st";

/// The T=0 engine's lazy-receive hook of the command being processed (see
/// [`DataFetch`]), reachable by the Java Card runtime while that command
/// runs.
#[derive(Default)]
pub(crate) struct FetchSlot(Option<*mut (dyn DataFetch + 'static)>);

// SAFETY: the pointer is only set for the duration of one `process_apdu` call
// on the task that owns the card.
unsafe impl Send for FetchSlot {}

/// The Java Card runtime's way to the T=0 engine's [`DataFetch`].
fn fetch_trampoline(e: &mut Euicc, buf: &mut [u8]) -> Result<(), NotReceived> {
    match e.fetch.0 {
        // SAFETY: set by `T0Card::process_apdu` from a `&mut dyn DataFetch` that
        // outlives the call, cleared before it returns; the object is the
        // transport, not part of the card.
        Some(p) => unsafe { (*p).fetch(buf) }.map_err(|_| NotReceived),
        None => Err(NotReceived),
    }
}

impl Euicc {
    /// A card with the build configuration, its persistent state loaded and
    /// the enabled profile's file system active.
    pub fn new(cfg: Config) -> Euicc {
        let mut e = Euicc { cfg, ..Euicc::default() };
        e.start();
        e
    }

    fn start(&mut self) {
        #[cfg(javacard)]
        rjcvm::set_log(crate::javacard::log_to_core); // the runtime's log lines into the core's
        self.identity.load(); // credential sets and EID: provisioned or SGP.26
        let (levels, default) = (self.cfg.ble_tx_dbm.clone(), self.cfg.ble_tx_dbm_default);
        self.blecfg.set_tx_levels(&levels, default.into());
        let suffix = self.cfg.ble_address_suffix.clone();
        self.blecfg.init((!suffix.is_empty()).then_some(suffix.as_str()), self.cfg.ble_default_protocol);
        self.stk_init();
        self.rsp_session_reset();
        self.profiles.load(&self.cfg.default_dp_address);
        self.profiles.convert_storage();
        self.notif.load();
        self.crl.load();
        self.jc_load_state();
        self.activate_profile_fs();
        self.reset_card_session();
        self.t0.alloc();
        let iface = self.interface();
        self.t0.clear(iface);
        logi!("eUICC ready, EID {}", Hex(&self.identity.eid()));
    }

    /// RST on the SIM contacts.  Activates a different file system if the
    /// enabled profile changed (REFRESH) or the dummy profile is wanted / no
    /// longer wanted.
    pub fn card_reset(&mut self) {
        let enabled = self.profiles.enabled();
        if self.fs.slot != enabled
            || self.fs.is_empty()
            || (enabled.is_none() && self.fs.dummy != self.dummy_profile_wanted())
        {
            self.profiles.clear_refresh_pending();
            self.activate_profile_fs();
        }
        self.reset_card_session();
        let iface = self.interface();
        self.t0.clear(iface);
        // an RSP session (and a download) of the contacts' terminal ends with its reset
        if self.rsp_session.interface() == Some(Interface::Terminal) {
            if self.download.in_progress() {
                logw!("card reset during profile download: aborted");
            }
            self.rsp_session_reset();
        }
    }

    /// The ATR of the SIM contacts: T=0, T=1 if the build offers it
    /// ([`Config::t1`]), T=15 with the class indicator, eUICC functions
    /// supported.
    pub fn atr(&self) -> Vec<u8> {
        self.build_atr(self.cfg.t1)
    }

    /// The ATR the host interfaces (USB CCID, BLE, the console) give: T=0 only,
    /// as their readers do.
    pub fn host_atr(&self) -> Vec<u8> {
        self.build_atr(false)
    }

    fn build_atr(&self, t1: bool) -> Vec<u8> {
        let mut atr = Vec::with_capacity(11 + HISTORICAL_BYTES.len());
        atr.extend_from_slice(&[TS_DIRECT, T0_TA1_TD1 | HISTORICAL_BYTES.len() as u8, self.cfg.ta1, TD1_TD2_T0]);
        if t1 {
            atr.extend_from_slice(&[TD2_TA3_TB3_TD3_T1, t1::IFSC, t1::TB_BWI_CWI]);
        }
        atr.extend_from_slice(&[TD_TA_TB_T15, self.cfg.class_indicator, TB_EUICC]);
        atr.extend_from_slice(&HISTORICAL_BYTES);
        // TCK: the XOR of T0 to the last historical byte
        let tck = atr[1..].iter().fold(0, |a, b| a ^ b);
        atr.push(tck);
        atr
    }

    /// Write the active file system to storage if it changed.
    pub fn flush(&mut self) {
        if !self.fs.dirty {
            return;
        }
        let Some(slot) = self.fs.slot else {
            self.fs.dirty = false; // the dummy / empty file system lives in RAM only
            return;
        };
        if self.fs.store(slot).is_err() {
            loge!("failed to persist file system of slot {}", slot); // stays dirty: retried
            return;
        }
        self.fs.dirty = false;
        logd!("file system of slot {} saved", slot);
    }

    /// Call every ~100 ms from an idle context; writes file system changes 3 s
    /// after the first one.
    pub fn tick(&mut self) {
        if self.flush_due() {
            self.flush();
        }
    }

    /// The next [`Euicc::tick`] writes to storage (a T=0 terminal session then
    /// needs NULL procedure bytes while it runs, see the firmware's card task).
    pub fn flush_due(&self) -> bool {
        self.fs.dirty && plat().millis().wrapping_sub(self.fs.dirty_ms) > FLUSH_DELAY_MS
    }

    /// The EID.
    pub fn eid(&self) -> [u8; 16] {
        self.identity.eid()
    }

    /// A provisioned identity is active (not the built-in SGP.26 one).
    pub fn is_provisioned(&self) -> bool {
        self.identity.is_provisioned()
    }

    /// The profiles and the active file system, to the log.
    pub fn log_status(&self) {
        logi!("profiles:");
        for (i, p) in self.profiles.installed() {
            let name = p.metadata_field(crate::rsp::tag::PROFILE_NAME).map(|n| n.val).unwrap_or(&[]);
            let nick = p.nickname();
            logi!(
                "  slot {}: ICCID {} {} class {} name '{}' nick '{}'",
                i,
                iccid_digits(p.iccid()),
                if p.is_enabled() { "ENABLED " } else { "disabled" },
                p.class().value(),
                String::from_utf8_lossy(name),
                String::from_utf8_lossy(nick)
            );
        }
        logi!(
            "active file system: slot {} ({} files){}",
            self.fs.slot.map_or(-1, |slot| i32::from(u8::from(slot))), // -1: in RAM only
            self.fs.len(),
            if self.fs.dirty { " [dirty]" } else { "" }
        );
        logi!("default SM-DP+: '{}'", String::from_utf8_lossy(self.profiles.default_dp_address()));
    }

    /// Delete all profiles, notifications and settings.
    pub fn factory_reset(&mut self) {
        for slot in crate::rsp::profiles::SlotId::all() {
            self.erase_profile(slot);
        }
        self.notif.clear();
        let _ = plat().storage_erase(KEY_JAVACARD_STATE);
        self.jc_tk_erase();
        self.jc_access_erase();
        self.jc_load_state(); // nothing stored any more: empties the Java Card runtime
        self.blecfg.reset(); // BLE protocol / name / password: back to the defaults
        let _ = plat().storage_erase(KEY_STK); // SIM Toolkit menu: back on
        self.crl.erase();
        self.stk_init();
        let _ = self.set_aram_hashes(""); // ARA-M: back to the build default
        let _ = plat().storage_erase(KEY_CARD_STATE);
        self.fs.dirty = false;
        self.profiles.load(&self.cfg.default_dp_address);
        self.activate_profile_fs();
        self.rsp_session_reset();
        self.reset_host_interface(Interface::Usb);
        self.reset_host_interface(Interface::Ble);
        logi!("factory reset done");
    }

    // ------------------------------------------------------ host interfaces

    /// Run `f` with `iface` as the interface of the current command.
    fn on_interface<R>(&mut self, iface: Interface, f: impl FnOnce(&mut Euicc) -> R) -> R {
        let prev = core::mem::replace(&mut self.uicc.interface, iface);
        let r = f(self);
        self.uicc.interface = prev;
        r
    }

    /// One command APDU on a host interface (USB, BLE), with T=0 reader
    /// semantics (61xx / 6Cxx), each interface with its own channels: the
    /// response APDU, at most `max` bytes ('6F00' if it does not fit).  None
    /// for the terminal's interface, or if `max` has no room for SW1 SW2.
    pub fn host_transceive(&mut self, iface: Interface, capdu: &[u8], max: usize) -> Option<Vec<u8>> {
        if !iface.is_host() {
            return None;
        }
        self.on_interface(iface, |e| t0::transceive(e, capdu, max)).map(|r| r.to_bytes())
    }

    /// "Power on" of a host interface: its channels closed, its pending
    /// responses dropped, its RSP session ended.
    pub fn reset_host_interface(&mut self, iface: Interface) {
        if !iface.is_host() {
            return;
        }
        self.on_interface(iface, |e| {
            if e.fs.is_empty() {
                e.activate_profile_fs();
            }
            e.reset_channels();
            let terminal_active = e.terminal_active;
            e.jc_host_reset(terminal_active);
            e.t0.clear(iface);
            e.reset_pin_session();
            // the interface's RSP session (and download) ends with it
            if e.rsp_session.interface() == Some(iface) {
                logw!("interface {} reset during an RSP session: ended", iface.index());
                e.rsp_session_reset();
            }
        })
    }

    /// A terminal is active on the SIM contacts; profile switches requested
    /// from the host are then applied via REFRESH.
    pub fn set_terminal_active(&mut self, active: bool) {
        self.terminal_active = active;
    }

    /// A terminal is active on the SIM contacts.
    pub(crate) fn terminal_active(&self) -> bool {
        self.terminal_active
    }

    /// Ask the terminal of the session in progress to reset the card: a REFRESH
    /// (UICC reset) it fetches after its next command.  The firmware's relay
    /// hands the next session to another card so.  False if it cannot be asked now: no
    /// terminal session runs, its terminal takes no proactive commands (no TERMINAL
    /// PROFILE yet), or it has another one to do first (a menu the user is in).
    pub fn request_terminal_reset(&mut self) -> bool {
        let able = self.terminal_active && self.terminal_profile_received();
        if !able || self.proactive_pending() || self.stk_session() {
            return false;
        }
        self.request_refresh();
        true
    }
}

/// The ICCID digits of its BCD with swapped nibbles (the F padding dropped).
fn iccid_digits(bcd: &[u8]) -> String {
    bcd.iter().flat_map(|&b| [b & 0x0F, b >> 4]).filter(|&d| d <= 9).map(|d| char::from(b'0' + d)).collect()
}

impl T0Card for Euicc {
    fn t0_state(&mut self) -> &mut t0::State {
        &mut self.t0
    }

    fn interface(&self) -> Interface {
        self.command_interface()
    }

    fn process_apdu(&mut self, capdu: &[u8], max: usize, fetch: Option<&mut dyn DataFetch>) -> Response {
        let Some(f) = fetch else {
            return self.process_command(capdu, max);
        };
        let p: *mut (dyn DataFetch + '_) = f;
        // SAFETY: only the lifetime is erased; the pointer is cleared below,
        // before `f`'s borrow ends (see fetch_trampoline).
        let p: *mut (dyn DataFetch + 'static) = unsafe { core::mem::transmute(p) };
        self.fetch.0 = Some(p);
        self.uicc.data_fetch = Some(fetch_trampoline);
        let response = self.process_command(capdu, max);
        self.uicc.data_fetch = None;
        self.fetch.0 = None;
        response
    }

    fn command_data(&mut self, h: &Header) -> CommandData {
        self.command_case(h)
    }

    fn atr(&mut self) -> Vec<u8> {
        Euicc::atr(self)
    }

    fn card_reset(&mut self) {
        Euicc::card_reset(self)
    }

    fn ta1(&self) -> u8 {
        self.cfg.ta1
    }

    fn offers_t1(&self) -> bool {
        self.cfg.t1
    }

    /// The APDU as it came: the dispatcher takes cases 1 to 4 with their Le
    /// (RETRIEVE DATA, GET CHALLENGE and applets use Ne).
    fn process_apdu_t1(&mut self, capdu: &[u8], _: &Header, _: Option<&[u8]>, _: usize) -> Response {
        self.process_command(capdu, t0::RESPONSE_MAX)
    }
}

/// The card in the card task, as the CCID engine sees it.
impl CardPort for Euicc {
    fn transceive(&mut self, iface: Interface, capdu: &[u8], max: usize) -> Option<Vec<u8>> {
        self.host_transceive(iface, capdu, max)
    }

    fn reset_interface(&mut self, iface: Interface) {
        self.reset_host_interface(iface)
    }

    fn atr(&mut self) -> Vec<u8> {
        self.host_atr()
    }
}

#[cfg(test)]
mod atr_tests {
    use crate::{Config, Euicc};

    #[test]
    fn atr() {
        let card = |t1| Euicc { cfg: Config { t1, ..Config::default() }, ..Euicc::default() };
        // T=0, then T=1 (IFSC 254, BWI 4, CWI 5), then T=15: class B, eUICC
        let with_t1 = "3B9A9680B1FE453F02828031E073FE211F829000C9";
        let t0_only = "3B9A96803F02828031E073FE211F829000C3";
        assert_eq!(hex::encode_upper(card(true).atr()), with_t1);
        assert_eq!(hex::encode_upper(card(true).host_atr()), t0_only, "the host interfaces: T=0");
        assert_eq!(hex::encode_upper(card(false).atr()), t0_only);
    }
}

#[cfg(test)]
mod size_tests {
    #[test]
    fn print_sizes() {
        use core::mem::size_of;
        std::println!(
            "Euicc {} | uicc {} profiles {} fs {} t0 {} naa {} es10_auth {} es10_bpp {} identity {} crl {} blecfg {} notif {} saip {}",
            size_of::<crate::Euicc>(),
            size_of::<crate::uicc::State>(),
            size_of::<crate::rsp::profiles::ProfileTable>(),
            size_of::<crate::uicc::fs::State>(),
            size_of::<crate::transport::t0::State>(),
            size_of::<crate::uicc::naa::State>(),
            size_of::<crate::es10::Session>(),
            size_of::<crate::es10::Download>(),
            size_of::<crate::rsp::identity::Identity>(),
            size_of::<crate::rsp::crl::CrlStore>(),
            size_of::<crate::ble::SettingsStore>(),
            size_of::<crate::rsp::notif::Notifications>(),
            size_of::<crate::saip::State>(),
        );
        std::println!("Ccid {}", size_of::<crate::transport::ccid::Ccid>());
        #[cfg(javacard)]
        std::println!(
            "jc {} Applet {} Pkg {} tk::Store {} access::Store {}",
            size_of::<rjcvm::State>(),
            size_of::<rjcvm::Applet>(),
            size_of::<rjcvm::Pkg>(),
            size_of::<rjcvm::tk::Store>(),
            size_of::<rjcvm::access::Store>(),
        );
    }
}

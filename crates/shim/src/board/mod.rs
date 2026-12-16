//! What this board adds to the standard card, as freeEUICC's extension
//! ([`Board`], [`freeeuicc::extension`]):
//!
//! * the SIM Toolkit board menu ([`menu`]): switch profile, Bluetooth, debug;
//! * ARA-M ([`aram`]): the access rules that let Android LPA apps use the
//!   ISD-R through OMAPI;
//! * the dummy profile ([`dummy`]): presented while no profile is enabled, so a
//!   phone finds a USIM and offers the menu;
//! * the BLE settings the BLE engines ([`crate::ble`]) and the menu use.
//!
//! The console turns the menu and ARA-M off and on ("stk off|on", "aram
//! off|on"): with both off (the dummy profile goes with the menu) the card is a
//! standard eUICC, whose profile's toolkit applets keep their own menu.

pub mod aram;
mod dummy;
pub(crate) use dummy::dummy_ids;
mod dummy_upp;
pub(crate) mod menu;

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;

use freeeuicc::apdu::Sw;
use freeeuicc::extension::{Channel, Command, Extension, Menu};
use freeeuicc::toolkit::{MenuItem, TerminalResponse};
use freeeuicc::Euicc;

pub use aram::AramListError;
pub use menu::MenuSettingError;

use crate::ble;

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
    /// "Debug": the platform's APDU trace and Wi-Fi ([`crate::platform::Board::trace_state`],
    /// [`crate::platform::Board::wifi_state`]), if it has them.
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

/// The build configuration of the board's card.
#[derive(Clone, Debug)]
pub struct Config {
    /// The standard card's (its ATR is made of the fields below).
    pub card: freeeuicc::Config,
    /// TA1 of the ATR: the Fi and Di offered (ISO/IEC 7816-3 8.3)
    pub ta1: u8,
    /// The ATR of the SIM contacts offers T=1 as well as T=0 (the terminal
    /// chooses with a PPS).
    pub t1: bool,
    /// TA of T=15 in the ATR: the class indicator (clock stop, voltage
    /// classes; ETSI TS 102 221)
    pub class_indicator: u8,
    /// ARA-M: certificate hashes (hex, comma separated), "*" (all apps), "community"
    pub aram_hashes: String,
    /// BLE: 6 hex digits of the BT address for the default names
    pub ble_address_suffix: String,
    /// BLE: the board's word in the default names, between the protocol's
    /// and the address digits ("BLE-eSIM-" + this + "-" + 6 hex digits; not
    /// in 9eSIM's; empty: none).  A name is cut at 23 characters.
    pub ble_name_tag: String,
    /// BLE: the protocol advertised until one is chosen
    pub ble_default_protocol: ble::Proto,
    /// The SIM Toolkit menu (empty: no menu).
    pub stk_menu: StkMenu,
    /// The SIM Toolkit menu's title.
    pub menu_title: String,
    /// Present the dummy profile while no profile is enabled (only with the menu on).
    pub dummy_profile: bool,
    /// BLE transmit power levels of the radio (dBm, ascending; empty: no
    /// transmit power setting)
    pub ble_tx_dbm: Vec<i8>,
    /// The default transmit power level (dBm).
    pub ble_tx_dbm_default: i8,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            card: freeeuicc::Config::default(),
            ta1: 0x96,                         // Fi=512, Di=32
            t1: true,                          // T=0 and T=1 offered
            class_indicator: 0x02,             // class B (3 V) only, clock stop not supported
            aram_hashes: "*,community".into(), // all apps (OMAPI), the open LPA apps' keys
            ble_address_suffix: "".into(),
            ble_name_tag: "".into(),
            ble_default_protocol: ble::Proto::NineEsim, // unless the firmware sets one
            stk_menu: StkMenu::PROFILES | StkMenu::BLE,
            menu_title: "eUICC".into(),
            dummy_profile: true,
            ble_tx_dbm: Vec::new(),  // the firmware gives its radio's
            ble_tx_dbm_default: -24, // the lowest: the card sits next to the phone
        }
    }
}

/// The board's build options the card keeps.
#[derive(Clone, Debug)]
pub(crate) struct Settings {
    pub(crate) ta1: u8,
    pub(crate) t1: bool,
    pub(crate) class_indicator: u8,
    pub(crate) aram_hashes: String,
    pub(crate) stk_menu: StkMenu,
    pub(crate) menu_title: String,
    pub(crate) dummy_profile: bool,
}

/// The board's part of the card: freeEUICC's extension.
pub struct Board {
    pub(crate) cfg: Settings,
    /// The BLE settings (the firmware's BLE service reads and changes them).
    pub blecfg: Box<ble::SettingsStore>,
    pub(crate) aram: aram::State,
    pub(crate) menu: menu::State,
}

impl Board {
    fn new(cfg: &Config) -> Board {
        let mut blecfg: Box<ble::SettingsStore> = Box::default();
        blecfg.set_tx_levels(&cfg.ble_tx_dbm, cfg.ble_tx_dbm_default.into());
        blecfg.set_name_tag(&cfg.ble_name_tag);
        let suffix = cfg.ble_address_suffix.as_str();
        blecfg.init((!suffix.is_empty()).then_some(suffix), cfg.ble_default_protocol);
        let mut board = Board {
            cfg: Settings {
                ta1: cfg.ta1,
                t1: cfg.t1,
                class_indicator: cfg.class_indicator,
                aram_hashes: cfg.aram_hashes.clone(),
                stk_menu: cfg.stk_menu,
                menu_title: cfg.menu_title.clone(),
                dummy_profile: cfg.dummy_profile,
            },
            blecfg,
            aram: aram::State::default(),
            menu: menu::State::default(),
        };
        board.load_menu_setting();
        board.aram.load();
        board
    }

    /// The dummy profile is presented while no profile is enabled (the menu on).
    pub(crate) fn dummy_profile_wanted(&self) -> bool {
        self.cfg.dummy_profile && self.menu_enabled()
    }
}

impl Extension for Board {
    fn application(&self, aid: &[u8]) -> Option<(u8, Vec<u8>)> {
        self.aram_application(aid)
    }

    fn application_selected(&mut self, _app: u8, channel: Channel) {
        self.aram.transfers.remove(&channel); // selected again: a new transfer of its rules
    }

    fn application_command(
        &mut self,
        app: u8,
        channel: Channel,
        command: &Command<'_>,
        max: usize,
    ) -> Option<Result<Vec<u8>, Sw>> {
        self.aram_command(app, channel, command, max)
    }

    fn channel_closed(&mut self, channel: Channel) {
        self.aram.transfers.remove(&channel);
    }

    fn application_deselected(&mut self, _app: u8, channel: Channel) {
        self.aram.transfers.remove(&channel); // another application, or terminated
    }

    fn set_up_menu(&mut self, card: &mut Euicc, applets: &[MenuItem]) -> Option<Menu> {
        self.main_menu(card, applets)
    }

    fn menu_selection(&mut self, card: &mut Euicc, item: u8, help: bool) -> bool {
        self.main_menu_selection(card, item, help)
    }

    fn terminal_response(&mut self, card: &mut Euicc, response: &TerminalResponse<'_>) {
        self.menu_terminal_response(card, response);
    }

    fn terminal_profile(&mut self, profile: &[u8]) {
        self.keep_terminal_profile(profile);
    }

    fn missing_terminal_profile(&mut self) -> Option<Vec<u8>> {
        self.resume_terminal_profile()
    }

    fn factory_reset(&mut self, card: &mut Euicc) {
        self.blecfg.reset(); // BLE protocol / name / password: back to the defaults
        self.reset_menu_setting(); // the menu: back on
        self.aram.reset(); // ARA-M: on, the build's hashes
        card.set_fallback_profile(self.fallback_profile());
    }
}

/// The board's card: the standard card of `cfg.card` with the [`Board`]
/// extension, its ATR made for the SIM contacts.
pub fn new(cfg: Config) -> Box<Euicc> {
    let mut card_cfg = cfg.card.clone();
    card_cfg.atr = crate::transport::atr(cfg.ta1, cfg.t1, cfg.class_indicator);
    let mut card = Box::new(Euicc::new(card_cfg));
    let board = Board::new(&cfg);
    let fallback = board.fallback_profile();
    card.set_extension(Some(Box::new(board)));
    card.set_fallback_profile(fallback);
    card
}

/// What the board's code (the firmware, the console, the BLE engines) does
/// with the board's card.
pub trait BoardCard {
    /// The board's part of the card.  Panics if the card is not one of
    /// [`new`] (or while the board is busy with a call of the card's).
    fn board(&mut self) -> &mut Board;

    /// [`BoardCard::board`] of a shared card.
    fn board_ref(&self) -> &Board;

    /// The ATR the host interfaces (USB CCID, BLE, the console) give: T=0 only,
    /// as their readers do.
    fn host_atr(&self) -> Vec<u8>;

    /// The board's SIM Toolkit menu is on.
    fn stk_enabled(&self) -> bool;

    /// The console's "stk on|off": stored first, then in effect: the phone's
    /// menu is replaced (or, with no profile enabled, the dummy profile comes
    /// or goes: REFRESH).
    fn stk_set_enabled(&mut self, on: bool) -> Result<(), MenuSettingError>;

    /// The dummy profile is presented while no profile is enabled.
    fn dummy_profile_wanted(&self) -> bool;

    /// ARA-M is on.
    fn aram_enabled(&self) -> bool;

    /// The console's "aram on|off": stored first, then in effect (a channel
    /// that has the ARA-M selected keeps it).
    fn aram_set_enabled(&mut self, on: bool) -> Result<(), AramListError>;

    /// The ARA-M hashes in use: those set at run time, else the build configuration.
    fn aram_hashes(&mut self) -> String;

    /// Sets the ARA-M hash list (empty: back to the build configuration),
    /// stored first.
    fn set_aram_hashes(&mut self, list: &str) -> Result<(), AramListError>;

    /// Run one console line ([`crate::console`]): the reply (at most `max - 1`
    /// bytes, as into a buffer of `max` bytes), None if the line is not a
    /// command of the card's.
    fn console_command(&mut self, line: &str, max: usize) -> Option<String>;
}

impl BoardCard for Euicc {
    fn board(&mut self) -> &mut Board {
        self.extension_as::<Board>().expect("euicc: not the board's card")
    }

    fn board_ref(&self) -> &Board {
        self.extension_ref::<Board>().expect("euicc: not the board's card")
    }

    fn host_atr(&self) -> Vec<u8> {
        let b = self.board_ref();
        crate::transport::atr(b.cfg.ta1, false, b.cfg.class_indicator)
    }

    fn stk_enabled(&self) -> bool {
        self.board_ref().menu_enabled()
    }

    fn stk_set_enabled(&mut self, on: bool) -> Result<(), MenuSettingError> {
        if !self.board().store_menu_setting(on)? {
            return Ok(()); // as it was
        }
        // the dummy profile: presented with no profile enabled (it comes or goes now,
        // or with the REFRESH the card asks the terminal for), else the next time
        let fallback = self.board_ref().fallback_profile();
        self.set_fallback_profile(fallback);
        // the board's menu, or the standard one: set up once the terminal is free (if
        // it refuses that REFRESH too; after the REFRESH's reset its next session has it)
        self.toolkit_menu_changed();
        Ok(())
    }

    fn dummy_profile_wanted(&self) -> bool {
        self.board_ref().dummy_profile_wanted()
    }

    fn aram_enabled(&self) -> bool {
        self.board_ref().aram.enabled()
    }

    fn aram_set_enabled(&mut self, on: bool) -> Result<(), AramListError> {
        self.board().aram.set_enabled(on)
    }

    fn aram_hashes(&mut self) -> String {
        self.board().aram_hashes()
    }

    fn set_aram_hashes(&mut self, list: &str) -> Result<(), AramListError> {
        self.board().set_aram_hashes(list)
    }

    fn console_command(&mut self, line: &str, max: usize) -> Option<String> {
        crate::console::run(self, line, max)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{boot, erase_all, locks, with_board};

    /// A command on the terminal interface: the response (data, SW) in hex.
    fn x(e: &mut Euicc, c: &str) -> String {
        hex::encode_upper(e.process_command(&hex::decode(c).unwrap(), 2000).to_bytes())
    }

    fn console(e: &mut Euicc, line: &str) -> String {
        e.console_command(line, crate::console::CONSOLE_MAX).unwrap()
    }

    /// ARA-M: a native application of the board (its partial AID too), its rules
    /// by GET DATA; off on the console, its AID selects nothing (the profile has
    /// no ARA-M applet); a factory reset turns it on again
    #[test]
    fn aram_on_and_off() {
        let _l = locks();
        erase_all();
        let mut e = boot(StkMenu::PROFILES | StkMenu::BLE, true);
        e.card_reset();
        assert_eq!(x(&mut e, "0070000001"), "019000");
        assert!(x(&mut e, "01A4040007A0000001514143").ends_with("9000"), "a partial AID");
        let all = x(&mut e, "81CAFF4100");
        assert!(all.starts_with("FF40") && all.ends_with("9000"), "{all}");
        assert_eq!(x(&mut e, "81CAFF6000"), "6985", "no transfer of [All] going on");
        assert_eq!(console(&mut e, "aram off"), "ARA-M off\n");
        assert!(!e.aram_enabled());
        assert_eq!(x(&mut e, "0070000002"), "029000");
        assert_eq!(x(&mut e, "02A4040009A00000015141434C00"), "6A82", "off: nothing has the AID");
        assert!(x(&mut e, "81CAFF4100").starts_with("FF40"), "a channel that has it selected keeps it");
        assert_eq!(x(&mut e, "01A4044C09A00000015141434C00"), "9000", "and can terminate it");
        assert_eq!(console(&mut e, "aram on").lines().count(), 1);
        // a transfer of the rules in parts ends with the ARA-M's selection
        assert!(x(&mut e, "01A4040009A00000015141434C00").ends_with("9000"));
        let first = x(&mut e, "81CAFF4000");
        assert_eq!(first.len(), 2 * 255 + 4, "the first part");
        assert_eq!(e.board().aram.transfers.len(), 1);
        assert!(x(&mut e, "01A4040010A0000005591010FFFFFFFF8900000100").ends_with("9000"), "the ISD-R");
        assert!(e.board().aram.transfers.is_empty(), "the ARA-M's transfer went with it");
        e.factory_reset();
        assert!(e.aram_enabled());
        assert!(console(&mut e, "aram").starts_with("ARA-M rules: '*,community'"));
        erase_all();
    }

    /// The board's menu off: the standard one (the toolkit applets' entries),
    /// their items the applets'; on: the board's, the applets in a submenu
    #[test]
    fn menu_off_gives_the_standard_menu() {
        let _l = locks();
        erase_all();
        let mut e = boot(StkMenu::PROFILES | StkMenu::BLE, true);
        phone_session(&mut e); // (a terminal with SET UP MENU and SELECT ITEM)
        let applet = MenuItem { id: 7, text: b"App".to_vec(), next_action: 0, help: false };
        with_board(&mut e, |b, e| {
            let menu = b.main_menu(e, core::slice::from_ref(&applet)).unwrap();
            let ids: Vec<u8> = menu.items.iter().map(|i| i.id).collect();
            assert_eq!(ids, [1, 3, 2], "Switch profile, the applets, Bluetooth");
            assert!(b.main_menu_selection(e, 7, false), "the board's menu: not an applet's item");
            assert_eq!(b.store_menu_setting(false), Ok(true));
            assert!(b.main_menu(e, core::slice::from_ref(&applet)).is_none());
            assert!(!b.main_menu_selection(e, 7, false), "the applet's item");
        });
        erase_all();
    }

    /// The dummy profile while no profile is enabled: the board's ICCID and IMSI,
    /// EF.DIR with the USIM only; gone with the menu
    #[test]
    fn dummy_profile() {
        let _l = locks();
        erase_all();
        let mut e = boot(StkMenu::PROFILES | StkMenu::BLE, true);
        assert!(e.fallback_presented());
        let (iccid, imsi) = dummy_ids();
        assert!(iccid.starts_with("89999") && imsi.starts_with("00101"), "{iccid} {imsi}");
        assert_eq!(x(&mut e, "00A4000C022FE2"), "9000");
        let ef = x(&mut e, "00B000000A");
        let digits: String = ef.as_bytes()[..20].chunks(2).flat_map(|p| [p[1] as char, p[0] as char]).collect();
        assert_eq!(digits.trim_end_matches('F'), iccid);
        assert_eq!(x(&mut e, "00A4000C022F00"), "9000");
        assert!(x(&mut e, "00B2010421").starts_with("61144F0CA0000000871002"), "the USIM");
        assert_eq!(x(&mut e, "00B2020421"), "FF".repeat(33) + "9000", "no ISIM record");
        assert_eq!(x(&mut e, "00A40004023F00").get(..2), Some("62"), "(the MF)");
        assert!(x(&mut e, "00A4040007A000000087100200").starts_with("62"), "its USIM");
        // IMSI: 8 bytes, odd parity, type IMSI
        assert_eq!(x(&mut e, "00A4000C026F07"), "9000");
        let imsi_ef = x(&mut e, "00B0000009");
        assert_eq!(&imsi_ef[..4], alloc::format!("08{}9", &imsi[..1]));
        e.stk_set_enabled(false).unwrap();
        assert!(!e.fallback_presented(), "the menu off: no dummy");
        e.stk_set_enabled(true).unwrap();
        assert!(e.fallback_presented());
        erase_all();
    }

    /// A factory reset: the board's settings back to the defaults, the dummy
    /// profile presented again
    #[test]
    fn factory_reset() {
        let _l = locks();
        erase_all();
        let mut e = boot(StkMenu::PROFILES | StkMenu::BLE, true);
        assert!(console(&mut e, "stk off").ends_with("OK\n"));
        assert!(console(&mut e, "ble off").starts_with("state off"));
        assert_eq!(console(&mut e, "aram off"), "ARA-M off\n");
        assert!(!e.fallback_presented());
        e.factory_reset();
        assert!(e.stk_enabled() && e.aram_enabled() && e.fallback_presented());
        assert!(console(&mut e, "ble").starts_with("state on"));
        erase_all();
    }
    /// The TERMINAL PROFILE of a phone, and the board's SET UP MENU it fetches and
    /// answers
    fn phone_session(e: &mut Euicc) {
        e.set_terminal_active(true);
        e.card_reset();
        let tp = x(e, "801000000AFFFFFFFF7F9F00DFFF00");
        assert!(tp.starts_with("91"), "{tp}");
        let menu = x(e, &alloc::format!("80120000{}", &tp[2..]));
        assert!(menu.contains("4553503332206555494343"), "the board's menu: {menu}"); // "ESP32 eUICC"
        assert_eq!(x(e, &alloc::format!("801400000C{}82028281830100", &menu[4..14])), "9000");
    }

    /// "stk off" with the dummy profile presented: the REFRESH that takes it away,
    /// refused by the phone, is followed by the standard menu (a null item), so
    /// the board's menu goes all the same
    #[test]
    fn menu_off_refresh_refused() {
        let _l = locks();
        erase_all();
        let mut e = boot(StkMenu::PROFILES | StkMenu::BLE, true);
        phone_session(&mut e);
        e.stk_set_enabled(false).unwrap();
        assert_eq!(e.proactive_pending_type(), Some(0x01), "REFRESH");
        let status = x(&mut e, "80F2000C00");
        let refresh = x(&mut e, &alloc::format!("80120000{}", &status[2..]));
        // "terminal currently unable to process command" (busy)
        let after = x(&mut e, &alloc::format!("801400000D{}8202828183022001", &refresh[4..14]));
        assert!(after.starts_with("91"), "{after}");
        let menu = x(&mut e, &alloc::format!("80120000{}", &after[2..]));
        assert!(menu.ends_with("8F009000"), "a null item: {menu}");
        erase_all();
    }

    /// "stk off" with the dummy profile presented, its REFRESH performed: the menu
    /// is the next session's (none), not set up before the reset
    #[test]
    fn menu_off_refresh_performed() {
        let _l = locks();
        erase_all();
        let mut e = boot(StkMenu::PROFILES | StkMenu::BLE, true);
        phone_session(&mut e);
        e.stk_set_enabled(false).unwrap();
        let status = x(&mut e, "80F2000C00");
        let refresh = x(&mut e, &alloc::format!("80120000{}", &status[2..]));
        assert_eq!(x(&mut e, &alloc::format!("801400000C{}82028281830100", &refresh[4..14])), "9000");
        assert_eq!(x(&mut e, "80F2000C00"), "9000", "nothing before the reset");
        e.card_reset();
        assert_eq!(x(&mut e, "801000000AFFFFFFFF7F9F00DFFF00"), "9000", "no menu");
        assert!(!e.fallback_presented());
        erase_all();
    }

    /// The board's menu off, a phone that kept its toolkit session across a card
    /// reset (no TERMINAL PROFILE) chooses an item of the menu it still shows: its
    /// last TERMINAL PROFILE stands for it, and the menu it shows is replaced (a
    /// null item: no applets)
    #[test]
    fn menu_off_resumes_the_terminal_profile() {
        let _l = locks();
        erase_all();
        let mut e = boot(StkMenu::PROFILES | StkMenu::BLE, true);
        phone_session(&mut e);
        e.stk_set_enabled(false).unwrap();
        e.card_reset(); // (the REFRESH's)
        let sel = x(&mut e, "80C2000009D30782020181900101");
        assert!(sel.starts_with("91"), "{sel}");
        let menu = x(&mut e, &alloc::format!("80120000{}", &sel[2..]));
        assert!(menu.ends_with("8F009000"), "a null item: {menu}");
        erase_all();
    }

    /// A terminal without SELECT ITEM: not the board's menu (its items lead to
    /// SELECT ITEMs), the standard one (no applets here: none)
    #[test]
    fn menu_needs_select_item() {
        let _l = locks();
        erase_all();
        let mut e = boot(StkMenu::PROFILES | StkMenu::BLE, true);
        e.set_terminal_active(true);
        e.card_reset();
        assert_eq!(x(&mut e, "801000000AFFFFFFFE7F9F00DFFF00"), "9000", "no menu");
        assert_eq!(x(&mut e, "80C2000009D30782020181900101"), "9000", "not the board's item");
        erase_all();
    }

    /// A factory reset from the board's own call (the card's extension call): the
    /// whole reset when it returns, the dummy profile presented as after one from
    /// outside
    #[test]
    fn factory_reset_in_its_call() {
        let _l = locks();
        erase_all();
        let mut e = boot(StkMenu::PROFILES | StkMenu::BLE, true);
        phone_session(&mut e);
        assert!(console(&mut e, "stk off").ends_with("OK\n"));
        e.card_reset();
        x(&mut e, "801000000AFFFFFFFF7F9F00DFFF00");
        assert!(!e.fallback_presented());
        with_board(&mut e, |_, e| e.factory_reset());
        assert!(e.stk_enabled() && e.fallback_presented());
        erase_all();
    }
}

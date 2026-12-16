//! The board's SIM Toolkit menu (ETSI TS 102 223) for the phone on the SIM
//! contacts, in place of the standard card's (freeEUICC's extension menu,
//! [`freeeuicc::extension::Extension::set_up_menu`]).
//!
//! ```text
//!   <title>               Config::menu_title (the ESP32 firmware's: "freeEUICC-HW")
//!     Switch profile      SELECT ITEM of the installed profiles and "No profile";
//!                         the choice is enabled (or the enabled profile is
//!                         disabled: the dummy profile follows) and the phone is
//!                         asked to reset the card (REFRESH), like an LPA's
//!                         enable/disable with refreshFlag
//!     <profile name>      the menu entries of the presented profile's toolkit
//!                         applets (ETSI TS 102 241, the Java Card runtime);
//!                         choosing one triggers the applet (EVENT_MENU_SELECTION)
//!     Bluetooth           SELECT ITEM: turn on/off, show name and password,
//!                         set a password (GET INPUT), new random password,
//!                         transmit power (SELECT ITEM of the radio's levels),
//!                         the advertised protocols
//!     Debug               (StkMenu::DEBUG, a platform with an APDU trace / Wi-Fi)
//!       Trace             its state, USB / TCP on/off, the UDP address (GET
//!                         INPUT), all off
//!         vpcd client     (a platform with one) its state, on/off, the computer's address
//!                         (GET INPUT), the boards this card is lent to (GET INPUT); while
//!                         the phone uses the other card, that card's
//!                         menu has the item that turns it off (`transport::relayed`)
//!       Card speed: ..., T=..  the SIM contacts' bit rate and protocol (T=0 or T=1);
//!                         chosen: F and D, the clock, and the fastest the card offers
//!                         (a platform that knows them)
//!       Wi-Fi             its state (the network, the board's address and MAC, the
//!                         access point's MAC and signal strength), on/off, search networks (SELECT ITEM of the
//!                         scan, then the password: GET INPUT), enter a network
//!                         (GET INPUT of name and password), forget it
//! ```
//!
//! The card sets the menu up after the TERMINAL PROFILE, if the phone supports
//! SET UP MENU and SELECT ITEM, and again when it changes.  Phones show it as
//! "SIM Toolkit" / "SIM Applications".  One proactive command of the menu's is
//! outstanding at a time; its TERMINAL RESPONSE leads to the next one.
//!
//! The console turns the menu off and on ("stk off|on", stored as "stk"): off,
//! the card's menu is the standard one (the presented profile's toolkit applets'
//! entries, none without them).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use freeeuicc::extension::Menu;
use freeeuicc::profiles::{ProfileError, ProfileInfo};
use freeeuicc::toolkit::text::{alpha, decode_text, shorten_alpha, text_string, truncate, until_nul};
use freeeuicc::toolkit::{
    CommandType, Device, Facility, GeneralResult, MenuItem, ProactiveCommand, Qualifier, Tag, TerminalProfile,
    TerminalResponse,
};

use super::{Board, StkMenu};
use crate::ble::{Proto, MAX_ADVERTISED, PASSWORD_MAX};
use crate::platform::{board, plat, RelayChange, TraceChange, WifiChange};
use crate::{logi, logw, Euicc};

/// The length of an ICCID (BCD).
const ICCID_LEN: usize = 10;
/// The storage key of the console setting: one byte '00' = the menu is off.
const STK_KEY: &str = "stk";
/// The last TERMINAL PROFILE, kept for a phone that goes on without one ([`Euicc::stk_menu_selection`]).
const PROFILE_KEY: &str = "stk_profile";
/// An alpha identifier or item: at most this many characters.
const ALPHA_MAX: usize = 40;
/// A label of a profile or of the toolkit submenu: at most this many bytes.
const LABEL_MAX: usize = 64;
/// A profile's item text: "* " (the enabled one) and its label.
const PROFILE_ITEM_MAX: usize = 2 + LABEL_MAX;
/// The submenu of the toolkit applets in the main menu: at most this many characters.
const TOOLKIT_ITEM_MAX: usize = 24;
/// The profiles' items: at most this many characters, fewer by a step each
/// time the command does not fit.
const PROFILE_ITEM_CHARS: usize = 30;
const PROFILE_ITEM_CHARS_STEP: usize = 6;
/// An applet's item text: at most this many bytes, a quarter fewer each
/// time the command does not fit (down to 4).
const APPLET_ITEM_MAX: usize = 64;
/// The title of the toolkit submenu without a profile.
const TOOLKIT_TITLE: &[u8] = b"SIM services";
/// The Bluetooth menu's transmit power and protocols items: at most this
/// many bytes before they are coded.
const TX_POWER_ITEM_MAX: usize = 39;
const PROTOCOLS_ITEM_MAX: usize = 63;
/// The Bluetooth settings shown: at most this many bytes.
const BLUETOOTH_TEXT_MAX: usize = 399;
/// The 9eSIM password: 6 hex digits.
const NINE_ESIM_PASSWORD_LEN: u8 = 6;
/// The shortest password of the other protocols.
const PASSWORD_MIN: u8 = 4;
/// The trace's state shown: at most this many bytes.
const TRACE_TEXT_MAX: usize = 399;
/// The UDP address of the trace ("255.255.255.255:65535"), the TCP clients allowed,
/// the Wi-Fi network's name and password: at most this many characters.
const UDP_ADDRESS_MAX: u8 = 21;
const ALLOWLIST_MAX: u8 = 160;
const WIFI_SSID_MAX: u8 = 32;
const WIFI_PASSWORD_MAX: u8 = 63;
/// A WPA password's shortest length.
const WIFI_PASSWORD_MIN: usize = 8;
/// The networks of a scan shown at most (fewer if the command does not fit).
const WIFI_NETWORKS_MAX: usize = 12;

/// The main menu (SET UP MENU): its items, by item identifier.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
enum MainMenu {
    /// "Switch profile": the profiles menu
    SwitchProfile = 1,
    /// "Bluetooth": the Bluetooth menu
    Bluetooth = 2,
    /// the toolkit applets' entries, under the presented profile's name
    Toolkit = 3,
    /// "Debug": the APDU trace and Wi-Fi menu
    Debug = 4,
}

impl MainMenu {
    fn from_id(id: u32) -> Option<MainMenu> {
        match id {
            1 => Some(MainMenu::SwitchProfile),
            2 => Some(MainMenu::Bluetooth),
            3 => Some(MainMenu::Toolkit),
            4 => Some(MainMenu::Debug),
            _ => None,
        }
    }
}

/// The debug menu (SELECT ITEM): its items, by item identifier.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
enum DebugMenu {
    /// the APDU trace's menu
    Trace = 1,
    /// the Wi-Fi menu
    Wifi = 2,
    /// the speed of the SIM contacts
    Speed = 3,
    /// the version of the build
    Version = 4,
}

/// The trace menu (SELECT ITEM): its items, by item identifier.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
enum TraceMenu {
    /// show the trace's state
    Show = 1,
    /// the trace on the console (USB) on or off
    Usb = 2,
    /// the pcap stream to a TCP client on or off
    Tcp = 3,
    /// GET INPUT of the address the GSMTAP datagrams go to (empty: none)
    Udp = 4,
    /// every sink off
    Off = 5,
    /// GET INPUT of the TCP clients allowed (empty: any)
    Allow = 6,
    /// the relay's menu
    Relay = 7,
}

impl TraceMenu {
    fn from_id(id: u8) -> Option<TraceMenu> {
        match id {
            1 => Some(TraceMenu::Show),
            2 => Some(TraceMenu::Usb),
            3 => Some(TraceMenu::Tcp),
            4 => Some(TraceMenu::Udp),
            5 => Some(TraceMenu::Off),
            6 => Some(TraceMenu::Allow),
            7 => Some(TraceMenu::Relay),
            _ => None,
        }
    }
}

/// The Wi-Fi menu (SELECT ITEM): its items, by item identifier.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
enum WifiMenu {
    /// show the Wi-Fi's state
    Show = 1,
    /// Wi-Fi on or off
    Toggle = 2,
    /// scan, then SELECT ITEM of the networks found
    Search = 3,
    /// GET INPUT of a network's name (a hidden one), then of its password
    Enter = 4,
    /// no network
    Forget = 5,
}

impl WifiMenu {
    fn from_id(id: u8) -> Option<WifiMenu> {
        match id {
            1 => Some(WifiMenu::Show),
            2 => Some(WifiMenu::Toggle),
            3 => Some(WifiMenu::Search),
            4 => Some(WifiMenu::Enter),
            5 => Some(WifiMenu::Forget),
            _ => None,
        }
    }
}

/// The relay's menu (SELECT ITEM): its items, by item identifier.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
enum RelayMenu {
    /// show the relay's state
    Show = 1,
    /// the relay on or off
    Toggle = 2,
    /// GET INPUT of the address of the computer that has the SIM (empty: none)
    Address = 3,
    /// GET INPUT of the boards this card is lent to (empty: none)
    Lend = 4,
}

impl RelayMenu {
    fn from_id(id: u8) -> Option<RelayMenu> {
        match id {
            1 => Some(RelayMenu::Show),
            2 => Some(RelayMenu::Toggle),
            3 => Some(RelayMenu::Address),
            4 => Some(RelayMenu::Lend),
            _ => None,
        }
    }
}

/// The Bluetooth menu (SELECT ITEM): its items, by item identifier.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
enum BluetoothMenu {
    /// turn advertising on or off
    Toggle = 1,
    /// show the names and passwords
    Show = 2,
    /// GET INPUT of a new password
    SetPassword = 3,
    /// a new random password
    RandomPassword = 4,
    /// the transmit power menu
    TxPower = 5,
    /// the protocols menu
    Protocols = 6,
}

impl BluetoothMenu {
    fn from_id(id: u8) -> Option<BluetoothMenu> {
        match id {
            1 => Some(BluetoothMenu::Toggle),
            2 => Some(BluetoothMenu::Show),
            3 => Some(BluetoothMenu::SetPassword),
            4 => Some(BluetoothMenu::RandomPassword),
            5 => Some(BluetoothMenu::TxPower),
            6 => Some(BluetoothMenu::Protocols),
            _ => None,
        }
    }
}

/// A MAC address as shown: "c8:da:29:0b:91:f8".
fn mac_text(mac: &[u8; 6]) -> String {
    let parts: Vec<String> = mac.iter().map(|b| format!("{b:02x}")).collect();
    parts.join(":")
}

/// A bit rate as shown: "12.9 kbit/s".
fn kbits(bits_per_second: u32) -> String {
    format!("{}.{} kbit/s", bits_per_second / 1000, bits_per_second / 100 % 10)
}

/// The transmit power menu: item 1 is the default, the radio's levels follow.
const TX_DEFAULT_ITEM: u8 = 1;
const TX_FIRST_LEVEL_ITEM: u8 = 2;
/// ... at most this many levels.
const TX_LEVELS_MAX: usize = 60;

/// What the menu's outstanding proactive command is for: what its TERMINAL
/// RESPONSE leads to.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Dialog {
    /// SELECT ITEM of the profiles
    Profiles,
    /// SELECT ITEM of the Bluetooth settings
    Bluetooth,
    /// GET INPUT of a Bluetooth password, for this protocol
    Password(Proto),
    /// DISPLAY TEXT of a message
    Message,
    /// SELECT ITEM of the transmit power levels
    TxPower,
    /// SELECT ITEM of the toolkit applets' entries
    Toolkit,
    /// SELECT ITEM of the Bluetooth protocols
    Protocols,
    /// SELECT ITEM of the debug menu (trace, Wi-Fi)
    Debug,
    /// SELECT ITEM of the APDU trace's settings
    Trace,
    /// GET INPUT of the address of the trace's UDP datagrams
    TraceUdp,
    /// GET INPUT of the TCP clients allowed
    TraceAllow,
    /// SELECT ITEM of the Wi-Fi settings
    Wifi,
    /// SELECT ITEM of the networks a scan found (`State::wifi_found`)
    WifiNetworks,
    /// GET INPUT of a Wi-Fi network's name
    WifiName,
    /// GET INPUT of the Wi-Fi network's password (its name: `State::wifi_network`)
    WifiPassword,
    /// SELECT ITEM of the relay's settings
    Relay,
    /// GET INPUT of the address of the computer that has the relay's SIM
    RelayAddress,
    /// GET INPUT of the boards the card is lent to
    RelayLend,
}

/// The profiles menu last sent: item k + 1 is the profile of `entries[k]`'s
/// ICCID (which tells whether it is still the one shown).
#[derive(Default)]
struct ProfileList {
    entries: Vec<[u8; ICCID_LEN]>,
    /// the "No profile" item (only with the dummy profile)
    no_profile: Option<u8>,
}

/// What an item of the profiles menu chooses.
enum ProfileChoice {
    /// "No profile": disable the enabled one
    NoProfile,
    /// this profile, as it was shown
    Profile([u8; ICCID_LEN]),
}

impl ProfileList {
    fn choice(&self, item: u8) -> Option<ProfileChoice> {
        if self.no_profile == Some(item) {
            return Some(ProfileChoice::NoProfile);
        }
        let &iccid = self.entries.get(usize::from(item).checked_sub(1)?)?;
        Some(ProfileChoice::Profile(iccid))
    }
}

/// Why the console's "stk on|off" did not change the menu.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MenuSettingError {
    /// the menu turned on, but the build has none
    NoMenuInBuild,
    /// the setting could not be stored (the menu stays as it was)
    NotStored,
}

impl fmt::Display for MenuSettingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            MenuSettingError::NoMenuInBuild => "this build has no SIM Toolkit menu",
            MenuSettingError::NotStored => "the setting could not be stored",
        })
    }
}

/// The menu's state.
#[derive(Default)]
pub(crate) struct State {
    /// turned off on the console
    pub(crate) off: bool,
    /// the dialog of the menu's command waiting for its TERMINAL RESPONSE
    dialog: Option<Dialog>,
    profile_list: ProfileList,
    /// the Wi-Fi network's name chosen or entered in the debug menu, until its
    /// password is
    wifi_network: Option<String>,
    /// the networks of the Wi-Fi scan shown: item k + 1 is `wifi_found[k]` (name, open)
    wifi_found: Vec<(String, bool)>,
}

/// A transmit power: "-12 dBm", "0 dBm", "+9 dBm".
struct Dbm(i32);

impl fmt::Display for Dbm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.0 != 0 {
            write!(f, "{:+} dBm", self.0)
        } else {
            f.write_str("0 dBm")
        }
    }
}

/// The terminal of this card session has `facility`.
fn supports(card: &Euicc, facility: Facility) -> bool {
    card.toolkit_terminal_profile().is_some_and(|t| t.supports(facility))
}

/// The label of a profile: its nickname, profile name, service provider
/// name or ICCID; at most `max` bytes.
fn profile_label(profile: &ProfileInfo, max: usize) -> Vec<u8> {
    if !profile.nickname.is_empty() {
        return profile.nickname[..profile.nickname.len().min(max)].to_vec();
    }
    // an empty profile name: the service provider name
    let field = |f: &Option<Vec<u8>>| f.clone().filter(|t| !t.is_empty());
    if let Some(name) = field(&profile.name).or_else(|| field(&profile.service_provider_name)) {
        return name[..name.len().min(max)].to_vec();
    }
    // the ICCID's digits (BCD, swapped nibbles; 'F' is padding)
    let mut out = Vec::new();
    for &b in &profile.iccid {
        if out.len() + 2 > max {
            break;
        }
        for digit in [b & 0x0F, b >> 4] {
            if digit <= 9 {
                out.push(b'0' + digit);
            }
        }
    }
    out
}

/// The text of a GET INPUT answer (at most `max_chars` printable ASCII characters,
/// spaces too if `spaces`): empty for a null text string (nothing entered); None
/// for none, or for one that holds anything else.
fn input_text(text: Option<&[u8]>, max_chars: u8, spaces: bool) -> Option<String> {
    match text? {
        [] => Some(String::new()),
        t => decode_text(t, usize::from(max_chars), spaces),
    }
}

/// A proactive command of the card's being built, its texts coded for the
/// terminal.
struct CardCommand {
    command: ProactiveCommand,
    /// the terminal displays UCS-2
    ucs2_display: bool,
}

impl CardCommand {
    fn put(&mut self, tag: Tag, value: &[u8]) {
        self.command.put(tag, value);
    }

    /// The alpha identifier (a menu's title).
    fn title(&mut self, title: &[u8]) {
        let a = alpha(title, ALPHA_MAX, self.ucs2_display);
        self.command.put(Tag::ALPHA_IDENTIFIER, &a);
    }

    /// An item: its identifier and text (at most `max_chars` characters).
    fn item(&mut self, id: u8, text: &[u8], max_chars: usize) {
        let mut item = Vec::with_capacity(1 + 2 * ALPHA_MAX);
        item.push(id);
        item.extend_from_slice(&alpha(text, max_chars.min(ALPHA_MAX), self.ucs2_display));
        self.command.put(Tag::ITEM, &item);
    }

    /// A text string (TS 102 223 8.15).
    fn text(&mut self, text: &str) {
        let t = text_string(until_nul(text.as_bytes()), self.ucs2_display);
        self.command.put(Tag::TEXT_STRING, &t);
    }
}

impl Board {
    // ------------------------------------------------------ command builder

    /// A command of the menu's, with the next command number.
    fn card_command(
        &mut self,
        card: &mut Euicc,
        kind: CommandType,
        qualifier: Qualifier,
        destination: Device,
    ) -> CardCommand {
        CardCommand {
            command: card.toolkit_command(kind, qualifier, destination),
            ucs2_display: supports(card, Facility::UCS2_DISPLAY),
        }
    }

    /// Sends the menu's command; its TERMINAL RESPONSE leads to `dialog`.
    fn send_card_command(&mut self, card: &mut Euicc, c: &CardCommand, dialog: Dialog) {
        if card.toolkit_send(&c.command) {
            self.menu.dialog = Some(dialog);
        } else {
            logw!("STK: the menu's proactive command was not sent");
            self.menu.dialog = None;
        }
    }

    // ------------------------------------------------------------- commands

    /// DISPLAY TEXT of a message, if the terminal has it.
    fn show_message(&mut self, card: &mut Euicc, text: &str) {
        if !supports(card, Facility::DISPLAY_TEXT) {
            self.menu.dialog = None;
            return;
        }
        let mut c = self.card_command(card, CommandType::DisplayText, Qualifier::WAIT_FOR_USER, Device::Display);
        c.text(text);
        self.send_card_command(card, &c, Dialog::Message);
    }

    /// The submenu of the toolkit applets: the presented profile's name.
    fn applets_title(&mut self, card: &mut Euicc, max: usize) -> Vec<u8> {
        if let Some(p) = card.presented_profile() {
            return profile_label(&p, max);
        }
        TOOLKIT_TITLE[..TOOLKIT_TITLE.len().min(max)].to_vec()
    }

    // ---------------------------------------------------------------- menus

    /// SELECT ITEM of the installed profiles, "* " marking the enabled one.
    fn profiles_menu(&mut self, card: &mut Euicc) {
        let profiles = card.profiles();
        if profiles.is_empty() {
            self.menu.profile_list = ProfileList::default();
            self.show_message(card, "No profiles installed. Download one with an LPA app (Bluetooth or USB).");
            return;
        }
        // "No profile": only with the dummy profile, which keeps this menu reachable
        let no_profile = self.cfg.dummy_profile.then(|| (profiles.len() + 1) as u8);
        self.menu.profile_list = ProfileList { entries: profiles.iter().map(|p| p.iccid).collect(), no_profile };
        // shorter item texts until the command fits
        let mut chars = PROFILE_ITEM_CHARS;
        loop {
            let mut c = self.card_command(card, CommandType::SelectItem, Qualifier::NONE, Device::Terminal);
            c.title(b"Switch profile");
            let mut default_item = None;
            for (k, profile) in profiles.iter().enumerate() {
                let mut label = Vec::with_capacity(PROFILE_ITEM_MAX);
                if profile.enabled {
                    label.extend_from_slice(b"* ");
                    default_item = Some(k as u8 + 1);
                }
                label.extend_from_slice(&profile_label(profile, PROFILE_ITEM_MAX - label.len()));
                c.item(k as u8 + 1, &label, chars);
            }
            if let Some(item) = self.menu.profile_list.no_profile {
                let none = !profiles.iter().any(|p| p.enabled);
                c.item(item, if none { b"* No profile" } else { b"No profile" }, chars);
                if none {
                    default_item = Some(item);
                }
            }
            if let Some(item) = default_item {
                c.put(Tag::ITEM_IDENTIFIER, &[item]); // the default item
            }
            chars -= PROFILE_ITEM_CHARS_STEP;
            if !c.command.is_too_long() || chars < PROFILE_ITEM_CHARS_STEP {
                self.send_card_command(card, &c, Dialog::Profiles);
                return;
            }
        }
    }

    /// SELECT ITEM of the toolkit applets' menu entries, under the presented
    /// profile's name.
    fn applets_menu(&mut self, card: &mut Euicc) {
        let entries = card.toolkit_applets();
        if entries.is_empty() {
            self.show_message(card, "No services.");
            return;
        }
        let help = entries.iter().any(|e| e.help);
        let next_actions: Vec<u8> = entries.iter().map(|e| e.next_action).collect();
        let qualifier = if help { Qualifier::HELP_AVAILABLE } else { Qualifier::NONE };
        let title = self.applets_title(card, LABEL_MAX);
        // the applets' texts as they coded them (GSM 8 bit or '80' UCS-2), shortened
        // as far as needed for the command to fit
        let mut max_len = APPLET_ITEM_MAX;
        loop {
            let mut c = self.card_command(card, CommandType::SelectItem, qualifier, Device::Terminal);
            c.title(&title);
            for entry in &entries {
                let text = shorten_alpha(&entry.text, max_len);
                let mut item = Vec::with_capacity(1 + text.len());
                item.push(entry.id);
                item.extend_from_slice(&text);
                c.put(Tag::ITEM, &item);
            }
            if next_actions.iter().any(|&a| a != 0) {
                c.command.put_optional(Tag::ITEMS_NEXT_ACTION_INDICATOR, &next_actions);
            }
            max_len = max_len * 3 / 4;
            if !c.command.is_too_long() || max_len < 4 {
                self.send_card_command(card, &c, Dialog::Toolkit);
                return;
            }
        }
    }

    /// The protocol the menu's password items change: the first advertised
    /// one with a password.
    fn menu_password_protocol(&self) -> Option<Proto> {
        self.blecfg.settings().protocols().iter().copied().find(|&p| p.has_password())
    }

    fn menu_has_tx_levels(&self) -> bool {
        !self.blecfg.tx_levels().is_empty()
    }

    /// SELECT ITEM of the Bluetooth settings.
    fn bluetooth_menu(&mut self, card: &mut Euicc) {
        let mut c = self.card_command(card, CommandType::SelectItem, Qualifier::NONE, Device::Terminal);
        let enabled = self.blecfg.settings().enabled();
        c.title(if enabled { b"Bluetooth: on" } else { b"Bluetooth: off" });
        let toggle: &[u8] = if enabled { b"Turn Bluetooth off" } else { b"Turn Bluetooth on" };
        c.item(BluetoothMenu::Toggle as u8, toggle, ALPHA_MAX);
        c.item(BluetoothMenu::Show as u8, b"Show name and password", ALPHA_MAX);
        if self.menu_password_protocol().is_some() {
            if supports(card, Facility::GET_INPUT) {
                c.item(BluetoothMenu::SetPassword as u8, b"Set password", ALPHA_MAX);
            }
            c.item(BluetoothMenu::RandomPassword as u8, b"New random password", ALPHA_MAX);
        }
        if self.menu_has_tx_levels() {
            let mut t = format!("Transmit power: {}", Dbm(self.blecfg.settings().tx_power().into()));
            truncate(&mut t, TX_POWER_ITEM_MAX);
            c.item(BluetoothMenu::TxPower as u8, t.as_bytes(), ALPHA_MAX);
        }
        let mut t = String::from("Protocols:");
        for (i, &p) in self.blecfg.settings().protocols().iter().enumerate() {
            t.push_str(if i != 0 { ", " } else { " " });
            t.push_str(p.label());
        }
        truncate(&mut t, PROTOCOLS_ITEM_MAX);
        c.item(BluetoothMenu::Protocols as u8, t.as_bytes(), ALPHA_MAX);
        self.send_card_command(card, &c, Dialog::Bluetooth);
    }

    /// SELECT ITEM of the protocols (item 1 + protocol): "* " marks the
    /// advertised ones; choosing one adds or removes it.
    fn protocols_menu(&mut self, card: &mut Euicc) {
        let mut c = self.card_command(card, CommandType::SelectItem, Qualifier::NONE, Device::Terminal);
        c.title(b"Bluetooth protocols");
        for (q, &p) in Proto::ALL.iter().enumerate() {
            let t = format!(
                "{}{}{}",
                if self.blecfg.settings().advertises(p) { "* " } else { "" },
                p.label(),
                if p.has_password() { "" } else { " (no password)" }
            );
            c.item(1 + q as u8, t.as_bytes(), ALPHA_MAX);
        }
        c.put(Tag::ITEM_IDENTIFIER, &[1 + self.blecfg.settings().primary() as u8]); // default item: the primary protocol
        self.send_card_command(card, &c, Dialog::Protocols);
    }

    /// Adds a protocol to the advertised ones (at the end), or removes it.
    fn protocol_toggle(&mut self, card: &mut Euicc, q: Proto) {
        let on = self.blecfg.settings().advertises(q);
        let advertised = self.blecfg.settings().protocols().len();
        if on && advertised == 1 {
            self.show_message(card, "Not changed: at least one protocol stays on (\"Turn Bluetooth off\" stops all).");
            return;
        }
        if !on && advertised >= MAX_ADVERTISED {
            self.show_message(card, "Not changed: at most 4 protocols at the same time. Turn one off first.");
            return;
        }
        let mut list: Vec<Proto> = self.blecfg.settings().protocols().iter().copied().filter(|&p| p != q).collect();
        if !on {
            list.push(q);
        }
        if let Err(e) = self.blecfg.set_protocols(&list) {
            self.show_message(card, &format!("Not changed: {e}"));
            return;
        }
        let name = String::from(self.blecfg.settings().protocol(q).name());
        let label = q.label();
        let m = if on {
            format!("{label} off.")
        } else if q.has_password() {
            format!("{label} on, as {name}.")
        } else {
            format!("{label} on, as {name}.\nIt has no password: anyone nearby can manage this eSIM while it is on.")
        };
        self.show_message(card, &m);
    }

    /// SELECT ITEM of the transmit power: the default, then the radio's levels.
    fn tx_power_menu(&mut self, card: &mut Euicc) {
        let (levels, default) = (self.blecfg.tx_levels().to_vec(), self.blecfg.tx_default());
        let current = self.blecfg.settings().tx_power_set().then_some(self.blecfg.settings().tx_power());
        let mut c = self.card_command(card, CommandType::SelectItem, Qualifier::NONE, Device::Terminal);
        c.title(b"Transmit power");
        c.item(TX_DEFAULT_ITEM, format!("Default ({})", Dbm(default)).as_bytes(), ALPHA_MAX);
        let mut selected = TX_DEFAULT_ITEM;
        for (i, &level) in levels.iter().enumerate().take(TX_LEVELS_MAX) {
            let item = TX_FIRST_LEVEL_ITEM + i as u8;
            c.item(item, format!("{}", Dbm(level.into())).as_bytes(), ALPHA_MAX);
            if current == Some(level) {
                selected = item;
            }
        }
        c.put(Tag::ITEM_IDENTIFIER, &[selected]); // default item: the current setting
        self.send_card_command(card, &c, Dialog::TxPower);
    }

    /// The transmit power item chosen.
    fn tx_power_chosen(&mut self, card: &mut Euicc, item: u8) {
        let levels = self.blecfg.tx_levels().to_vec();
        let setting = match item {
            TX_DEFAULT_ITEM => None,
            _ => match item.checked_sub(TX_FIRST_LEVEL_ITEM).and_then(|i| levels.get(usize::from(i))) {
                Some(&level) => Some(level),
                None => return,
            },
        };
        if let Err(e) = self.blecfg.set_tx_power(setting) {
            self.show_message(card, &format!("Not changed: {e}"));
            return;
        }
        let m = format!(
            "Transmit power: {}{}.",
            Dbm(self.blecfg.settings().tx_power().into()),
            if item == TX_DEFAULT_ITEM { " (default)" } else { "" }
        );
        self.show_message(card, &m);
    }

    /// DISPLAY TEXT of each advertised protocol's name and password.
    fn show_bluetooth(&mut self, card: &mut Euicc, head: Option<&str>) {
        let c = self.blecfg.settings();
        let mut t = format!("{}Bluetooth is {}.", head.unwrap_or(""), if c.enabled() { "on" } else { "off" });
        match c.protocols().len() {
            1 => {
                let (p, q) = (c.primary(), c.primary_settings());
                let password = if p.has_password() { q.password() } else { "none" };
                t.push_str(&format!("\nName: {}\nPassword: {}\nProtocol: {}", q.name(), password, p.label()));
            }
            // several: one line each (DISPLAY TEXT carries 200 characters)
            _ => {
                for &p in c.protocols() {
                    let q = c.protocol(p);
                    if p.has_password() {
                        t.push_str(&format!("\n{}, password {}", q.name(), q.password()));
                    } else {
                        t.push_str(&format!("\n{} (no password)", q.name()));
                    }
                }
            }
        }
        if self.menu_has_tx_levels() {
            t.push_str(&format!("\nTransmit power: {}", Dbm(c.tx_power().into())));
        }
        truncate(&mut t, BLUETOOTH_TEXT_MAX);
        self.show_message(card, &t);
    }

    /// GET INPUT of a new password of `protocol`.
    fn ask_bluetooth_password(&mut self, card: &mut Euicc, protocol: Proto) {
        let hex = protocol == Proto::NineEsim;
        let mut c = self.card_command(card, CommandType::GetInput, Qualifier::ALPHABET, Device::Terminal);
        let (prompt, length) = if hex {
            ("New Bluetooth password (6 hex digits):", [NINE_ESIM_PASSWORD_LEN, NINE_ESIM_PASSWORD_LEN])
        } else {
            ("New Bluetooth password (4-32 characters, no spaces):", [PASSWORD_MIN, PASSWORD_MAX as u8])
        };
        c.text(prompt);
        c.put(Tag::RESPONSE_LENGTH, &length); // minimum, maximum
        self.send_card_command(card, &c, Dialog::Password(protocol));
    }

    /// The password the terminal answered (GET INPUT) for `protocol`: the
    /// one the prompt was for, while it is still the one of the menu (the
    /// protocols may have changed over another interface meanwhile).
    fn bluetooth_password_entered(&mut self, card: &mut Euicc, text: Option<&[u8]>, protocol: Proto) {
        let password = text.and_then(|t| decode_text(t, PASSWORD_MAX + 1, false));
        match (password, self.menu_password_protocol().filter(|&p| p == protocol)) {
            (None, _) => self.show_message(card, "Not set: only letters, digits and punctuation (ASCII), no spaces."),
            (Some(_), None) => self.show_message(card, "Not set: no protocol with a password"),
            (Some(password), Some(p)) => match self.blecfg.set_password(p, &password) {
                Err(e) => self.show_message(card, &format!("Not set: {e}")),
                Ok(()) => self.show_bluetooth(card, Some("Password set.\n")),
            },
        }
    }

    fn random_bluetooth_password(&mut self, card: &mut Euicc) {
        const HEX_DIGITS: &[u8; 16] = b"0123456789ABCDEF";
        let Some(p) = self.menu_password_protocol() else { return };
        let mut r = [0u8; 8];
        if crate::crypto::random(&mut r).is_err() {
            self.show_message(card, "Not set: no random numbers"); // never a predictable password
            return;
        }
        let password: String = if p == Proto::NineEsim {
            r[..usize::from(NINE_ESIM_PASSWORD_LEN)]
                .iter()
                .map(|&x| char::from(HEX_DIGITS[usize::from(x & 0x0F)]))
                .collect()
        } else {
            r.iter().map(|&x| char::from(b'0' + x % 10)).collect() // a bias of 6/256: irrelevant here
        };
        match self.blecfg.set_password(p, &password) {
            Err(e) => self.show_message(card, &format!("{e}")),
            Ok(()) => self.show_bluetooth(card, Some("New password set.\n")),
        }
    }

    /// The Bluetooth menu's item chosen.
    fn bluetooth_chosen(&mut self, card: &mut Euicc, item: u8) {
        match BluetoothMenu::from_id(item) {
            Some(BluetoothMenu::Toggle) => {
                let enabled = self.blecfg.settings().enabled();
                self.blecfg.set_enabled(!enabled);
                self.show_bluetooth(card, None);
            }
            Some(BluetoothMenu::Show) => self.show_bluetooth(card, None),
            Some(BluetoothMenu::SetPassword) => {
                if let Some(protocol) = self.menu_password_protocol() {
                    self.ask_bluetooth_password(card, protocol);
                }
            }
            Some(BluetoothMenu::RandomPassword) => self.random_bluetooth_password(card),
            Some(BluetoothMenu::TxPower) if self.menu_has_tx_levels() => self.tx_power_menu(card),
            Some(BluetoothMenu::Protocols) => self.protocols_menu(card),
            _ => {}
        }
    }

    /// The menu has "Debug": the build asks for it and the platform has an APDU
    /// trace or Wi-Fi.
    fn has_debug_menu(&self) -> bool {
        self.cfg.stk_menu.contains(StkMenu::DEBUG) // (its version item is always there)
    }

    /// SELECT ITEM of the debug menu: the trace's and the Wi-Fi's.
    fn debug_menu(&mut self, card: &mut Euicc) {
        let mut c = self.card_command(card, CommandType::SelectItem, Qualifier::NONE, Device::Terminal);
        c.title(b"Debug");
        if board().trace_state().is_some() {
            c.item(DebugMenu::Trace as u8, b"Trace", ALPHA_MAX);
        }
        if board().wifi_state().is_some() {
            c.item(DebugMenu::Wifi as u8, b"Wi-Fi", ALPHA_MAX);
        }
        if let Some(s) = board().contacts_speed() {
            let speed = format!("Card speed: {}, T={}", kbits(s.bits_per_second()), u8::from(s.t1));
            c.item(DebugMenu::Speed as u8, speed.as_bytes(), ALPHA_MAX);
        }
        c.item(DebugMenu::Version as u8, b"Version", ALPHA_MAX);
        self.send_card_command(card, &c, Dialog::Debug);
    }

    /// DISPLAY TEXT of the build's version: its commits, one a line.
    fn show_version(&mut self, card: &mut Euicc) {
        let t = crate::version().replace(", ", "\n");
        self.show_message(card, &t);
    }

    /// DISPLAY TEXT of the SIM contacts' speed: the session's, and the fastest the card
    /// offers (TA1 of its ATR; the phone chooses with a PPS).
    fn show_speed(&mut self, card: &mut Euicc) {
        let Some(s) = board().contacts_speed() else { return };
        let mut t = format!(
            "Card speed: {}, T={}\nF={} D={}, clock {}.{:02} MHz",
            kbits(s.bits_per_second()),
            u8::from(s.t1),
            s.f,
            s.d,
            s.clk_hz / 1_000_000,
            s.clk_hz / 10_000 % 100
        );
        if let Some((f, d)) = crate::transport::t0::rate_of_ta1(self.cfg.ta1) {
            let fastest = crate::platform::ContactsSpeed { clk_hz: s.clk_hz, f, d, t1: s.t1 };
            if (f, d) != (s.f, s.d) {
                t.push_str(&format!("\nThe card offers up to F={f} D={d} ({})", kbits(fastest.bits_per_second())));
            } else {
                t.push_str("\nThe fastest the card offers");
            }
        }
        self.show_message(card, &t);
    }

    /// The debug menu's item chosen.
    fn debug_chosen(&mut self, card: &mut Euicc, item: u8) {
        if item == DebugMenu::Speed as u8 {
            return self.show_speed(card); // (nothing if the platform does not know it)
        }
        if item == DebugMenu::Version as u8 {
            return self.show_version(card);
        }
        if item == DebugMenu::Trace as u8 && board().trace_state().is_some() {
            self.trace_menu(card);
        } else if item == DebugMenu::Wifi as u8 && board().wifi_state().is_some() {
            self.wifi_menu(card);
        }
    }

    /// SELECT ITEM of the relay's settings (the address with a terminal that has
    /// GET INPUT).
    fn relay_menu(&mut self, card: &mut Euicc) {
        let Some(s) = board().relay_state() else { return };
        let mut c = self.card_command(card, CommandType::SelectItem, Qualifier::NONE, Device::Terminal);
        c.title(if s.on { b"vpcd client: on" } else { b"vpcd client: off" });
        c.item(RelayMenu::Show as u8, b"Show vpcd client status", ALPHA_MAX);
        let toggle: &[u8] = if s.on { b"Turn vpcd client off" } else { b"Turn vpcd client on" };
        c.item(RelayMenu::Toggle as u8, toggle, ALPHA_MAX);
        if supports(card, Facility::GET_INPUT) {
            let address = format!("Address: {}", s.address.as_deref().unwrap_or("none"));
            c.item(RelayMenu::Address as u8, address.as_bytes(), ALPHA_MAX);
            let lend = format!("Lend this card: {}", s.lent_to.as_deref().unwrap_or("off"));
            c.item(RelayMenu::Lend as u8, lend.as_bytes(), ALPHA_MAX);
        }
        self.send_card_command(card, &c, Dialog::Relay);
    }

    /// DISPLAY TEXT of the relay's state.
    fn show_relay(&mut self, card: &mut Euicc) {
        let Some(s) = board().relay_state() else { return };
        let mut t =
            format!("vpcd client: {}\nAddress: {}", if s.on { "on" } else { "off" }, s.address.as_deref().unwrap_or("none"));
        if s.on {
            if !s.link.is_empty() {
                t.push_str(&format!("\n{}", s.link));
            }
            if board().wifi_state().is_some_and(|w| !w.on) {
                t.push_str("\n(Wi-Fi is off)");
            }
            t.push_str("\nThe phone changes to the other SIM once connected.");
        }
        if let Some(boards) = &s.lent_to {
            t.push_str(&format!("\nThis card lent to: {boards} (while this phone does not use it)"));
        }
        truncate(&mut t, TRACE_TEXT_MAX);
        self.show_message(card, &t);
    }

    /// Change the relay: then its state, or why it did not change.
    fn change_relay(&mut self, card: &mut Euicc, change: RelayChange<'_>) {
        match board().relay_change(change) {
            Ok(()) => self.show_relay(card),
            Err(e) => self.show_message(card, &format!("Not changed: {e}")),
        }
    }

    /// The relay menu's item chosen (turned on without an address: asked for).
    fn relay_chosen(&mut self, card: &mut Euicc, item: u8) {
        let Some(s) = board().relay_state() else { return };
        let input = supports(card, Facility::GET_INPUT);
        match RelayMenu::from_id(item) {
            Some(RelayMenu::Show) => self.show_relay(card),
            Some(RelayMenu::Toggle) if s.on || s.address.is_some() || !input => {
                self.change_relay(card, RelayChange::On(!s.on))
            }
            Some(RelayMenu::Toggle | RelayMenu::Address) if input => self.get_input(
                card,
                "Computer with the SIM (IP address, :port optional; empty: none):",
                UDP_ADDRESS_MAX,
                Dialog::RelayAddress,
            ),
            Some(RelayMenu::Lend) if input => self.get_input(
                card,
                "Lend this card to the boards (addresses or address/prefix, separated by commas; empty: none):",
                ALLOWLIST_MAX,
                Dialog::RelayLend,
            ),
            _ => {}
        }
    }

    /// The boards the card is lent to entered (nothing entered: none).
    fn relay_lend_entered(&mut self, card: &mut Euicc, text: Option<&[u8]>) {
        match input_text(text, ALLOWLIST_MAX, true) {
            None => self.show_message(card, "Not changed: addresses, e.g. 192.168.1.10, 192.168.1.0/24"),
            Some(a) if a.trim().is_empty() => self.change_relay(card, RelayChange::LendTo(None)),
            Some(a) => self.change_relay(card, RelayChange::LendTo(Some(a.trim()))),
        }
    }

    /// The address of the computer that has the relay's SIM entered: the relay is on
    /// (nothing entered: no address, off).
    fn relay_address_entered(&mut self, card: &mut Euicc, text: Option<&[u8]>) {
        match input_text(text, UDP_ADDRESS_MAX, false) {
            None => self.show_message(card, "Not changed: an IP address, e.g. 192.168.1.10 or 192.168.1.10:7816"),
            Some(a) if a.is_empty() => self.change_relay(card, RelayChange::Address(None)),
            Some(a) => self.change_relay(card, RelayChange::Address(Some(&a))),
        }
    }

    /// SELECT ITEM of the APDU trace's settings (TCP and UDP with a platform that has
    /// Wi-Fi, the UDP address with a terminal that has GET INPUT).
    fn trace_menu(&mut self, card: &mut Euicc) {
        let Some(s) = board().trace_state() else { return };
        let wifi = board().wifi_state().is_some();
        let input = supports(card, Facility::GET_INPUT);
        let mut c = self.card_command(card, CommandType::SelectItem, Qualifier::NONE, Device::Terminal);
        c.title(b"Trace");
        c.item(TraceMenu::Show as u8, b"Show trace status", ALPHA_MAX);
        let usb: &[u8] = if s.usb { b"Turn USB trace off" } else { b"Turn USB trace on" };
        c.item(TraceMenu::Usb as u8, usb, ALPHA_MAX);
        if wifi {
            let tcp: &[u8] = if s.tcp { b"Turn TCP trace off" } else { b"Turn TCP trace on" };
            c.item(TraceMenu::Tcp as u8, tcp, ALPHA_MAX);
            if input {
                let allow = format!("TCP clients: {}", s.allow.as_deref().unwrap_or("any"));
                c.item(TraceMenu::Allow as u8, allow.as_bytes(), ALPHA_MAX);
                let udp = format!("UDP trace: {}", s.udp.as_deref().unwrap_or("off"));
                c.item(TraceMenu::Udp as u8, udp.as_bytes(), ALPHA_MAX);
            }
        }
        c.item(TraceMenu::Off as u8, b"Turn all traces off", ALPHA_MAX);
        if let Some(relay) = board().relay_state() {
            let relay: &[u8] = if relay.on { b"vpcd client: on" } else { b"vpcd client: off" };
            c.item(TraceMenu::Relay as u8, relay, ALPHA_MAX);
        }
        self.send_card_command(card, &c, Dialog::Trace);
    }

    /// DISPLAY TEXT of the APDU trace's state, after `head`.
    fn show_trace(&mut self, card: &mut Euicc, head: &str) {
        let Some(s) = board().trace_state() else { return };
        let on = |on: bool| if on { "on" } else { "off" };
        let mut t = format!("{head}USB trace: {}", on(s.usb));
        if let Some(w) = board().wifi_state() {
            t.push_str(&format!("\nTCP trace: {}", on(s.tcp)));
            t.push_str(&format!("\nTCP clients: {}", s.allow.as_deref().unwrap_or("any")));
            t.push_str(&format!("\nUDP trace: {}", s.udp.as_deref().unwrap_or("off")));
            if (s.tcp || s.udp.is_some()) && !w.on {
                t.push_str("\n(Wi-Fi is off)");
            }
        }
        t.push_str(&format!("\n{} records, {} dropped", s.records, s.dropped));
        truncate(&mut t, TRACE_TEXT_MAX);
        self.show_message(card, &t);
    }

    /// Change the APDU trace: then its state, or why it did not change.
    fn change_trace(&mut self, card: &mut Euicc, change: TraceChange<'_>) {
        match board().trace_change(change) {
            Ok(()) => self.show_trace(card, ""),
            Err(e) => self.show_message(card, &format!("Not changed: {e}")),
        }
    }

    /// The trace menu's item chosen.
    fn trace_chosen(&mut self, card: &mut Euicc, item: u8) {
        let Some(s) = board().trace_state() else { return };
        let wifi = board().wifi_state().is_some();
        match TraceMenu::from_id(item) {
            Some(TraceMenu::Show) => self.show_trace(card, ""),
            Some(TraceMenu::Usb) => self.change_trace(card, TraceChange::Usb(!s.usb)),
            Some(TraceMenu::Tcp) if wifi => self.change_trace(card, TraceChange::Tcp(!s.tcp)),
            Some(TraceMenu::Udp) if wifi => self.get_input(
                card,
                "Send the trace to (IP address, :port optional; empty: stop):",
                UDP_ADDRESS_MAX,
                Dialog::TraceUdp,
            ),
            Some(TraceMenu::Allow) if wifi => self.get_input(
                card,
                "TCP clients allowed (addresses or address/prefix, separated by commas; empty: any):",
                ALLOWLIST_MAX,
                Dialog::TraceAllow,
            ),
            Some(TraceMenu::Off) => self.change_trace(card, TraceChange::Off),
            Some(TraceMenu::Relay) => self.relay_menu(card), // (nothing without a relay)
            _ => {}
        }
    }

    /// GET INPUT of up to `max` characters (none is an answer too) after `prompt`.
    fn get_input(&mut self, card: &mut Euicc, prompt: &str, max: u8, dialog: Dialog) {
        let mut c = self.card_command(card, CommandType::GetInput, Qualifier::ALPHABET, Device::Terminal);
        c.text(prompt);
        c.put(Tag::RESPONSE_LENGTH, &[0, max]); // minimum, maximum
        self.send_card_command(card, &c, dialog);
    }

    /// The UDP address entered: the datagrams go there (nothing entered: nowhere).
    fn udp_address_entered(&mut self, card: &mut Euicc, text: Option<&[u8]>) {
        match input_text(text, UDP_ADDRESS_MAX, false) {
            None => self.show_message(card, "Not changed: an IP address, e.g. 192.168.1.10 or 192.168.1.10:4729"),
            Some(a) if a.is_empty() => self.change_trace(card, TraceChange::Udp(None)),
            Some(a) => self.change_trace(card, TraceChange::Udp(Some(&a))),
        }
    }

    /// The TCP clients allowed entered (nothing entered: any).
    fn allowlist_entered(&mut self, card: &mut Euicc, text: Option<&[u8]>) {
        match input_text(text, ALLOWLIST_MAX, true) {
            None => self.show_message(card, "Not changed: addresses, e.g. 192.168.1.10, 192.168.1.0/24"),
            Some(a) if a.trim().is_empty() => self.change_trace(card, TraceChange::Allow(None)),
            Some(a) => self.change_trace(card, TraceChange::Allow(Some(a.trim()))),
        }
    }

    /// SELECT ITEM of the Wi-Fi settings (the ones that take text with a terminal
    /// that has GET INPUT).
    fn wifi_menu(&mut self, card: &mut Euicc) {
        let Some(w) = board().wifi_state() else { return };
        let input = supports(card, Facility::GET_INPUT);
        let mut c = self.card_command(card, CommandType::SelectItem, Qualifier::NONE, Device::Terminal);
        c.title(if w.on { b"Wi-Fi: on" } else { b"Wi-Fi: off" });
        c.item(WifiMenu::Show as u8, b"Show Wi-Fi status", ALPHA_MAX);
        let toggle: &[u8] = if w.on { b"Turn Wi-Fi off" } else { b"Turn Wi-Fi on" };
        c.item(WifiMenu::Toggle as u8, toggle, ALPHA_MAX);
        c.item(WifiMenu::Search as u8, b"Search networks", ALPHA_MAX);
        if input {
            c.item(WifiMenu::Enter as u8, b"Enter a network", ALPHA_MAX);
        }
        if let Some(n) = &w.network {
            c.item(WifiMenu::Forget as u8, format!("Forget {n}").as_bytes(), ALPHA_MAX);
        }
        self.send_card_command(card, &c, Dialog::Wifi);
    }

    /// DISPLAY TEXT of the Wi-Fi's state, after `head`.
    fn show_wifi(&mut self, card: &mut Euicc, head: &str) {
        let Some(w) = board().wifi_state() else { return };
        let mut t = format!(
            "{head}Wi-Fi: {}\nNetwork: {}",
            if w.on { "on" } else { "off" },
            w.network.as_deref().unwrap_or("none")
        );
        if !w.link.is_empty() {
            t.push_str(&format!("\n{}", w.link));
        }
        if let Some((bssid, rssi)) = w.ap {
            t.push_str(&format!("\nAP: {}, {rssi} dBm", mac_text(&bssid)));
        }
        if let Some(mac) = w.mac {
            t.push_str(&format!("\nThis board: {}", mac_text(&mac)));
        }
        truncate(&mut t, TRACE_TEXT_MAX);
        self.show_message(card, &t);
    }

    /// Change the Wi-Fi: then its state (after `head`), or why it did not change.
    fn change_wifi(&mut self, card: &mut Euicc, change: WifiChange<'_>, head: &str) {
        match board().wifi_change(change) {
            Ok(()) => self.show_wifi(card, head),
            Err(e) => self.show_message(card, &format!("Not changed: {e}")),
        }
    }

    /// The Wi-Fi menu's item chosen.
    fn wifi_chosen(&mut self, card: &mut Euicc, item: u8) {
        let Some(w) = board().wifi_state() else { return };
        match WifiMenu::from_id(item) {
            Some(WifiMenu::Show) => self.show_wifi(card, ""),
            Some(WifiMenu::Toggle) => self.change_wifi(card, WifiChange::On(!w.on), ""),
            Some(WifiMenu::Search) => self.wifi_networks_menu(card),
            Some(WifiMenu::Enter) => {
                self.menu.wifi_network = None;
                self.get_input(card, "Wi-Fi network name:", WIFI_SSID_MAX, Dialog::WifiName);
            }
            Some(WifiMenu::Forget) if w.network.is_some() => self.change_wifi(card, WifiChange::Network(None), ""),
            _ => {}
        }
    }

    /// Scan (the phone waits: NULL procedure bytes), then SELECT ITEM of the
    /// networks found, the strongest first, as many as fit.
    fn wifi_networks_menu(&mut self, card: &mut Euicc) {
        let found = match board().wifi_scan() {
            Ok(found) => found,
            Err(e) => return self.show_message(card, &format!("No search: {e}")),
        };
        if found.is_empty() {
            self.menu.wifi_found.clear();
            return self.show_message(card, "No networks found.");
        }
        let mut n = found.len().min(WIFI_NETWORKS_MAX);
        loop {
            let mut c = self.card_command(card, CommandType::SelectItem, Qualifier::NONE, Device::Terminal);
            c.title(b"Wi-Fi networks");
            for (k, net) in found.iter().take(n).enumerate() {
                let label = format!("{} {} dBm{}", net.ssid, net.rssi, if net.open { " open" } else { "" });
                c.item(k as u8 + 1, label.as_bytes(), ALPHA_MAX);
            }
            if !c.command.is_too_long() || n == 1 {
                self.menu.wifi_found = found.iter().take(n).map(|net| (net.ssid.clone(), net.open)).collect();
                self.send_card_command(card, &c, Dialog::WifiNetworks);
                return;
            }
            n -= 1;
        }
    }

    /// A network of the scan chosen: joined (an open one), or its password asked for
    /// (a phone without GET INPUT cannot enter it).
    fn wifi_network_chosen(&mut self, card: &mut Euicc, item: u8) {
        let Some((ssid, open)) = usize::from(item).checked_sub(1).and_then(|k| self.menu.wifi_found.get(k)).cloned()
        else {
            return;
        };
        if open {
            self.change_wifi(card, WifiChange::Network(Some((&ssid, ""))), "Network set.\n");
        } else if !supports(card, Facility::GET_INPUT) {
            self.show_message(card, "No password entry on this phone: set this network on the console.");
        } else {
            self.menu.wifi_network = Some(ssid);
            self.get_input(card, "Wi-Fi password:", WIFI_PASSWORD_MAX, Dialog::WifiPassword);
        }
    }

    /// A Wi-Fi network's name entered: then its password (nothing entered: nothing).
    fn wifi_name_entered(&mut self, card: &mut Euicc, text: Option<&[u8]>) {
        match input_text(text, WIFI_SSID_MAX, true) {
            None => self.show_message(card, "Not changed: only ASCII letters, digits, spaces and punctuation"),
            Some(n) if n.is_empty() => {}
            Some(n) => {
                self.menu.wifi_network = Some(n);
                self.get_input(
                    card,
                    "Wi-Fi password (empty: an open network):",
                    WIFI_PASSWORD_MAX,
                    Dialog::WifiPassword,
                );
            }
        }
    }

    /// The Wi-Fi network's password entered: the network is set, Wi-Fi on.
    fn wifi_password_entered(&mut self, card: &mut Euicc, text: Option<&[u8]>) {
        let Some(network) = self.menu.wifi_network.take() else { return };
        match input_text(text, WIFI_PASSWORD_MAX, true) {
            None => self.show_message(card, "Not changed: only ASCII letters, digits, spaces and punctuation"),
            Some(p) if !p.is_empty() && p.len() < WIFI_PASSWORD_MIN => {
                self.show_message(card, "Not changed: a WPA password has 8 to 63 characters")
            }
            Some(p) => self.change_wifi(card, WifiChange::Network(Some((&network, &p))), "Network set.\n"),
        }
    }

    /// The profiles menu's item chosen: that profile enabled, or with "No
    /// profile" the enabled one disabled; the phone is asked to reset the card.
    fn profile_chosen(&mut self, card: &mut Euicc, item: u8) {
        match self.menu.profile_list.choice(item) {
            None => {}
            Some(ProfileChoice::NoProfile) => self.disable_profile_from_menu(card),
            Some(ProfileChoice::Profile(iccid)) => self.enable_profile_from_menu(card, iccid),
        }
    }

    fn disable_profile_from_menu(&mut self, card: &mut Euicc) {
        let Some(enabled) = card.profiles().into_iter().find(|p| p.enabled) else {
            self.show_message(card, "No profile is in use already.");
            return;
        };
        match card.disable_profile_by_iccid(&enabled.iccid, true) {
            Err(ProfileError::DisallowedByPolicy) => {
                self.show_message(card, "Not allowed: the profile's policy (PPR1) forbids disabling it.")
            }
            Err(_) => self.show_message(card, "The profile could not be disabled."),
            Ok(()) if !card.proactive_pending() => {
                self.show_message(card, "Profile disabled. Restart the phone if it does not pick it up.")
            }
            Ok(()) => logi!("STK: profile disabled, REFRESH"),
        }
    }

    fn enable_profile_from_menu(&mut self, card: &mut Euicc, iccid: [u8; ICCID_LEN]) {
        let Some(profile) = card.profiles().into_iter().find(|p| p.iccid == iccid) else {
            self.show_message(card, "The profiles changed meanwhile: please choose again.");
            return;
        };
        if profile.enabled {
            self.show_message(card, "This profile is already in use.");
            return;
        }
        match card.enable_profile_by_iccid(&iccid, true) {
            Err(ProfileError::DisallowedByPolicy) => {
                self.show_message(card, "Not allowed: the enabled profile's policy (PPR1) forbids disabling it.")
            }
            Err(_) => self.show_message(card, "The profile could not be enabled."),
            // no REFRESH possible: the files changed under the phone
            Ok(()) if !card.proactive_pending() => {
                self.show_message(card, "Profile switched. Restart the phone if it does not pick it up.")
            }
            Ok(()) => logi!("STK: profile enabled, REFRESH"), // the REFRESH is outstanding
        }
    }

    // ---------------------------------------------------------- entry points

    /// Loads the console setting.
    pub(crate) fn load_menu_setting(&mut self) {
        let mut b = [1u8];
        self.menu.off = plat().storage_read(STK_KEY, &mut b) == Some(1) && b[0] == 0;
    }

    /// The board's menu is on (build configuration and console setting).
    pub(crate) fn menu_enabled(&self) -> bool {
        !self.cfg.stk_menu.is_empty() && !self.menu.off
    }

    /// The console's "stk on|off": stored first, then in effect (the caller
    /// tells the card: [`super::BoardCard::stk_set_enabled`]).  False if it was
    /// so already.
    pub(crate) fn store_menu_setting(&mut self, on: bool) -> Result<bool, MenuSettingError> {
        if on && self.cfg.stk_menu.is_empty() {
            return Err(MenuSettingError::NoMenuInBuild);
        }
        if self.menu.off != on {
            return Ok(false); // as it is
        }
        let stored = if on { plat().storage_erase(STK_KEY) } else { plat().storage_write(STK_KEY, &[0]) };
        stored.map_err(|_| MenuSettingError::NotStored)?; // a restart would undo it
        self.menu.off = !on;
        logi!("STK menu {}", if on { "on" } else { "off" });
        Ok(true)
    }

    /// The menu's setting back to the default (factory reset).
    pub(crate) fn reset_menu_setting(&mut self) {
        let _ = plat().storage_erase(STK_KEY); // the menu: back on
        self.menu = State::default();
        self.load_menu_setting();
    }

    /// The card's SET UP MENU: the board's main menu (None: the menu is off,
    /// the standard one of the toolkit applets).
    pub(crate) fn main_menu(&mut self, card: &mut Euicc, applets: &[MenuItem]) -> Option<Menu> {
        // (its items lead to SELECT ITEMs: without it the standard menu, the applets')
        if !self.menu_enabled() || !supports(card, Facility::SELECT_ITEM) {
            return None;
        }
        let ucs2 = supports(card, Facility::UCS2_DISPLAY);
        let item = |id: MainMenu, text: &[u8], max_chars: usize| MenuItem {
            id: id as u8,
            text: alpha(text, max_chars.min(ALPHA_MAX), ucs2),
            next_action: 0,
            help: false,
        };
        let mut items = Vec::new();
        if self.cfg.stk_menu.contains(StkMenu::PROFILES) {
            items.push(item(MainMenu::SwitchProfile, b"Switch profile", ALPHA_MAX));
        }
        if !applets.is_empty() {
            let label = self.applets_title(card, LABEL_MAX);
            items.push(item(MainMenu::Toolkit, &label, TOOLKIT_ITEM_MAX));
        }
        if self.cfg.stk_menu.contains(StkMenu::BLE) {
            items.push(item(MainMenu::Bluetooth, b"Bluetooth", ALPHA_MAX));
        }
        if self.has_debug_menu() {
            items.push(item(MainMenu::Debug, b"Debug", ALPHA_MAX));
        }
        Some(Menu { title: alpha(self.cfg.menu_title.as_bytes(), ALPHA_MAX, ucs2), items })
    }

    /// MENU SELECTION: a main menu item chosen.  False if the menu is off
    /// (the item is a toolkit applet's).
    pub(crate) fn main_menu_selection(&mut self, card: &mut Euicc, item: u8, help: bool) -> bool {
        if !self.menu_enabled() || !supports(card, Facility::SELECT_ITEM) {
            return false; // (not the board's menu: the applets')
        }
        if help {
            return true; // help request: none available
        }
        self.menu.dialog = None; // a new menu session
        match MainMenu::from_id(u32::from(item)) {
            Some(MainMenu::SwitchProfile) if self.cfg.stk_menu.contains(StkMenu::PROFILES) => self.profiles_menu(card),
            Some(MainMenu::Toolkit) => self.applets_menu(card),
            Some(MainMenu::Bluetooth) if self.cfg.stk_menu.contains(StkMenu::BLE) => self.bluetooth_menu(card),
            Some(MainMenu::Debug) if self.has_debug_menu() => self.debug_menu(card),
            _ => {}
        }
        true
    }

    /// The TERMINAL RESPONSE to the menu's command: its dialog goes on.
    pub(crate) fn menu_terminal_response(&mut self, card: &mut Euicc, r: &TerminalResponse<'_>) {
        let Some(dialog) = self.menu.dialog.take() else { return };
        if dialog == Dialog::Toolkit && (r.result.is_performed() || r.result == GeneralResult::HELP_REQUIRED) {
            if let Some(id) = r.item {
                card.toolkit_select_applet(id, r.result == GeneralResult::HELP_REQUIRED);
                return;
            }
        }
        if !r.result.is_performed() {
            // ended, back, no response, or not possible: done
            if !r.result.is_user_ending() {
                logw!("STK: terminal result {:02X} for command {:02X}", r.result.0, r.details[1]);
            }
            return;
        }
        let item = r.item.unwrap_or(0);
        match dialog {
            Dialog::Profiles => self.profile_chosen(card, item),
            Dialog::Bluetooth => self.bluetooth_chosen(card, item),
            Dialog::Protocols => {
                if let Some(&p) = usize::from(item).checked_sub(1).and_then(|i| Proto::ALL.get(i)) {
                    self.protocol_toggle(card, p);
                }
            }
            Dialog::TxPower => self.tx_power_chosen(card, item),
            Dialog::Password(protocol) => self.bluetooth_password_entered(card, r.text, protocol),
            Dialog::Debug => self.debug_chosen(card, item),
            Dialog::Trace => self.trace_chosen(card, item),
            Dialog::TraceUdp => self.udp_address_entered(card, r.text),
            Dialog::TraceAllow => self.allowlist_entered(card, r.text),
            Dialog::Wifi => self.wifi_chosen(card, item),
            Dialog::WifiNetworks => self.wifi_network_chosen(card, item),
            Dialog::WifiName => self.wifi_name_entered(card, r.text),
            Dialog::WifiPassword => self.wifi_password_entered(card, r.text),
            Dialog::Relay => self.relay_chosen(card, item),
            Dialog::RelayAddress => self.relay_address_entered(card, r.text),
            Dialog::RelayLend => self.relay_lend_entered(card, r.text),
            Dialog::Message | Dialog::Toolkit => {} // nothing follows
        }
    }

    /// Store the TERMINAL PROFILE (if it is not the one stored already), for
    /// [`Board::resume_terminal_profile`].
    pub(crate) fn keep_terminal_profile(&self, profile: &[u8]) {
        let profile = TerminalProfile::new(profile);
        let profile = profile.as_bytes();
        let mut stored = [0u8; TerminalProfile::MAX];
        let same =
            plat().storage_read(PROFILE_KEY, &mut stored) == Some(profile.len()) && stored[..profile.len()] == *profile;
        if !same && plat().storage_write(PROFILE_KEY, profile).is_err() {
            logw!("STK: the terminal profile was not stored");
        }
    }

    /// A menu selection in a card session without TERMINAL PROFILE: the terminal still
    /// shows the menu of a session before (an iPhone whose card was reset under it, by
    /// the board's restart, starts again without one), so it has the toolkit: its last
    /// TERMINAL PROFILE stands for the one it did not send (with the board's menu off
    /// too: the menu it shows is then removed, or a profile's applet chosen).  None if
    /// there is none.
    pub(crate) fn resume_terminal_profile(&self) -> Option<Vec<u8>> {
        if freeeuicc::c_compat() {
            return None; // (the C firmware ignored such a selection: the recorded vectors)
        }
        let mut stored = [0u8; TerminalProfile::MAX];
        let len = plat().storage_read(PROFILE_KEY, &mut stored).filter(|&n| (1..=stored.len()).contains(&n))?;
        Some(stored[..len].to_vec())
    }
}

#[cfg(test)]
#[path = "menu_tests.rs"]
mod tests;

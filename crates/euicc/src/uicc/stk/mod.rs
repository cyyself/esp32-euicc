//! The card's own SIM Toolkit menu (ETSI TS 102 223) for the phone on the
//! SIM contacts.
//!
//! ```text
//!   ESP32 eUICC
//!     Switch profile      SELECT ITEM of the installed profiles and "No profile";
//!                         the choice is enabled (or the enabled profile is
//!                         disabled: the dummy profile follows) and the phone is
//!                         asked to reset the card (REFRESH), like an LPA's
//!                         enable/disable with refreshFlag
//!     <profile name>      the menu entries of the enabled profile's toolkit
//!                         applets (ETSI TS 102 241, the Java Card runtime);
//!                         choosing one triggers the applet (EVENT_MENU_SELECTION)
//!     Bluetooth           SELECT ITEM: turn on/off, show name and password,
//!                         set a password (GET INPUT), new random password,
//!                         transmit power (SELECT ITEM of the radio's levels),
//!                         the advertised protocols
//!     Debug               (StkMenu::DEBUG, a platform with an APDU trace / Wi-Fi)
//!       Trace             its state, USB / TCP on/off, the UDP address (GET
//!                         INPUT), all off
//!         Relay           (a platform with one) its state, on/off, the computer's address
//!                         (GET INPUT), the boards this card is lent to (GET INPUT); while
//!                         the phone uses the other card, that card's
//!                         menu has the item that turns it off ([`relayed`])
//!       Card speed: ..., T=..  the SIM contacts' bit rate and protocol (T=0 or T=1);
//!                         chosen: F and D, the clock, and the fastest the card offers
//!                         (a platform that knows them)
//!       Wi-Fi             its state (the network, the board's address and MAC, the
//!                         access point's MAC and signal strength), on/off, search networks (SELECT ITEM of the
//!                         scan, then the password: GET INPUT), enter a network
//!                         (GET INPUT of name and password), forget it
//! ```
//!
//! The menu is set up after the TERMINAL PROFILE, if the phone supports SET UP
//! MENU and SELECT ITEM.  Phones show it as "SIM Toolkit" / "SIM Applications".
//! One proactive command is outstanding at a time (`Session`); the phone's
//! TERMINAL RESPONSE (or ENVELOPE menu selection) leads to the next one.
//!
//! The card also sends the toolkit applets' system commands (TS 102 241
//! 6.7.1): SET UP MENU when their entries change, SET UP EVENT LIST and POLL
//! INTERVAL / POLLING OFF for their registrations.
//!
//! The console turns the menu off and on ("stk off|on", stored as "stk"); a
//! phone that already shows it gets a SET UP MENU at its next poll (a null item
//! removes the menu, TS 102 223 6.6.7).

mod command;
pub(crate) mod relayed;
mod text;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use crate::apdu::{CmdResult, Response, Sw};
use crate::ble::{Proto, MAX_ADVERTISED, PASSWORD_MAX};
use crate::platform::{plat, RelayChange, TraceChange, WifiChange};
use crate::rsp::profiles::{Profile, ProfileError, SlotId, ICCID_LEN};
use crate::rsp::tag::{PROFILE_NAME, SERVICE_PROVIDER_NAME};
use crate::tlv::{Tlv, TlvIter};
use crate::{crypto, logi, logw, Euicc, StkMenu};

use command::{find_object, Facility, GeneralResult, TerminalProfile, TimeUnit};
pub(crate) use command::{CommandType, Device, ProactiveCommand, Qualifier, Tag, Template};
use text::{alpha, decode_text, shorten_alpha, text_string, truncate, until_nul, Dbm};

/// Proactive command numbers run from 1 to this ('00' and 'FF' are reserved).
const COMMAND_NUMBER_MAX: u8 = 0xFE;
/// The storage key of the console setting: one byte '00' = the menu is off.
const STK_KEY: &str = "stk";
/// The last TERMINAL PROFILE, kept for a phone that goes on without one ([`Euicc::stk_menu_selection`]).
const PROFILE_KEY: &str = "stk_profile";
/// The toolkit applets' menu entries shown at most.
const TOOLKIT_ENTRIES_MAX: usize = 16;
/// The events of SET UP EVENT LIST at most.
const EVENT_LIST_MAX: usize = 32;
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

/// What the card's outstanding proactive command is for: what its TERMINAL
/// RESPONSE leads to.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Dialog {
    /// SET UP MENU
    MainMenu,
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
    /// SET UP EVENT LIST, POLL INTERVAL, POLLING OFF
    System,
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

/// The card's proactive session.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
enum Session {
    /// no command of the card's is outstanding
    #[default]
    Idle,
    /// the command sent last waits for its TERMINAL RESPONSE
    Waiting { kind: CommandType, qualifier: Qualifier, dialog: Dialog },
}

/// The profiles menu last sent: item k + 1 is the profile `entries[k]`
/// (its slot, and the ICCID that tells whether it is still the one shown).
#[derive(Default)]
struct ProfileList {
    entries: Vec<(SlotId, [u8; ICCID_LEN])>,
    /// the "No profile" item (only with the dummy profile)
    no_profile: Option<u8>,
}

/// What an item of the profiles menu chooses.
enum ProfileChoice {
    /// "No profile": disable the enabled one
    NoProfile,
    /// this profile, as it was shown
    Profile(SlotId, [u8; ICCID_LEN]),
}

impl ProfileList {
    fn choice(&self, item: u8) -> Option<ProfileChoice> {
        if self.no_profile == Some(item) {
            return Some(ProfileChoice::NoProfile);
        }
        let &(slot, iccid) = self.entries.get(usize::from(item).checked_sub(1)?)?;
        Some(ProfileChoice::Profile(slot, iccid))
    }
}

/// Why the console's "stk on|off" did not change the menu.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MenuSettingError {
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

/// The SIM Toolkit state of the card.
#[derive(Default)]
pub(crate) struct State {
    /// the TERMINAL PROFILE of this card session
    terminal_profile: TerminalProfile,
    /// the number of the proactive command sent last (the card's, a toolkit
    /// applet's or a PoR's): the TERMINAL RESPONSE must name it
    command_number: u8,
    session: Session,
    profile_list: ProfileList,
    /// turned off on the console
    off: bool,
    /// the toolkit menu entries changed: SET UP MENU again
    menu_dirty: bool,
    /// the menu turned off while a command or dialog went on: removed after it
    remove_menu: bool,
    // what the terminal was given in this CAT session (TS 102 241 6.7.1.2/3)
    events_sent: Vec<u8>,
    /// the poll interval requested (seconds; None: polling off)
    polling_sent: Option<u16>,
    /// the signature of the menu set up
    menu_sent: Option<u32>,
    /// the Wi-Fi network's name chosen or entered in the debug menu, until its
    /// password is
    wifi_network: Option<String>,
    /// the networks of the Wi-Fi scan shown: item k + 1 is `wifi_found[k]` (name, open)
    wifi_found: Vec<(String, bool)>,
}

/// The label of a profile: its nickname, profile name, service provider
/// name or ICCID; at most `max` bytes.
fn profile_label(profile: &Profile, max: usize) -> Vec<u8> {
    let nickname = profile.nickname();
    if !nickname.is_empty() {
        return nickname[..nickname.len().min(max)].to_vec();
    }
    // an empty profile name: the service provider name
    let field = |tag| profile.metadata_field(tag).filter(|t| !t.is_empty());
    if let Some(name) = field(PROFILE_NAME).or_else(|| field(SERVICE_PROVIDER_NAME)) {
        return name.val[..name.len().min(max)].to_vec();
    }
    // the ICCID's digits (BCD, swapped nibbles; 'F' is padding)
    let mut out = Vec::new();
    for &b in profile.iccid() {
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

/// A TERMINAL RESPONSE (TS 102 223 6.8): the data objects the card reads.
struct TerminalResponse<'a> {
    /// command number, type, qualifier
    details: [u8; 3],
    result: GeneralResult,
    /// the item identifier of SELECT ITEM
    item: Option<u8>,
    /// the text string of GET INPUT
    text: Option<&'a [u8]>,
}

impl<'a> TerminalResponse<'a> {
    /// None: malformed, or without command details or result.
    fn parse(d: &'a [u8]) -> Option<TerminalResponse<'a>> {
        let (mut details, mut result, mut item, mut text) = (None, None, None, None);
        let mut objects = TlvIter::new(d);
        for t in objects.by_ref() {
            match Tag::of(&t) {
                Tag::COMMAND_DETAILS => details = Some(t.val),
                Tag::RESULT => result = Some(t.val),
                Tag::ITEM_IDENTIFIER => item = Some(t.val),
                Tag::TEXT_STRING => text = Some(t.val),
                _ => {}
            }
        }
        if objects.failed() {
            return None;
        }
        let details = details?.first_chunk::<3>()?;
        let &result = result?.first()?;
        Some(TerminalResponse {
            details: *details,
            result: GeneralResult(result),
            item: item.and_then(|i| match i {
                &[id] => Some(id),
                _ => None,
            }),
            text,
        })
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

impl Euicc {
    /// The number for the next proactive command (1..254, TS 102 223 6.5.1).
    pub(crate) fn stk_command_number(&mut self) -> u8 {
        self.stk.command_number = (self.stk.command_number % COMMAND_NUMBER_MAX) + 1;
        self.stk.command_number
    }

    /// The TERMINAL PROFILE of this session (empty: none received).
    #[cfg_attr(not(javacard), allow(dead_code))] // used by the Java Card runtime
    pub(crate) fn stk_terminal_profile_data(&self) -> Vec<u8> {
        if self.terminal_profile_received() {
            self.stk.terminal_profile.as_bytes().to_vec()
        } else {
            Vec::new()
        }
    }

    /// A REFRESH is queued: the card is about to be reset.
    fn refresh_queued(&self) -> bool {
        self.proactive_pending_type() == Some(CommandType::Refresh as u8)
    }

    // ------------------------------------------------------ command builder

    /// A command of the card's, with the next command number.
    fn card_command(&mut self, kind: CommandType, qualifier: Qualifier, destination: Device) -> CardCommand {
        let number = self.stk_command_number();
        CardCommand {
            command: ProactiveCommand::new(number, kind, qualifier, destination),
            ucs2_display: self.stk.terminal_profile.supports(Facility::UCS2_DISPLAY),
        }
    }

    /// Queues the card's command; its TERMINAL RESPONSE leads to `dialog`.
    fn send_card_command(&mut self, c: &CardCommand, dialog: Dialog) {
        let Some(command) = c.command.encode() else {
            logw!("STK: proactive command too long");
            self.stk.session = Session::Idle;
            return;
        };
        let _ = self.set_proactive_command(&command); // encode() keeps it within 255 bytes
        self.stk.session = Session::Waiting { kind: c.command.kind(), qualifier: c.command.qualifier(), dialog };
    }

    // ------------------------------------------------------------- commands

    /// DISPLAY TEXT of a message, if the terminal has it.
    fn show_message(&mut self, text: &str) {
        if !self.stk.terminal_profile.supports(Facility::DISPLAY_TEXT) {
            self.stk.session = Session::Idle;
            return;
        }
        let mut c = self.card_command(CommandType::DisplayText, Qualifier::WAIT_FOR_USER, Device::Display);
        c.text(text);
        self.send_card_command(&c, Dialog::Message);
    }

    /// The submenu of the toolkit applets: the presented profile's name.
    fn applets_title(&self, max: usize) -> Vec<u8> {
        if let Some(p) = self.fs.slot.and_then(|s| self.profiles.installed_profile(s)) {
            return profile_label(p, max);
        }
        TOOLKIT_TITLE[..TOOLKIT_TITLE.len().min(max)].to_vec()
    }

    /// A signature (FNV-1a) of the menu SET UP MENU would show now.
    fn menu_signature(&mut self) -> u32 {
        const FNV_OFFSET_BASIS: u32 = 2166136261;
        const FNV_PRIME: u32 = 16777619;
        let toolkit = self.applet_entry_count() > 0;
        let mut bytes = Vec::from([u8::from(self.stk_enabled()), self.cfg.stk_menu.bits(), u8::from(toolkit), 0]);
        if toolkit {
            bytes.extend_from_slice(&self.applets_title(LABEL_MAX));
        }
        let h = bytes.iter().fold(FNV_OFFSET_BASIS, |h, &x| (h ^ u32::from(x)).wrapping_mul(FNV_PRIME));
        h | 1
    }

    /// SET UP MENU: the main menu, or a null item that removes it.
    fn set_up_menu(&mut self) {
        self.stk.menu_sent = Some(self.menu_signature());
        let mut c = self.card_command(CommandType::SetUpMenu, Qualifier::NONE, Device::Terminal);
        c.title(b"ESP32 eUICC");
        if !self.stk_enabled() {
            c.put(Tag::ITEM, &[]); // null item: remove the menu
            self.send_card_command(&c, Dialog::MainMenu);
            return;
        }
        if self.cfg.stk_menu.contains(StkMenu::PROFILES) {
            c.item(MainMenu::SwitchProfile as u8, b"Switch profile", ALPHA_MAX);
        }
        if self.applet_entry_count() > 0 {
            let label = self.applets_title(LABEL_MAX);
            c.item(MainMenu::Toolkit as u8, &label, TOOLKIT_ITEM_MAX);
        }
        if self.cfg.stk_menu.contains(StkMenu::BLE) {
            c.item(MainMenu::Bluetooth as u8, b"Bluetooth", ALPHA_MAX);
        }
        if self.has_debug_menu() {
            c.item(MainMenu::Debug as u8, b"Debug", ALPHA_MAX);
        }
        self.send_card_command(&c, Dialog::MainMenu);
        self.stk.menu_dirty = false;
    }

    /// SET UP EVENT LIST with the events the toolkit applets registered (an
    /// empty list removes the terminal's).
    fn set_up_event_list(&mut self, events: &[u8]) {
        let mut c = self.card_command(CommandType::SetUpEventList, Qualifier::NONE, Device::Terminal);
        c.put(Tag::EVENT_LIST, events);
        self.send_card_command(&c, Dialog::System);
        self.stk.events_sent = events[..events.len().min(EVENT_LIST_MAX)].to_vec();
    }

    /// POLL INTERVAL (the shortest the applets requested) or POLLING OFF.
    fn request_polling(&mut self, seconds: Option<u16>) {
        let c = match seconds {
            Some(seconds) => {
                let duration = match u8::try_from(seconds) {
                    Ok(s) => [TimeUnit::Seconds as u8, s],
                    // the runtime rounds a longer interval to minutes
                    Err(_) => [TimeUnit::Minutes as u8, u8::try_from(seconds / 60).unwrap_or(u8::MAX)],
                };
                let mut c = self.card_command(CommandType::PollInterval, Qualifier::NONE, Device::Terminal);
                c.put(Tag::DURATION, &duration);
                c
            }
            None => self.card_command(CommandType::PollingOff, Qualifier::NONE, Device::Terminal),
        };
        self.send_card_command(&c, Dialog::System);
        self.stk.polling_sent = seconds;
    }

    /// The system proactive commands (TS 102 241 6.7.1): SET UP MENU when the
    /// menu entries changed, SET UP EVENT LIST and POLL INTERVAL / POLLING OFF
    /// when the registrations differ from what the terminal has; one at a
    /// time, once no proactive session is going on.
    fn send_system_commands(&mut self) {
        if !self.terminal_profile_received() || self.proactive_pending() || self.jc_tk_session() || self.stk_session() {
            return;
        }
        if core::mem::take(&mut self.stk.remove_menu) && !self.stk_enabled() && self.stk.terminal_profile.has_menus() {
            self.set_up_menu(); // turned off during a dialog: the null item now
            return;
        }
        if self.stk.menu_dirty {
            // only if the menu changed (e.g. not for another profile's applet); with the
            // menu off, "stk on" sends it (stk_set_enabled)
            if self.stk_enabled()
                && self.stk.terminal_profile.has_menus()
                && Some(self.menu_signature()) != self.stk.menu_sent
            {
                self.set_up_menu();
                return;
            }
            self.stk.menu_dirty = false;
        }
        let events = self.registered_events();
        if self.stk.terminal_profile.supports(Facility::SET_UP_EVENT_LIST) && events != self.stk.events_sent {
            self.set_up_event_list(&events);
            return;
        }
        let polling = self.requested_polling();
        let facility = if polling.is_some() { Facility::POLL_INTERVAL } else { Facility::POLLING_OFF };
        if polling != self.stk.polling_sent && self.stk.terminal_profile.supports(facility) {
            self.request_polling(polling);
            return;
        }
        self.jc_tk_handler_available(); // nothing of the card's: applets waiting for the ProactiveHandler
    }

    /// The toolkit menu entries changed.
    #[cfg_attr(not(javacard), allow(dead_code))] // used by the Java Card runtime
    pub(crate) fn stk_menu_changed(&mut self) {
        self.stk.menu_dirty = true;
        self.send_system_commands();
    }

    /// The toolkit's event registrations or poll interval changed.
    #[cfg_attr(not(javacard), allow(dead_code))] // used by the Java Card runtime
    pub(crate) fn stk_sys_changed(&mut self) {
        self.send_system_commands();
    }

    /// A command of the card's menu or system, or its REFRESH, waits for its
    /// TERMINAL RESPONSE.
    pub(crate) fn stk_session(&self) -> bool {
        self.stk.session != Session::Idle || self.proactive_refresh_outstanding()
    }

    // ------------------------------------------- the toolkit applets' side

    /// The number of the toolkit applets' visible menu entries.
    fn applet_entry_count(&mut self) -> usize {
        self.jc_tk_menu_count()
    }

    /// The events the toolkit applets registered (TS 102 223 8.25 values).
    fn registered_events(&mut self) -> Vec<u8> {
        let mut events = self.jc_tk_event_list();
        events.truncate(EVENT_LIST_MAX);
        events
    }

    /// The poll interval the toolkit applets requested (seconds).
    fn requested_polling(&mut self) -> Option<u16> {
        Some(self.jc_tk_poll_interval()).filter(|&s| s != 0)
    }

    /// The response is to a toolkit applet's command: the applet resumes.
    fn applet_takes_terminal_response(&mut self, response: &[u8]) -> bool {
        self.jc_tk_terminal_response(response)
    }

    // ---------------------------------------------------------------- menus

    /// SELECT ITEM of the installed profiles, "* " marking the enabled one.
    fn profiles_menu(&mut self) {
        let entries: Vec<(SlotId, [u8; ICCID_LEN])> = self.profiles.installed().map(|(s, p)| (s, *p.iccid())).collect();
        if entries.is_empty() {
            self.stk.profile_list = ProfileList::default();
            self.show_message("No profiles installed. Download one with an LPA app (Bluetooth or USB).");
            return;
        }
        // "No profile": only with the dummy profile, which keeps this menu reachable
        let no_profile = self.cfg.dummy_profile.then(|| (entries.len() + 1) as u8);
        self.stk.profile_list = ProfileList { entries, no_profile };
        // shorter item texts until the command fits
        let mut chars = PROFILE_ITEM_CHARS;
        loop {
            let mut c = self.card_command(CommandType::SelectItem, Qualifier::NONE, Device::Terminal);
            c.title(b"Switch profile");
            let mut default_item = None;
            for (k, &(slot, _)) in self.stk.profile_list.entries.iter().enumerate() {
                let profile = self.profiles.get(slot);
                let mut label = Vec::with_capacity(PROFILE_ITEM_MAX);
                if profile.is_enabled() {
                    label.extend_from_slice(b"* ");
                    default_item = Some(k as u8 + 1);
                }
                label.extend_from_slice(&profile_label(profile, PROFILE_ITEM_MAX - label.len()));
                c.item(k as u8 + 1, &label, chars);
            }
            if let Some(item) = self.stk.profile_list.no_profile {
                let none = self.profiles.enabled().is_none();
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
                self.send_card_command(&c, Dialog::Profiles);
                return;
            }
        }
    }

    /// SELECT ITEM of the toolkit applets' menu entries, under the presented
    /// profile's name.
    fn applets_menu(&mut self) {
        let count = self.applet_entry_count();
        if count == 0 {
            self.show_message("No services.");
            return;
        }
        let entries: Vec<_> = (0..count.min(TOOLKIT_ENTRIES_MAX)).map(|k| self.jc_tk_menu_get(k)).collect();
        let help = entries.iter().flatten().any(|e| e.help);
        let next_actions: Vec<u8> = entries.iter().map(|e| e.as_ref().map_or(0, |e| e.next_action)).collect();
        let qualifier = if help { Qualifier::HELP_AVAILABLE } else { Qualifier::NONE };
        let title = self.applets_title(LABEL_MAX);
        // the applets' texts as they coded them (GSM 8 bit or '80' UCS-2), shortened
        // as far as needed for the command to fit
        let mut max_len = APPLET_ITEM_MAX;
        loop {
            let mut c = self.card_command(CommandType::SelectItem, qualifier, Device::Terminal);
            c.title(&title);
            for entry in entries.iter().flatten() {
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
                self.send_card_command(&c, Dialog::Toolkit);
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
    fn bluetooth_menu(&mut self) {
        let mut c = self.card_command(CommandType::SelectItem, Qualifier::NONE, Device::Terminal);
        let enabled = self.blecfg.settings().enabled();
        c.title(if enabled { b"Bluetooth: on" } else { b"Bluetooth: off" });
        let toggle: &[u8] = if enabled { b"Turn Bluetooth off" } else { b"Turn Bluetooth on" };
        c.item(BluetoothMenu::Toggle as u8, toggle, ALPHA_MAX);
        c.item(BluetoothMenu::Show as u8, b"Show name and password", ALPHA_MAX);
        if self.menu_password_protocol().is_some() {
            if self.stk.terminal_profile.supports(Facility::GET_INPUT) {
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
        self.send_card_command(&c, Dialog::Bluetooth);
    }

    /// SELECT ITEM of the protocols (item 1 + protocol): "* " marks the
    /// advertised ones; choosing one adds or removes it.
    fn protocols_menu(&mut self) {
        let mut c = self.card_command(CommandType::SelectItem, Qualifier::NONE, Device::Terminal);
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
        self.send_card_command(&c, Dialog::Protocols);
    }

    /// Adds a protocol to the advertised ones (at the end), or removes it.
    fn protocol_toggle(&mut self, q: Proto) {
        let on = self.blecfg.settings().advertises(q);
        let advertised = self.blecfg.settings().protocols().len();
        if on && advertised == 1 {
            self.show_message("Not changed: at least one protocol stays on (\"Turn Bluetooth off\" stops all).");
            return;
        }
        if !on && advertised >= MAX_ADVERTISED {
            self.show_message("Not changed: at most 4 protocols at the same time. Turn one off first.");
            return;
        }
        let mut list: Vec<Proto> = self.blecfg.settings().protocols().iter().copied().filter(|&p| p != q).collect();
        if !on {
            list.push(q);
        }
        if let Err(e) = self.blecfg.set_protocols(&list) {
            self.show_message(&format!("Not changed: {e}"));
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
        self.show_message(&m);
    }

    /// SELECT ITEM of the transmit power: the default, then the radio's levels.
    fn tx_power_menu(&mut self) {
        let (levels, default) = (self.blecfg.tx_levels().to_vec(), self.blecfg.tx_default());
        let current = self.blecfg.settings().tx_power_set().then_some(self.blecfg.settings().tx_power());
        let mut c = self.card_command(CommandType::SelectItem, Qualifier::NONE, Device::Terminal);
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
        self.send_card_command(&c, Dialog::TxPower);
    }

    /// The transmit power item chosen.
    fn tx_power_chosen(&mut self, item: u8) {
        let levels = self.blecfg.tx_levels().to_vec();
        let setting = match item {
            TX_DEFAULT_ITEM => None,
            _ => match item.checked_sub(TX_FIRST_LEVEL_ITEM).and_then(|i| levels.get(usize::from(i))) {
                Some(&level) => Some(level),
                None => return,
            },
        };
        if let Err(e) = self.blecfg.set_tx_power(setting) {
            self.show_message(&format!("Not changed: {e}"));
            return;
        }
        let m = format!(
            "Transmit power: {}{}.",
            Dbm(self.blecfg.settings().tx_power().into()),
            if item == TX_DEFAULT_ITEM { " (default)" } else { "" }
        );
        self.show_message(&m);
    }

    /// DISPLAY TEXT of each advertised protocol's name and password.
    fn show_bluetooth(&mut self, head: Option<&str>) {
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
        self.show_message(&t);
    }

    /// GET INPUT of a new password of `protocol`.
    fn ask_bluetooth_password(&mut self, protocol: Proto) {
        let hex = protocol == Proto::NineEsim;
        let mut c = self.card_command(CommandType::GetInput, Qualifier::ALPHABET, Device::Terminal);
        let (prompt, length) = if hex {
            ("New Bluetooth password (6 hex digits):", [NINE_ESIM_PASSWORD_LEN, NINE_ESIM_PASSWORD_LEN])
        } else {
            ("New Bluetooth password (4-32 characters, no spaces):", [PASSWORD_MIN, PASSWORD_MAX as u8])
        };
        c.text(prompt);
        c.put(Tag::RESPONSE_LENGTH, &length); // minimum, maximum
        self.send_card_command(&c, Dialog::Password(protocol));
    }

    /// The password the terminal answered (GET INPUT) for `protocol`: the
    /// one the prompt was for, while it is still the one of the menu (the
    /// protocols may have changed over another interface meanwhile).
    fn bluetooth_password_entered(&mut self, text: Option<&[u8]>, protocol: Proto) {
        let password = text.and_then(|t| decode_text(t, PASSWORD_MAX + 1, false));
        match (password, self.menu_password_protocol().filter(|&p| p == protocol)) {
            (None, _) => self.show_message("Not set: only letters, digits and punctuation (ASCII), no spaces."),
            (Some(_), None) => self.show_message("Not set: no protocol with a password"),
            (Some(password), Some(p)) => match self.blecfg.set_password(p, &password) {
                Err(e) => self.show_message(&format!("Not set: {e}")),
                Ok(()) => self.show_bluetooth(Some("Password set.\n")),
            },
        }
    }

    fn random_bluetooth_password(&mut self) {
        const HEX_DIGITS: &[u8; 16] = b"0123456789ABCDEF";
        let Some(p) = self.menu_password_protocol() else { return };
        let mut r = [0u8; 8];
        if crypto::random(&mut r).is_err() {
            self.show_message("Not set: no random numbers"); // never a predictable password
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
            Err(e) => self.show_message(&format!("{e}")),
            Ok(()) => self.show_bluetooth(Some("New password set.\n")),
        }
    }

    /// The Bluetooth menu's item chosen.
    fn bluetooth_chosen(&mut self, item: u8) {
        match BluetoothMenu::from_id(item) {
            Some(BluetoothMenu::Toggle) => {
                let enabled = self.blecfg.settings().enabled();
                self.blecfg.set_enabled(!enabled);
                self.show_bluetooth(None);
            }
            Some(BluetoothMenu::Show) => self.show_bluetooth(None),
            Some(BluetoothMenu::SetPassword) => {
                if let Some(protocol) = self.menu_password_protocol() {
                    self.ask_bluetooth_password(protocol);
                }
            }
            Some(BluetoothMenu::RandomPassword) => self.random_bluetooth_password(),
            Some(BluetoothMenu::TxPower) if self.menu_has_tx_levels() => self.tx_power_menu(),
            Some(BluetoothMenu::Protocols) => self.protocols_menu(),
            _ => {}
        }
    }

    /// The menu has "Debug": the build asks for it and the platform has an APDU
    /// trace or Wi-Fi.
    fn has_debug_menu(&self) -> bool {
        self.cfg.stk_menu.contains(StkMenu::DEBUG)
            && (plat().trace_state().is_some() || plat().wifi_state().is_some() || plat().contacts_speed().is_some())
    }

    /// SELECT ITEM of the debug menu: the trace's and the Wi-Fi's.
    fn debug_menu(&mut self) {
        let mut c = self.card_command(CommandType::SelectItem, Qualifier::NONE, Device::Terminal);
        c.title(b"Debug");
        if plat().trace_state().is_some() {
            c.item(DebugMenu::Trace as u8, b"Trace", ALPHA_MAX);
        }
        if plat().wifi_state().is_some() {
            c.item(DebugMenu::Wifi as u8, b"Wi-Fi", ALPHA_MAX);
        }
        if let Some(s) = plat().contacts_speed() {
            let speed = format!("Card speed: {}, T={}", kbits(s.bits_per_second()), u8::from(s.t1));
            c.item(DebugMenu::Speed as u8, speed.as_bytes(), ALPHA_MAX);
        }
        self.send_card_command(&c, Dialog::Debug);
    }

    /// DISPLAY TEXT of the SIM contacts' speed: the session's, and the fastest the card
    /// offers (TA1 of its ATR; the phone chooses with a PPS).
    fn show_speed(&mut self) {
        let Some(s) = plat().contacts_speed() else { return };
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
        self.show_message(&t);
    }

    /// The debug menu's item chosen.
    fn debug_chosen(&mut self, item: u8) {
        if item == DebugMenu::Speed as u8 {
            return self.show_speed(); // (nothing if the platform does not know it)
        }
        if item == DebugMenu::Trace as u8 && plat().trace_state().is_some() {
            self.trace_menu();
        } else if item == DebugMenu::Wifi as u8 && plat().wifi_state().is_some() {
            self.wifi_menu();
        }
    }

    /// SELECT ITEM of the relay's settings (the address with a terminal that has
    /// GET INPUT).
    fn relay_menu(&mut self) {
        let Some(s) = plat().relay_state() else { return };
        let mut c = self.card_command(CommandType::SelectItem, Qualifier::NONE, Device::Terminal);
        c.title(if s.on { b"Relay: on" } else { b"Relay: off" });
        c.item(RelayMenu::Show as u8, b"Show relay status", ALPHA_MAX);
        let toggle: &[u8] = if s.on { b"Turn relay off" } else { b"Turn relay on" };
        c.item(RelayMenu::Toggle as u8, toggle, ALPHA_MAX);
        if self.stk.terminal_profile.supports(Facility::GET_INPUT) {
            let address = format!("Address: {}", s.address.as_deref().unwrap_or("none"));
            c.item(RelayMenu::Address as u8, address.as_bytes(), ALPHA_MAX);
            let lend = format!("Lend this card: {}", s.lent_to.as_deref().unwrap_or("off"));
            c.item(RelayMenu::Lend as u8, lend.as_bytes(), ALPHA_MAX);
        }
        self.send_card_command(&c, Dialog::Relay);
    }

    /// DISPLAY TEXT of the relay's state.
    fn show_relay(&mut self) {
        let Some(s) = plat().relay_state() else { return };
        let mut t =
            format!("Relay: {}\nAddress: {}", if s.on { "on" } else { "off" }, s.address.as_deref().unwrap_or("none"));
        if s.on {
            if !s.link.is_empty() {
                t.push_str(&format!("\n{}", s.link));
            }
            if plat().wifi_state().is_some_and(|w| !w.on) {
                t.push_str("\n(Wi-Fi is off)");
            }
            t.push_str("\nThe phone changes to the other SIM once connected.");
        }
        if let Some(boards) = &s.lent_to {
            t.push_str(&format!("\nThis card lent to: {boards} (while this phone does not use it)"));
        }
        truncate(&mut t, TRACE_TEXT_MAX);
        self.show_message(&t);
    }

    /// Change the relay: then its state, or why it did not change.
    fn change_relay(&mut self, change: RelayChange<'_>) {
        match plat().relay_change(change) {
            Ok(()) => self.show_relay(),
            Err(e) => self.show_message(&format!("Not changed: {e}")),
        }
    }

    /// The relay menu's item chosen (turned on without an address: asked for).
    fn relay_chosen(&mut self, item: u8) {
        let Some(s) = plat().relay_state() else { return };
        let input = self.stk.terminal_profile.supports(Facility::GET_INPUT);
        match RelayMenu::from_id(item) {
            Some(RelayMenu::Show) => self.show_relay(),
            Some(RelayMenu::Toggle) if s.on || s.address.is_some() || !input => {
                self.change_relay(RelayChange::On(!s.on))
            }
            Some(RelayMenu::Toggle | RelayMenu::Address) if input => self.get_input(
                "Computer with the SIM (IP address, :port optional; empty: none):",
                UDP_ADDRESS_MAX,
                Dialog::RelayAddress,
            ),
            Some(RelayMenu::Lend) if input => self.get_input(
                "Lend this card to the boards (addresses or address/prefix, separated by commas; empty: none):",
                ALLOWLIST_MAX,
                Dialog::RelayLend,
            ),
            _ => {}
        }
    }

    /// The boards the card is lent to entered (nothing entered: none).
    fn relay_lend_entered(&mut self, text: Option<&[u8]>) {
        match input_text(text, ALLOWLIST_MAX, true) {
            None => self.show_message("Not changed: addresses, e.g. 192.168.1.10, 192.168.1.0/24"),
            Some(a) if a.trim().is_empty() => self.change_relay(RelayChange::LendTo(None)),
            Some(a) => self.change_relay(RelayChange::LendTo(Some(a.trim()))),
        }
    }

    /// The address of the computer that has the relay's SIM entered: the relay is on
    /// (nothing entered: no address, off).
    fn relay_address_entered(&mut self, text: Option<&[u8]>) {
        match input_text(text, UDP_ADDRESS_MAX, false) {
            None => self.show_message("Not changed: an IP address, e.g. 192.168.1.10 or 192.168.1.10:7816"),
            Some(a) if a.is_empty() => self.change_relay(RelayChange::Address(None)),
            Some(a) => self.change_relay(RelayChange::Address(Some(&a))),
        }
    }

    /// SELECT ITEM of the APDU trace's settings (TCP and UDP with a platform that has
    /// Wi-Fi, the UDP address with a terminal that has GET INPUT).
    fn trace_menu(&mut self) {
        let Some(s) = plat().trace_state() else { return };
        let wifi = plat().wifi_state().is_some();
        let input = self.stk.terminal_profile.supports(Facility::GET_INPUT);
        let mut c = self.card_command(CommandType::SelectItem, Qualifier::NONE, Device::Terminal);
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
        if let Some(relay) = plat().relay_state() {
            let relay: &[u8] = if relay.on { b"Relay: on" } else { b"Relay: off" };
            c.item(TraceMenu::Relay as u8, relay, ALPHA_MAX);
        }
        self.send_card_command(&c, Dialog::Trace);
    }

    /// DISPLAY TEXT of the APDU trace's state, after `head`.
    fn show_trace(&mut self, head: &str) {
        let Some(s) = plat().trace_state() else { return };
        let on = |on: bool| if on { "on" } else { "off" };
        let mut t = format!("{head}USB trace: {}", on(s.usb));
        if let Some(w) = plat().wifi_state() {
            t.push_str(&format!("\nTCP trace: {}", on(s.tcp)));
            t.push_str(&format!("\nTCP clients: {}", s.allow.as_deref().unwrap_or("any")));
            t.push_str(&format!("\nUDP trace: {}", s.udp.as_deref().unwrap_or("off")));
            if (s.tcp || s.udp.is_some()) && !w.on {
                t.push_str("\n(Wi-Fi is off)");
            }
        }
        t.push_str(&format!("\n{} records, {} dropped", s.records, s.dropped));
        truncate(&mut t, TRACE_TEXT_MAX);
        self.show_message(&t);
    }

    /// Change the APDU trace: then its state, or why it did not change.
    fn change_trace(&mut self, change: TraceChange<'_>) {
        match plat().trace_change(change) {
            Ok(()) => self.show_trace(""),
            Err(e) => self.show_message(&format!("Not changed: {e}")),
        }
    }

    /// The trace menu's item chosen.
    fn trace_chosen(&mut self, item: u8) {
        let Some(s) = plat().trace_state() else { return };
        let wifi = plat().wifi_state().is_some();
        match TraceMenu::from_id(item) {
            Some(TraceMenu::Show) => self.show_trace(""),
            Some(TraceMenu::Usb) => self.change_trace(TraceChange::Usb(!s.usb)),
            Some(TraceMenu::Tcp) if wifi => self.change_trace(TraceChange::Tcp(!s.tcp)),
            Some(TraceMenu::Udp) if wifi => self.get_input(
                "Send the trace to (IP address, :port optional; empty: stop):",
                UDP_ADDRESS_MAX,
                Dialog::TraceUdp,
            ),
            Some(TraceMenu::Allow) if wifi => self.get_input(
                "TCP clients allowed (addresses or address/prefix, separated by commas; empty: any):",
                ALLOWLIST_MAX,
                Dialog::TraceAllow,
            ),
            Some(TraceMenu::Off) => self.change_trace(TraceChange::Off),
            Some(TraceMenu::Relay) => self.relay_menu(), // (nothing without a relay)
            _ => {}
        }
    }

    /// GET INPUT of up to `max` characters (none is an answer too) after `prompt`.
    fn get_input(&mut self, prompt: &str, max: u8, dialog: Dialog) {
        let mut c = self.card_command(CommandType::GetInput, Qualifier::ALPHABET, Device::Terminal);
        c.text(prompt);
        c.put(Tag::RESPONSE_LENGTH, &[0, max]); // minimum, maximum
        self.send_card_command(&c, dialog);
    }

    /// The UDP address entered: the datagrams go there (nothing entered: nowhere).
    fn udp_address_entered(&mut self, text: Option<&[u8]>) {
        match input_text(text, UDP_ADDRESS_MAX, false) {
            None => self.show_message("Not changed: an IP address, e.g. 192.168.1.10 or 192.168.1.10:4729"),
            Some(a) if a.is_empty() => self.change_trace(TraceChange::Udp(None)),
            Some(a) => self.change_trace(TraceChange::Udp(Some(&a))),
        }
    }

    /// The TCP clients allowed entered (nothing entered: any).
    fn allowlist_entered(&mut self, text: Option<&[u8]>) {
        match input_text(text, ALLOWLIST_MAX, true) {
            None => self.show_message("Not changed: addresses, e.g. 192.168.1.10, 192.168.1.0/24"),
            Some(a) if a.trim().is_empty() => self.change_trace(TraceChange::Allow(None)),
            Some(a) => self.change_trace(TraceChange::Allow(Some(a.trim()))),
        }
    }

    /// SELECT ITEM of the Wi-Fi settings (the ones that take text with a terminal
    /// that has GET INPUT).
    fn wifi_menu(&mut self) {
        let Some(w) = plat().wifi_state() else { return };
        let input = self.stk.terminal_profile.supports(Facility::GET_INPUT);
        let mut c = self.card_command(CommandType::SelectItem, Qualifier::NONE, Device::Terminal);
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
        self.send_card_command(&c, Dialog::Wifi);
    }

    /// DISPLAY TEXT of the Wi-Fi's state, after `head`.
    fn show_wifi(&mut self, head: &str) {
        let Some(w) = plat().wifi_state() else { return };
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
        self.show_message(&t);
    }

    /// Change the Wi-Fi: then its state (after `head`), or why it did not change.
    fn change_wifi(&mut self, change: WifiChange<'_>, head: &str) {
        match plat().wifi_change(change) {
            Ok(()) => self.show_wifi(head),
            Err(e) => self.show_message(&format!("Not changed: {e}")),
        }
    }

    /// The Wi-Fi menu's item chosen.
    fn wifi_chosen(&mut self, item: u8) {
        let Some(w) = plat().wifi_state() else { return };
        match WifiMenu::from_id(item) {
            Some(WifiMenu::Show) => self.show_wifi(""),
            Some(WifiMenu::Toggle) => self.change_wifi(WifiChange::On(!w.on), ""),
            Some(WifiMenu::Search) => self.wifi_networks_menu(),
            Some(WifiMenu::Enter) => {
                self.stk.wifi_network = None;
                self.get_input("Wi-Fi network name:", WIFI_SSID_MAX, Dialog::WifiName);
            }
            Some(WifiMenu::Forget) if w.network.is_some() => self.change_wifi(WifiChange::Network(None), ""),
            _ => {}
        }
    }

    /// Scan (the phone waits: NULL procedure bytes), then SELECT ITEM of the
    /// networks found, the strongest first, as many as fit.
    fn wifi_networks_menu(&mut self) {
        let found = match plat().wifi_scan() {
            Ok(found) => found,
            Err(e) => return self.show_message(&format!("No search: {e}")),
        };
        if found.is_empty() {
            self.stk.wifi_found.clear();
            return self.show_message("No networks found.");
        }
        let mut n = found.len().min(WIFI_NETWORKS_MAX);
        loop {
            let mut c = self.card_command(CommandType::SelectItem, Qualifier::NONE, Device::Terminal);
            c.title(b"Wi-Fi networks");
            for (k, net) in found.iter().take(n).enumerate() {
                let label = format!("{} {} dBm{}", net.ssid, net.rssi, if net.open { " open" } else { "" });
                c.item(k as u8 + 1, label.as_bytes(), ALPHA_MAX);
            }
            if !c.command.is_too_long() || n == 1 {
                self.stk.wifi_found = found.iter().take(n).map(|net| (net.ssid.clone(), net.open)).collect();
                self.send_card_command(&c, Dialog::WifiNetworks);
                return;
            }
            n -= 1;
        }
    }

    /// A network of the scan chosen: joined (an open one), or its password asked for
    /// (a phone without GET INPUT cannot enter it).
    fn wifi_network_chosen(&mut self, item: u8) {
        let Some((ssid, open)) = usize::from(item).checked_sub(1).and_then(|k| self.stk.wifi_found.get(k)).cloned()
        else {
            return;
        };
        if open {
            self.change_wifi(WifiChange::Network(Some((&ssid, ""))), "Network set.\n");
        } else if !self.stk.terminal_profile.supports(Facility::GET_INPUT) {
            self.show_message("No password entry on this phone: set this network on the console.");
        } else {
            self.stk.wifi_network = Some(ssid);
            self.get_input("Wi-Fi password:", WIFI_PASSWORD_MAX, Dialog::WifiPassword);
        }
    }

    /// A Wi-Fi network's name entered: then its password (nothing entered: nothing).
    fn wifi_name_entered(&mut self, text: Option<&[u8]>) {
        match input_text(text, WIFI_SSID_MAX, true) {
            None => self.show_message("Not changed: only ASCII letters, digits, spaces and punctuation"),
            Some(n) if n.is_empty() => {}
            Some(n) => {
                self.stk.wifi_network = Some(n);
                self.get_input("Wi-Fi password (empty: an open network):", WIFI_PASSWORD_MAX, Dialog::WifiPassword);
            }
        }
    }

    /// The Wi-Fi network's password entered: the network is set, Wi-Fi on.
    fn wifi_password_entered(&mut self, text: Option<&[u8]>) {
        let Some(network) = self.stk.wifi_network.take() else { return };
        match input_text(text, WIFI_PASSWORD_MAX, true) {
            None => self.show_message("Not changed: only ASCII letters, digits, spaces and punctuation"),
            Some(p) if !p.is_empty() && p.len() < WIFI_PASSWORD_MIN => {
                self.show_message("Not changed: a WPA password has 8 to 63 characters")
            }
            Some(p) => self.change_wifi(WifiChange::Network(Some((&network, &p))), "Network set.\n"),
        }
    }

    /// The profiles menu's item chosen: that profile enabled, or with "No
    /// profile" the enabled one disabled; the phone is asked to reset the card.
    fn profile_chosen(&mut self, item: u8) {
        match self.stk.profile_list.choice(item) {
            None => self.stk.session = Session::Idle,
            Some(ProfileChoice::NoProfile) => self.disable_profile_from_menu(),
            Some(ProfileChoice::Profile(slot, iccid)) => self.enable_profile_from_menu(slot, iccid),
        }
    }

    fn disable_profile_from_menu(&mut self) {
        let Some(enabled) = self.profiles.enabled() else {
            self.show_message("No profile is in use already.");
            return;
        };
        self.stk.session = Session::Idle;
        match self.disable_profile(enabled, true) {
            Err(ProfileError::DisallowedByPolicy) => {
                self.show_message("Not allowed: the profile's policy (PPR1) forbids disabling it.")
            }
            Err(_) => self.show_message("The profile could not be disabled."),
            Ok(()) if !self.proactive_pending() => {
                self.show_message("Profile disabled. Restart the phone if it does not pick it up.")
            }
            Ok(()) => logi!("STK: profile slot {} disabled, REFRESH", enabled),
        }
    }

    fn enable_profile_from_menu(&mut self, slot: SlotId, iccid: [u8; ICCID_LEN]) {
        let Some(profile) = self.profiles.installed_profile(slot).filter(|p| *p.iccid() == iccid) else {
            self.show_message("The profiles changed meanwhile: please choose again.");
            return;
        };
        if profile.is_enabled() {
            self.show_message("This profile is already in use.");
            return;
        }
        self.stk.session = Session::Idle;
        match self.enable_profile(slot, true) {
            Err(ProfileError::DisallowedByPolicy) => {
                self.show_message("Not allowed: the enabled profile's policy (PPR1) forbids disabling it.")
            }
            Err(_) => self.show_message("The profile could not be enabled."),
            // no REFRESH possible: the files changed under the phone
            Ok(()) if !self.proactive_pending() => {
                self.show_message("Profile switched. Restart the phone if it does not pick it up.")
            }
            Ok(()) => {
                logi!("STK: profile slot {} enabled, REFRESH", slot);
                self.stk.session = Session::Idle; // the REFRESH is outstanding
            }
        }
    }

    // ---------------------------------------------------------- entry points

    /// Card reset: the menu follows the next TERMINAL PROFILE.
    pub(crate) fn stk_reset(&mut self) {
        self.stk.terminal_profile = TerminalProfile::default();
        self.stk.session = Session::Idle;
        self.stk.menu_dirty = false;
    }

    /// Loads the console setting.
    pub(crate) fn stk_init(&mut self) {
        let mut b = [1u8];
        self.stk.off = plat().storage_read(STK_KEY, &mut b) == Some(1) && b[0] == 0;
    }

    /// The SIM Toolkit menu is on (build configuration and console setting).
    pub(crate) fn stk_enabled(&self) -> bool {
        !self.cfg.stk_menu.is_empty() && !self.stk.off
    }

    /// The console's "stk on|off": stored first, then in effect.
    pub(crate) fn stk_set_enabled(&mut self, on: bool) -> Result<(), MenuSettingError> {
        if on && self.cfg.stk_menu.is_empty() {
            return Err(MenuSettingError::NoMenuInBuild);
        }
        if self.stk.off != on {
            return Ok(()); // as it is
        }
        let stored = if on { plat().storage_erase(STK_KEY) } else { plat().storage_write(STK_KEY, &[0]) };
        stored.map_err(|_| MenuSettingError::NotStored)?; // a restart would undo it
        self.stk.off = !on;
        // a phone in a toolkit session: replace (or remove) its menu now; it fetches
        // the command at its next STATUS poll.  With no profile enabled the dummy
        // profile comes or goes instead (REFRESH).
        if self.profiles.enabled().is_none() && self.cfg.dummy_profile {
            self.dummy_profile_changed();
        } else if self.terminal_profile_received() && self.stk.terminal_profile.has_menus() && !self.refresh_queued() {
            // (the C firmware replaced it at once: its TERMINAL RESPONSE was ignored)
            let busy = self.proactive_pending() || self.jc_tk_session() || self.stk_session();
            if busy && !crate::c_compat() {
                // a command or a dialog is going on (its TERMINAL RESPONSE must still
                // find it): the menu follows once it ended
                self.stk.menu_dirty = true;
                self.stk.remove_menu = !on;
            } else {
                self.stk.remove_menu = false;
                self.set_up_menu();
            }
        }
        logi!("STK menu {}", if on { "on" } else { "off" });
        Ok(())
    }

    /// TERMINAL PROFILE: a new CAT session; the system commands follow in
    /// order (SET UP MENU, SET UP EVENT LIST, POLL INTERVAL).
    pub(crate) fn stk_terminal_profile(&mut self, profile: &[u8]) {
        self.stk.terminal_profile = TerminalProfile::new(profile);
        self.keep_terminal_profile();
        self.stk.session = Session::Idle;
        // the terminal has no event list, no poll interval, no menu
        self.stk.events_sent.clear();
        self.stk.menu_sent = None;
        self.stk.polling_sent = None;
        self.stk.menu_dirty = true;
        self.stk.remove_menu = false; // a new session has no menu to remove
        self.jc_tk_profile_download(); // toolkit applets registered to EVENT_PROFILE_DOWNLOAD
        self.send_system_commands(); // not while a command is pending, e.g. a REFRESH: after the reset
    }

    /// Store the TERMINAL PROFILE (if it is not the one stored already).
    fn keep_terminal_profile(&self) {
        let profile = self.stk.terminal_profile.as_bytes();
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
    /// TERMINAL PROFILE stands for the one it did not send.  False if there is none.
    fn resume_terminal_profile(&mut self) -> bool {
        if crate::c_compat() {
            return false; // (the C firmware ignored such a selection: the recorded vectors)
        }
        let mut stored = [0u8; TerminalProfile::MAX];
        let Some(len) = plat().storage_read(PROFILE_KEY, &mut stored).filter(|&n| (1..=stored.len()).contains(&n))
        else {
            return false;
        };
        logw!("STK: a menu selection without TERMINAL PROFILE: the last one stands for it");
        self.uicc.terminal_profile_received = true;
        self.stk.terminal_profile = TerminalProfile::new(&stored[..len]);
        // the terminal's menu is the last session's: the current one is sent again after
        // this selection's dialog
        self.stk.menu_dirty = true;
        true
    }

    /// ENVELOPE (MENU SELECTION, TS 102 223 7.2): a main menu item chosen.
    pub(crate) fn stk_menu_selection(&mut self, envelope: &[u8]) -> CmdResult {
        let acknowledged = Ok(Response::ok(Vec::new()));
        let Some(env) = Tlv::parse(envelope).filter(|t| t.tag == Template::MenuSelection.tag()) else {
            return acknowledged;
        };
        if !self.stk_enabled() {
            return acknowledged;
        }
        if !self.uicc.terminal_profile_received && !self.resume_terminal_profile() {
            return acknowledged; // (no toolkit commands without a profile)
        }
        let Some(item) = find_object(&env, Tag::ITEM_IDENTIFIER).and_then(|t| t.uint()) else { return acknowledged };
        if find_object(&env, Tag::HELP_REQUEST).is_some() {
            return acknowledged; // help request: none available
        }
        if self.refresh_queued() {
            return acknowledged; // the card is about to be reset
        }
        if self.jc_tk_session() {
            self.jc_tk_reset(); // a new menu session: the terminal dropped the applet's session
        }
        match MainMenu::from_id(item) {
            Some(MainMenu::SwitchProfile) if self.cfg.stk_menu.contains(StkMenu::PROFILES) => self.profiles_menu(),
            Some(MainMenu::Toolkit) => self.applets_menu(),
            Some(MainMenu::Bluetooth) if self.cfg.stk_menu.contains(StkMenu::BLE) => self.bluetooth_menu(),
            Some(MainMenu::Debug) if self.has_debug_menu() => self.debug_menu(),
            _ => {}
        }
        acknowledged
    }

    /// TERMINAL RESPONSE: to a toolkit applet's command (the applet resumes),
    /// or to the card's, whose dialog goes on.
    pub(crate) fn stk_terminal_response(&mut self, response: &[u8]) -> CmdResult {
        let acknowledged = Ok(Response::ok(Vec::new()));
        // the applet gets UNAVAILABLE_ELEMENT etc. from send() if the Result is missing
        if self.applet_takes_terminal_response(response) {
            self.send_system_commands();
            return acknowledged;
        }
        let r = TerminalResponse::parse(response).ok_or(Sw::WRONG_DATA)?;
        let Session::Waiting { kind, qualifier, dialog } = self.stk.session else {
            self.send_system_commands();
            return acknowledged;
        };
        if r.details != [self.stk.command_number, kind as u8, qualifier.0] {
            self.send_system_commands();
            return acknowledged; // not the command we sent last (e.g. after a reset): our state stays
        }
        self.stk.session = Session::Idle;
        if dialog == Dialog::Toolkit && (r.result.is_performed() || r.result == GeneralResult::HELP_REQUIRED) {
            if let Some(id) = r.item {
                self.jc_tk_menu_selection(id, r.result == GeneralResult::HELP_REQUIRED);
                self.send_system_commands();
                return acknowledged;
            }
        }
        if !r.result.is_performed() {
            // ended, back, no response, or not possible: done
            self.send_system_commands();
            if !r.result.is_user_ending() {
                logw!("STK: terminal result {:02X} for command {:02X}", r.result.0, kind as u8);
            }
            return acknowledged;
        }
        let item = r.item.unwrap_or(0);
        match dialog {
            Dialog::Profiles => self.profile_chosen(item),
            Dialog::Bluetooth => self.bluetooth_chosen(item),
            Dialog::Protocols => {
                if let Some(&p) = usize::from(item).checked_sub(1).and_then(|i| Proto::ALL.get(i)) {
                    self.protocol_toggle(p);
                }
            }
            Dialog::TxPower => self.tx_power_chosen(item),
            Dialog::Password(protocol) => self.bluetooth_password_entered(r.text, protocol),
            Dialog::Debug => self.debug_chosen(item),
            Dialog::Trace => self.trace_chosen(item),
            Dialog::TraceUdp => self.udp_address_entered(r.text),
            Dialog::TraceAllow => self.allowlist_entered(r.text),
            Dialog::Wifi => self.wifi_chosen(item),
            Dialog::WifiNetworks => self.wifi_network_chosen(item),
            Dialog::WifiName => self.wifi_name_entered(r.text),
            Dialog::WifiPassword => self.wifi_password_entered(r.text),
            Dialog::Relay => self.relay_chosen(item),
            Dialog::RelayAddress => self.relay_address_entered(r.text),
            Dialog::RelayLend => self.relay_lend_entered(r.text),
            Dialog::MainMenu | Dialog::Message | Dialog::Toolkit | Dialog::System => {} // nothing follows
        }
        self.send_system_commands();
        acknowledged
    }
}

#[cfg(test)]
mod tests;

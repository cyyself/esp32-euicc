//! BLE management: the settings of the protocols the card is advertised with
//! (which ones, each one's name and password, the transmit power), and the
//! protocol engines the firmware runs behind its GATT server ([`Engines`]).
//!
//! Up to [`MAX_ADVERTISED`] of the protocols are advertised at the same time,
//! each as its own BLE device (its own advertising set, name and address), so
//! every app finds the card in the form it knows.  The first protocol of the
//! list is the primary one: it keeps the board's public address, and
//! "ble name" / "ble password" without a protocol apply to it.
//!
//! ```text
//!   protocol   default name                  password
//!   9esim      "9eSIM" + 6 hex               the 6 digits reversed (the 9eSIM
//!                                            convention, which NekokoLPA2 derives
//!                                            from the name: not secret)
//!   linklan    "BLE-eSIM-" tag "-" + 6 hex   6 decimal digits derived from the
//!                                            chip's unique ID (never transmitted),
//!                                            shown on the serial console
//!   estk       "ESTKme-" tag "-" + 6 hex     none: the protocol has no
//!   estkred    "ESTKme RED " tag "-" + 6 hex  authentication and no encryption
//!   beesim     "BeeSIM-" tag "-" + 6 hex
//! ```
//!
//! (6 hex digits of the BT address; tag: the board's word,
//! [`crate::Config`]`::ble_name_tag`, without its "-" if empty; a name is cut at
//! [`NAME_MAX`] characters.)  The names are what NekokoLPA2 recognises
//! each protocol by: "9eSIM" + 6 hex digits (`^9eSIM[0-9a-f]{6}$`, case
//! insensitive: the only 9eSIM names it lists, so the only ones the card
//! takes), "BLE-eSIM", "ESTKme", "ESTKme RED", "BeeSIM".
//!
//! Unless set (console "ble ...", the 9eSIM rename command), the protocol list
//! is the build default alone.  Bluetooth can be turned off (console "ble off",
//! the SIM Toolkit menu): no advertising, no connections.  The transmit power is
//! one of the levels the radio supports ([`crate::Config`]`::ble_tx_dbm`), else
//! the build default.  Stored as "ble" (format "BLC2", see [`Stored`]); changes
//! call the registered callback so the BLE driver can re-advertise or stop.
//!
//! The settings are card state ([`crate::Euicc`]`.blecfg`, a
//! [`SettingsStore`]); the engines in other tasks get them through
//! [`BleCard::protocol_settings`].

mod apdu;
mod engine;
mod linklan;
mod nble;

pub use engine::{BleCard, BleLink, Engines};

use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;
use core::str::FromStr;

use crate::crypto;
use crate::logw;
use crate::platform::{plat, DeviceId, StorageError};

/// Advertising sets the controller runs at once: at most this many protocols
/// are advertised.
pub const MAX_ADVERTISED: usize = 4;
/// The longest name: it fits a legacy advertisement.
const NAME_MAX: usize = 23;
/// The longest password (BLE-eSIM).
pub(crate) const PASSWORD_MAX: usize = 32;
/// The shortest BLE-eSIM password.
const PASSWORD_MIN: usize = 4;
/// Hex digits ending a 9eSIM name (its key and default password come from
/// them), of a 9eSIM password, and of the BT address in the default names.
const HEX_DIGITS: usize = 6;
/// The start of every 9eSIM name: NekokoLPA2 lists only `^9eSIM[0-9a-f]{6}$`
/// (lib/adapter/ble/ble_adapter.dart).
const NINE_ESIM_PREFIX: &[u8] = b"9eSIM";

/// The protocols, in the order of the stored settings (the stored bytes are
/// these values).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum Proto {
    /// 9eSIM ("NBLE", the engine of `nble.rs`)
    NineEsim = 0,
    /// BLE-eSIM / Linklan (the engine of `linklan.rs`)
    Linklan = 1,
    /// ESTKme (the engine of `apdu.rs`)
    Estk = 2,
    /// ESTKme RED (the engine of `apdu.rs`)
    EstkRed = 3,
    /// BeeSIM (the engine of `apdu.rs`)
    BeeSim = 4,
}

impl Proto {
    /// The number of protocols.
    pub const COUNT: usize = 5;
    /// Every protocol, in the stored order.
    pub(crate) const ALL: [Proto; Proto::COUNT] =
        [Proto::NineEsim, Proto::Linklan, Proto::Estk, Proto::EstkRed, Proto::BeeSim];

    /// The protocol's id on the console: "9esim", "linklan", "estk", "estkred",
    /// "beesim" (parsed back by [`Proto::from_str`]).
    pub(crate) fn id(self) -> &'static str {
        match self {
            Proto::NineEsim => "9esim",
            Proto::Linklan => "linklan",
            Proto::Estk => "estk",
            Proto::EstkRed => "estkred",
            Proto::BeeSim => "beesim",
        }
    }

    /// The name people know the protocol by (also what [`fmt::Display`] shows).
    pub(crate) fn label(self) -> &'static str {
        match self {
            Proto::NineEsim => "9eSIM",
            Proto::Linklan => "BLE-eSIM",
            Proto::Estk => "ESTKme",
            Proto::EstkRed => "ESTKme RED",
            Proto::BeeSim => "BeeSIM",
        }
    }

    /// The start of the default name, followed by the board's tag and '-'
    /// (not 9eSIM's: [`SettingsStore::set_name_tag`]) and the 6 hex digits of
    /// the BT address.
    fn name_prefix(self) -> &'static [u8] {
        match self {
            Proto::NineEsim => NINE_ESIM_PREFIX,
            Proto::Linklan => b"BLE-eSIM-",
            Proto::Estk => b"ESTKme-",
            Proto::EstkRed => b"ESTKme RED ",
            Proto::BeeSim => b"BeeSIM-",
        }
    }

    /// Does the protocol authenticate the client with a password?  (9eSIM and
    /// BLE-eSIM; the others have no authentication and no encryption.)
    pub(crate) fn has_password(self) -> bool {
        matches!(self, Proto::NineEsim | Proto::Linklan)
    }

    fn index(self) -> usize {
        usize::from(self as u8)
    }
}

impl fmt::Display for Proto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// Not one of the protocols.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnknownProto;

impl fmt::Display for UnknownProto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("not a BLE protocol")
    }
}

impl FromStr for Proto {
    type Err = UnknownProto;

    /// A protocol id ([`Proto::id`]) or one of the aliases "ble-esim",
    /// "estk-red" and "bee"; case sensitive.
    fn from_str(s: &str) -> Result<Proto, UnknownProto> {
        const ALIASES: [(&str, Proto); 3] =
            [("ble-esim", Proto::Linklan), ("estk-red", Proto::EstkRed), ("bee", Proto::BeeSim)];
        Proto::ALL
            .iter()
            .copied()
            .find(|p| p.id() == s)
            .or_else(|| ALIASES.iter().find(|(alias, _)| *alias == s).map(|&(_, p)| p))
            .ok_or(UnknownProto)
    }
}

impl TryFrom<u8> for Proto {
    type Error = UnknownProto;

    /// The protocol of a stored byte.
    fn try_from(v: u8) -> Result<Proto, UnknownProto> {
        Proto::ALL.get(usize::from(v)).copied().ok_or(UnknownProto)
    }
}

/// Why a settings change was refused; [`fmt::Display`] gives the reason as
/// the console shows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SettingsError {
    /// A protocol list naming no protocol, or something that is not one.
    ProtocolList,
    /// A protocol named twice.
    RepeatedProtocol,
    /// More than [`MAX_ADVERTISED`] protocols.
    TooManyProtocols,
    /// A 9eSIM name that is not "9eSIM" + 6 hex digits.
    NineEsimName,
    /// A name that is not 1 to [`NAME_MAX`] printable characters without '|'.
    Name,
    /// The protocol has no password (no authentication).
    NoPassword(Proto),
    /// A 9eSIM password that is not 6 hex digits.
    NineEsimPassword,
    /// A BLE-eSIM password that is not 4 to [`PASSWORD_MAX`] printable
    /// characters without spaces.
    Password,
    /// Not one of the radio's transmit power levels.
    TxPower,
    /// The settings could not be stored: they stay as they were.
    NotStored,
}

impl fmt::Display for SettingsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SettingsError::ProtocolList => {
                f.write_str("protocol: 9esim, linklan, estk, estkred or beesim, several separated by ','")
            }
            SettingsError::RepeatedProtocol => f.write_str("protocol: each one once"),
            SettingsError::TooManyProtocols => write!(f, "protocol: at most {MAX_ADVERTISED} at the same time"),
            SettingsError::NineEsimName => {
                f.write_str("9eSIM name: 9eSIM and 6 hex digits (9eSIM1A2B3C), the only 9eSIM names NekokoLPA2 lists")
            }
            SettingsError::Name => write!(f, "name: 1 to {NAME_MAX} printable characters, no '|'"),
            SettingsError::NoPassword(p) => write!(f, "{p} has no password (the protocol has no authentication)"),
            SettingsError::NineEsimPassword => f.write_str("9eSIM password: 6 hex digits"),
            SettingsError::Password => {
                write!(f, "password: {PASSWORD_MIN} to {PASSWORD_MAX} printable characters, no spaces")
            }
            SettingsError::TxPower => f.write_str("transmit power: not a level of the radio"),
            SettingsError::NotStored => f.write_str("the settings could not be stored"),
        }
    }
}

/// One protocol's settings in effect.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProtoSettings {
    name: String,
    /// "" for a protocol without one
    password: String,
    name_set: bool,
    password_set: bool,
    password_from_uid: bool,
}

impl ProtoSettings {
    /// The advertised name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The password ("" for a protocol without one).
    pub(crate) fn password(&self) -> &str {
        &self.password
    }

    /// The name is a stored one (else the default).
    pub(crate) fn name_set(&self) -> bool {
        self.name_set
    }

    /// The password is a stored one (else the default).
    pub(crate) fn password_set(&self) -> bool {
        self.password_set
    }

    /// The default password is keyed by the chip's unique ID (BLE-eSIM; else
    /// by the MAC only).
    pub(crate) fn password_from_uid(&self) -> bool {
        self.password_from_uid
    }
}

/// The settings in effect: what the card is advertised with.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Settings {
    /// the advertised protocols, primary first
    protocols: Vec<Proto>,
    protocols_set: bool,
    enabled: bool,
    tx_power: i8,
    tx_power_set: bool,
    /// every protocol's name and password (also of those not advertised)
    per_protocol: [ProtoSettings; Proto::COUNT],
}

impl Settings {
    /// The advertised protocols, the primary one first.
    pub fn protocols(&self) -> &[Proto] {
        &self.protocols
    }

    /// The primary protocol (the first advertised one).
    pub(crate) fn primary(&self) -> Proto {
        self.protocols.first().copied().unwrap_or(Proto::NineEsim)
    }

    /// Is `p` advertised?
    pub(crate) fn advertises(&self, p: Proto) -> bool {
        self.protocols.contains(&p)
    }

    /// The protocols are stored ones (else the build default).
    pub(crate) fn protocols_set(&self) -> bool {
        self.protocols_set
    }

    /// Bluetooth is on (advertising; the default).
    pub fn enabled(&self) -> bool {
        self.enabled
    }

    /// The transmit power, dBm (meaningful when the radio offers levels).
    pub fn tx_power(&self) -> i8 {
        self.tx_power
    }

    /// The transmit power is a stored one (else the build default).
    pub(crate) fn tx_power_set(&self) -> bool {
        self.tx_power_set
    }

    /// The name and password of `p`.
    pub fn protocol(&self, p: Proto) -> &ProtoSettings {
        &self.per_protocol[p.index()]
    }

    /// The name and password of the primary protocol.
    pub fn primary_settings(&self) -> &ProtoSettings {
        self.protocol(self.primary())
    }
}

// ------------------------------------------------------------------ validation

/// The string up to its first NUL (the values are C strings in the stored
/// format and on the console).
fn until_nul(s: &str) -> &str {
    s.split('\0').next().unwrap_or("")
}

fn until_nul_bytes(s: &[u8]) -> &[u8] {
    s.split(|&c| c == 0).next().unwrap_or(&[])
}

/// exactly 6 hex digits
fn is_hex6(s: &[u8]) -> bool {
    s.len() == HEX_DIGITS && s.iter().all(u8::is_ascii_hexdigit)
}

/// the last 6 characters, if there are that many
fn last6(s: &[u8]) -> Option<&[u8]> {
    s.len().checked_sub(HEX_DIGITS).map(|start| &s[start..])
}

/// 1 to [`NAME_MAX`] printable ASCII characters, no '|'
fn is_printable_name(n: &[u8]) -> bool {
    (1..=NAME_MAX).contains(&n.len()) && n.iter().all(|&c| (b' '..=b'~').contains(&c) && c != b'|')
}

/// "9eSIM" + 6 hex digits
fn is_nine_esim_name(n: &[u8]) -> bool {
    n.strip_prefix(NINE_ESIM_PREFIX).is_some_and(is_hex6)
}

/// A valid name of `p`.
fn name_ok(p: Proto, n: &[u8]) -> bool {
    match p {
        Proto::NineEsim => is_nine_esim_name(n),
        _ => is_printable_name(n),
    }
}

/// A stored name of `p` as it is used, None if it is not valid (the default
/// applies).  A 9eSIM name of an older form (any name ending in 6 hex digits,
/// such as "ESP32-eUICC-ABCDEF") is read as "9eSIM" + those digits: the key
/// and the default password come from them, so the card keeps its identity.
fn stored_name_in_effect(p: Proto, n: &[u8]) -> Option<Vec<u8>> {
    if name_ok(p, n) {
        return Some(n.to_vec());
    }
    match last6(n) {
        Some(digits) if p == Proto::NineEsim && is_printable_name(n) && is_hex6(digits) => {
            Some([NINE_ESIM_PREFIX, digits].concat())
        }
        _ => None,
    }
}

fn password_ok(p: Proto, s: &[u8]) -> bool {
    match p {
        Proto::NineEsim => is_hex6(s),
        Proto::Linklan => {
            (PASSWORD_MIN..=PASSWORD_MAX).contains(&s.len()) && s.iter().all(|&c| (b'!'..=b'~').contains(&c))
        }
        _ => false,
    }
}

fn string(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

/// The BLE-eSIM default password: 6 decimal digits of HMAC-SHA256(uid || MAC,
/// label), and whether the chip has a unique ID (else it comes from the MAC
/// only).
fn linklan_password(device: &DeviceId) -> (String, bool) {
    const LABEL: &[u8] = b"esp32-euicc BLE-eSIM password";
    const DIGITS: u32 = 1_000_000;
    let uid = device.unique_id.unwrap_or_default();
    let mut id = [uid.as_slice(), device.mac.as_slice()].concat();
    let have_uid = device.unique_id.is_some();
    let mut h = crypto::hmac_sha256(&id, LABEL, &[]);
    let v = u32::from_be_bytes([h[0], h[1], h[2], h[3]]);
    id.fill(0);
    h.fill(0);
    (format!("{:06}", v % DIGITS), have_uid)
}

// ------------------------------------------------------------------ the stored record

/// What is stored under [`KEY`]: the values that are set, the others are
/// defaults.
///
/// ```text
/// BLC2: "BLC2" | flags | tx + 0x80 | n | n protocols | per protocol (Proto order): name LV, password LV
/// BLC1 (one protocol): "BLC1" | protocol byte (b8 set, b7 off, b1 the protocol) | name LV | password LV [| tx + 0x80]
/// before that (12 bytes): 9eSIM name suffix (6) | password (6)
/// ```
///
/// Names and passwords are kept as read: bytes up to the first NUL.
#[derive(Clone, Default)]
struct Stored {
    /// the advertised protocols (not empty), primary first; None: the build default
    protocols: Option<Vec<Proto>>,
    /// per protocol, in [`Proto`] order; None: the default
    names: [Option<Vec<u8>>; Proto::COUNT],
    passwords: [Option<Vec<u8>>; Proto::COUNT],
    /// Bluetooth turned off
    off: bool,
    /// The last transmit power set: written also when the flag is off (back to
    /// the default), and kept when a record without one is read.
    tx_power: i8,
    tx_power_set: bool,
}

/// The key of the stored settings.
const KEY: &str = "ble";
const MAGIC: &[u8; 4] = b"BLC2";
const MAGIC_BLC1: &[u8; 4] = b"BLC1";
/// The length of the first stored format.
const FIRST_FORMAT_LEN: usize = 2 * HEX_DIGITS;
/// The shortest BLC1 / BLC2 record (BLC2: magic, flags, tx, n).
const RECORD_MIN: usize = 7;
/// A longer stored value is read only this far.
const READ_MAX: usize = 256;
/// BLC2 flags
const FLAG_OFF: u8 = 0x01;
const FLAG_PROTOCOLS: u8 = 0x02;
const FLAG_TX_POWER: u8 = 0x04;
/// BLC1 protocol byte: the protocol is set / Bluetooth is off / b1: BLE-eSIM (else 9eSIM)
const BLC1_SET: u8 = 0x80;
const BLC1_OFF: u8 = 0x40;
const BLC1_LINKLAN: u8 = 0x01;
/// The stored transmit power byte is the dBm + 0x80.
const TX_BIAS: u8 = 0x80;

/// Reads a stored record.
struct Cursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn byte(&mut self) -> Option<u8> {
        let b = *self.data.get(self.pos)?;
        self.pos += 1;
        Some(b)
    }

    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let s = self.data.get(self.pos..self.pos.checked_add(n)?)?;
        self.pos += n;
        Some(s)
    }

    /// A length-value string of at most `max` bytes: None if it does not fit;
    /// Some(None) if it is empty (not set), else the bytes up to a NUL.
    fn lv(&mut self, max: usize) -> Option<Option<Vec<u8>>> {
        let len = usize::from(self.byte()?);
        if len > max {
            return None;
        }
        let v = self.take(len)?;
        Some((len > 0).then(|| until_nul_bytes(v).to_vec()))
    }
}

/// The transmit power of its stored byte.
fn tx_power_of(b: u8) -> i8 {
    b.wrapping_sub(TX_BIAS) as i8
}

impl Stored {
    fn any_set(&self) -> bool {
        self.protocols.is_some()
            || self.off
            || self.tx_power_set
            || self.names.iter().chain(self.passwords.iter()).any(Option::is_some)
    }

    /// The record to store (BLC2); None if nothing is set (the key is erased).
    fn image(&self) -> Option<Vec<u8>> {
        fn push_lv(b: &mut Vec<u8>, v: Option<&[u8]>) {
            let v = v.unwrap_or_default();
            let v = &v[..v.len().min(usize::from(u8::MAX))];
            b.push(v.len() as u8);
            b.extend_from_slice(v);
        }
        if !self.any_set() {
            return None;
        }
        let mut b = Vec::with_capacity(RECORD_MIN + MAX_ADVERTISED + Proto::COUNT * (2 + NAME_MAX + PASSWORD_MAX));
        b.extend_from_slice(MAGIC);
        let flag = |on: bool, f: u8| if on { f } else { 0 };
        b.push(
            flag(self.off, FLAG_OFF)
                | flag(self.protocols.is_some(), FLAG_PROTOCOLS)
                | flag(self.tx_power_set, FLAG_TX_POWER),
        );
        b.push((self.tx_power as u8).wrapping_add(TX_BIAS));
        let protocols = self.protocols.as_deref().unwrap_or_default();
        b.push(protocols.len() as u8);
        b.extend(protocols.iter().map(|&p| p as u8));
        for (name, password) in self.names.iter().zip(&self.passwords) {
            push_lv(&mut b, name.as_deref());
            push_lv(&mut b, password.as_deref());
        }
        Some(b)
    }

    /// Read a stored record `b` (empty: none); `default_protocol` is the one a
    /// BLC1 record without a protocol was written under.
    fn read(&mut self, b: &[u8], default_protocol: Proto) {
        // the transmit power value stays (see `tx_power`)
        *self = Stored { tx_power: self.tx_power, ..Stored::default() };
        let magic = b.get(..MAGIC.len());
        if b.len() == FIRST_FORMAT_LEN && magic != Some(MAGIC) && magic != Some(MAGIC_BLC1) {
            self.read_first_format(b);
        } else if b.len() >= RECORD_MIN && magic == Some(MAGIC_BLC1) {
            self.read_blc1(&b[MAGIC.len()..], default_protocol);
        } else if b.len() >= RECORD_MIN && magic == Some(MAGIC) {
            self.read_blc2(&b[MAGIC.len()..]);
        }
    }

    /// The first format: the 9eSIM name's 6 hex digits and the password.
    fn read_first_format(&mut self, b: &[u8]) {
        let (digits, password) = b.split_at(HEX_DIGITS);
        if is_hex6(until_nul_bytes(digits)) && is_hex6(until_nul_bytes(password)) {
            let i = Proto::NineEsim.index();
            self.names[i] = Some([NINE_ESIM_PREFIX, digits].concat());
            self.passwords[i] = Some(password.to_vec());
        }
    }

    /// BLC1, one protocol: its name and password belong to it (the stored
    /// one, else the default).
    fn read_blc1(&mut self, b: &[u8], default_protocol: Proto) {
        let mut c = Cursor { data: b, pos: 0 };
        let Some(flags) = c.byte() else { return };
        self.off = flags & BLC1_OFF != 0;
        let p = if flags & BLC1_SET != 0 {
            let p = if flags & BLC1_LINKLAN != 0 { Proto::Linklan } else { Proto::NineEsim };
            self.protocols = Some(vec![p]);
            p
        } else {
            default_protocol
        };
        let i = p.index();
        let Some(name) = c.lv(NAME_MAX) else { return };
        self.names[i] = name;
        let Some(password) = c.lv(PASSWORD_MAX) else { return };
        self.passwords[i] = password;
        if let Some(tx) = c.byte().filter(|&tx| tx != 0) {
            self.tx_power = tx_power_of(tx);
            self.tx_power_set = true;
        }
    }

    fn read_blc2(&mut self, b: &[u8]) {
        let mut c = Cursor { data: b, pos: 0 };
        let (Some(flags), Some(tx), Some(n)) = (c.byte(), c.byte(), c.byte()) else { return };
        self.off = flags & FLAG_OFF != 0;
        self.tx_power_set = flags & FLAG_TX_POWER != 0;
        self.tx_power = tx_power_of(tx);
        let n = usize::from(n);
        let Some(list) = c.take(n).filter(|_| n <= MAX_ADVERTISED) else { return };
        let mut protocols: Vec<Proto> = Vec::with_capacity(n);
        for p in list.iter().filter_map(|&v| Proto::try_from(v).ok()) {
            if !protocols.contains(&p) {
                protocols.push(p);
            }
        }
        if flags & FLAG_PROTOCOLS != 0 && !protocols.is_empty() {
            self.protocols = Some(protocols);
        }
        // written by a build with fewer protocols: the rest are defaults
        for i in 0..Proto::COUNT {
            let Some(name) = c.lv(NAME_MAX) else { break };
            self.names[i] = name;
            let Some(password) = c.lv(PASSWORD_MAX) else { break };
            self.passwords[i] = password;
        }
    }
}

// ------------------------------------------------------------------ the settings

/// The BLE settings as the card keeps them: what is stored, the settings in
/// effect derived from it and the hardware defaults, and the callback the BLE
/// driver registers for changes.  Card state, `Euicc.blecfg`.
pub struct SettingsStore {
    settings: Settings,
    stored: Stored,
    /// the 6 hex digits of the BT address (upper case) the default names end with
    address_digits: [u8; HEX_DIGITS],
    default_protocol: Proto,
    tx_levels: Vec<i8>,
    tx_default: i32,
    /// the board's word in the default names (printable, no '|'; empty: none)
    name_tag: Vec<u8>,
    on_change: Option<Box<dyn FnMut() + Send>>,
    /// test hook: the storage fails
    #[cfg(test)]
    storage_fails: bool,
}

/// The address digits without a BT address.
const NO_ADDRESS_DIGITS: [u8; HEX_DIGITS] = [b'0'; HEX_DIGITS];

impl Default for SettingsStore {
    fn default() -> Self {
        SettingsStore {
            settings: Settings::default(),
            stored: Stored::default(),
            address_digits: NO_ADDRESS_DIGITS,
            default_protocol: Proto::NineEsim,
            tx_levels: Vec::new(),
            tx_default: 0,
            name_tag: Vec::new(),
            on_change: None,
            #[cfg(test)]
            storage_fails: false,
        }
    }
}

/// A list of protocols to advertise: each one once, at most [`MAX_ADVERTISED`],
/// at least one; the first error in the list's order.
fn protocol_list(items: impl Iterator<Item = Result<Proto, SettingsError>>) -> Result<Vec<Proto>, SettingsError> {
    let mut list = Vec::with_capacity(MAX_ADVERTISED);
    for p in items {
        let p = p?;
        if list.contains(&p) {
            return Err(SettingsError::RepeatedProtocol);
        }
        if list.len() == MAX_ADVERTISED {
            return Err(SettingsError::TooManyProtocols);
        }
        list.push(p);
    }
    if list.is_empty() {
        return Err(SettingsError::ProtocolList);
    }
    Ok(list)
}

/// A protocol list as the console takes it: ids ([`Proto::from_str`])
/// separated by ',' or ' ', the primary one first.
pub(crate) fn parse_protocols(list: &str) -> Result<Vec<Proto>, SettingsError> {
    protocol_list(
        until_nul(list)
            .split([',', ' '])
            .filter(|id| !id.is_empty())
            .map(|id| id.parse().map_err(|_| SettingsError::ProtocolList)),
    )
}

impl SettingsStore {
    /// The radio's transmit power levels (dBm, ascending; empty: the radio has
    /// no setting) and its default; before [`SettingsStore::init`].
    pub(crate) fn set_tx_levels(&mut self, levels: &[i8], default: i32) {
        self.tx_levels = levels.to_vec();
        self.tx_default = default;
    }

    /// The board's word in the default names, between the protocol's and the
    /// address digits ("BLE-eSIM-" + `tag` + "-" + 6 hex digits; not in
    /// 9eSIM's; empty: none); its characters a name cannot have are left out.
    /// Before [`SettingsStore::init`].
    pub(crate) fn set_name_tag(&mut self, tag: &str) {
        self.name_tag = tag.bytes().filter(|&c| (b' '..=b'~').contains(&c) && c != b'|').collect();
    }

    /// The radio's transmit power levels (empty: no setting).
    pub(crate) fn tx_levels(&self) -> &[i8] {
        &self.tx_levels
    }

    /// The radio's default transmit power, dBm.
    pub(crate) fn tx_default(&self) -> i32 {
        self.tx_default
    }

    /// Load the stored settings.  `address_digits`: 6 hex digits from the BT
    /// address (else "000000"); `default_protocol`: the protocol advertised
    /// unless others are set.
    pub(crate) fn init(&mut self, address_digits: Option<&str>, default_protocol: Proto) {
        self.address_digits = NO_ADDRESS_DIGITS;
        if let Some(d) = address_digits.map(until_nul).filter(|d| is_hex6(d.as_bytes())) {
            self.address_digits.copy_from_slice(d.as_bytes());
            self.address_digits.make_ascii_uppercase();
        }
        self.default_protocol = default_protocol;
        self.load();
    }

    /// The settings in effect.
    pub fn settings(&self) -> &Settings {
        &self.settings
    }

    /// Call `callback` after every change (the BLE driver re-advertises).
    pub fn on_change(&mut self, callback: impl FnMut() + Send + 'static) {
        self.on_change = Some(Box::new(callback));
    }

    fn default_name(&self, p: Proto) -> Vec<u8> {
        let mut n = p.name_prefix().to_vec();
        if p != Proto::NineEsim && !self.name_tag.is_empty() {
            n.extend_from_slice(&self.name_tag);
            n.push(b'-');
        }
        n.extend_from_slice(&self.address_digits);
        n.truncate(NAME_MAX);
        n
    }

    /// The default password of `p` named `name`, and whether it is keyed by
    /// the chip's unique ID.
    fn default_password(&self, p: Proto, name: &[u8]) -> (String, bool) {
        match p {
            Proto::NineEsim => {
                // as NekokoLPA2 derives it: the advertised name's last 6
                // characters, upper case, reversed
                let digits = last6(name).unwrap_or(self.address_digits.as_slice());
                (digits.iter().rev().map(|c| char::from(c.to_ascii_uppercase())).collect(), false)
            }
            Proto::Linklan => linklan_password(&crate::platform::board().device_id()),
            _ => (String::new(), false),
        }
    }

    fn protocol_in_effect(&self, p: Proto) -> ProtoSettings {
        let i = p.index();
        let stored_name = self.stored.names[i].as_deref().and_then(|n| stored_name_in_effect(p, n));
        let name_set = stored_name.is_some();
        let name = stored_name.unwrap_or_else(|| self.default_name(p));
        let stored_password = self.stored.passwords[i].as_deref().filter(|pw| password_ok(p, pw));
        let (password, password_from_uid) = match stored_password {
            Some(pw) => (string(pw), false),
            None => self.default_password(p, &name),
        };
        ProtoSettings {
            name: string(&name),
            password,
            name_set,
            password_set: stored_password.is_some(),
            password_from_uid,
        }
    }

    /// The settings in effect from what is stored and the defaults.
    fn derive(&mut self) {
        let s = &self.stored;
        let tx_power_set = s.tx_power_set && self.tx_levels.contains(&s.tx_power);
        self.settings = Settings {
            protocols: s.protocols.clone().unwrap_or_else(|| vec![self.default_protocol]),
            protocols_set: s.protocols.is_some(),
            enabled: !s.off,
            // the build default as the radio's levels are (dBm)
            tx_power: if tx_power_set { s.tx_power } else { self.tx_default as i8 },
            tx_power_set,
            per_protocol: Proto::ALL.map(|p| self.protocol_in_effect(p)),
        };
    }

    /// Store `stored` (erase the key if nothing is set).
    fn save(&self, stored: &Stored) -> Result<(), StorageError> {
        #[cfg(test)]
        if self.storage_fails {
            return Err(StorageError);
        }
        match stored.image() {
            None => plat().storage_erase(KEY),
            Some(b) => plat().storage_write(KEY, &b),
        }
    }

    fn load(&mut self) {
        let mut buf = [0u8; READ_MAX];
        let n = plat().storage_read(KEY, &mut buf).map_or(0, |n| n.min(READ_MAX));
        self.stored.read(&buf[..n], self.default_protocol);
        self.derive();
    }

    /// `stored` in effect: the settings derived from it, the driver told.
    fn put_in_effect(&mut self, stored: Stored) {
        self.stored = stored;
        self.derive();
        if let Some(cb) = self.on_change.as_mut() {
            cb();
        }
    }

    /// A change the caller is told the outcome of: stored, then in effect;
    /// if it cannot be stored, refused (the settings in effect stay what is
    /// stored, so a reboot does not bring back older ones).
    fn commit(&mut self, stored: Stored) -> Result<(), SettingsError> {
        if self.save(&stored).is_err() {
            logw!("BLE settings: not stored, not changed");
            return Err(SettingsError::NotStored);
        }
        self.put_in_effect(stored);
        Ok(())
    }

    /// A change whose caller cannot be told: in effect even if it cannot be
    /// stored (until the next start), so that turning Bluetooth off does take
    /// effect.
    fn apply(&mut self, stored: Stored) {
        if self.save(&stored).is_err() {
            logw!("BLE settings: not stored, in effect until the next start");
        }
        self.put_in_effect(stored);
    }

    /// The stored settings with `change` made.
    fn changed_stored(&self, change: impl FnOnce(&mut Stored)) -> Stored {
        let mut stored = self.stored.clone();
        change(&mut stored);
        stored
    }

    /// Advertise `protocols` (the primary one first): each one once, at most
    /// [`MAX_ADVERTISED`] (the list of [`parse_protocols`]).
    pub(crate) fn set_protocols(&mut self, protocols: &[Proto]) -> Result<(), SettingsError> {
        let list = protocol_list(protocols.iter().copied().map(Ok))?;
        self.commit(self.changed_stored(|s| s.protocols = Some(list)))
    }

    /// Advertise the build default protocol alone.
    pub(crate) fn reset_protocols(&mut self) -> Result<(), SettingsError> {
        self.commit(self.changed_stored(|s| s.protocols = None))
    }

    /// The name of `p`: for 9eSIM "9eSIM" + 6 hex digits, else 1 to
    /// [`NAME_MAX`] printable characters without '|'.
    pub(crate) fn set_name(&mut self, p: Proto, name: &str) -> Result<(), SettingsError> {
        let name = until_nul(name).as_bytes();
        if !name_ok(p, name) {
            return Err(if p == Proto::NineEsim { SettingsError::NineEsimName } else { SettingsError::Name });
        }
        self.commit(self.changed_stored(|s| s.names[p.index()] = Some(name.to_vec())))
    }

    /// Back to the default name of `p`.
    pub(crate) fn reset_name(&mut self, p: Proto) -> Result<(), SettingsError> {
        self.commit(self.changed_stored(|s| s.names[p.index()] = None))
    }

    /// The password of `p` (a protocol with one, [`Proto::has_password`]):
    /// 9eSIM 6 hex digits, BLE-eSIM 4 to [`PASSWORD_MAX`] printable characters
    /// without spaces.
    pub(crate) fn set_password(&mut self, p: Proto, password: &str) -> Result<(), SettingsError> {
        if !p.has_password() {
            return Err(SettingsError::NoPassword(p));
        }
        let password = until_nul(password).as_bytes();
        if !password_ok(p, password) {
            return Err(if p == Proto::NineEsim { SettingsError::NineEsimPassword } else { SettingsError::Password });
        }
        let mut password = password.to_vec();
        if p == Proto::NineEsim {
            password.make_ascii_uppercase();
        }
        self.commit(self.changed_stored(|s| s.passwords[p.index()] = Some(password)))
    }

    /// Back to the default password of `p` (a protocol with one).
    pub(crate) fn reset_password(&mut self, p: Proto) -> Result<(), SettingsError> {
        if !p.has_password() {
            return Err(SettingsError::NoPassword(p));
        }
        self.commit(self.changed_stored(|s| s.passwords[p.index()] = None))
    }

    /// The transmit power: one of [`SettingsStore::tx_levels`]; None: the
    /// build default.
    pub(crate) fn set_tx_power(&mut self, dbm: Option<i8>) -> Result<(), SettingsError> {
        let stored = match dbm {
            None => self.changed_stored(|s| s.tx_power_set = false),
            Some(d) if self.tx_levels.contains(&d) => self.changed_stored(|s| {
                s.tx_power = d;
                s.tx_power_set = true;
            }),
            Some(_) => return Err(SettingsError::TxPower),
        };
        self.commit(stored)
    }

    /// Turn Bluetooth on or off.
    pub(crate) fn set_enabled(&mut self, on: bool) {
        if self.stored.off != on {
            return; // already so
        }
        self.apply(self.changed_stored(|s| s.off = !on));
    }

    /// The 9eSIM rename command: the name becomes "9eSIM" + `digits` (6 hex
    /// digits), the password `password`; refused if it cannot be stored.
    /// (Other values are stored as given and, not being a 9eSIM name or
    /// password, leave the defaults in effect.)
    pub fn rename_nine_esim(&mut self, digits: &str, password: &str) -> Result<(), SettingsError> {
        let i = Proto::NineEsim.index();
        let mut name = [NINE_ESIM_PREFIX, until_nul(digits).as_bytes()].concat();
        name.truncate(NAME_MAX);
        let mut password = until_nul(password).as_bytes().to_vec();
        password.truncate(PASSWORD_MAX);
        self.commit(self.changed_stored(|s| {
            s.names[i] = Some(name);
            s.passwords[i] = Some(password);
        }))
    }

    /// Erase the stored settings (factory reset): back to the defaults.
    pub(crate) fn reset(&mut self) {
        let _ = plat().storage_erase(KEY);
        self.load();
        if let Some(cb) = self.on_change.as_mut() {
            cb();
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use alloc::string::ToString;
    use alloc::sync::Arc;
    use core::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;

    /// the tests share the platform's storage ("ble")
    pub(crate) static LOCK: Mutex<()> = Mutex::new(());

    /// A store with the tag the vectors were recorded with ("BLE-eSIM-ESP32-...").
    fn store() -> SettingsStore {
        let mut s = SettingsStore::default();
        s.set_name_tag("ESP32");
        s
    }

    fn fresh(stored: Option<&[u8]>, digits: Option<&str>, proto: Proto) -> SettingsStore {
        crate::platform::testing::init();
        match stored {
            Some(b) => plat().storage_write(KEY, b),
            None => plat().storage_erase(KEY),
        }
        .unwrap();
        let mut s = store();
        s.init(digits, proto);
        s
    }

    fn stored() -> Option<Vec<u8>> {
        crate::platform::storage_get(KEY)
    }

    #[test]
    fn default_names_tag() {
        let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
        crate::platform::testing::init();
        plat().storage_erase(KEY).unwrap();
        let names = |tag: &str| {
            let mut s = SettingsStore::default();
            s.set_name_tag(tag);
            s.init(Some("1a2b3c"), Proto::NineEsim);
            s.set_protocols(&[Proto::NineEsim, Proto::Linklan, Proto::EstkRed, Proto::BeeSim]).unwrap();
            plat().storage_erase(KEY).unwrap();
            let c = s.settings().clone();
            [Proto::NineEsim, Proto::Linklan, Proto::EstkRed, Proto::BeeSim].map(|p| c.protocol(p).name().to_string())
        };
        // no tag: the protocol's start and the address digits
        assert_eq!(names(""), ["9eSIM1A2B3C", "BLE-eSIM-1A2B3C", "ESTKme RED 1A2B3C", "BeeSIM-1A2B3C"]);
        // a name cannot have '|' or a control character; 23 characters at most
        assert_eq!(
            names("STM32|U5\n"),
            ["9eSIM1A2B3C", "BLE-eSIM-STM32U5-1A2B3C", "ESTKme RED STM32U5-1A2B", "BeeSIM-STM32U5-1A2B3C"]
        );
        assert_eq!(
            names("STM32\x07"),
            ["9eSIM1A2B3C", "BLE-eSIM-STM32-1A2B3C", "ESTKme RED STM32-1A2B3C", "BeeSIM-STM32-1A2B3C"]
        );
    }

    #[test]
    fn settings() {
        // bleapdu_test.py test_settings
        let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut s = fresh(None, Some("1a2b3c"), Proto::NineEsim);
        let c = s.settings();
        assert_eq!((c.primary(), c.protocols_set(), c.protocols()), (Proto::NineEsim, false, &[Proto::NineEsim][..]));
        assert_eq!(c.primary_settings().name(), "9eSIM1A2B3C");
        assert_eq!(c.primary_settings().password(), "C3B2A1");
        assert!(c.enabled() && !c.primary_settings().name_set() && !c.primary_settings().password_set());
        assert!(c.advertises(Proto::NineEsim) && !c.advertises(Proto::Estk));
        let list = parse_protocols("9esim,linklan,estk,estkred,beesim");
        assert!(list.unwrap_err().to_string().contains("at most 4"));
        assert!(parse_protocols("estk,estk").unwrap_err().to_string().contains("once"));
        assert_eq!(parse_protocols("nfc"), Err(SettingsError::ProtocolList));
        assert_eq!(parse_protocols(","), Err(SettingsError::ProtocolList));
        assert_eq!(s.set_protocols(&[Proto::Estk, Proto::Estk]), Err(SettingsError::RepeatedProtocol));
        assert_eq!(s.set_protocols(&[]), Err(SettingsError::ProtocolList));
        assert_eq!(stored(), None);
        s.set_protocols(&parse_protocols("linklan,estkred,beesim,9esim").unwrap()).unwrap();
        let c = s.settings().clone();
        assert_eq!(c.protocols(), [Proto::Linklan, Proto::EstkRed, Proto::BeeSim, Proto::NineEsim]);
        assert!(c.primary_settings().name().starts_with("BLE-eSIM-ESP32-1A2B3C"));
        assert_eq!(c.protocol(Proto::EstkRed).name(), "ESTKme RED ESP32-1A2B3C");
        assert_eq!(c.protocol(Proto::BeeSim).name(), "BeeSIM-ESP32-1A2B3C");
        assert_eq!(c.protocol(Proto::EstkRed).password(), "");
        assert_eq!(c.protocol(Proto::NineEsim).password(), "C3B2A1");
        // the 9eSIM default password follows the name (last 6 reversed)
        s.set_name(Proto::NineEsim, "9eSIMab12cd").unwrap();
        assert_eq!(s.settings().protocol(Proto::NineEsim).password(), "DC21BA");
        s.reset_name(Proto::NineEsim).unwrap();
        assert_eq!(s.settings().protocol(Proto::NineEsim).password(), "C3B2A1");
        s.set_name(Proto::EstkRed, "ESTKme RED bench").unwrap();
        let e = s.set_password(Proto::EstkRed, "abcd1234").unwrap_err();
        assert!(e.to_string().contains("no password"));
        assert_eq!(s.reset_password(Proto::BeeSim), Err(SettingsError::NoPassword(Proto::BeeSim)));
        s.set_password(Proto::NineEsim, "0a0b0c").unwrap();
        assert_eq!(s.set_name(Proto::NineEsim, "no-hex-suffix"), Err(SettingsError::NineEsimName));
        assert!(s.set_name(Proto::Estk, "a|b").is_err());
        assert!(s.set_name(Proto::Estk, "").is_err());
        assert!(s.set_name(Proto::Estk, "123456789012345678901234").is_err());
        assert!(s.set_password(Proto::Linklan, "abc").is_err());
        assert!(s.set_password(Proto::Linklan, "with space").is_err());
        s.set_password(s.settings().primary(), "secret43").unwrap();
        assert_eq!(s.settings().primary_settings().password(), "secret43");
        // stored: a new start has them
        let mut s = fresh(stored().as_deref(), Some("1A2B3C"), Proto::NineEsim);
        let c = s.settings().clone();
        assert_eq!(c.protocols(), [Proto::Linklan, Proto::EstkRed, Proto::BeeSim, Proto::NineEsim]);
        assert_eq!(c.protocol(Proto::EstkRed).name(), "ESTKme RED bench");
        assert_eq!(c.primary_settings().password(), "secret43");
        assert_eq!(c.protocol(Proto::NineEsim).password(), "0A0B0C");
        s.reset_protocols().unwrap();
        assert_eq!(s.settings().protocols(), [Proto::NineEsim]);
        assert!(!s.settings().protocols_set());
        assert_eq!(s.settings().primary_settings().password(), "0A0B0C");
        // the image
        assert_eq!(
            stored().unwrap(),
            [&b"BLC2\x00\x80\x00\x00\x060A0B0C\x00\x08secret43\x00\x00\x10ESTKme RED bench\x00\x00\x00"[..]].concat()
        );
        s.reset();
        assert_eq!(stored(), None);
        assert_eq!(s.settings().primary_settings().password(), "C3B2A1");
    }

    #[test]
    fn migration() {
        // bleapdu_test.py test_migration
        let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let s = fresh(Some(b"BLC1\x80\x0b9eSIMABCDEF\x06FEDCBA"), Some("1A2B3C"), Proto::Linklan);
        let c = s.settings();
        assert!(c.primary() == Proto::NineEsim && c.protocols_set());
        assert_eq!((c.primary_settings().name(), c.primary_settings().password()), ("9eSIMABCDEF", "FEDCBA"));
        let mut s = fresh(Some(b"BLC1\x40\x0eBLE-eSIM-bench\x09longpass1"), Some("1A2B3C"), Proto::Linklan);
        let c = s.settings();
        assert!(!c.enabled() && c.primary() == Proto::Linklan && !c.protocols_set());
        assert_eq!((c.primary_settings().name(), c.primary_settings().password()), ("BLE-eSIM-bench", "longpass1"));
        s.set_enabled(true);
        s.set_protocols(&[Proto::NineEsim, Proto::Linklan]).unwrap();
        assert_eq!(s.settings().protocol(Proto::Linklan).name(), "BLE-eSIM-bench");
        assert_eq!(s.settings().primary_settings().name(), "9eSIM1A2B3C");
        // the first format: its 9eSIM name is "9eSIM" + the digits
        let s = fresh(Some(b"ABCDEF123456"), None, Proto::NineEsim);
        assert_eq!(s.settings().primary_settings().name(), "9eSIMABCDEF");
        assert!(s.settings().primary_settings().name_set());
        assert_eq!(s.settings().primary_settings().password(), "123456");
        let s = fresh(Some(b"ABCDEX123456"), None, Proto::NineEsim);
        assert_eq!(s.settings().primary_settings().name(), "9eSIM000000");
        // BLC1 with a TX power
        let mut s = store();
        s.set_tx_levels(&[-12, 0, 9], 0);
        plat().storage_write(KEY, b"BLC1\x81\x00\x04abcd\x89").unwrap();
        s.init(None, Proto::NineEsim);
        let c = s.settings();
        assert_eq!((c.tx_power(), c.tx_power_set(), c.primary()), (9, true, Proto::Linklan));
        assert_eq!(c.primary_settings().password(), "abcd");
        // a longer value than the buffer is not read beyond it
        let mut big = b"BLC2\x00\x80\x00".to_vec();
        big.extend_from_slice(&[0xFF; 300]);
        let s = fresh(Some(&big), None, Proto::NineEsim);
        assert_eq!(s.settings().protocols(), [Proto::NineEsim]);
        plat().storage_erase(KEY).unwrap();
    }

    /// The 9eSIM names: "9eSIM" + 6 hex digits only (what stock NekokoLPA2
    /// lists); stored names of the older forms keep their digits.
    #[test]
    fn nine_esim_names() {
        let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
        // the default
        let mut s = fresh(None, Some("0a1b2c"), Proto::NineEsim);
        assert_eq!(s.settings().primary_settings().name(), "9eSIM0A1B2C");
        assert_eq!(s.settings().primary_settings().password(), "C2B1A0");
        // only "9eSIM" + 6 hex digits are taken, the digits in either case
        for bad in
            ["ESP32-eUICC-ABCDEF", "abcdef", "9eSIMABCDE", "9eSIMABCDEFA", "9esimABCDEF", "9eSIMABCDEG", "x9eSIMABCDEF"]
        {
            assert_eq!(s.set_name(Proto::NineEsim, bad), Err(SettingsError::NineEsimName), "{bad}");
        }
        assert!(SettingsError::NineEsimName.to_string().contains("9eSIM and 6 hex digits"));
        assert_eq!(stored(), None);
        s.set_name(Proto::NineEsim, "9eSIMab12CD").unwrap();
        assert_eq!(s.settings().primary_settings().name(), "9eSIMab12CD");
        // the primary's name when 9eSIM is the primary protocol
        assert_eq!(s.set_name(s.settings().primary(), "Card"), Err(SettingsError::NineEsimName));
        // other protocols' names are free
        s.set_name(Proto::Linklan, "ESP32-eUICC-ABCDEF").unwrap();
        assert_eq!(s.settings().protocol(Proto::Linklan).name(), "ESP32-eUICC-ABCDEF");
        // stored names of the older forms: "9eSIM" + their last 6 characters, identity unchanged
        for (name, effective) in [
            (String::from("ESP32-eUICC-ABCDEF"), "9eSIMABCDEF"),
            (String::from("My card 12ab34"), "9eSIM12ab34"),
            (String::from("abcdef"), "9eSIMabcdef"),
        ] {
            let image =
                [&b"BLC2\x00\x80\x00"[..], &[name.len() as u8], name.as_bytes(), &[0; 2 * Proto::COUNT - 1]].concat();
            let s = fresh(Some(&image), Some("1A2B3C"), Proto::NineEsim);
            let q = s.settings().protocol(Proto::NineEsim);
            assert_eq!((q.name(), q.name_set()), (effective, true), "{name}");
            let digits: String = effective[5..].chars().rev().map(|c| c.to_ascii_uppercase()).collect();
            assert_eq!(q.password(), digits, "{name}");
            assert_eq!(stored().unwrap(), image, "not rewritten when read");
        }
        // not ending in 6 hex digits, or not a valid name of the older form: the default
        for name in ["ESP32-eUICC-ABCDEX", "a|b123456", "12345"] {
            let image =
                [&b"BLC2\x00\x80\x00"[..], &[name.len() as u8], name.as_bytes(), &[0; 2 * Proto::COUNT - 1]].concat();
            let s = fresh(Some(&image), Some("1A2B3C"), Proto::NineEsim);
            let q = s.settings().protocol(Proto::NineEsim);
            assert_eq!((q.name(), q.name_set()), ("9eSIM1A2B3C", false), "{name}");
        }
        // the old default name, from the BLC1 format
        let s = fresh(Some(b"BLC1\x80\x12ESP32-eUICC-FEDCBA\x00"), None, Proto::Linklan);
        assert_eq!(s.settings().primary_settings().name(), "9eSIMFEDCBA");
        assert_eq!(s.settings().primary_settings().password(), "ABCDEF");
        // the rename command: "9eSIM" + the digits, whatever the name was
        let mut s = fresh(
            Some(&[&b"BLC2\x00\x80\x00\x12"[..], b"ESP32-eUICC-ABCDEF", &[0; 9]].concat()),
            None,
            Proto::NineEsim,
        );
        s.rename_nine_esim("00FF00", "AAAAAA").unwrap();
        assert_eq!(s.settings().primary_settings().name(), "9eSIM00FF00");
        assert_eq!(s.settings().primary_settings().password(), "AAAAAA");
        assert_eq!(&stored().unwrap()[..23], b"BLC2\x00\x80\x00\x0b9eSIM00FF00\x06AAA");
        plat().storage_erase(KEY).unwrap();
    }

    #[test]
    fn tx_power_callback_rename() {
        let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
        crate::platform::testing::init();
        plat().storage_erase(KEY).unwrap();
        let mut s = store();
        assert!(s.settings().protocols().is_empty());
        s.set_tx_levels(&[-12, -6, 0, 3, 9], -6);
        s.init(Some("abcdef"), Proto::Linklan);
        assert_eq!(s.settings().primary(), Proto::Linklan);
        assert_eq!(s.settings().primary_settings().name(), "BLE-eSIM-ESP32-ABCDEF");
        let (pw, uid) = linklan_password(&DeviceId { mac: [0x28, 0x84, 0x85, 0x86, 0x85, 0x58], unique_id: None });
        let q = s.settings().primary_settings();
        assert_eq!((q.password(), q.password_from_uid()), (pw.as_str(), uid));
        assert_eq!((s.tx_levels(), s.tx_default()), (&[-12i8, -6, 0, 3, 9][..], -6));
        assert_eq!((s.settings().tx_power(), s.settings().tx_power_set()), (-6, false));
        let n = Arc::new(AtomicUsize::new(0));
        let n2 = n.clone();
        s.on_change(move || {
            n2.fetch_add(1, Ordering::SeqCst);
        });
        assert_eq!(s.set_tx_power(Some(4)), Err(SettingsError::TxPower));
        assert_eq!(n.load(Ordering::SeqCst), 0);
        s.set_tx_power(Some(3)).unwrap();
        assert_eq!((s.settings().tx_power(), s.settings().tx_power_set()), (3, true));
        assert_eq!(stored().unwrap(), [b"BLC2\x04\x83\x00".as_slice(), &[0u8; 10]].concat());
        s.set_tx_power(None).unwrap();
        assert_eq!(s.settings().tx_power(), -6);
        assert_eq!(stored(), None);
        s.set_enabled(true); // no change: no callback
        assert_eq!(n.load(Ordering::SeqCst), 2);
        s.set_enabled(false);
        assert!(!s.settings().enabled());
        assert_eq!(stored().unwrap()[4..6], [0x01, 0x83]); // the TX power stays in the image

        // the 9eSIM rename command
        s.rename_nine_esim("ABCDEF", "123456").unwrap();
        let q = s.settings().protocol(Proto::NineEsim);
        assert_eq!((q.name(), q.password()), ("9eSIMABCDEF", "123456"));
        s.set_name(Proto::NineEsim, "9eSIM1A2B3C").unwrap();
        s.rename_nine_esim("00FF00", "AAAAAA").unwrap();
        assert_eq!(s.settings().protocol(Proto::NineEsim).name(), "9eSIM00FF00");
        s.reset();
        assert_eq!(n.load(Ordering::SeqCst), 7);
        assert!(s.settings().enabled());
    }

    /// A change that cannot be stored is refused when the caller can be told
    /// (the settings in effect stay what is stored); one whose caller cannot
    /// (Bluetooth off) takes effect until the next start.
    #[test]
    fn storage_failures() {
        let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut s = fresh(None, Some("1a2b3c"), Proto::Linklan);
        s.set_tx_levels(&[0, 9], 0);
        s.set_password(Proto::Linklan, "secret1").unwrap();
        s.set_name(Proto::Linklan, "BLE-eSIM-bench").unwrap();
        s.set_protocols(&[Proto::Linklan, Proto::NineEsim]).unwrap();
        let n = Arc::new(AtomicUsize::new(0));
        let n2 = n.clone();
        s.on_change(move || {
            n2.fetch_add(1, Ordering::SeqCst);
        });
        let before = (stored(), s.settings().clone());
        s.storage_fails = true;
        assert_eq!(s.set_password(Proto::Linklan, "secret2"), Err(SettingsError::NotStored));
        assert_eq!(s.reset_password(Proto::Linklan), Err(SettingsError::NotStored));
        assert_eq!(s.set_name(Proto::Linklan, "BLE-eSIM-x"), Err(SettingsError::NotStored));
        assert_eq!(s.set_protocols(&[Proto::NineEsim]), Err(SettingsError::NotStored));
        assert_eq!(s.set_tx_power(Some(9)), Err(SettingsError::NotStored));
        assert_eq!(s.rename_nine_esim("ABCDEF", "123456"), Err(SettingsError::NotStored));
        // the resets too: the console can tell (before, they took effect until the next start)
        assert_eq!(s.reset_name(Proto::Linklan), Err(SettingsError::NotStored));
        assert_eq!(s.reset_protocols(), Err(SettingsError::NotStored));
        assert_eq!((stored(), s.settings().clone()), before, "nothing changed");
        assert_eq!(n.load(Ordering::SeqCst), 0, "no re-advertising");
        assert_eq!(s.settings().protocol(Proto::Linklan).password(), "secret1");
        s.set_enabled(false);
        assert!(!s.settings().enabled() && stored() == before.0);
        assert_eq!(n.load(Ordering::SeqCst), 1);
        s.storage_fails = false;
        s.set_enabled(true);
        assert!(s.settings().enabled());
        // the BT address digits of an earlier start do not stay
        s.init(None, Proto::NineEsim);
        assert_eq!(s.settings().protocol(Proto::NineEsim).name(), "9eSIM000000");
        plat().storage_erase(KEY).unwrap();
    }

    #[test]
    fn protocols() {
        assert_eq!("ble-esim".parse(), Ok(Proto::Linklan));
        assert_eq!("bee".parse(), Ok(Proto::BeeSim));
        assert_eq!("estk-red".parse(), Ok(Proto::EstkRed));
        assert_eq!("estkred".parse(), Ok(Proto::EstkRed));
        assert_eq!("Estk".parse::<Proto>(), Err(UnknownProto));
        for p in Proto::ALL {
            assert_eq!(p.id().parse(), Ok(p));
            assert_eq!(Proto::try_from(p as u8), Ok(p));
        }
        assert_eq!(Proto::try_from(5), Err(UnknownProto));
        assert_eq!((Proto::EstkRed.id(), Proto::EstkRed.label()), ("estkred", "ESTKme RED"));
        assert_eq!(format!("{} {}", Proto::NineEsim, Proto::Linklan), "9eSIM BLE-eSIM");
        assert!(Proto::Linklan.has_password() && !Proto::BeeSim.has_password());
        assert_eq!(parse_protocols(" bee, estk-red\0nfc"), Ok(vec![Proto::BeeSim, Proto::EstkRed]));
    }

    /// The settings as testdata/blecfg/gen.py prints them from the C struct.
    fn dump(c: &Settings) -> String {
        fn part(q: &ProtoSettings) -> String {
            format!(
                "|{}|{}|{}|{}|{}",
                q.name(),
                q.password(),
                u8::from(q.name_set()),
                u8::from(q.password_set()),
                u8::from(q.password_from_uid())
            )
        }
        let protocols: Vec<String> = c.protocols().iter().map(|&p| format!("{}", p as u8)).collect();
        let mut s = format!(
            "proto={} enabled={} tx={} txset={} protoset={} protos={}",
            c.primary() as u8,
            u8::from(c.enabled()),
            c.tx_power(),
            u8::from(c.tx_power_set()),
            u8::from(c.protocols_set()),
            protocols.join(",")
        );
        s += &part(c.primary_settings());
        for p in Proto::ALL {
            s += &part(c.protocol(p));
        }
        s
    }

    /// A C API call of the vectors: its argument (None: NULL); "-" (and NULL)
    /// restore the default.
    fn arg(v: &str) -> Option<&str> {
        (v != "<null>").then_some(v)
    }

    fn is_reset(v: Option<&str>) -> bool {
        v.is_none_or(|v| v == "-")
    }

    /// The C API's default protocol argument: an out-of-range value is BLE-eSIM.
    fn proto_arg(v: &str) -> Proto {
        u8::try_from(v.parse::<i32>().unwrap()).ok().and_then(|v| Proto::try_from(v).ok()).unwrap_or(Proto::Linklan)
    }

    /// Differential vectors from the C library (testdata/blecfg/vectors.txt,
    /// made by testdata/blecfg/gen.py): the same operations give the same
    /// results, settings and stored bytes.  The 9eSIM name rule changed since
    /// (only "9eSIM" + 6 hex digits): the expectations involving it follow
    /// the new rule.
    #[test]
    fn differential_c() {
        let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
        crate::platform::testing::init();
        let text = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/blecfg/vectors.txt"));
        let mut s = store();
        let mut n = 0;
        for line in text.lines() {
            let f: Vec<&str> = line.split('\t').collect();
            match f[0] {
                "store" => {
                    if f[1] == "-" {
                        plat().storage_erase(KEY).unwrap();
                    } else {
                        plat().storage_write(KEY, &hex::decode(f[1]).unwrap()).unwrap();
                    }
                    s = store();
                }
                "levels" => {
                    let lv: Vec<i8> =
                        if f[1].is_empty() { vec![] } else { f[1].split(',').map(|v| v.parse().unwrap()).collect() };
                    s.set_tx_levels(&lv, f[2].parse().unwrap());
                }
                "init" => s.init(arg(f[1]), proto_arg(f[2])),
                "op" => {
                    let a = f.get(3).copied().and_then(arg);
                    let proto = |v: &str| Proto::try_from(v.parse::<u8>().unwrap()).unwrap();
                    let r: Result<(), String> = match f[1] {
                        "proto" if is_reset(a) => s.reset_protocols().map_err(|e| e.to_string()),
                        "proto" => {
                            parse_protocols(a.unwrap()).and_then(|l| s.set_protocols(&l)).map_err(|e| e.to_string())
                        }
                        "name" | "name_for" => {
                            let p = if f[1] == "name" { s.settings().primary() } else { proto(f[2]) };
                            if is_reset(a) {
                                s.reset_name(p).map_err(|e| e.to_string())
                            } else {
                                s.set_name(p, a.unwrap()).map_err(|e| e.to_string())
                            }
                        }
                        "password" | "password_for" => {
                            let p = if f[1] == "password" { s.settings().primary() } else { proto(f[2]) };
                            let r = if is_reset(a) { s.reset_password(p) } else { s.set_password(p, a.unwrap()) };
                            r.map_err(|e| e.to_string())
                        }
                        "tx" => {
                            const C_DEFAULT: i32 = 1000; // EUICC_BLE_TX_DEFAULT
                            let dbm: i32 = f[2].parse().unwrap();
                            let dbm = if dbm == C_DEFAULT { Ok(None) } else { i8::try_from(dbm).map(Some) };
                            dbm.map_err(|_| SettingsError::TxPower)
                                .and_then(|d| s.set_tx_power(d))
                                .map_err(|_| String::from("-1"))
                        }
                        "enabled" => {
                            s.set_enabled(f[2] == "1");
                            Ok(())
                        }
                        "9esim" => s.rename_nine_esim(f[2], f.get(3).copied().unwrap_or("")).map_err(|e| e.to_string()),
                        "reset" => {
                            s.reset();
                            Ok(())
                        }
                        o => panic!("{o}"),
                    };
                    let want = f.last().unwrap();
                    match r {
                        Ok(()) => assert_eq!(*want, "OK", "{line}"),
                        Err(e) => assert_eq!(*want, format!("ERR {e}"), "{line}"),
                    }
                }
                "stored" => {
                    let got = stored().map(hex::encode).unwrap_or("-".into());
                    assert_eq!(got, f[1].to_lowercase(), "{line}");
                }
                "cfg" => {
                    assert_eq!(dump(s.settings()), f[1], "{line}");
                    n += 1;
                }
                "linklan" => {
                    let mac: [u8; 6] = hex::decode(f[1]).unwrap().try_into().unwrap();
                    let uid: [u8; 16] = hex::decode(f[2]).unwrap().try_into().unwrap();
                    // an all-zero ID: the chip has none
                    let unique_id = (uid != [0; 16]).then_some(uid);
                    let (pw, from_uid) = linklan_password(&DeviceId { mac, unique_id });
                    assert_eq!((pw.as_str(), u8::from(from_uid)), (f[3], f[4].parse().unwrap()), "{line}");
                }
                _ => {}
            }
        }
        plat().storage_erase(KEY).unwrap();
        assert!(n > 30, "{n} vectors");
    }
}

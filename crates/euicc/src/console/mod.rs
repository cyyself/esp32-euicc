//! Text commands for provisioning, shared by the firmware's serial console and
//! the host shell.  Every reply ends with a line "OK" or "ERR <reason>",
//! except the one-line replies of "eid", "version" and "aram".
//!
//! ```text
//!   id                                    identity summary
//!   version                               "version <the build's commits>" (crate::version)
//!   eid                                   "EID <32 hex digits>"
//!   aram                                  the ARA-M rules in use (or "ARA-M off")
//!   aram on|off                           turn ARA-M on or off
//!   aram <sha1>[,<sha1>|*|community...]|-   the hashes of the rules ("-": the build's)
//!   prov begin                            start a new identity (staged in RAM)
//!   prov put <set> ci|eum|euicc <hex>     append DER bytes to a certificate
//!   prov put <set> sk <hex>               import the 32-byte eUICC private key
//!   prov keygen <set> nist|brp            generate the private key on the card;
//!                                         prints "PUB <uncompressed point>"
//!   prov commit                           validate, store and activate
//!   prov abort                            drop the staged identity
//!   prov default                          back to the built-in SGP.26 identity
//!   ble                                   BLE state, protocol, name and password
//!   ble on|off                            turn Bluetooth on or off
//!   ble txpower <dBm>|-                   transmit power ("-": the default)
//!   stk                                   SIM Toolkit menu state
//!   stk on|off                            turn the board's SIM Toolkit menu on or off
//!                                         (off: the profile's toolkit applets' menu)
//!   ble protocol 9esim|linklan|-          ("-": back to the default)
//!   ble name <name>|-
//!   ble password <password>|-
//! ```

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use freeeuicc::identity::{IdentityError, ProvisioningField};

use crate::ble::{self, Proto, Settings};
use crate::board::{BoardCard, MenuSettingError, StkMenu};
use crate::crypto;
use crate::platform::{board, Hex};
use crate::{Curve, Euicc};

/// The size of the reply buffer of the firmware and the host shell: a reply
/// is at most one byte shorter.
pub const CONSOLE_MAX: usize = 4096;
/// The error texts of `prov` and `ble` are cut to one byte less than these.
const PROV_ERROR_MAX: usize = 128;
const BLE_ERROR_MAX: usize = 200;
/// `ble txpower 1000` also means the default (as earlier firmware accepted it).
const TX_DEFAULT: i64 = 1000;
/// The most bytes one `prov put` line carries.
const PUT_MAX: usize = 600;
/// The room the list of transmit power levels leaves for one more level.
const LEVEL_TEXT_MAX: usize = 6;

/// The reply being written: at most `max - 1` bytes, one less than the reply
/// buffer of `max` bytes; a reply that does not fit is cut on a character
/// boundary, and nothing follows the cut.
struct Reply {
    text: String,
    max: usize,
    cut: bool,
}

impl Reply {
    fn new(max: usize) -> Reply {
        Reply { text: String::new(), max, cut: false }
    }

    fn push(&mut self, s: &str) {
        if self.cut {
            return;
        }
        let room = self.max.saturating_sub(self.text.len() + 1);
        if s.len() <= room {
            self.text.push_str(s);
            return;
        }
        let mut k = room;
        while !s.is_char_boundary(k) {
            k -= 1;
        }
        self.text.push_str(&s[..k]);
        self.cut = true; // a shorter text after it would leave a gap
    }

    /// `write!` into the reply, which never fails (it is cut instead).
    fn write_fmt(&mut self, args: fmt::Arguments<'_>) {
        let _ = fmt::Write::write_fmt(self, args);
    }

    fn into_string(self) -> String {
        self.text
    }
}

impl fmt::Write for Reply {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.push(s);
        Ok(())
    }
}

/// The argument a command takes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Arguments {
    None,
    Optional,
    Required,
}

/// A handler: writes the command's reply; Err: the reason it failed.
type Handler = fn(&mut Euicc, &mut Reply, &str) -> Result<(), String>;

/// A console command of the core.
struct Command {
    name: &'static str,
    arguments: Arguments,
    /// the reply ends with "OK" when the command succeeds
    confirms: bool,
    run: Handler,
}

const COMMANDS: [Command; 7] = [
    Command { name: "id", arguments: Arguments::None, confirms: true, run: show_id },
    Command { name: "prov", arguments: Arguments::Required, confirms: true, run: provision },
    Command { name: "ble", arguments: Arguments::Optional, confirms: true, run: ble_settings },
    Command { name: "stk", arguments: Arguments::Optional, confirms: true, run: stk_settings },
    // these reply without an "OK" line
    Command { name: "eid", arguments: Arguments::None, confirms: false, run: show_eid },
    Command { name: "version", arguments: Arguments::None, confirms: false, run: show_version },
    Command { name: "aram", arguments: Arguments::Optional, confirms: false, run: show_aram },
];

impl Command {
    /// The command of a line and its argument text; None if the line is not
    /// a command of the core.
    fn parse(line: &str) -> Option<(&'static Command, &str)> {
        let (name, argument) = match line.split_once(' ') {
            Some((name, argument)) => (name, Some(argument)),
            None => (line, None),
        };
        let command = COMMANDS.iter().find(|c| c.name == name)?;
        match (command.arguments, argument) {
            (Arguments::None | Arguments::Optional, None) => Some((command, "")),
            (Arguments::Optional | Arguments::Required, Some(a)) => Some((command, a)),
            _ => None,
        }
    }
}

fn hex_value(c: u8) -> Option<u8> {
    char::from(c).to_digit(16).map(|d| d as u8)
}

/// Hex text (up to a space or the end) as bytes; None on an odd length, a
/// character that is not a hex digit or more than `max` bytes.  The bytes
/// (a private key's) are decoded into memory of their size, which a failure
/// wipes: no copy of them is left in the heap.
fn unhex(s: &[u8], max: usize) -> Option<Vec<u8>> {
    let text = s.split(|&c| c == b' ').next().unwrap_or(&[]);
    if text.len() % 2 != 0 || text.len() / 2 > max {
        return None;
    }
    let mut d = Vec::with_capacity(text.len() / 2);
    for pair in text.chunks_exact(2) {
        match (hex_value(pair[0]), hex_value(pair[1])) {
            (Some(a), Some(b)) => d.push(a << 4 | b),
            _ => {
                wipe(&mut d);
                return None;
            }
        }
    }
    Some(d)
}

/// Overwrites `d` with zeros (also when it is freed right after).
fn wipe(d: &mut [u8]) {
    d.fill(0);
    core::hint::black_box(d);
}

/// An error text cut to at most `max - 1` bytes, on a character boundary.
fn truncated(mut e: String, max: usize) -> String {
    if e.len() >= max {
        let mut k = max - 1;
        while !e.is_char_boundary(k) {
            k -= 1;
        }
        e.truncate(k);
    }
    e
}

/// A decimal number as `strtol(v, &end, 10)` reads it when it reads all of
/// `v` (leading white space and a sign allowed; saturating as strtol does);
/// None if `v` is not only a number.
fn parse_decimal(v: &[u8]) -> Option<i64> {
    // white space as isspace() has it: also vertical tab and form feed
    const SPACE: &[u8] = b" \t\n\r\x0B\x0C";
    let start = v.iter().position(|c| !SPACE.contains(c)).unwrap_or(v.len());
    let (negative, digits) = match v[start..].split_first() {
        Some((b'-', rest)) => (true, rest),
        Some((b'+', rest)) => (false, rest),
        _ => (false, &v[start..]),
    };
    if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    // accumulated with its sign: -9223372036854775808 is a number of i64
    let x = digits.iter().fold(0i64, |x, &c| {
        let d = i64::from(c - b'0');
        let x = x.saturating_mul(10);
        if negative {
            x.saturating_sub(d)
        } else {
            x.saturating_add(d)
        }
    });
    Some(x)
}

fn curve_name(c: Curve) -> &'static str {
    match c {
        Curve::NistP256 => "NIST P-256",
        Curve::BrpP256 => "brainpoolP256r1",
    }
}

// ------------------------------------------------------------------ id, eid, aram

fn show_id(card: &mut Euicc, out: &mut Reply, _: &str) -> Result<(), String> {
    write_identity(card, out);
    Ok(())
}

fn write_identity(card: &Euicc, out: &mut Reply) {
    let [a, b, c, d, e, f] = board().device_id().mac;
    writeln!(out, "MAC {a:02X}:{b:02X}:{c:02X}:{d:02X}:{e:02X}:{f:02X}");
    let kind = if card.is_provisioned() { "provisioned" } else { "SGP.26 test identity (built in)" };
    writeln!(out, "identity: {kind}");
    writeln!(out, "EID {}", Hex(&card.eid()));
    for (i, c) in card.identity_sets().iter().enumerate() {
        let fingerprint = crypto::sha256(&c.euicc_certificate);
        writeln!(
            out,
            "set {}: {}, CI {}, eUICC certificate SHA-256 {}...",
            i,
            curve_name(c.curve),
            Hex(&c.ci_ski),
            Hex(&fingerprint[..8])
        );
    }
}

fn show_version(_: &mut Euicc, out: &mut Reply, _: &str) -> Result<(), String> {
    writeln!(out, "version {}", crate::version());
    Ok(())
}

fn show_eid(card: &mut Euicc, out: &mut Reply, _: &str) -> Result<(), String> {
    writeln!(out, "EID {}", Hex(&card.eid()));
    Ok(())
}

fn show_aram(card: &mut Euicc, out: &mut Reply, a: &str) -> Result<(), String> {
    match a {
        "on" | "off" => card.aram_set_enabled(a == "on").map_err(|e| alloc::format!("aram: {e}"))?,
        "" => {}
        list => {
            let list = if list == "-" { "" } else { list };
            card.set_aram_hashes(list).map_err(|e| alloc::format!("aram: {e}"))?;
        }
    }
    if !card.aram_enabled() {
        writeln!(out, "ARA-M off");
        return Ok(());
    }
    let list = card.aram_hashes();
    writeln!(out, "ARA-M rules: '{list}' ('*' = all apps, 'community' = the LPA apps' keys: EasyEUICC, NekokoLPA, ESTKme, eSIM.me)");
    Ok(())
}

// ------------------------------------------------------------------ prov

/// A certificate or the key of a credential set, in the order of
/// `identity_prov_append`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Field {
    Ci = 0,
    Eum = 1,
    Euicc = 2,
    PrivateKey = 3,
}

impl Field {
    /// The field's word on the command line, with its space.
    const WORDS: [(&'static str, Field); 4] =
        [("ci ", Field::Ci), ("eum ", Field::Eum), ("euicc ", Field::Euicc), ("sk ", Field::PrivateKey)];
}

/// A `prov` command.
#[derive(Debug, PartialEq, Eq)]
enum Provisioning {
    Begin,
    Abort,
    Commit,
    Default,
    Keygen { set: usize, curve: Curve },
    Put { set: usize, field: Field, data: Vec<u8> },
}

/// "<set digit> <rest>" after `prefix`: the set and the rest.
fn set_and_rest<'a>(a: &'a str, prefix: &str) -> Option<(usize, &'a str)> {
    let rest = a.strip_prefix(prefix)?;
    match rest.as_bytes() {
        [d, b' ', ..] if d.is_ascii_digit() => Some((usize::from(d - b'0'), &rest[2..])),
        _ => None,
    }
}

impl Provisioning {
    fn parse(a: &str) -> Result<Provisioning, String> {
        match a {
            "begin" => return Ok(Provisioning::Begin),
            "abort" => return Ok(Provisioning::Abort),
            "commit" => return Ok(Provisioning::Commit),
            "default" => return Ok(Provisioning::Default),
            _ => {}
        }
        if let Some((set, curve)) = set_and_rest(a, "keygen ") {
            let curve = match curve {
                "nist" => Curve::NistP256,
                "brp" => Curve::BrpP256,
                _ => return Err("curve must be nist or brp".into()),
            };
            return Ok(Provisioning::Keygen { set, curve });
        }
        if let Some((set, rest)) = set_and_rest(a, "put ") {
            let Some(&(word, field)) = Field::WORDS.iter().find(|(w, _)| rest.starts_with(w)) else {
                return Err("field must be ci, eum, euicc or sk".into());
            };
            return match unhex(&rest.as_bytes()[word.len()..], PUT_MAX).filter(|d| !d.is_empty()) {
                Some(data) => Ok(Provisioning::Put { set, field, data }),
                None => Err(alloc::format!("bad hex data (at most {PUT_MAX} bytes per line)")),
            };
        }
        Err("usage: prov begin|put|keygen|commit|abort|default".into())
    }
}

/// An identity error as the console says it: how to start provisioning, if
/// none was started.
fn identity_error(e: IdentityError) -> String {
    match e {
        IdentityError::NotProvisioning => "no provisioning in progress (prov begin)".into(),
        e => alloc::format!("{e}"),
    }
}

fn provision(card: &mut Euicc, out: &mut Reply, a: &str) -> Result<(), String> {
    let done = match Provisioning::parse(a) {
        Err(e) => Err(e),
        Ok(Provisioning::Begin) => {
            card.identity_begin();
            Ok(())
        }
        Ok(Provisioning::Abort) => {
            card.identity_abort();
            Ok(())
        }
        Ok(Provisioning::Commit) => card.identity_commit().map_err(identity_error).map(|()| write_identity(card, out)),
        Ok(Provisioning::Default) => {
            card.use_builtin_identity().map_err(identity_error).map(|()| write_identity(card, out))
        }
        Ok(Provisioning::Keygen { set, curve }) => card
            .identity_generate_key(set, curve)
            .map_err(identity_error)
            .map(|public| writeln!(out, "PUB {}", Hex(&public[..]))),
        Ok(Provisioning::Put { set, field, mut data }) => {
            let field = ProvisioningField::ALL[field as usize];
            let r = card.identity_put(set, field, &data).map_err(identity_error);
            wipe(&mut data); // a key's bytes do not stay in the heap
            r
        }
    };
    done.map_err(|e| truncated(e, PROV_ERROR_MAX))
}

// ------------------------------------------------------------------ ble

/// The transmit power `ble txpower` asks for.
#[derive(Debug, PartialEq, Eq)]
enum TxPowerSetting {
    /// "-" or [`TX_DEFAULT`]: the radio's default
    Default,
    /// a level, dBm
    Dbm(i8),
    /// not a number, or out of range
    Invalid,
}

impl TxPowerSetting {
    fn parse(v: &str) -> TxPowerSetting {
        if v == "-" {
            return TxPowerSetting::Default;
        }
        match parse_decimal(v.as_bytes()) {
            Some(TX_DEFAULT) => TxPowerSetting::Default,
            Some(dbm) => i8::try_from(dbm).map_or(TxPowerSetting::Invalid, TxPowerSetting::Dbm),
            None => TxPowerSetting::Invalid,
        }
    }
}

/// A `ble` command.
#[derive(Debug, PartialEq, Eq)]
enum BleCommand<'a> {
    Show,
    Enable(bool),
    TxPower(TxPowerSetting),
    Protocol(&'a str),
    Name(&'a str),
    Password(&'a str),
}

impl<'a> BleCommand<'a> {
    fn parse(a: &'a str) -> Result<BleCommand<'a>, String> {
        Ok(match a {
            "" => BleCommand::Show,
            "on" => BleCommand::Enable(true),
            "off" => BleCommand::Enable(false),
            _ => {
                if let Some(v) = a.strip_prefix("txpower ") {
                    BleCommand::TxPower(TxPowerSetting::parse(v))
                } else if let Some(v) = a.strip_prefix("protocol ") {
                    BleCommand::Protocol(v)
                } else if let Some(v) = a.strip_prefix("name ") {
                    BleCommand::Name(v)
                } else if let Some(v) = a.strip_prefix("password ") {
                    BleCommand::Password(v)
                } else {
                    return Err("usage: ble [on|off] [txpower <dBm>|-] [protocol <p>[,<p>...]|-] \
                                [name [<p>] <name>|-] [password [<p>] <pw>|-]; p: 9esim linklan estk estkred beesim"
                        .into());
                }
            }
        })
    }
}

/// "[<protocol>] <value>": the protocol named first, else the primary one.
fn protocol_and_value<'a>(card: &mut Euicc, a: &'a str) -> (Proto, &'a str) {
    match a.split_once(' ').and_then(|(p, v)| Some((p.parse::<Proto>().ok()?, v))) {
        Some(named) => named,
        None => (card.board().blecfg.settings().primary(), a),
    }
}

fn set_tx_power(card: &mut Euicc, setting: TxPowerSetting) -> Result<(), String> {
    let levels = card.board().blecfg.tx_levels().to_vec();
    if levels.is_empty() {
        return Err("this radio has no TX power setting".into());
    }
    let set = match setting {
        TxPowerSetting::Default => card.board().blecfg.set_tx_power(None),
        TxPowerSetting::Dbm(dbm) => card.board().blecfg.set_tx_power(Some(dbm)),
        TxPowerSetting::Invalid => Err(ble::SettingsError::TxPower),
    };
    match set {
        Ok(()) => return Ok(()),
        Err(e @ ble::SettingsError::NotStored) => return Err(alloc::format!("{e}")),
        Err(_) => {} // not a level: the levels
    }
    let mut e = String::from("txpower: one of");
    for l in levels {
        if e.len() >= BLE_ERROR_MAX - LEVEL_TEXT_MAX {
            break;
        }
        let _ = fmt::Write::write_fmt(&mut e, format_args!(" {l}"));
    }
    e.push_str(" or -");
    Err(e)
}

fn write_protocol(out: &mut Reply, c: &Settings, p: Proto, key_prefix: &str) {
    let q = c.protocol(p);
    let name_default = if q.name_set() { "" } else { " (default, from the BT address)" };
    writeln!(out, "{key_prefix}name {}{name_default}", q.name());
    if !p.has_password() {
        let label = p.label();
        writeln!(out, "{key_prefix}password none ({label} has no authentication: anyone in range can use it)");
        return;
    }
    let password_default = if q.password_set() {
        ""
    } else if p == Proto::NineEsim {
        " (default: the name's last 6 digits reversed)"
    } else if q.password_from_uid() {
        " (default, from the chip's unique ID)"
    } else {
        " (default, from the MAC: the chip has no unique ID, set one)"
    };
    writeln!(out, "{key_prefix}password {}{password_default}", q.password());
}

fn ble_settings(card: &mut Euicc, out: &mut Reply, a: &str) -> Result<(), String> {
    let text = |e: ble::SettingsError| alloc::format!("{e}");
    let done = match BleCommand::parse(a) {
        Err(e) => Err(e),
        Ok(BleCommand::Show) => Ok(()),
        Ok(BleCommand::Enable(on)) => {
            card.board().blecfg.set_enabled(on);
            Ok(())
        }
        Ok(BleCommand::TxPower(setting)) => set_tx_power(card, setting),
        Ok(BleCommand::Protocol("-")) => card.board().blecfg.reset_protocols().map_err(text),
        Ok(BleCommand::Protocol(v)) => {
            ble::parse_protocols(v).and_then(|l| card.board().blecfg.set_protocols(&l)).map_err(text)
        }
        Ok(BleCommand::Name(v)) => match protocol_and_value(card, v) {
            (p, "-") => card.board().blecfg.reset_name(p).map_err(text),
            (p, v) => card.board().blecfg.set_name(p, v).map_err(text),
        },
        Ok(BleCommand::Password(v)) => match protocol_and_value(card, v) {
            (p, "-") => card.board().blecfg.reset_password(p).map_err(text),
            (p, v) => card.board().blecfg.set_password(p, v).map_err(text),
        },
    };
    done.map_err(|e| truncated(e, BLE_ERROR_MAX))?;
    let c = card.board().blecfg.settings().clone();
    writeln!(out, "state {}", if c.enabled() { "on" } else { "off" });
    if !card.board().blecfg.tx_levels().is_empty() {
        writeln!(out, "txpower {:+} dBm{}", c.tx_power(), if c.tx_power_set() { "" } else { " (default)" });
    }
    let list: Vec<&str> = c.protocols().iter().map(|p| p.id()).collect();
    writeln!(out, "protocol {}{}", list.join(","), if c.protocols_set() { "" } else { " (default)" });
    // the primary protocol's, then each other advertised one's as "<protocol>.name" / ".password"
    write_protocol(out, &c, c.primary(), "");
    for &p in c.protocols().iter().skip(1) {
        let key = alloc::format!("{}.", p.id());
        write_protocol(out, &c, p, &key);
    }
    Ok(())
}

// ------------------------------------------------------------------ stk

fn stk_settings(card: &mut Euicc, out: &mut Reply, a: &str) -> Result<(), String> {
    match a {
        "on" | "off" => match card.stk_set_enabled(a == "on") {
            Ok(()) => {}
            Err(MenuSettingError::NoMenuInBuild) => {
                return Err("this build has no SIM Toolkit menu (EUICC_STK_MENU)".into())
            }
            Err(e @ MenuSettingError::NotStored) => return Err(alloc::format!("stk: {e}")),
        },
        "" => {}
        _ => return Err("usage: stk [on|off]".into()),
    }
    let menu = card.board_ref().cfg.stk_menu;
    if menu.is_empty() {
        writeln!(out, "menu off (not in this build)");
        return Ok(());
    }
    writeln!(out, "menu {}", if card.stk_enabled() { "on" } else { "off" });
    writeln!(
        out,
        "items{}{}",
        if menu.contains(StkMenu::PROFILES) { " \"Switch profile\"" } else { "" },
        if menu.contains(StkMenu::BLE) { " \"Bluetooth\"" } else { "" }
    );
    let dummy_in_build = card.board_ref().cfg.dummy_profile;
    let dummy = if !dummy_in_build {
        "off (not in this build)"
    } else if card.fallback_presented() {
        "presented (no profile enabled)"
    } else if card.dummy_profile_wanted() {
        "on (presented while no profile is enabled)"
    } else {
        "off (the menu is off)"
    };
    writeln!(out, "dummy {dummy}");
    if dummy_in_build {
        let (iccid, imsi) = crate::board::dummy_ids();
        writeln!(out, "dummy-iccid {iccid}");
        writeln!(out, "dummy-imsi {imsi}");
    }
    Ok(())
}

/// Run one console line on the card: the reply (at most `max - 1` bytes, as
/// into a buffer of `max` bytes), None if the line is not a command of the
/// card's ([`BoardCard::console_command`]).
pub(crate) fn run(card: &mut Euicc, line: &str, max: usize) -> Option<String> {
    let (command, argument) = Command::parse(line)?;
    if max == 0 {
        return Some(String::new());
    }
    let mut out = Reply::new(max);
    match (command.run)(card, &mut out, argument) {
        Ok(()) if command.confirms => writeln!(out, "OK"),
        Ok(()) => {}
        Err(e) => writeln!(out, "ERR {e}"),
    }
    Some(out.into_string())
}

#[cfg(test)]
mod tests;

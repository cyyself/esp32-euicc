//! The relay (`CONFIG_EUICC_ISO7816_RELAY`, docs/trace.md): the terminal's card
//! sessions answered, over Wi-Fi, by another chip, for tests: the eUICC core running on a
//! computer (`tools/iso7816_relay.py --virtual`), another board's eUICC (`relay_server`),
//! or a chip in a computer's PC/SC reader.
//!
//! "relay <IPv4 address>[:<port>]" on the console names the computer and turns the
//! relay on; "relay on|off" turns it on and off (both kept across restarts), as the
//! SIM Toolkit menu's Debug -> Trace -> Relay does.  While Wi-Fi is up the Wi-Fi manager
//! keeps a TCP connection to it ([`poll`]), and pings it now and then.  A session the
//! terminal starts while the relay is connected is relayed ([`begin`]): the card task resets
//! the other card before the session's first command and sends it each command TPDU
//! as it came (the protocol and the command cases: `euicc::transport::relay`).  The
//! eUICC answers the sessions that start while the relay is not connected, and stays
//! usable over USB and BLE meanwhile.  When the relay connects during a session of
//! the eUICC's, the eUICC asks the terminal to reset the card (a REFRESH), so that
//! its next session is relayed.
//!
//! A relayed session whose relay fails (the link, the computer, the other card) gets
//! '6F00' for the rest of its commands, until the terminal resets the card: a command
//! whose answer was lost may have run, so it is not sent again.  A connection made
//! again between two commands serves the session on if the other card's session is
//! still the one the board reset.
//!
//! In a build with the debug menu the other card's toolkit menu gets an item that turns
//! the relay off ([`RelayedMenu`]): the phone does not show the eUICC's menu then.

use std::io::{ErrorKind, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, MutexGuard, TryLockError};
use std::time::{Duration, Instant};

use euicc::apdu::{Response, Sw};
use euicc::platform::{Hex, RelayChange, RelayState};
use euicc::transport::relay::{self, Message, RelayedMenu};
use euicc::transport::t0;
use euicc::Euicc;

use crate::card::Job;
use crate::idf::wifi as idf_wifi;
use crate::trace::{self, Source};
use crate::{card, config, iso7816, relay_server, wifi_trace};

/// How long a connection may take to be made and answer its Hello.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
/// How long a write may wait for the computer.
const WRITE_TIMEOUT: Duration = Duration::from_secs(3);
/// How long the answer to a command may take: the other card's time and the network's.
const ANSWER_TIMEOUT: Duration = Duration::from_secs(10);
/// How long the other card's reset may take.
const RESET_TIMEOUT: Duration = Duration::from_secs(10);
/// A connection idle this long is pinged ...
const PING_EVERY: Duration = Duration::from_secs(20);
/// ... and dropped if the answer takes longer than this.
const PING_TIMEOUT: Duration = Duration::from_secs(3);
/// How long after a failed connection the manager tries again.
const RETRY: Duration = Duration::from_secs(5);
/// How long a relayed session's command waits for the connection to be made again.
const RECONNECT_WAIT: Duration = Duration::from_secs(8);
/// How often a wait looks whether the terminal reset the card, which ends it.
const WAIT_POLL: Duration = Duration::from_millis(10);
/// The settings: the computer's address, and the relay "on" or "off".
const SETTING_ADDRESS: &str = "relay";
const SETTING_ON: &str = "relay_on";

/// A connection to `iso7816_relay.py`.
struct Conn {
    stream: TcpStream,
    peer: SocketAddrV4,
    /// the reader's name
    reader: String,
    /// the other card's session, as last heard
    session: u32,
    /// when it was last used
    used: Instant,
    /// bytes received, not yet a whole frame
    received: Vec<u8>,
    /// answers still to come that nobody waits for (the terminal reset the card)
    abandoned: u32,
}

/// Why a request got no answer.
enum Failure {
    /// The terminal reset the card: nobody waits for the answer.  The connection is
    /// as good as before.
    CardReset,
    /// The connection, the computer or the other card failed.
    Relay(String),
}

impl From<String> for Failure {
    fn from(e: String) -> Failure {
        Failure::Relay(e)
    }
}

impl From<&str> for Failure {
    fn from(e: &str) -> Failure {
        Failure::Relay(e.into())
    }
}

/// The computer that has the other card (kept while the relay is off).
static ADDR: Mutex<Option<SocketAddrV4>> = Mutex::new(None);
/// The relay is on.
static ON: AtomicBool = AtomicBool::new(false);
/// The connection: the Wi-Fi manager makes it and pings it, the card task uses it.
static CONN: Mutex<Option<Conn>> = Mutex::new(None);
/// The computer whose card can take a session: [`CONN`] is to it, it answered last time
/// and Wi-Fi is up.  (Apart from the connection, as the card reset cannot wait for that
/// lock, which a ping holds: the terminal waits for its PPS's answer.)
static READY: Mutex<Option<SocketAddrV4>> = Mutex::new(None);
/// The terminal was asked to reset the card, in this session of the eUICC's ...
static ASKED: AtomicBool = AtomicBool::new(false);
/// ... or the card task is to ask it ([`Job::HandOver`]).
static ASKING: AtomicBool = AtomicBool::new(false);
/// A relayed session runs (the connection stays, also when the setting changes).
static RELAYING: AtomicBool = AtomicBool::new(false);
/// The connection, as "relay" and the SIM Toolkit menu show it.
static STATE: Mutex<String> = Mutex::new(String::new());
/// The manager's: when it tries to connect again, and the last error it logged.
static RETRY_AT: Mutex<Option<Instant>> = Mutex::new(None);
static LAST_ERROR: Mutex<String> = Mutex::new(String::new());
/// Modem sleep was turned off for the link that is up.
static SLEEP_OFF: AtomicBool = AtomicBool::new(false);

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn set_state(s: String) {
    *lock(&STATE) = s;
}

/// Put a connection in `slot`, or drop the one there ([`CONN`], locked).
fn store(slot: &mut Option<Conn>, conn: Option<Conn>) {
    *lock(&READY) = conn.as_ref().map(|c| c.peer);
    *slot = conn;
}

/// The computer to relay to: none while the relay is off.
fn wanted() -> Option<SocketAddrV4> {
    (*lock(&ADDR)).filter(|_| ON.load(Ordering::Acquire))
}

/// The computer wanted, if its card can take a session.
fn ready() -> Option<SocketAddrV4> {
    let wanted = wanted()?;
    (*lock(&READY)).filter(|peer| *peer == wanted)
}

impl Conn {
    /// Send `request` and wait at most `timeout` for its answer, or until `give_up`:
    /// its kind and payload.  After [`Failure::Relay`] the stream is out of step: the
    /// connection is to be dropped.
    fn ask(
        &mut self,
        request: &Message<'_>,
        timeout: Duration,
        give_up: &dyn Fn() -> bool,
    ) -> Result<(u8, Vec<u8>), Failure> {
        if give_up() {
            return Err(Failure::CardReset); // not even sent
        }
        let end = Instant::now() + timeout;
        self.stream.write_all(&request.encode()).map_err(|e| e.to_string())?;
        loop {
            while let Some(answer) = relay::take_frame(&mut self.received).map_err(|e| e.to_string())? {
                if self.abandoned == 0 {
                    self.used = Instant::now();
                    return Ok(answer);
                }
                self.abandoned -= 1;
            }
            if give_up() {
                self.abandoned += 1;
                return Err(Failure::CardReset);
            }
            if Instant::now() >= end {
                return Err("no answer in time".into());
            }
            let mut buf = [0u8; 512];
            match self.stream.read(&mut buf) {
                Ok(0) => return Err("the computer closed the connection".into()),
                Ok(n) => self.received.extend_from_slice(&buf[..n]),
                // (the read timeout: WAIT_POLL)
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted) => {}
                Err(e) => return Err(e.to_string().into()),
            }
        }
    }

    /// The other card's session now; an error if the card cannot be used.
    fn ping(&mut self) -> Result<u32, String> {
        match self.ask(&Message::Ping, PING_TIMEOUT, &|| false) {
            Ok((kind, payload)) => match Message::decode(kind, &payload) {
                Ok(Message::Pong { session }) => Ok(session),
                Ok(Message::Error(e)) => Err(e.into()),
                _ => Err("not an answer to a ping".into()),
            },
            Err(Failure::Relay(e)) => Err(e),
            Err(Failure::CardReset) => Err("given up".into()),
        }
    }
}

/// A connection to `addr`, its Hello answered.
fn connect(addr: SocketAddrV4) -> Result<Conn, String> {
    let e = |e: std::io::Error| e.to_string();
    let stream = TcpStream::connect_timeout(&SocketAddr::V4(addr), CONNECT_TIMEOUT).map_err(e)?;
    if stream.local_addr().is_ok_and(|own| own.ip() == *addr.ip()) {
        return Err("that is this board".into()); // (its card task would wait for itself)
    }
    stream.set_nodelay(true).map_err(e)?;
    stream.set_write_timeout(Some(WRITE_TIMEOUT)).map_err(e)?;
    stream.set_read_timeout(Some(WAIT_POLL)).map_err(e)?;
    let (reader, received) = (String::new(), Vec::new());
    let mut conn = Conn { stream, peer: addr, reader, session: 0, used: Instant::now(), received, abandoned: 0 };
    // (the computer resets a card that failed before it answers)
    let hello = Message::Hello { version: relay::VERSION };
    let (kind, payload) = match conn.ask(&hello, CONNECT_TIMEOUT, &|| false) {
        Ok(answer) => answer,
        Err(Failure::Relay(e)) => return Err(e),
        Err(Failure::CardReset) => return Err("given up".into()),
    };
    match Message::decode(kind, &payload) {
        Ok(Message::HelloAnswer { session, reader, .. }) => {
            conn.reader = reader.into();
            conn.session = session;
            Ok(conn)
        }
        Ok(Message::Error(e)) => Err(e.into()),
        _ => Err("not iso7816_relay.py".into()),
    }
}

/// The Wi-Fi manager's turn (each of its polls; `link_up`: Wi-Fi has joined its
/// network): connect to the computer, ping the connection, drop it when it is no
/// longer wanted, and have the terminal hand its session over ([`hand_over`]).
pub(crate) fn poll(link_up: bool) {
    let addr = wanted();
    set_modem_sleep(link_up, addr.is_none() && !RELAYING.load(Ordering::Acquire));
    if !link_up {
        *lock(&READY) = None; // no new session (the connection may outlive a short drop)
    }
    {
        // the card task may be using it: then nothing to do now
        let mut conn = match CONN.try_lock() {
            Ok(conn) => conn,
            Err(TryLockError::Poisoned(p)) => p.into_inner(),
            Err(TryLockError::WouldBlock) => return,
        };
        if let Some(c) = conn.as_mut() {
            if Some(c.peer) != addr && !RELAYING.load(Ordering::Acquire) {
                store(&mut conn, None); // the relay was turned off or moved
            } else if link_up && (lock(&READY).is_none() || c.used.elapsed() >= PING_EVERY) {
                match c.ping() {
                    Ok(session) => {
                        c.session = session;
                        *lock(&READY) = Some(c.peer);
                    }
                    Err(e) => {
                        log::warn!(target: "relay", "{}: {e}: connection dropped", c.peer);
                        store(&mut conn, None);
                    }
                }
            }
        }
        if conn.is_some() {
            drop(conn);
            hand_over();
            return;
        }
    }
    let Some(addr) = addr else {
        set_state("off".into());
        return;
    };
    if !link_up {
        set_state("waiting for Wi-Fi".into());
        return;
    }
    if lock(&RETRY_AT).is_some_and(|at| Instant::now() < at) {
        return;
    }
    match connect(addr) {
        Ok(_) if wanted() != Some(addr) => {} // turned off or moved meanwhile
        Ok(c) => {
            log::info!(target: "relay", "connected to {addr}, reader '{}'", c.reader);
            set_state(format!("connected, reader '{}'", c.reader));
            lock(&LAST_ERROR).clear();
            store(&mut lock(&CONN), Some(c));
            hand_over();
        }
        Err(e) => {
            if *lock(&LAST_ERROR) != e {
                log::warn!(target: "relay", "{addr}: {e} (trying again every {} s)", RETRY.as_secs());
                *lock(&LAST_ERROR) = e.clone();
            }
            set_state(format!("{e}; trying again"));
            *lock(&RETRY_AT) = Some(Instant::now() + RETRY);
        }
    }
}

/// Wi-Fi's modem sleep: off while the relay is used, as each command waits for its
/// answer, which then comes at once, not with the AP's next beacon.  (Never in a build
/// with Bluetooth, which shares the radio: ESP-IDF wants modem sleep then, and may abort
/// without it.)
fn set_modem_sleep(link_up: bool, sleep: bool) {
    if !link_up {
        SLEEP_OFF.store(false, Ordering::Release); // (the driver starts with it on)
    } else if !config::BLE && SLEEP_OFF.load(Ordering::Acquire) == sleep {
        match idf_wifi::set_modem_sleep(sleep) {
            Ok(()) => SLEEP_OFF.store(!sleep, Ordering::Release),
            Err(e) => log::warn!(target: "relay", "Wi-Fi modem sleep: {e}"),
        }
    }
}

/// The terminal is in a session of the eUICC's while the relay could take it: have the
/// card task ask it to reset the card.  (Posted, not called: the card task may be
/// waiting for the Wi-Fi manager, the caller, for a scan.)
fn hand_over() {
    let due =
        ready().is_some() && iso7816::rst_high() && !RELAYING.load(Ordering::Acquire) && !ASKED.load(Ordering::Acquire);
    if due && !ASKING.swap(true, Ordering::AcqRel) && !card::try_post(Job::HandOver) {
        ASKING.store(false, Ordering::Release);
    }
}

/// The card task's part of [`hand_over`] ([`Job::HandOver`]): asked again later if the
/// terminal cannot be asked now (it has another proactive command to do first).
pub(crate) fn ask_for_reset(euicc: &mut Euicc) {
    let due = ready().is_some() && !RELAYING.load(Ordering::Acquire) && !ASKED.load(Ordering::Acquire);
    if due && euicc.request_terminal_reset() {
        ASKED.store(true, Ordering::Release);
        log::info!(target: "relay", "the terminal is asked to reset the card (REFRESH)");
    }
    ASKING.store(false, Ordering::Release);
}

/// A session of the terminal's that the other card answers.
pub(crate) struct Session {
    /// the computer that has the card
    peer: SocketAddrV4,
    /// the other card's session, once reset for this one
    card_session: Option<u32>,
    /// the relay failed: '6F00' until the terminal resets the card
    failed: bool,
    /// the way back in the other card's toolkit menu (a build with the debug menu)
    menu: Option<RelayedMenu>,
    /// the T=0 engine's answers waiting in this session: not the eUICC's, which may be
    /// lent meanwhile ([`relay_server`])
    t0: t0::State,
}

/// At the terminal's card reset: a relayed session, if the relay is ready for one.
pub(crate) fn begin() -> Option<Session> {
    ASKED.store(false, Ordering::Release);
    let peer = ready()?;
    RELAYING.store(true, Ordering::Release);
    log::info!(target: "relay", "this session is relayed");
    let menu = config::STK_DEBUG_MENU.then(RelayedMenu::default);
    Some(Session { peer, card_session: None, failed: false, menu, t0: t0::State::default() })
}

impl Drop for Session {
    fn drop(&mut self) {
        RELAYING.store(false, Ordering::Release);
    }
}

/// The terminal on this board's SIM contacts uses the board's eUICC, not another card.
pub(crate) fn own_card_in_use() -> bool {
    iso7816::rst_high() && !RELAYING.load(Ordering::Acquire)
}

impl Session {
    pub(crate) fn t0_state(&mut self) -> &mut t0::State {
        &mut self.t0
    }

    /// A command TPDU of the terminal's: its answer, at most `max` bytes.
    pub(crate) fn transmit(&mut self, tpdu: &[u8], max: usize) -> Response {
        let Some(mut menu) = self.menu.take() else { return self.other_card(tpdu, max) };
        if wanted().is_none() {
            menu.leave(); // turned off during the session: back to the eUICC
        }
        let response = menu.command(tpdu, &mut |tpdu| self.other_card(tpdu, max));
        if menu.chosen() {
            log::info!(target: "relay", "turned off in the phone's menu");
            if let Err(e) = set_on(false) {
                log::warn!(target: "relay", "the setting was not stored: {e}");
                ON.store(false, Ordering::Release); // off at least until the next restart
            }
        }
        self.menu = Some(menu);
        response
    }

    /// The other card's answer to `tpdu`; '6F00' once the relay failed.
    fn other_card(&mut self, tpdu: &[u8], max: usize) -> Response {
        if !self.failed {
            match self.relay(tpdu) {
                Ok(rapdu) if rapdu.len() <= max => {
                    if let Some(response) = Response::from_bytes(&rapdu) {
                        return response;
                    }
                }
                Ok(rapdu) => log::warn!(target: "relay", "an answer of {} bytes", rapdu.len()),
                Err(Failure::CardReset) => {
                    self.failed = true; // the session is over: its answer goes nowhere
                    return Response::from(Sw::UNKNOWN);
                }
                Err(Failure::Relay(e)) => log::warn!(target: "relay", "{e}"),
            }
            log::warn!(target: "relay", "the relay failed: '6F00' to this session's commands until the card is reset");
            self.failed = true;
        }
        Response::from(Sw::UNKNOWN)
    }

    /// The connection to the session's computer, waiting a while for the manager to
    /// make it again.
    fn connection(&self) -> Result<MutexGuard<'static, Option<Conn>>, Failure> {
        let end = Instant::now() + RECONNECT_WAIT;
        loop {
            let conn = match CONN.try_lock() {
                Ok(conn) => Some(conn),
                Err(TryLockError::Poisoned(p)) => Some(p.into_inner()),
                Err(TryLockError::WouldBlock) => None, // (a ping)
            };
            if let Some(conn) = conn.filter(|conn| conn.as_ref().is_some_and(|c| c.peer == self.peer)) {
                return Ok(conn);
            }
            if iso7816::reset_seen() {
                return Err(Failure::CardReset);
            }
            if Instant::now() >= end {
                return Err("no connection to iso7816_relay.py".into());
            }
            std::thread::sleep(WAIT_POLL);
        }
    }

    /// Relay `tpdu` (the other card reset first, at the session's first command).
    fn relay(&mut self, tpdu: &[u8]) -> Result<Vec<u8>, Failure> {
        let mut guard = self.connection()?;
        let conn = guard.as_mut().ok_or("no connection to iso7816_relay.py")?;
        let result = self.exchange(conn, tpdu);
        if matches!(result, Err(Failure::Relay(_))) {
            store(&mut guard, None); // out of step, or the other card failed
        }
        result
    }

    /// One command.  A reset by the terminal ends every wait, and nothing more of the
    /// old session is sent.
    fn exchange(&mut self, conn: &mut Conn, tpdu: &[u8]) -> Result<Vec<u8>, Failure> {
        match self.card_session {
            None => {
                let (kind, payload) = conn.ask(&Message::Reset, RESET_TIMEOUT, &iso7816::reset_seen)?;
                match Message::decode(kind, &payload) {
                    Ok(Message::Atr { session, atr }) => {
                        log::info!(target: "relay", "the other card ({}) was reset: ATR {}", conn.reader, Hex(atr));
                        trace::host_atr(Source::Contacts, atr); // (after the board's, which the phone got)
                        self.card_session = Some(session);
                        conn.session = session;
                    }
                    Ok(Message::Error(e)) => return Err(format!("the other card's reset: {e}").into()),
                    _ => return Err("not an answer to a reset".into()),
                }
            }
            Some(session) if session != conn.session => {
                return Err("the other card was reset since the session started".into());
            }
            Some(_) => {}
        }
        let (kind, payload) = conn.ask(&Message::Apdu(tpdu), ANSWER_TIMEOUT, &iso7816::reset_seen)?;
        match Message::decode(kind, &payload) {
            Ok(Message::Response(rapdu)) => Ok(rapdu.to_vec()),
            Ok(Message::Error(e)) => Err(format!("the other card: {e}").into()),
            _ => Err("not an answer to a command".into()),
        }
    }
}

/// "<IPv4 address>[:<port>]" (lwIP is built without IPv6).
fn parse_addr(a: &str) -> Option<SocketAddrV4> {
    a.parse::<SocketAddrV4>().ok().or_else(|| a.parse::<Ipv4Addr>().ok().map(|ip| SocketAddrV4::new(ip, relay::PORT)))
}

/// At boot: the settings.
pub(crate) fn start() {
    let setting = |key| trace::settings().map_err(|e| e.to_string()).and_then(|ns| trace::get_setting(&ns, key));
    match (setting(SETTING_ADDRESS), setting(SETTING_ON)) {
        (Ok(None), _) => {}
        (Ok(Some(a)), Ok(on)) => match parse_addr(&a) {
            Some(addr) => {
                *lock(&ADDR) = Some(addr);
                ON.store(on.as_deref() == Some("on"), Ordering::Release);
            }
            None => log::warn!(target: "relay", "the stored address '{a}' is not one: relay off"),
        },
        (Err(e), _) | (_, Err(e)) => log::warn!(target: "relay", "the settings cannot be read ({e}): relay off"),
    }
}

/// Turn the relay on (once an address is set) or off, and keep it so.  A relayed
/// session in progress keeps its connection until the terminal resets the card.
fn set_on(on: bool) -> Result<(), String> {
    if on && lock(&ADDR).is_none() {
        return Err("no address set (relay <IPv4 address>[:<port>])".into());
    }
    let ns = trace::settings().map_err(|e| e.to_string())?;
    trace::set_str(&ns, SETTING_ON, Some(if on { "on" } else { "off" })).map_err(|e| e.to_string())?;
    ON.store(on, Ordering::Release);
    *lock(&RETRY_AT) = None;
    lock(&LAST_ERROR).clear();
    if ready().is_none() {
        set_state(if on { "connecting" } else { "" }.into());
    }
    Ok(())
}

/// Set the computer, which turns the relay on; or none, which turns it off.
fn set_address(addr: Option<SocketAddrV4>) -> Result<(), String> {
    if addr.is_none() {
        set_on(false)?;
    }
    let ns = trace::settings().map_err(|e| e.to_string())?;
    trace::set_str(&ns, SETTING_ADDRESS, addr.map(|a| a.to_string()).as_deref()).map_err(|e| e.to_string())?;
    *lock(&ADDR) = addr;
    if addr.is_some() {
        set_on(true)?;
    }
    Ok(())
}

/// The relay's state (the SIM Toolkit menu).
pub(crate) fn state() -> RelayState {
    RelayState {
        on: ON.load(Ordering::Acquire),
        address: lock(&ADDR).map(|a| a.to_string()),
        link: lock(&STATE).clone(),
        lent_to: relay_server::lent_to(),
    }
}

/// A change of the SIM Toolkit menu's.
pub(crate) fn change(change: RelayChange<'_>) -> Result<(), String> {
    match change {
        RelayChange::On(on) => set_on(on),
        RelayChange::Address(None) => set_address(None),
        RelayChange::LendTo(boards) => relay_server::set(boards),
        RelayChange::Address(Some(a)) => {
            set_address(Some(parse_addr(a).ok_or_else(|| format!("'{a}': not <IPv4 address>[:<port>]"))?))
        }
    }
}

/// The factory reset: no relay (the trace deletes the settings).
pub(crate) fn factory_reset() {
    relay_server::factory_reset();
    ON.store(false, Ordering::Release);
    *lock(&ADDR) = None;
}

/// The console's "relay" (its state), "relay <IPv4 address>[:<port>]" (and on),
/// "relay on|off", "relay forget" (the address), "relay serve ..." ([`relay_server`]).
pub(crate) fn console(args: &str) {
    let result = match args.trim() {
        "" => Ok(()),
        on @ ("on" | "off") => change(RelayChange::On(on == "on")),
        "forget" => change(RelayChange::Address(None)),
        "serve" => Err("relay serve <address>[/<prefix>],... (the boards that may use this card), or off".into()),
        "serve off" => relay_server::set(None),
        a if a.starts_with("serve ") => relay_server::set(Some(&a["serve ".len()..])),
        a => change(RelayChange::Address(Some(a))),
    };
    let s = state();
    outln!("relay {}, address: {}", if s.on { "on" } else { "off" }, s.address.as_deref().unwrap_or("(none)"));
    if s.on {
        outln!("relay: {}{}", s.link, if wifi_trace::state().on { "" } else { " (Wi-Fi is off: wifi on)" });
    }
    let session = if RELAYING.load(Ordering::Acquire) {
        "relayed to the other card"
    } else if iso7816::rst_high() {
        "the eUICC's"
    } else {
        "none"
    };
    outln!("the phone's session: {session}");
    relay_server::status();
    match result {
        Ok(()) => outln!("OK"),
        Err(e) => outln!("ERR {e}"),
    }
}

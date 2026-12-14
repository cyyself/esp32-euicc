//! The relay's other end on the board (docs/trace.md, "The relay"): it lends its own
//! eUICC, as `tools/iso7816_relay.py` lends a computer's card, to another board whose phone
//! then uses it (or to a computer that speaks the protocol, `euicc::transport::relay`).
//!
//! "relay serve <address>[/<prefix>],..." on the console turns it on for these clients,
//! "relay serve off" off (kept across restarts), as Debug -> Trace -> Relay -> "Lend
//! this card" does in the SIM Toolkit menu.  The client is the card's terminal, so
//! it gets the card only while no phone uses it through this board's SIM contacts (none
//! is there, or its session is relayed to yet another card: `iso7816_relay`); a card reset
//! there ends the client's session.

use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

use euicc::transport::relay::{self, Lender, LentCard};
use euicc::transport::t0;

use crate::idf::rtos::{self, TaskSpec};
use crate::idf::{chip, wifi as idf_wifi};
use crate::trace::{self, Source};
use crate::wifi_trace::{parse_allowlist, Allowed};
use crate::{card, iso7816_relay};

/// The server's task, above the Wi-Fi manager: a phone waits for each answer.
const TASK: TaskSpec = TaskSpec { name: c"relay_serve", stack: 6144, priority: Some(5), core: None };
/// How long a read waits before the task looks for a new client and at the setting.
const POLL: Duration = Duration::from_millis(100);
/// ... and how long it sleeps without a client.
const IDLE: Duration = Duration::from_millis(200);
/// How long a write may wait for the client.
const WRITE_TIMEOUT: Duration = Duration::from_secs(3);
/// The longest answer to a command (T=0: 256 bytes and the status word).
const ANSWER_MAX: usize = 258;
/// The setting: the clients allowed (none: off).
const SETTING: &str = "relay_serve";

/// The clients allowed; None: off.
static CLIENTS: Mutex<Option<Vec<Allowed>>> = Mutex::new(None);
/// The task runs.
static STARTED: AtomicBool = AtomicBool::new(false);
/// The client connected, for "relay".
static CLIENT: Mutex<Option<SocketAddr>> = Mutex::new(None);

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// The board's eUICC for the client: used in the card task, between its other work.
struct OwnCard {
    /// the card session the client's reset began ([`card::terminal_sessions`])
    session: u32,
}

impl OwnCard {
    /// Run `f` in the card task, if no phone uses the card: an error otherwise.
    fn with<R: Send + 'static>(f: impl FnOnce(&mut euicc::Euicc) -> R + Send + 'static) -> Result<R, String> {
        card::call(move |euicc| if iso7816_relay::own_card_in_use() { None } else { Some(f(euicc)) })
            .map_err(|e| e.to_string())?
            .ok_or_else(|| "a phone uses this card".into())
    }
}

impl LentCard for OwnCard {
    fn reset(&mut self) -> Result<Vec<u8>, String> {
        let (session, atr) = OwnCard::with(|euicc| {
            euicc.set_terminal_active(true);
            euicc.card_reset();
            let atr = euicc.host_atr(); // its TPDUs are T=0's
            trace::host_atr(Source::Relay, &atr);
            (card::new_terminal_session(), atr)
        })?;
        self.session = session;
        Ok(atr)
    }

    fn transmit(&mut self, tpdu: &[u8]) -> Result<Vec<u8>, String> {
        let (session, tpdu) = (self.session, tpdu.to_vec());
        OwnCard::with(move |euicc| {
            if card::terminal_sessions() != session {
                return None;
            }
            let rapdu = t0::transceive(euicc, &tpdu, ANSWER_MAX).map(|r| r.to_bytes()).unwrap_or_default();
            trace::host_apdu(Source::Relay, &tpdu, &rapdu);
            Some(rapdu)
        })?
        .ok_or_else(|| "a phone used this card since the reset".into())
    }

    fn check(&mut self) -> Result<(), String> {
        if iso7816_relay::own_card_in_use() {
            return Err("a phone uses this card".into());
        }
        if card::terminal_sessions() != self.session {
            return Err("a phone used this card since the reset".into());
        }
        Ok(())
    }
}

/// The client connected.
struct Client {
    stream: TcpStream,
    peer: SocketAddr,
    /// bytes received, not yet a whole frame
    received: Vec<u8>,
}

impl Client {
    fn new(stream: TcpStream, peer: SocketAddr) -> std::io::Result<Client> {
        stream.set_nonblocking(false)?;
        stream.set_nodelay(true)?;
        stream.set_read_timeout(Some(POLL))?;
        stream.set_write_timeout(Some(WRITE_TIMEOUT))?;
        Ok(Client { stream, peer, received: Vec::new() })
    }

    /// Wait up to [`POLL`] for requests and answer them.  An error: the client is gone.
    fn serve(&mut self, lender: &mut Lender, card: &mut OwnCard, name: &str) -> Result<(), String> {
        let mut buf = [0u8; 512];
        match self.stream.read(&mut buf) {
            Ok(0) => return Err("left".into()),
            Ok(n) => self.received.extend_from_slice(&buf[..n]),
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted) => {}
            Err(e) => return Err(e.to_string()),
        }
        while let Some((kind, payload)) = relay::take_frame(&mut self.received).map_err(|e| e.to_string())? {
            let answer = lender.answer(card, name, kind, &payload);
            self.stream.write_all(&answer).map_err(|e| e.to_string())?;
        }
        Ok(())
    }
}

/// The server: one client at a time; a new one, the board's after its link dropped,
/// replaces the old one.
fn server() {
    let mut random = [0u8; 4];
    chip::fill_random(&mut random);
    let mut lender = Lender::new(u32::from_ne_bytes(random));
    let mut card = OwnCard { session: 0 };
    let [.., b3, b4, b5] = chip::bt_mac();
    let name = format!("ESP32 eUICC {b3:02X}{b4:02X}{b5:02X}");
    let mut listener: Option<TcpListener> = None;
    let mut client: Option<Client> = None;
    let mut owner = None;
    loop {
        let allowed = lock(&CLIENTS).clone();
        let is_allowed = |peer: &SocketAddr| allowed.iter().flatten().any(|a| a.contains(peer.ip()));
        if client.as_ref().is_some_and(|c| !is_allowed(&c.peer)) {
            client = None;
            release();
        }
        if allowed.is_none() {
            listener = None;
            std::thread::sleep(IDLE);
            continue;
        }
        if listener.is_none() {
            let bound = TcpListener::bind(("0.0.0.0", relay::PORT)).and_then(|l| l.set_nonblocking(true).map(|()| l));
            match bound {
                Ok(l) => listener = Some(l),
                Err(e) => {
                    log::warn!(target: "relay", "port {}: {e}", relay::PORT);
                    std::thread::sleep(Duration::from_secs(5));
                    continue;
                }
            }
        }
        match listener.as_ref().map(TcpListener::accept) {
            Some(Ok((_, peer))) if !is_allowed(&peer) => {
                log::warn!(target: "relay", "{peer} refused: not allowed ('relay serve')");
            }
            Some(Ok((stream, peer))) => match Client::new(stream, peer) {
                Ok(new) => {
                    if owner.is_some_and(|ip| ip != peer.ip()) {
                        lender.end_session(); // another board: it starts with a reset
                    }
                    owner = Some(peer.ip());
                    log::info!(target: "relay", "{peer} connected, to use this card");
                    *lock(&CLIENT) = Some(peer);
                    client = Some(new);
                }
                Err(e) => log::warn!(target: "relay", "{peer}: {e}"),
            },
            Some(Err(e)) if e.kind() != ErrorKind::WouldBlock => listener = None,
            _ => {}
        }
        let Some(c) = client.as_mut() else {
            std::thread::sleep(IDLE);
            continue;
        };
        if let Err(e) = c.serve(&mut lender, &mut card, &name) {
            log::info!(target: "relay", "{}: {e}", c.peer);
            client = None;
            release();
        }
    }
}

/// The client is gone: the card has no terminal (a profile switch over USB or BLE needs
/// no REFRESH).
fn release() {
    *lock(&CLIENT) = None;
    let _ = OwnCard::with(|euicc| euicc.set_terminal_active(false));
}

/// Start the task, once.
fn ensure_task() -> Result<(), String> {
    if STARTED.swap(true, Ordering::AcqRel) {
        return Ok(());
    }
    // the TCP/IP stack first: at boot the Wi-Fi driver, which starts it, comes later
    let started = idf_wifi::init_tcpip().and_then(|()| rtos::spawn_task(&TASK, server));
    started.map_err(|e| {
        STARTED.store(false, Ordering::Release);
        e.to_string()
    })
}

/// At boot: the setting.  (A stored list that cannot be read lends the card to nobody.)
pub(crate) fn start() {
    let stored = trace::settings().map_err(|e| e.to_string()).and_then(|ns| trace::get_setting(&ns, SETTING));
    let clients = match stored {
        Ok(None) => return,
        Ok(Some(list)) => parse_allowlist(&list),
        Err(e) => Err(e),
    };
    match clients {
        Ok(clients) => {
            *lock(&CLIENTS) = Some(clients);
            if let Err(e) = ensure_task() {
                log::warn!(target: "relay", "the relay server: {e}");
            }
        }
        Err(e) => log::warn!(target: "relay", "the relay server's clients ({e}): off"),
    }
}

/// "relay serve <clients>" or "relay serve off".
pub(crate) fn set(list: Option<&str>) -> Result<(), String> {
    let clients = list.map(parse_allowlist).transpose()?;
    let shown = clients.as_deref().map(show);
    let ns = trace::settings().map_err(|e| e.to_string())?;
    trace::set_str(&ns, SETTING, shown.as_deref()).map_err(|e| e.to_string())?;
    let on = clients.is_some();
    *lock(&CLIENTS) = clients;
    if on {
        ensure_task()?;
    }
    Ok(())
}

/// The boards the card is lent to, as they were set ("10.0.0.0/24,192.0.2.7").
pub(crate) fn lent_to() -> Option<String> {
    lock(&CLIENTS).as_deref().map(show)
}

/// The factory reset: off (the trace deletes the setting).
pub(crate) fn factory_reset() {
    *lock(&CLIENTS) = None;
}

fn show(clients: &[Allowed]) -> String {
    clients.iter().map(ToString::to_string).collect::<Vec<_>>().join(",")
}

/// The console's "relay": the server's line.
pub(crate) fn status() {
    match lock(&CLIENTS).as_deref() {
        None => outln!("this card is not lent (relay serve)"),
        Some(clients) => {
            let client = lock(&CLIENT).map_or("none connected".into(), |c| format!("{c} connected"));
            let taken = if iso7816_relay::own_card_in_use() { " (a phone uses this card)" } else { "" };
            outln!("this card is lent to {} on port {}: {client}{taken}", show(clients), relay::PORT);
        }
    }
}

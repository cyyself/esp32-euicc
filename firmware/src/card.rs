//! The card task: it owns the eUICC core and serves the SIM contacts (T=0
//! sessions), and between the terminal's commands the requests of the other
//! interfaces (USB CCID, BLE, the console).  Other tasks talk to it through
//! [`request`], [`call`] and [`post`].

use core::ffi::CStr;
use core::fmt;
use core::ops::RangeInclusive;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::collections::VecDeque;
use std::sync::mpsc::{sync_channel, SyncSender};
use std::sync::{Mutex, MutexGuard, OnceLock};

use esp_idf_svc::hal::cpu::Core;
use euicc::apdu::Response;
use euicc::card::console::CONSOLE_MAX;
use euicc::platform::{Hex, Level};
use euicc::transport::ccid::{self, Ccid};
use euicc::transport::t0::{self, CommandData, DataFetch, Exchange, Header, T0Card, T0Error, T0Io};
use euicc::transport::Interface;
use euicc::{Config, Euicc};

use crate::idf::rtos::{self, TaskHandle, TaskSpec};
use crate::iso7816::{self, HostWatch, Sim};
use crate::platform::EspPlatform;
use crate::trace::{self, Source};
use crate::usb_ccid::{self, BusSession};
use crate::{ble, console};

/// The card task: pinned to the core of the esp_timer task, so that NULL
/// procedure bytes and normal transmissions never interleave.  Its stack use
/// is measured in docs/development.md, "Firmware stacks".
const TASK: TaskSpec = TaskSpec { name: c"card", stack: 32 * 1024, priority: Some(10), core: Some(Core::Core0) };
/// The jobs that can wait for the card task: a posted job beyond them is dropped.
/// (A request waits for its answer, so there is at most one per task.)
const QUEUE_DEPTH: usize = 8;
/// The room for a response APDU (16 KB of ES10 data + SW, and to spare).
const RESPONSE_MAX: usize = 20000;
/// RST held low longer than a warm reset pulse: the terminal is off or has
/// deactivated the card, so host requests and storage writes can run (inside
/// a short pulse they would delay the ATR past 40000 clocks).
const LOW_IDLE_US: i64 = 200_000;
/// The card task waits this long for an RST edge before it serves requests
/// and storage again.
const RST_POLL_MS: u32 = 100;
/// The CLK frequencies a session is served at (ISO/IEC 7816-3 allows up to
/// 20 MHz).
const CLK_RANGE_HZ: RangeInclusive<u32> = 500_000..=20_000_000;
/// The other tasks of the firmware whose stack use `status` reports (those
/// that run): the console, the USB worker and TinyUSB, the BLE worker, the
/// NimBLE host and the controller.
const OTHER_TASKS: [&CStr; 6] = [
    console::TASK.name,
    usb_ccid::WORKER_TASK.name,
    c"TinyUSB",
    ble::WORKER_TASK.name,
    c"nimble_host",
    c"btController",
];

/// A request with an answer ([`request`]).
pub(crate) enum Op {
    /// A CCID message of a USB bus session (the host interface, always
    /// allowed): the CCID answer.  (Only the USB CCID reader makes it.)
    #[cfg_attr(not(esp_idf_euicc_usb_ccid), allow(dead_code))]
    Ccid { session: BusSession, message: Vec<u8> },
    /// An APDU on the BLE host interface: the response of at most `max` bytes
    /// (T=0 reader semantics).
    Ble { capdu: Vec<u8>, max: usize },
    /// BLE "power on" (`atr`: the ATR is sent to the client) or the end of a client's
    /// session: the interface's channels closed; the ATR.
    BleReset { atr: bool },
    /// A console text command: the reply text (empty: not a core command).
    Console(String),
    /// The console as terminal (only without a terminal session): an APDU,
    /// answered with the response APDU.
    Apdu(Vec<u8>),
    /// The console as terminal: a card reset, answered with the ATR.
    Reset,
    /// The console as terminal: write the file system changes to storage.
    Flush,
    /// Run a function in the card task, which owns the core's state.
    Call(Box<dyn FnOnce(&mut Euicc) + Send>),
}

/// Work queued without waiting ([`post`]).
pub(crate) enum Job {
    /// A USB bus reset: the CCID slot powered off, the interface's channels and
    /// RSP session ended (posted from the TinyUSB callback).
    #[cfg_attr(not(esp_idf_euicc_usb_ccid), allow(dead_code))]
    UsbReset,
    /// Console maintenance: the status dump ...
    Status,
    /// ... the factory reset ...
    FactoryReset,
    /// ... the log level ...
    LogLevel(Level),
    /// ... and the self test.
    Selftest,
    /// Ask the terminal to reset the card, for a relayed session.
    #[cfg(esp_idf_euicc_iso7816_relay)]
    HandOver,
}

/// Why the card task gave no answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Refused {
    /// A terminal session is active: the console must not interfere.
    TerminalSession,
    /// The CCID message belongs to a USB bus session before a reset.
    StaleBusSession,
    /// The card task does not run, or dropped the request.
    NotRunning,
}

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Refused::TerminalSession => "a terminal session is active",
            Refused::StaleBusSession => "the USB bus was reset",
            Refused::NotRunning => "the card task does not run",
        })
    }
}

/// What the card task's queue carries.
enum Request {
    Op { op: Op, reply: SyncSender<Result<Vec<u8>, Refused>> },
    Job(Job),
}

impl Request {
    /// Work of a host interface: between the terminal's commands it keeps the
    /// terminal's WWT (the maintenance jobs do not).
    fn is_host_work(&self) -> bool {
        matches!(self, Request::Op { .. } | Request::Job(Job::UsbReset))
    }
}

/// The card task's queue.  Not a std channel: its receiver spins, without yielding,
/// while a sender is between taking a slot and filling it, and on one core the card
/// task (priority 10) that preempted a lower-priority sender (the console, the BLE
/// worker) in that window spun forever (ESP32-C6: the task watchdog, the card task in
/// `try_recv`).  ESP-IDF's std Mutex is a FreeRTOS mutex with priority inheritance: a
/// sender holding it runs at the card task's priority until it lets go.
static QUEUE: Mutex<VecDeque<Request>> = Mutex::new(VecDeque::new());
/// The card task serves [`QUEUE`] (set when it is started).
static RUNNING: AtomicBool = AtomicBool::new(false);
/// The card task, woken by a request while it waits for RST.
static CARD_TASK: OnceLock<TaskHandle> = OnceLock::new();

/// When the session on the SIM contacts started (ms since boot, wrapping); 0: none runs.
static SESSION_SINCE_MS: AtomicU32 = AtomicU32::new(0);

fn now_ms() -> u32 {
    (rtos::now_us() / 1000) as u32
}

/// How long the session on the SIM contacts has run (ms), if one does.
pub(crate) fn session_running_ms() -> Option<u32> {
    let since = SESSION_SINCE_MS.load(Ordering::Acquire);
    (since != 0).then(|| now_ms().wrapping_sub(since))
}

/// The sessions of the card's terminal so far: the phone's on the SIM contacts, the
/// console's and the relay server's.
static TERMINAL_SESSIONS: AtomicU32 = AtomicU32::new(0);

/// The number of the terminal's session now.
#[cfg(esp_idf_euicc_iso7816_relay)]
pub(crate) fn terminal_sessions() -> u32 {
    TERMINAL_SESSIONS.load(Ordering::Acquire)
}

/// A new session of the card's terminal begins (in the card task): its number.
pub(crate) fn new_terminal_session() -> u32 {
    TERMINAL_SESSIONS.fetch_add(1, Ordering::AcqRel).wrapping_add(1)
}

fn wake() {
    if let Some(task) = CARD_TASK.get() {
        task.notify();
    }
}

fn queue() -> MutexGuard<'static, VecDeque<Request>> {
    QUEUE.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// The next request, if any (the queue is not locked while it is served).
fn next_request() -> Option<Request> {
    queue().pop_front()
}

/// Run `op` in the card task and wait for its answer.
pub(crate) fn request(op: Op) -> Result<Vec<u8>, Refused> {
    if !RUNNING.load(Ordering::Acquire) {
        return Err(Refused::NotRunning);
    }
    // the answer comes back on a channel the card task only sends on: its sender
    // never waits for this (lower-priority) task, so nothing spins there
    let (reply, answer) = sync_channel(1);
    queue().push_back(Request::Op { op, reply });
    wake();
    answer.recv().unwrap_or(Err(Refused::NotRunning))
}

/// Run `f` in the card task (which owns the core) and return its result.
pub(crate) fn call<R: Send + 'static>(f: impl FnOnce(&mut Euicc) -> R + Send + 'static) -> Result<R, Refused> {
    let (result_tx, result) = sync_channel(1);
    let _ = request(Op::Call(Box::new(move |euicc| {
        let _ = result_tx.send(f(euicc));
    })));
    // the closure has run, or was dropped with its sender
    result.recv().map_err(|_| Refused::NotRunning)
}

/// Queue `job` without waiting (dropped if [`QUEUE_DEPTH`] requests wait already).
pub(crate) fn post(job: Job) {
    let _ = try_post(job);
}

/// [`post`]; false: the job was dropped.
pub(crate) fn try_post(job: Job) -> bool {
    if !RUNNING.load(Ordering::Acquire) {
        return false;
    }
    let mut queue = queue();
    let room = queue.len() < QUEUE_DEPTH;
    if room {
        queue.push_back(Request::Job(job));
    }
    drop(queue);
    wake();
    room
}

// ------------------------------------------------------------------ the task

/// Where the card task serves the other interfaces' requests.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Serving {
    /// Between the commands of a terminal session: host work keeps the
    /// terminal's WWT with NULL bytes.
    BetweenCommands,
    /// No terminal session runs.
    NoSession,
}

/// The core plus what the card task serves besides the SIM contacts.
struct CardTask {
    euicc: Euicc,
    ccid: Ccid,
    platform: &'static EspPlatform,
    /// The terminal's session is relayed to another card (`CONFIG_EUICC_ISO7816_RELAY`).
    #[cfg(esp_idf_euicc_iso7816_relay)]
    relay: Option<crate::iso7816_relay::Session>,
}

impl CardTask {
    /// Serve the SIM contacts: wait for an activation, measure the clock, run
    /// the session, and again.
    fn serve_contacts(mut self, mut sim: Sim) -> ! {
        loop {
            self.wait_activation(&sim);
            // RST high: from here on any edge is a reset of this session
            sim.clear_rst_edge();
            if !sim.rst_high() {
                continue;
            }
            let clk_hz = sim.measure_clk();
            if !CLK_RANGE_HZ.contains(&clk_hz) {
                log::warn!(target: "iso7816", "RST high but CLK {clk_hz} Hz out of range");
                self.wait_reset(&sim);
                continue;
            }
            // After a reset (RST low, or an edge of a short warm reset that may
            // already be over) the next activation follows at once: the top of
            // the loop waits for RST high, then the ATR.  After a timeout / error,
            // wait for a reset first.
            if self.session(&mut sim, clk_hz) != T0Error::Reset {
                self.wait_reset(&sim);
            }
        }
    }

    /// Wait for RST to be released (activation / warm reset).  While it is
    /// held low longer than [`LOW_IDLE_US`], serve requests and storage.
    fn wait_activation(&mut self, sim: &Sim) {
        let low_since = rtos::now_us();
        while !sim.rst_high() {
            sim.wait_rst_edge(RST_POLL_MS);
            if sim.rst_high() {
                break; // released: the ATR first
            }
            if rtos::now_us() - low_since >= LOW_IDLE_US {
                self.handle_requests(Serving::NoSession);
                self.euicc.tick();
            }
        }
    }

    /// One terminal session at `clk_hz`; the transport error that ended it.
    fn session(&mut self, sim: &mut Sim, clk_hz: u32) -> T0Error {
        sim.start_session(clk_hz);
        new_terminal_session();
        SESSION_SINCE_MS.store(now_ms().max(1), Ordering::Release);
        self.euicc.set_terminal_active(true);
        let end = t0::session(self, sim); // sends the ATR, then card_reset()
        SESSION_SINCE_MS.store(0, Ordering::Release);
        #[cfg(esp_idf_euicc_iso7816_relay)]
        {
            self.relay = None; // the relayed session, if it was one, is over
        }
        self.euicc.set_terminal_active(false);
        log::info!(target: "iso7816", "session ended ({end}), CLK was {clk_hz} Hz");
        sim.set_busy(false);
        end
    }

    /// Serve host requests until the terminal resets the card: RST low, or an
    /// edge (a pulse already over) since the session started.
    fn wait_reset(&mut self, sim: &Sim) {
        while sim.rst_high() && !sim.rst_edge() {
            sim.wait_rst_edge(RST_POLL_MS);
            if !sim.rst_high() || sim.rst_edge() {
                break;
            }
            self.handle_requests(Serving::NoSession);
            self.euicc.tick();
        }
    }

    /// The requests of the other interfaces, between the terminal's commands
    /// or while no terminal session runs.
    fn handle_requests(&mut self, serving: Serving) {
        self.usb_reset_if_pending();
        // host work between the terminal's commands keeps the terminal's WWT: one
        // watch from the first such request to the end of the batch (a watch per
        // request restarted the NULL-byte period each time, so a burst of short
        // requests sent no NULL byte at all)
        let mut watch = None;
        while let Some(request) = next_request() {
            self.usb_reset_if_pending();
            if serving == Serving::BetweenCommands && request.is_host_work() {
                watch.get_or_insert_with(HostWatch::start);
            }
            match request {
                Request::Op { op, reply } => {
                    let answer = self.serve(op);
                    let _ = reply.send(answer);
                }
                Request::Job(job) => self.run_job(job),
            }
        }
        drop(watch);
    }

    /// A USB bus reset: the host's card session is over (slot off, channels and
    /// RSP session of the USB interface ended).
    fn usb_reset_if_pending(&mut self) {
        if usb_ccid::take_bus_reset() {
            self.ccid = Ccid::new(ccid::Level::ShortApdu);
            self.euicc.reset_host_interface(Interface::Usb);
        }
    }

    fn serve(&mut self, op: Op) -> Result<Vec<u8>, Refused> {
        match op {
            Op::Ccid { session, .. } if !session.is_current() => Err(Refused::StaleBusSession),
            Op::Ccid { message, .. } => {
                let answer = self.ccid.process(&mut self.euicc, &message, usb_ccid::ANSWER_MAX).unwrap_or_default();
                trace_ccid(&message, &answer);
                Ok(answer)
            }
            Op::Ble { capdu, max } => {
                let rapdu =
                    self.euicc.host_transceive(Interface::Ble, &capdu, max.min(RESPONSE_MAX)).unwrap_or_default();
                trace::host_apdu(Source::Ble, &capdu, &rapdu);
                Ok(rapdu)
            }
            Op::BleReset { atr: sent } => {
                self.euicc.reset_host_interface(Interface::Ble);
                let atr = self.euicc.host_atr();
                if sent {
                    trace::host_atr(Source::Ble, &atr); // (the end of a session sends none)
                }
                Ok(atr)
            }
            // the core's console commands (id, prov, ble, stk, eid, aram): the reply,
            // empty if the line is not one of them
            Op::Console(line) => Ok(self.euicc.console_command(&line, CONSOLE_MAX).unwrap_or_default().into_bytes()),
            Op::Call(f) => {
                f(&mut self.euicc);
                Ok(Vec::new())
            }
            // the console as terminal: only without a terminal session
            Op::Apdu(_) | Op::Reset | Op::Flush if iso7816::rst_high() => Err(Refused::TerminalSession),
            Op::Apdu(capdu) => {
                let rapdu =
                    t0::transceive(&mut self.euicc, &capdu, RESPONSE_MAX).map(|r| r.to_bytes()).unwrap_or_default();
                trace::host_apdu(Source::Console, &capdu, &rapdu);
                Ok(rapdu)
            }
            Op::Reset => {
                self.euicc.set_terminal_active(true); // the console acts as terminal
                self.euicc.card_reset();
                new_terminal_session();
                let atr = self.euicc.host_atr();
                trace::host_atr(Source::Console, &atr);
                Ok(atr)
            }
            Op::Flush => {
                self.euicc.flush();
                Ok(Vec::new())
            }
        }
    }

    fn run_job(&mut self, job: Job) {
        match job {
            Job::UsbReset => self.usb_reset_if_pending(), // (done already if the flag was seen first)
            Job::Status => {
                self.euicc.log_status();
                log_task_status();
            }
            Job::FactoryReset => {
                self.euicc.factory_reset();
                // the trace and Wi-Fi settings too: back to off
                if let Err(e) = trace::factory_reset() {
                    log::warn!(target: "trace", "factory reset of the trace settings: {e}");
                }
            }
            Job::LogLevel(level) => self.platform.set_log_level(level),
            #[cfg(esp_idf_euicc_iso7816_relay)]
            Job::HandOver => crate::iso7816_relay::ask_for_reset(&mut self.euicc),
            Job::Selftest => {
                if iso7816::rst_high() {
                    log::error!(target: "iso7816", "selftest refused: a card session is active (RST high)");
                } else {
                    let _ = self.euicc.selftest(); // the result is in the log
                }
            }
        }
    }
}

/// The clock, RST, the heaps and the tasks' stacks, to the log (console "status").
fn log_task_status() {
    let ram = rtos::internal_ram();
    log::info!(
        target: "iso7816",
        "CLK {} Hz, T={}, F={} D={}, RST={}; internal RAM: {} free, {} largest block, {} lowest ever; PSRAM: {} free",
        iso7816::clk_hz(),
        u8::from(iso7816::t1()),
        iso7816::rate().0,
        iso7816::rate().1,
        u8::from(iso7816::rst_high()),
        ram.free,
        ram.largest_block,
        ram.minimum_free,
        rtos::psram_free()
    );
    log::info!(target: "iso7816", "card task stack: {} bytes never used since boot", rtos::stack_unused());
    let others: String = OTHER_TASKS
        .iter()
        .filter_map(|&name| {
            let task = TaskHandle::by_name(name)?;
            Some(format!(" {} {},", name.to_str().unwrap_or("?"), task.stack_unused()))
        })
        .collect();
    log::info!(target: "iso7816", "stack bytes never used:{}", others.trim_end_matches(','));
}

/// The core during a T=0 session, plus the idle work (host requests, storage).
impl T0Card for CardTask {
    fn trace(&mut self, exchange: Exchange<'_>) {
        trace::exchange(exchange);
    }
    fn t0_state(&mut self) -> &mut t0::State {
        #[cfg(esp_idf_euicc_iso7816_relay)]
        if let Some(relay) = self.relay.as_mut() {
            return relay.t0_state();
        }
        self.euicc.t0_state()
    }
    fn interface(&self) -> Interface {
        self.euicc.interface()
    }
    fn process_apdu(&mut self, capdu: &[u8], max: usize, fetch: Option<&mut dyn DataFetch>) -> Response {
        #[cfg(esp_idf_euicc_iso7816_relay)]
        if let Some(relay) = self.relay.as_mut() {
            return relay.transmit(capdu, max);
        }
        self.euicc.process_apdu(capdu, max, fetch)
    }
    fn command_data(&mut self, header: &Header) -> CommandData {
        #[cfg(esp_idf_euicc_iso7816_relay)]
        if self.relay.is_some() {
            return euicc::transport::relay::command_data(header);
        }
        self.euicc.command_data(header)
    }
    fn atr(&mut self) -> Vec<u8> {
        self.euicc.atr()
    }
    fn card_reset(&mut self) {
        self.euicc.card_reset(); // (also ends its last session before a relayed one)
        #[cfg(esp_idf_euicc_iso7816_relay)]
        {
            self.relay = crate::iso7816_relay::begin();
            if self.relay.is_some() {
                // the other card answers this session: a profile switch over USB or
                // BLE needs no REFRESH of the terminal's
                self.euicc.set_terminal_active(false);
            }
        }
    }
    fn ta1(&self) -> u8 {
        self.euicc.ta1()
    }
    fn offers_t1(&self) -> bool {
        self.euicc.offers_t1()
    }
    fn process_apdu_t1(&mut self, capdu: &[u8], header: &Header, data: Option<&[u8]>, ne: usize) -> Response {
        #[cfg(esp_idf_euicc_iso7816_relay)]
        if self.relay.is_some() {
            // the other card answers as on T=0: the TPDU, and its 61xx / 6Cxx resolved
            return t0::t1_over_t0(self, header, data, ne);
        }
        self.euicc.process_apdu_t1(capdu, header, data, ne)
    }
    fn idle(&mut self) {
        self.handle_requests(Serving::BetweenCommands);
        if self.euicc.flush_due() {
            // the flush can take longer than the terminal's WWT: NULL procedure bytes
            // if a command header arrives meanwhile, as for host work
            let _watch = HostWatch::start();
            self.euicc.tick();
        }
    }
}

fn card_task(cfg: Config, platform: &'static EspPlatform) -> ! {
    let sim = Sim::new().unwrap_or_else(|e| panic!("iso7816: {e}"));
    let _ = CARD_TASK.set(TaskHandle::current());
    let euicc = Euicc::new(cfg);
    log::info!(target: "main", "ATR {}", Hex(&euicc.atr()));
    CardTask {
        euicc,
        ccid: Ccid::new(ccid::Level::ShortApdu),
        platform,
        #[cfg(esp_idf_euicc_iso7816_relay)]
        relay: None,
    }
    .serve_contacts(sim)
}

/// Start the card task, which creates the core from `cfg` and serves the SIM
/// contacts and the requests.  Call once.
pub(crate) fn start(cfg: Config, platform: &'static EspPlatform) {
    assert!(!RUNNING.swap(true, Ordering::AcqRel), "card::start called twice");
    rtos::spawn_task(&TASK, move || card_task(cfg, platform)).expect("card task");
}

/// The trace of a CCID exchange: an XfrBlock's APDU and the DataBlock's answer, or
/// an IccPowerOn's ATR (CCID 6.1.1, 6.1.4, 6.2.1: a 10-byte header, the length at 1,
/// the slot status at 7); not a command the reader failed.
fn trace_ccid(message: &[u8], answer: &[u8]) {
    const POWER_ON: u8 = 0x62;
    const XFR_BLOCK: u8 = 0x6F;
    const DATA_BLOCK: u8 = 0x80;
    /// bmCommandStatus (bits 6-7 of bStatus): 0 processed without error
    const COMMAND_FAILED: u8 = 0xC0;
    let body = |m: &[u8]| -> Option<Vec<u8>> {
        let len = u32::from_le_bytes(m.get(1..5)?.try_into().ok()?) as usize;
        m.get(10..10 + len).map(<[u8]>::to_vec)
    };
    let failed = answer.get(7).is_none_or(|status| status & COMMAND_FAILED != 0);
    if !trace::enabled() || answer.first() != Some(&DATA_BLOCK) || failed {
        return;
    }
    match (message.first(), body(message), body(answer)) {
        (Some(&XFR_BLOCK), Some(capdu), Some(rapdu)) => trace::host_apdu(Source::Usb, &capdu, &rapdu),
        (Some(&POWER_ON), _, Some(atr)) if !atr.is_empty() => trace::host_atr(Source::Usb, &atr),
        _ => {}
    }
}

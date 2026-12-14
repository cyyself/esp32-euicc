//! ISO/IEC 7816-3 card side on the ESP32: the hardware of the SIM contacts
//! (the protocol, ATR / PPS / T=0 / T=1, is the core's engines).
//!
//!  - I/O (C7): one GPIO, open-drain, used for UART TX *and* RX (half duplex,
//!    8 data bits, even parity; the card sends 2 stop bits = 12 etu character
//!    frames, and receives frames with one stop bit: a T=1 terminal may send
//!    its characters 11 etu apart).  Every
//!    transmitted byte is also received; the echo is read back and discarded.
//!  - CLK (C3): input to PCNT; the frequency f is measured after each reset and
//!    the UART bit rate is set to f * D / F (1 etu = F / (D * f)).  A chip
//!    without PCNT (the ESP32-C3 of the QEMU build) uses the build's fixed
//!    frequency (`CONFIG_EUICC_FIXED_CLK_HZ`).
//!  - RST (C2): GPIO interrupt; RST low = card deactivated / reset.
//!
//! While the card works on a command the terminal's work waiting time is kept
//! with NULL procedure bytes (0x60) from a periodic timer; in T=1 with
//! S(WTX request) blocks, whose answers the timer reads ([`T1Link`]).

use core::cell::RefCell;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::collections::VecDeque;
use std::sync::{Mutex, MutexGuard, OnceLock, PoisonError, TryLockError};
use std::time::Duration;

#[cfg(esp_idf_soc_pcnt_supported)]
use esp_idf_svc::hal::delay::Ets;
#[cfg(esp_idf_soc_pcnt_supported)]
use esp_idf_svc::hal::pcnt::PcntUnitDriver;
use esp_idf_svc::sys::{self, EspError};
use esp_idf_svc::timer::{EspTaskTimerService, EspTimer};
use euicc::transport::t0::{T0Error, T0Io};
use euicc::transport::t1::{self, WaitExtension, WtxAnswer};

use crate::config;
use crate::idf::gpio::{self, EdgeLatch, Mode, Pin, Pull};
#[cfg(esp_idf_soc_pcnt_supported)]
use crate::idf::pcnt;
use crate::idf::rtos::{self, TaskHandle};
use crate::idf::uart::Uart;
use crate::idf::StepError;

const PIN_IO: Pin = config::IO_GPIO;
const PIN_CLK: Pin = config::CLK_GPIO;
const PIN_RST: Pin = config::RST_GPIO;

// ------------------------------------------------------------------ timing

/// F and D of a new session, until a PPS changes them: Fd = 372, Dd = 1
/// (ISO/IEC 7816-3 7.1).
const RATE_DEFAULT: Rate = Rate { f: 372, d: 1 };
/// The clock the timings assume while none was measured: 3.57 MHz, the usual
/// reader clock.
const CLK_HZ_ASSUMED: u32 = 3_570_000;
/// The T=0 character frame: start bit, 8 data bits, parity, and the guard time
/// of 2 etu (ISO/IEC 7816-3 7.2; the UART's transmitter sends 2 stop bits).
const CHARACTER_ETU: u32 = 12;
/// The waiting time integer WI: the default, as the ATR has no TC2
/// (ISO/IEC 7816-3 10.2).
const WAITING_INTEGER: u64 = 10;
/// WWT = 960 * WI * Fi / f (ISO/IEC 7816-3 10.2).
const WWT_UNIT_CLOCKS: u64 = 960;
/// NULL procedure bytes are sent every WWT / 4 ...
const NULLS_PER_WWT: u64 = 4;
/// ... but at most every 20 ms.
const NULL_PERIOD_MIN_US: u64 = 20_000;
/// The NULL procedure byte: the terminal keeps waiting (ISO/IEC 7816-3 10.3.3).
const NULL_BYTE: u8 = 0x60;
/// A command header: CLA INS P1 P2 P3 (ISO/IEC 7816-3 10.3.2).
const HEADER_LEN: usize = 5;

/// The CLK measurement window after RST rises (the ATR is due within 40000
/// clock cycles of RST, ISO/IEC 7816-3 6.2: 8 ms at 5 MHz).
#[cfg(esp_idf_soc_pcnt_supported)]
const CLK_WINDOW_US: u32 = 1500;
/// 1.5 ms of a 20 MHz clock (30000 edges) stays below the CLK counter's limit.
#[cfg(esp_idf_soc_pcnt_supported)]
const PCNT_HIGH_LIMIT: i32 = i16::MAX as i32;

/// The bit rate before the first session (each activation sets the rate from
/// the measured clock).
const UART_INITIAL_BAUD: u32 = 9600;
/// The UART driver's receive buffer: a command's data with room to spare.
const UART_RX_BUFFER: usize = 2048;
/// Received bytes reach the driver after 2 idle character times.
const UART_RX_TIMEOUT_CHARACTERS: u8 = 2;

/// A receive polls for bytes this long between checks for a reset while it
/// waits for the terminal's next command: host requests are served between
/// the polls, so they are served promptly ...
const POLL_IDLE_MS: u32 = 4;
/// ... and this long within a command, or with a deadline, or for an echo: a reset
/// of the terminal's is seen within it, so the next ATR keeps its limit (40000
/// clocks: about 8 ms at 4.8 MHz).
const POLL_MS: u32 = 2;
/// The time a transmission may take beyond its characters.
const TX_SLACK_MS: u32 = 20;
/// The wait for the transmitter to finish (before the rate changes, before the
/// echo of NULL bytes is drained).
const TX_DONE_WAIT_MS: u32 = 50;
/// The wait for the echo of NULL bytes.
const NULL_ECHO_WAIT_MS: u32 = 20;
/// The chunk the echo of a transmission is read back in.
const ECHO_CHUNK: usize = 64;
/// The latest the ATR may start: this many clocks after RST rose (ISO/IEC 7816-3 8.2).
const ATR_LIMIT_CLOCKS: u64 = 40_000;
/// The most bytes of late echo looked for (a few answers' worth).
const LATE_ECHO_MAX: usize = 1024;
/// The chunk the echo of NULL bytes is drained in.
const NULL_ECHO_CHUNK: usize = 16;
/// T=1: the longest the terminal's answer to an S(WTX request) is waited for once
/// the card has its answer (it comes at once: ten characters, 45 ms at the
/// slowest rate, F=372 at 1 MHz).
const WTX_ANSWER_WAIT_US: i64 = 500_000;
/// T=1: the block waiting time's 11 etu beyond its clocks.
const BWT_EXTRA_ETU: u32 = 11;
/// T=1: S(WTX request) blocks are sent every BWT / 4.
const WTX_PER_BWT: u64 = 4;
/// T=1: a request the terminal did not answer with its S(WTX response) is sent
/// again this often before the card's answer goes out.
const WTX_REQUEST_RETRIES: u32 = 2;

/// A wait of `ms`, at least one tick (a read of zero ticks would not wait).
fn wait_ticks(ms: u32) -> sys::TickType_t {
    rtos::ms_to_ticks(ms).max(1)
}

/// F and D: the clock rate conversion and the bit rate adjustment integers
/// (ISO/IEC 7816-3 7.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Rate {
    f: u16,
    d: u8,
}

impl Rate {
    /// The UART bit rate at clock `clk_hz`: f * D / F.
    fn baud(self, clk_hz: u32) -> u32 {
        (u64::from(clk_hz) * u64::from(self.d) / u64::from(self.f.max(1))) as u32
    }

    /// One etu in microseconds (at least 1): F / (D * f).
    fn etu_us(self, clk_hz: u32) -> u32 {
        ((u64::from(self.f) * 1_000_000 / (u64::from(self.d.max(1)) * u64::from(clk_hz))) as u32).max(1)
    }

    /// The period of the NULL procedure bytes at clock `clk_hz`: a quarter of
    /// the work waiting time, but at least [`NULL_PERIOD_MIN_US`].
    fn null_period_us(self, clk_hz: u32) -> u64 {
        let wwt_us = WWT_UNIT_CLOCKS * WAITING_INTEGER * u64::from(self.f) * 1_000_000 / u64::from(clk_hz);
        (wwt_us / NULLS_PER_WWT).max(NULL_PERIOD_MIN_US)
    }
}

// ------------------------------------------------------- shared with the ISR

/// State shared with the RST interrupt and the NULL-byte timer.
struct Shared {
    /// the card works on a terminal's command: NULL bytes
    busy: AtomicBool,
    /// host work between the terminal's commands: NULL bytes once a command
    /// header has arrived ([`HostWatch`])
    host_watch: AtomicBool,
    /// NULL bytes sent whose echo is still to be read back
    nulls_sent: AtomicU32,
    /// the period of the NULL-byte timer (from the current F and clock)
    null_period_us: AtomicU32,
}

static SHARED: Shared = Shared {
    busy: AtomicBool::new(false),
    host_watch: AtomicBool::new(false),
    nulls_sent: AtomicU32::new(0),
    null_period_us: AtomicU32::new(NULL_PERIOD_MIN_US as u32),
};

/// An RST edge since the session started: a warm reset, even one shorter than
/// the polling of rx / tx (ISO 7816-3 asks for 400 clock cycles only).  Its
/// interrupt wakes the card task.
static RST_EDGE: EdgeLatch = EdgeLatch::new();
/// The UART of the I/O line, installed by [`Sim::new`] (the NULL-byte timer
/// writes to it too).
static UART: OnceLock<Uart> = OnceLock::new();
/// The transmitter: a NULL byte never goes out in the middle of a transmission.
static TX: Mutex<()> = Mutex::new(());
/// The NULL-byte timer (an esp_timer task callback), created by [`Sim::new`].
static NULL_TIMER: Mutex<Option<EspTimer<'static>>> = Mutex::new(None);

/// The CLK frequency measured at the last activation (0: none yet).
static CLK_HZ: AtomicU32 = AtomicU32::new(0);

/// The CLK frequency measured at the last activation (0: none yet).
/// F and D of the session (F << 8 | D), for "status" and the SIM Toolkit menu.
static RATE: AtomicU32 = AtomicU32::new((372 << 8) | 1);

/// F and D of the session on the contacts.
pub(crate) fn rate() -> (u16, u8) {
    let r = RATE.load(Ordering::Relaxed);
    ((r >> 8) as u16, r as u8)
}

pub(crate) fn clk_hz() -> u32 {
    CLK_HZ.load(Ordering::Relaxed)
}

/// RST is high: a terminal session is (or may be) active.
pub(crate) fn rst_high() -> bool {
    gpio::is_high(PIN_RST)
}

/// The terminal reset the card (RST low, or an RST edge since the session began):
/// the command in progress is abandoned, the ATR is due.
pub(crate) fn reset_seen() -> bool {
    !rst_high() || RST_EDGE.is_set()
}

/// The transmitter, held while bytes go out (released on drop).
type TxGuard = MutexGuard<'static, ()>;

/// Take the transmitter, waiting for it.
fn lock_tx() -> TxGuard {
    TX.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Take the transmitter if it is free.
fn try_lock_tx() -> Option<TxGuard> {
    match TX.try_lock() {
        Ok(guard) => Some(guard),
        Err(TryLockError::Poisoned(e)) => Some(e.into_inner()),
        Err(TryLockError::WouldBlock) => None,
    }
}

/// The NULL-byte timer, if [`Sim::new`] made it.
fn null_timer() -> MutexGuard<'static, Option<EspTimer<'static>>> {
    NULL_TIMER.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Start the NULL-byte timer with the current period (once it runs, again
/// changes nothing).
fn start_null_timer() {
    if let Some(timer) = null_timer().as_ref() {
        if !timer.is_scheduled().unwrap_or(false) {
            let _ = timer.every(Duration::from_micros(SHARED.null_period_us.load(Ordering::Relaxed).into()));
        }
    }
}

fn stop_null_timer() {
    if let Some(timer) = null_timer().as_ref() {
        let _ = timer.cancel();
    }
}

// ------------------------------------------------------------------ T=1

/// T=1, once a PPS selected it: the S(WTX request) blocks that keep the terminal
/// waiting while the card works (T=0's NULL bytes), the terminal's answers to
/// them, which the engine never sees, and during host work the terminal's next
/// block, read ahead: an I-block waits for the card's answer.
struct T1Link {
    /// S(WTX request)
    request: [u8; t1::WTX_REQUEST_LEN],
    /// a request went out, the terminal's answer to it is not read in full
    outstanding: bool,
    /// bytes of the request's echo still to come
    echo: usize,
    /// the terminal's answer so far
    answer: [u8; t1::BLOCK_MAX],
    got: usize,
    /// what the last complete answer was
    answered: Option<WtxAnswer>,
    /// how much of the answer had come at the timer's last tick (none came
    /// since: given up)
    progress: usize,
    /// host work: the terminal's next block, read ahead (the engine takes it first)
    held: VecDeque<u8>,
    /// how much of a block of the terminal's had come at the last tick while the
    /// card works (none came since: a fragment, dropped)
    held_seen: usize,
}

impl T1Link {
    const OFF: T1Link = T1Link {
        request: [0; t1::WTX_REQUEST_LEN],
        outstanding: false,
        echo: 0,
        answer: [0; t1::BLOCK_MAX],
        got: 0,
        answered: None,
        progress: 0,
        held: VecDeque::new(),
        held_seen: 0,
    };

    /// Send S(WTX request): one more BWT once the terminal answers.
    fn request(&mut self, uart: Uart) {
        uart.write(&self.request);
        self.outstanding = true;
        self.echo = self.request.len();
        self.got = 0;
        self.answered = None;
        self.progress = usize::MAX;
    }

    /// Read what has come of the answer to the outstanding request, waiting
    /// `ticks` for each byte: true once it is read in full (or none is due).
    fn pump(&mut self, uart: Uart, ticks: sys::TickType_t) -> bool {
        while self.outstanding {
            let mut byte = [0u8; 1];
            if uart.read(&mut byte, ticks) == 0 {
                return false;
            }
            if self.echo > 0 && self.got == 0 {
                if byte[0] == self.request[self.request.len() - self.echo] {
                    self.echo -= 1;
                    continue;
                }
                self.echo = 0; // no echo came back: the byte is the terminal's
            }
            if let Some(slot) = self.answer.get_mut(self.got) {
                *slot = byte[0];
            }
            self.got += 1;
            let Some(prologue) = self.answer.first_chunk::<3>().filter(|_| self.got >= 3) else { continue };
            match t1::block_len(prologue) {
                Some(len) if self.got < len => {}
                Some(len) => {
                    self.outstanding = false;
                    let answer = t1::wtx_answer(&self.answer[..len]);
                    self.answered = Some(answer);
                    match answer {
                        WtxAnswer::Granted => {}
                        // sent again (the timer's next tick, or `finish`)
                        WtxAnswer::Again => log::info!(target: "iso7816", "T=1: S(WTX request) to be sent again"),
                        WtxAnswer::Other => {
                            log::warn!(target: "iso7816", "T=1: the terminal answered S(WTX request) with another request")
                        }
                    }
                }
                None => {
                    self.outstanding = false; // LEN 255: invalid
                    self.answered = Some(WtxAnswer::Again);
                }
            }
        }
        true
    }

    /// The prologue of the block read ahead.
    fn held_prologue(&self) -> Option<[u8; 3]> {
        (self.held.len() >= 3).then(|| [self.held[0], self.held[1], self.held[2]])
    }

    /// Host work: read ahead what has come of the terminal's next block; true
    /// once it is complete.
    fn read_ahead(&mut self, uart: Uart) -> bool {
        loop {
            let need = self.held_prologue().map_or(3, |p| t1::block_len(&p).unwrap_or(3));
            if self.held.len() >= need {
                return true;
            }
            let mut byte = [0u8; 1];
            if uart.read(&mut byte, 0) == 0 {
                return false;
            }
            self.held.push_back(byte[0]);
        }
    }

    /// While the card works: a block of the terminal's that came meanwhile (an
    /// R-block once its BWT ran out: the card's answer is on its way) is read and
    /// dropped, so that the next request's echo and answer are not taken for
    /// it; true once nothing is left.
    fn drop_stale(&mut self, uart: Uart) -> bool {
        loop {
            if self.held.is_empty() && uart.buffered() == 0 {
                return true;
            }
            // a block not complete yet: the rest at the next tick, unless nothing
            // more came since the last one (a fragment)
            if !self.read_ahead(uart) && self.held.len() != self.held_seen {
                self.held_seen = self.held.len();
                return false;
            }
            let n = self.held.len();
            self.held.clear();
            self.held_seen = 0;
            log::warn!(target: "iso7816", "T=1: {n} bytes came while the card works: dropped");
        }
    }

    /// The timer's tick: an S(WTX request) while the card works on the
    /// terminal's I-block, or during host work once one has arrived; none until
    /// the terminal answered the last.
    fn tick(&mut self, uart: Uart, busy: bool, watch: bool) {
        if self.outstanding && !self.pump(uart, 0) {
            let progress = self.got + self.request.len() - self.echo;
            if progress != self.progress {
                self.progress = progress;
                return; // the answer is coming
            }
            // nothing more came for a whole period: asked again
            log::warn!(target: "iso7816", "T=1: the answer to S(WTX request) stopped after {progress} bytes");
            self.outstanding = false;
        }
        let waits = if busy {
            self.drop_stale(uart)
        } else {
            watch && self.read_ahead(uart) && self.held_prologue().is_some_and(|p| t1::is_i_block(&p))
        };
        if waits {
            self.request(uart);
        }
    }

    /// Wait for the answer to the outstanding request (the card task, the
    /// timer stopped), at most [`WTX_ANSWER_WAIT_US`] each time; a request not
    /// answered with its S(WTX response) is sent again, at most
    /// [`WTX_REQUEST_RETRIES`] times (ETSI TS 102 221 7.2.3.4.2), before the
    /// card's answer goes out.
    fn finish(&mut self, uart: Uart) {
        let mut retries = 0;
        while self.outstanding {
            let end = rtos::now_us() + WTX_ANSWER_WAIT_US;
            while self.outstanding {
                if reset_seen() {
                    self.outstanding = false;
                    return;
                }
                if !self.pump(uart, wait_ticks(POLL_MS)) && rtos::now_us() > end {
                    log::warn!(target: "iso7816", "T=1: no answer to S(WTX request)");
                    self.outstanding = false;
                    return;
                }
            }
            if self.answered == Some(WtxAnswer::Again) && retries < WTX_REQUEST_RETRIES {
                retries += 1;
                self.request(uart);
            }
        }
    }

    /// Host work is over: a block the terminal sent again, the same as the one
    /// read ahead (an S(IFS request) or R-block after its BWT ran out: no WTX
    /// may answer those), is dropped, so the card answers it once.  Another
    /// block is kept, after it.
    fn drop_repeats(&mut self, uart: Uart) {
        let Some(len) = self.held_prologue().and_then(|p| t1::block_len(&p)) else { return };
        if self.held.len() != len {
            return; // (not complete: the engine reads the rest)
        }
        while uart.buffered() >= len {
            let mut next = [0u8; t1::BLOCK_MAX];
            let n = uart.read(&mut next[..len], 0);
            if !self.held.iter().copied().eq(next[..n].iter().copied()) {
                self.held.extend(&next[..n]);
                return;
            }
            log::info!(target: "iso7816", "T=1: a block the terminal sent again during host work: answered once");
        }
    }

    /// Bytes of the block read ahead, into `buf`: how many.
    fn take_held(&mut self, buf: &mut [u8]) -> usize {
        let n = buf.len().min(self.held.len());
        buf.iter_mut().zip(self.held.drain(..n)).for_each(|(b, h)| *b = h);
        n
    }
}

/// The T=1 state of the session.
static T1: Mutex<T1Link> = Mutex::new(T1Link::OFF);
/// The session runs T=1 (for "status" and the SIM Toolkit menu).
static T1_ON: AtomicBool = AtomicBool::new(false);

fn t1_link() -> MutexGuard<'static, T1Link> {
    T1.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The session on the contacts runs T=1.
pub(crate) fn t1() -> bool {
    T1_ON.load(Ordering::Relaxed)
}

/// T=1: wait for the terminal's answer to an outstanding S(WTX request) before
/// the card goes on (the timer stopped).
fn finish_wtx(end: WtxEnd) {
    let Some(&uart) = UART.get() else { return };
    if !t1() {
        return;
    }
    let mut link = t1_link();
    link.finish(uart);
    match end {
        // the terminal waits for the card's answer: what it sent meanwhile (an R-block
        // once its BWT ran out, a fragment) is stale, and must not be taken for the
        // answer's echo
        WtxEnd::Busy => {
            link.held.clear();
            link.held_seen = 0;
            uart.flush_input();
        }
        WtxEnd::HostWork => link.drop_repeats(uart),
    }
}

/// What ends with [`finish_wtx`].
#[derive(Clone, Copy)]
enum WtxEnd {
    /// the card's work on a command: its answer goes out next
    Busy,
    /// host work between commands: the terminal's block read ahead is the engine's
    HostWork,
}

/// Host work (a USB / BLE / console request, a storage write) between the
/// terminal's commands: while it runs, the terminal's WWT is kept with NULL
/// bytes once its next command header has arrived (T=1: its BWT with S(WTX
/// request) once an I-block has).  Ends on drop.
pub(crate) struct HostWatch(());

impl HostWatch {
    pub(crate) fn start() -> HostWatch {
        SHARED.host_watch.store(true, Ordering::Relaxed);
        start_null_timer();
        HostWatch(())
    }
}

impl Drop for HostWatch {
    fn drop(&mut self) {
        {
            let _tx = lock_tx();
            stop_null_timer();
            SHARED.host_watch.store(false, Ordering::Relaxed);
        }
        finish_wtx(WtxEnd::HostWork);
    }
}

/// The NULL-byte timer: one NULL byte while the card is busy, or during host
/// work once a complete command header (and the echo of the NULL bytes sent
/// so far) has arrived; none once the terminal reset the card.  In T=1 an
/// S(WTX request) instead ([`T1Link::tick`]).
fn null_byte_timer() {
    let Some(_tx) = try_lock_tx() else { return };
    let Some(&uart) = UART.get() else { return };
    if reset_seen() {
        // reset: the card leaves I/O high (ISO/IEC 7816-3 6.2.2, 6.2.3); the
        // command in progress is abandoned
        return;
    }
    let watch = SHARED.host_watch.load(Ordering::Relaxed);
    if t1() {
        t1_link().tick(uart, SHARED.busy.load(Ordering::Relaxed), watch);
        return;
    }
    let buffered = if watch { uart.buffered() } else { 0 };
    let nulls = SHARED.nulls_sent.load(Ordering::Relaxed) as usize;
    if SHARED.busy.load(Ordering::Relaxed) || (watch && buffered >= HEADER_LEN + nulls) {
        uart.write(&[NULL_BYTE]);
        SHARED.nulls_sent.fetch_add(1, Ordering::Relaxed);
    }
}

// ------------------------------------------------------------------ set-up

/// A driver call of the SIM contacts' set-up failed.
pub(crate) type SetupError = StepError;

/// RST: an input with pull-down and an interrupt on both edges (any edge while
/// a session runs means it was reset), which wakes the card task.
fn setup_rst() -> Result<(), SetupError> {
    gpio::configure(PIN_RST, Mode::Input, Pull::Down, true).map_err(|e| StepError { step: "RST gpio_config", ..e })?;
    RST_EDGE.listen(PIN_RST, TaskHandle::current()).map_err(|e| StepError { step: "RST ISR", ..e })
}

/// CLK: a PCNT unit counting its rising edges.
#[cfg(esp_idf_soc_pcnt_supported)]
fn setup_clk_counter() -> Result<PcntUnitDriver<'static>, SetupError> {
    pcnt::edge_counter(PIN_CLK, PCNT_HIGH_LIMIT).map_err(|error| StepError { step: "CLK counter", error })
}

/// The NULL-byte timer (an esp_timer task callback).
fn setup_null_timer() -> Result<(), SetupError> {
    let step = |error: EspError| StepError { step: "NULL-byte timer", error };
    let timer = EspTaskTimerService::new().and_then(|service| service.timer(null_byte_timer)).map_err(step)?;
    *null_timer() = Some(timer);
    Ok(())
}

// ------------------------------------------------------------------ the contacts

/// The SIM contacts.
pub(crate) struct Sim {
    uart: Uart,
    #[cfg(esp_idf_soc_pcnt_supported)]
    clk_counter: PcntUnitDriver<'static>,
    /// the session's CLK frequency (0 before the first one)
    clk_hz: u32,
    rate: Rate,
    /// Bytes sent whose echo had not come back when it was waited for.  It can still
    /// come: the UART's interrupt may have been held up (a flash write elsewhere on the
    /// single core of an ESP32-C6).  Arriving, it leads the input, and is dropped
    /// there instead of being taken for the terminal's bytes; the first byte that is
    /// not the echo ends the wait for the rest.
    late_echo: RefCell<VecDeque<u8>>,
    /// The session's first transmission, its ATR, is still to go out.
    atr_due: core::cell::Cell<bool>,
}

impl Sim {
    /// Set up the pins, the UART, the CLK counter and the NULL timer.  Call
    /// from the card task: it receives the RST notifications.
    pub(crate) fn new() -> Result<Sim, SetupError> {
        setup_rst()?;
        let uart = Uart::install_one_wire(
            config::UART_NUM,
            PIN_IO,
            UART_INITIAL_BAUD,
            UART_RX_BUFFER,
            UART_RX_TIMEOUT_CHARACTERS,
        )?;
        let _ = UART.set(uart);
        #[cfg(esp_idf_soc_pcnt_supported)]
        let clk_counter = setup_clk_counter()?;
        setup_null_timer()?;
        log::info!(target: "iso7816", "card interface ready: IO=GPIO{PIN_IO} CLK=GPIO{PIN_CLK} RST=GPIO{PIN_RST}");
        Ok(Sim {
            uart,
            #[cfg(esp_idf_soc_pcnt_supported)]
            clk_counter,
            clk_hz: 0,
            rate: RATE_DEFAULT,
            late_echo: RefCell::new(VecDeque::new()),
            atr_due: core::cell::Cell::new(false),
        })
    }

    pub(crate) fn rst_high(&self) -> bool {
        rst_high()
    }

    /// From now on, an RST edge counts as a reset of the session.  Called once RST
    /// is seen high (the wake-up for the activating edge comes from its interrupt,
    /// so that edge is already latched and is cleared here).
    pub(crate) fn clear_rst_edge(&self) {
        RST_EDGE.clear();
    }

    /// An RST edge since [`Sim::clear_rst_edge`].
    pub(crate) fn rst_edge(&self) -> bool {
        RST_EDGE.is_set()
    }

    /// Wait for an RST edge (or a wake-up of the card task), at most `ms`.
    pub(crate) fn wait_rst_edge(&self, ms: u32) {
        rtos::wait_notification(wait_ticks(ms));
    }

    /// The CLK frequency over 1.5 ms (or the fixed one of the build).
    #[cfg(esp_idf_soc_pcnt_supported)]
    pub(crate) fn measure_clk(&self) -> u32 {
        if let Some(hz) = config::FIXED_CLK_HZ {
            return hz;
        }
        let _ = self.clk_counter.clear_count();
        let start = rtos::now_us();
        Ets::delay_us(CLK_WINDOW_US);
        let count = self.clk_counter.get_count().unwrap_or(0);
        let end = rtos::now_us();
        if end <= start {
            return 0;
        }
        (i64::from(count) * 1_000_000 / (end - start)) as u32
    }

    /// The fixed CLK frequency of the build: no pulse counter to measure it
    /// (`CONFIG_EUICC_FIXED_CLK_HZ` has a default for such a chip).
    #[cfg(not(esp_idf_soc_pcnt_supported))]
    pub(crate) fn measure_clk(&self) -> u32 {
        config::FIXED_CLK_HZ.unwrap_or(CLK_HZ_ASSUMED)
    }

    /// The clock the timings are computed for.
    fn timing_clk_hz(&self) -> u32 {
        if self.clk_hz != 0 {
            self.clk_hz
        } else {
            CLK_HZ_ASSUMED
        }
    }

    fn null_period_us(&self) -> u64 {
        self.rate.null_period_us(self.timing_clk_hz())
    }

    fn apply_rate(&self) {
        let period = u32::try_from(self.null_period_us()).unwrap_or(u32::MAX);
        SHARED.null_period_us.store(period, Ordering::Relaxed);
        self.uart.set_baudrate(self.rate.baud(self.clk_hz));
        RATE.store((u32::from(self.rate.f) << 8) | u32::from(self.rate.d), Ordering::Relaxed);
    }

    /// A new session: F = 372, D = 1 at the measured clock, the input flushed.
    pub(crate) fn start_session(&mut self, clk_hz: u32) {
        self.clk_hz = clk_hz;
        self.rate = RATE_DEFAULT;
        self.apply_rate();
        self.uart.flush_input();
        self.late_echo.borrow_mut().clear();
        self.atr_due.set(true);
        SHARED.nulls_sent.store(0, Ordering::Relaxed);
        T1_ON.store(false, Ordering::Relaxed);
        *t1_link() = T1Link::OFF; // T=0 until a PPS selects T=1
                                  // the RST latch is not cleared here: it was when RST was seen high, and a
                                  // pulse during the CLK measurement must end this session
        CLK_HZ.store(clk_hz, Ordering::Relaxed);
    }

    /// RST is low now, or went through an edge since the session started.
    fn reset_seen(&self) -> bool {
        !self.rst_high() || RST_EDGE.is_set()
    }

    /// Discard the echo of the NULL procedure bytes the timer sent.
    fn drain_nulls(&self) {
        if SHARED.nulls_sent.load(Ordering::Relaxed) == 0 {
            return;
        }
        self.uart.wait_tx_done(wait_ticks(TX_DONE_WAIT_MS));
        let mut echo = [0u8; NULL_ECHO_CHUNK];
        let end = rtos::now_us() + i64::from(NULL_ECHO_WAIT_MS) * 1000;
        loop {
            let left = SHARED.nulls_sent.load(Ordering::Relaxed) as usize;
            if left == 0 || self.reset_seen() {
                break;
            }
            let n = self.uart.read(&mut echo[..left.min(NULL_ECHO_CHUNK)], wait_ticks(POLL_MS));
            if n > 0 {
                SHARED.nulls_sent.fetch_sub(n as u32, Ordering::Relaxed);
            } else if rtos::now_us() > end {
                self.expect_late_echo(&vec![NULL_BYTE; left]);
                break;
            }
        }
        SHARED.nulls_sent.store(0, Ordering::Relaxed);
    }

    /// Receive `buf.len()` bytes (RST low: [`T0Error::Reset`]).  No timeout:
    /// wait for the terminal's next command, calling `idle` while nothing
    /// arrives (host requests, storage).
    fn receive_bytes(&self, buf: &mut [u8], timeout_ms: Option<u32>, idle: &mut dyn FnMut()) -> Result<(), T0Error> {
        let mut got = 0;
        let deadline = timeout_ms.map(|ms| rtos::now_us() + i64::from(ms) * 1000);
        while got < buf.len() {
            if self.reset_seen() {
                return Err(T0Error::Reset);
            }
            if t1() {
                // T=1: first the block read ahead during host work
                let n = t1_link().take_held(&mut buf[got..]);
                let n = self.drop_late_echo(&mut buf[got..got + n]);
                if n > 0 {
                    got += n;
                    continue;
                }
            }
            let poll_ms = if got > 0 || deadline.is_some() { POLL_MS } else { POLL_IDLE_MS };
            let n = self.uart.read(&mut buf[got..], wait_ticks(poll_ms));
            let n = self.drop_late_echo(&mut buf[got..got + n]);
            if n > 0 {
                got += n;
                continue;
            }
            match deadline {
                // a reset during the wait is a reset, not a timeout
                Some(deadline) if rtos::now_us() > deadline => {
                    return Err(if self.reset_seen() { T0Error::Reset } else { T0Error::Timeout });
                }
                Some(_) => {}
                None if got == 0 => idle(), // idle between commands: background work
                None => {}
            }
        }
        // a reset during the read that completed the bytes: they belong to an
        // abandoned command
        if self.reset_seen() {
            return Err(T0Error::Reset);
        }
        Ok(())
    }

    fn transmit(&self, bytes: &[u8]) -> Result<(), T0Error> {
        if self.reset_seen() {
            return Err(T0Error::Reset);
        }
        self.drain_nulls();
        let frame_ms =
            (bytes.len() as u32 * CHARACTER_ETU * self.rate.etu_us(self.timing_clk_hz()) / 1000) + TX_SLACK_MS;
        {
            let _tx = lock_tx();
            // again, as the NULL-byte timer does: RST may have fallen while the echo
            // was drained or the transmitter was awaited, and a response to the
            // abandoned command must not go out during the reset
            if self.reset_seen() {
                return Err(T0Error::Reset);
            }
            if self.atr_due.replace(false) {
                self.check_atr_time();
            }
            self.uart.write(bytes);
            self.uart.wait_tx_done(wait_ticks(frame_ms));
        }
        // read back our own echo (a reset ends the wait: the next ATR cannot wait)
        let mut echo = [0u8; ECHO_CHUNK];
        let mut left = bytes.len();
        let end = rtos::now_us() + i64::from(frame_ms) * 1000;
        while left > 0 {
            if self.reset_seen() {
                return Err(T0Error::Reset);
            }
            let n = self.uart.read(&mut echo[..left.min(ECHO_CHUNK)], wait_ticks(POLL_MS));
            if n > 0 {
                left -= n;
            } else if rtos::now_us() > end {
                log::warn!(target: "iso7816", "echo of {left} bytes late or missing (the I/O wiring?)");
                self.expect_late_echo(&bytes[bytes.len() - left..]);
                break;
            }
        }
        Ok(())
    }

    /// The ATR goes out now: has it kept the terminal's limit, 40000 clocks after RST
    /// rose (ISO/IEC 7816-3 8.2)?  A late one is logged: the terminal takes the card for
    /// mute (other tasks of higher priority, such as Wi-Fi's, held the card task up).
    fn check_atr_time(&self) {
        let after_us = RST_EDGE.since_us();
        let limit_us = (ATR_LIMIT_CLOCKS * 1_000_000 / u64::from(self.timing_clk_hz().max(1))) as u32;
        if after_us > limit_us / 2 {
            log::warn!(target: "iso7816", "ATR {after_us} µs after RST rose (the terminal waits {limit_us} µs at most)");
        }
    }

    /// `bytes` were sent, their echo is still to come ([`Sim::late_echo`]).
    fn expect_late_echo(&self, bytes: &[u8]) {
        let mut late = self.late_echo.borrow_mut();
        late.extend(bytes);
        let excess = late.len().saturating_sub(LATE_ECHO_MAX);
        late.drain(..excess);
    }

    /// Drop the late echo that leads `chunk`, just read: the bytes left, moved to its
    /// start, and their number.
    fn drop_late_echo(&self, chunk: &mut [u8]) -> usize {
        let mut late = self.late_echo.borrow_mut();
        let mut echo = 0;
        while echo < chunk.len() && late.front() == Some(&chunk[echo]) {
            late.pop_front();
            echo += 1;
        }
        if echo < chunk.len() {
            late.clear(); // the terminal's byte: the rest of the echo is not coming
        }
        if echo > 0 {
            log::info!(target: "iso7816", "{echo} bytes of a late echo dropped");
            chunk.copy_within(echo.., 0);
        }
        chunk.len() - echo
    }
}

/// The SIM contacts as the T=0 engine's byte transport.
impl T0Io for Sim {
    fn receive(&mut self, buf: &mut [u8], timeout_ms: u32) -> Result<(), T0Error> {
        self.receive_bytes(buf, Some(timeout_ms), &mut || {})
    }

    fn send(&mut self, bytes: &[u8]) -> Result<(), T0Error> {
        self.transmit(bytes)
    }

    /// One etu: F / (D * f).
    fn etu_ns(&self) -> Option<u32> {
        let clk_hz = u64::from(self.timing_clk_hz());
        let ns = u64::from(self.rate.f) * 1_000_000_000 / (u64::from(self.rate.d.max(1)) * clk_hz);
        u32::try_from(ns).ok()
    }

    /// The new F and D after a PPS.
    fn set_rate(&mut self, f: u16, d: u8) {
        self.uart.wait_tx_done(wait_ticks(TX_DONE_WAIT_MS));
        self.rate = Rate { f, d };
        self.apply_rate();
    }

    /// The card works on a command: keep the terminal waiting with NULL bytes
    /// (T=1: S(WTX request) blocks).
    fn set_busy(&mut self, busy: bool) {
        if busy {
            SHARED.busy.store(true, Ordering::Relaxed);
            start_null_timer();
        } else {
            {
                let _tx = lock_tx();
                SHARED.busy.store(false, Ordering::Relaxed);
                stop_null_timer();
            }
            finish_wtx(WtxEnd::Busy);
        }
    }

    /// T=1 from now on: the timer keeps the terminal waiting with `wait.request`
    /// every BWT / 4 (the card has a BWT from the terminal's block, or from its
    /// answer to the last request; a quarter leaves room for the timer's
    /// restarts: host work between commands, a storage write, then the
    /// command's processing).
    fn set_t1(&mut self, wait: &WaitExtension) {
        let clk_hz = u64::from(self.timing_clk_hz());
        let bwt_us = u64::from(wait.bwt_clocks) * 1_000_000 / clk_hz
            + u64::from(BWT_EXTRA_ETU * self.rate.etu_us(self.timing_clk_hz()));
        let period = (bwt_us / WTX_PER_BWT).max(NULL_PERIOD_MIN_US);
        SHARED.null_period_us.store(u32::try_from(period).unwrap_or(u32::MAX), Ordering::Relaxed);
        t1_link().request = wait.request;
        T1_ON.store(true, Ordering::Relaxed);
        log::info!(target: "iso7816", "T=1: BWT {} ms, S(WTX request) every {} ms while the card works", bwt_us / 1000, period / 1000);
    }

    fn wait_command(&mut self, idle: &mut dyn FnMut()) -> Result<u8, T0Error> {
        let mut first = [0u8; 1];
        self.receive_bytes(&mut first, None, idle)?;
        Ok(first[0])
    }
}

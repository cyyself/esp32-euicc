//! The APDU trace: what goes between a terminal and the card, for Wireshark.
//!
//! Sources: the SIM contacts (the T=0 exchanges as they went over the line: the ATR,
//! a PPS, each command with its data and status word) and the host interfaces (each
//! APDU with its response).  Each is a GSMTAP SIM record (libosmocore's gsmtap.h, as
//! osmocom SIMtrace sends them), which Wireshark decodes with its "GSM SIM" dissector
//! (and the ISD-R's commands with its SGP.22 / SGP.32 ones).
//!
//! A record keeps which of its bytes went to the card (a command's header and data, a
//! PPS request) and which came from it (data and status word, the ATR, a PPS answer):
//! the `T:` lines show the two apart, and the pcapng streams make them two packets,
//! terminal -> card and card -> terminal.
//!
//! The card task hands records to a queue without waiting ([`exchange`],
//! [`host_apdu`]); the trace task sends them to the sinks that are on:
//! * the console ([`Sink::Usb`]): a `T:` line per record, which
//!   tools/trace_pcap.py turns into a pcapng stream for Wireshark;
//! * with Wi-Fi (`CONFIG_EUICC_WIFI_TRACE`), a TCP client (a pcapng stream) and a
//!   UDP address (GSMTAP datagrams): see `wifi_trace`.
//!
//! A full queue drops a record: its sequence number is skipped, so the gap shows.
//! The sinks are on the console ("trace ..."), kept in the system NVS.

use std::sync::atomic::{AtomicU32, AtomicU8, Ordering};
use std::sync::{Mutex, MutexGuard, OnceLock};

use esp_idf_svc::hal::task::queue::Queue;
use esp_idf_svc::sys::{self, EspError};
use euicc::platform::{Hex, TraceChange, TraceState};
use euicc::transport::t0::Exchange;

use crate::idf::nvs::{Key, Namespace};
use crate::idf::rtos::{self, TaskSpec};

/// The trace task: low priority (it only forwards records).
const TASK: TaskSpec = TaskSpec { name: c"trace", stack: 6144, priority: Some(3), core: None };
/// The records that can wait for the trace task (each about 0.6 KB).
const QUEUE_DEPTH: usize = 16;
/// The most bytes of a record: a T=0 command's header, data and status word, or a
/// host interface's command and response APDUs (a longer response keeps its start
/// and its status word: [`Record::truncated`]).
pub(crate) const DATA_MAX: usize = 600;

/// GSMTAP SIM sub-types (libosmocore gsmtap.h).
pub(crate) const SIM_APDU: u8 = 0;
pub(crate) const SIM_ATR: u8 = 1;
pub(crate) const SIM_PPS_REQ: u8 = 2;
pub(crate) const SIM_PPS_RSP: u8 = 3;

/// Where a record comes from: GSMTAP's antenna number in the trace.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum Source {
    /// The SIM contacts (a phone or a reader).
    Contacts = 0,
    /// The USB CCID reader.
    Usb = 1,
    /// BLE management.
    Ble = 2,
    /// The console's "apdu" / "cardreset".
    Console = 3,
    /// Another board's phone, which this card is lent to ("relay serve").
    #[cfg(esp_idf_euicc_iso7816_relay)]
    Relay = 4,
}

impl Source {
    /// Its name in the pcapng comments.
    #[cfg(esp_idf_euicc_wifi_trace)]
    pub(crate) fn name(self) -> &'static str {
        match self {
            Source::Contacts => "SIM contacts",
            Source::Usb => "USB",
            Source::Ble => "BLE",
            Source::Console => "console",
            #[cfg(esp_idf_euicc_iso7816_relay)]
            Source::Relay => "relay",
        }
    }
}

/// One record of the trace.
#[derive(Clone, Copy)]
pub(crate) struct Record {
    /// Counts every record made, also those dropped.
    pub(crate) seq: u32,
    /// When it was made: microseconds since boot.
    pub(crate) time_us: i64,
    pub(crate) source: Source,
    /// The GSMTAP SIM sub-type.
    pub(crate) kind: u8,
    /// Bytes left out of the middle of a long response.
    pub(crate) truncated: bool,
    len: u16,
    /// The first `to_card` bytes of `data` went to the card, the rest came from it.
    to_card: u16,
    data: [u8; DATA_MAX],
}

impl Record {
    pub(crate) fn data(&self) -> &[u8] {
        &self.data[..usize::from(self.len)]
    }

    /// The bytes that went to the card, and the bytes that came from it.
    pub(crate) fn directions(&self) -> (&[u8], &[u8]) {
        self.data().split_at(usize::from(self.to_card))
    }

    /// The record as the pcapng stream's packets: the command to the card and the
    /// answer from it (the ATR and a PPS answer only from it, a PPS request only to
    /// it); and whether the command got the Le that T=0 leaves out (a command with data
    /// answered 61xx / 9Fxx: Wireshark's decoders want it).  tools/trace_pcap.py makes
    /// the same.
    #[cfg(esp_idf_euicc_wifi_trace)]
    pub(crate) fn packets(&self) -> (Vec<Packet>, bool) {
        let (to, from) = self.directions();
        match self.kind {
            SIM_ATR => (vec![Packet::new(true, "iso7816.atr", from.to_vec(), None)], false),
            SIM_PPS_REQ => {
                let info = format!("PPS request {}", Hex(to));
                (vec![Packet::new(false, "data", to.to_vec(), Some(("ISO 7816", info)))], false)
            }
            SIM_PPS_RSP => {
                let info = format!("PPS answer {}", Hex(from));
                (vec![Packet::new(true, "data", from.to_vec(), Some(("ISO 7816", info)))], false)
            }
            _ => {
                let sw1 = from.len().checked_sub(2).map(|i| from[i]);
                let le = to.len() > 5 && to.len() == 5 + usize::from(to[4]) && matches!(sw1, Some(0x61 | 0x9F));
                let mut command = to.to_vec();
                if le {
                    command.push(0);
                }
                let packets = vec![
                    Packet::new(false, "gsm_sim.command", command, None),
                    Packet::new(true, "gsm_sim.response", from.to_vec(), None),
                ];
                (packets, le)
            }
        }
    }

    /// The packets' comment: the record's sequence number and source, and what is not
    /// as it went over the line ("#12 SIM contacts, Le 00 added (T=0 sends none)").
    #[cfg(esp_idf_euicc_wifi_trace)]
    pub(crate) fn comment(&self, le_added: bool) -> String {
        let mut c = format!("#{} {}", self.seq, self.source.name());
        if self.truncated {
            c.push_str(", cut (the middle of the answer left out)");
        }
        if le_added {
            c.push_str(", Le 00 added (T=0 sends none)");
        }
        c
    }
}

/// A packet of the pcapng stream: from the card or to it, the Wireshark dissector that
/// decodes it, its bytes, and its Protocol and Info columns where Wireshark has no
/// dissector (a PPS).
#[cfg(esp_idf_euicc_wifi_trace)]
pub(crate) struct Packet {
    pub(crate) from_card: bool,
    pub(crate) dissector: &'static str,
    pub(crate) bytes: Vec<u8>,
    pub(crate) columns: Option<(&'static str, String)>,
}

#[cfg(esp_idf_euicc_wifi_trace)]
impl Packet {
    fn new(
        from_card: bool,
        dissector: &'static str,
        bytes: Vec<u8>,
        columns: Option<(&'static str, String)>,
    ) -> Packet {
        Packet { from_card, dissector, bytes, columns }
    }
}

/// Bytes as hex digits, "-" for none (a field of a `T:` line).
struct Field<'a>(&'a [u8]);

impl core::fmt::Display for Field<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        if self.0.is_empty() {
            f.write_str("-")
        } else {
            write!(f, "{}", Hex(self.0))
        }
    }
}

/// Where the trace goes (a bit each).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum Sink {
    /// The console: `T:` lines (USB on the ESP32-C6, the USB-UART bridge on the S3).
    Usb = 1,
    /// A TCP client: a pcapng stream (Wi-Fi).
    Tcp = 2,
    /// GSMTAP datagrams to an address (Wi-Fi).
    Udp = 4,
}

/// The sinks this build has.
#[cfg(esp_idf_euicc_wifi_trace)]
const SINKS_BUILT: u8 = Sink::Usb as u8 | Sink::Tcp as u8 | Sink::Udp as u8;
#[cfg(not(esp_idf_euicc_wifi_trace))]
const SINKS_BUILT: u8 = Sink::Usb as u8;

/// The sinks that are on.
static SINKS: AtomicU8 = AtomicU8::new(0);
static SEQ: AtomicU32 = AtomicU32::new(0);
static DROPPED: AtomicU32 = AtomicU32::new(0);
static QUEUE: OnceLock<Queue<Record>> = OnceLock::new();
/// The trace task runs (it is started once, under this lock).
static TASK_RUNS: Mutex<bool> = Mutex::new(false);
/// Held while the sinks change and are stored (the console and the SIM Toolkit menu
/// change them from different tasks).
static SETTINGS: Mutex<()> = Mutex::new(());

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// A sink is on: records are made.
pub(crate) fn enabled() -> bool {
    SINKS.load(Ordering::Relaxed) != 0
}

pub(crate) fn sink_on(sink: Sink) -> bool {
    SINKS.load(Ordering::Relaxed) & sink as u8 != 0
}

/// Records made and records dropped since boot.
pub(crate) fn counts() -> (u32, u32) {
    (SEQ.load(Ordering::Relaxed), DROPPED.load(Ordering::Relaxed))
}

/// Queue a record of the bytes `to_card` went to the card, then those `from_card`
/// came from it (each joined), without waiting.
fn push(source: Source, kind: u8, to_card: &[&[u8]], from_card: &[&[u8]]) {
    let Some(queue) = QUEUE.get() else { return };
    let split: usize = to_card.iter().map(|p| p.len()).sum();
    let parts: Vec<&[u8]> = to_card.iter().chain(from_card).copied().collect();
    let mut rec = Record {
        seq: 0,
        time_us: rtos::now_us(),
        source,
        kind,
        truncated: false,
        len: 0,
        to_card: split.min(DATA_MAX - 2) as u16,
        data: [0; DATA_MAX],
    };
    let total: usize = parts.iter().map(|p| p.len()).sum();
    let mut n = 0;
    if total <= DATA_MAX {
        for p in &parts {
            rec.data[n..n + p.len()].copy_from_slice(p);
            n += p.len();
        }
    } else {
        // the start, and the last 2 bytes (the status word)
        let all: Vec<u8> = parts.concat();
        rec.data[..DATA_MAX - 2].copy_from_slice(&all[..DATA_MAX - 2]);
        rec.data[DATA_MAX - 2..].copy_from_slice(&all[all.len() - 2..]);
        rec.truncated = true;
        n = DATA_MAX;
    }
    rec.len = n as u16;
    rec.seq = SEQ.fetch_add(1, Ordering::Relaxed);
    if !rtos::send_to_back(queue, &rec, 0) {
        DROPPED.fetch_add(1, Ordering::Relaxed);
    }
}

/// An exchange on the SIM contacts (the card task's [`euicc::transport::t0::T0Card::trace`]).
pub(crate) fn exchange(e: Exchange<'_>) {
    if !enabled() {
        return;
    }
    match e {
        Exchange::Atr(atr) => push(Source::Contacts, SIM_ATR, &[], &[atr]),
        Exchange::Pps { request, answer } => {
            push(Source::Contacts, SIM_PPS_REQ, &[request], &[]);
            if !answer.is_empty() {
                push(Source::Contacts, SIM_PPS_RSP, &[], &[answer]);
            }
        }
        Exchange::Command { header, to_card, to_terminal, sw } => {
            push(Source::Contacts, SIM_APDU, &[&header, to_card], &[to_terminal, &sw])
        }
    }
}

/// An APDU of a host interface and its response APDU (data and status word).
pub(crate) fn host_apdu(source: Source, capdu: &[u8], rapdu: &[u8]) {
    if enabled() && rapdu.len() >= 2 {
        push(source, SIM_APDU, &[capdu], &[rapdu]);
    }
}

/// A host interface's card reset: its ATR.
pub(crate) fn host_atr(source: Source, atr: &[u8]) {
    if enabled() {
        push(source, SIM_ATR, &[], &[atr]);
    }
}

// ------------------------------------------------------------------ the task

fn trace_task() {
    let Some(queue) = QUEUE.get() else { return };
    loop {
        let Some((rec, _)) = queue.recv_front(sys_max_delay()) else { continue };
        if sink_on(Sink::Usb) {
            usb_line(&rec);
        }
        #[cfg(esp_idf_euicc_wifi_trace)]
        crate::wifi_trace::send(&rec);
    }
}

fn sys_max_delay() -> esp_idf_svc::sys::TickType_t {
    esp_idf_svc::sys::TickType_t::MAX
}

/// The console line of a record: "T:<seq> <microseconds> <source> <sub-type>[+]
/// <to card> <from card>" ("+": truncated; the bytes as hex, "-" for none), written at
/// once (other output goes between lines, not into them).
fn usb_line(rec: &Record) {
    use std::io::Write;
    let (to, from) = rec.directions();
    let line = format!(
        "T:{} {} {} {}{} {} {}\n",
        rec.seq,
        rec.time_us,
        rec.source as u8,
        rec.kind,
        if rec.truncated { "+" } else { "" },
        Field(to),
        Field(from)
    );
    let mut out = std::io::stdout().lock();
    let _ = out.write_all(line.as_bytes());
    let _ = out.flush();
}

/// The queue and the trace task, made when a sink is first turned on (tried again
/// the next time if either could not be made).
fn ensure_task() -> Result<(), EspError> {
    let mut runs = lock(&TASK_RUNS);
    if *runs {
        return Ok(());
    }
    if QUEUE.get().is_none() {
        let queue = Queue::new(QUEUE_DEPTH);
        if queue.as_raw().is_null() {
            core::mem::forget(queue); // nothing to delete
            return Err(EspError::from_infallible::<{ sys::ESP_ERR_NO_MEM }>());
        }
        let _ = QUEUE.set(queue);
    }
    rtos::spawn_task(&TASK, trace_task)?;
    *runs = true;
    Ok(())
}

// ------------------------------------------------------------------ settings

/// The system NVS partition and the trace's namespace there.
const PARTITION: &core::ffi::CStr = c"nvs";
const NAMESPACE: &core::ffi::CStr = c"trace";

/// The settings namespace (the system NVS, initialised at boot by `idf::nvs::init_system`).
pub(crate) fn settings() -> Result<Namespace, EspError> {
    Namespace::open(PARTITION, NAMESPACE)
}

/// A stored string setting, None if not set (or not readable).
pub(crate) fn get_str(ns: &Namespace, key: &str) -> Option<String> {
    get_setting(ns, key).ok().flatten()
}

/// A stored string setting: None if not set, an error if it cannot be read.
pub(crate) fn get_setting(ns: &Namespace, key: &str) -> Result<Option<String>, String> {
    let key = Key::new(key).ok_or("not a setting name")?;
    let len = match ns.blob_len(&key) {
        Ok(len) => len,
        Err(e) if e.code() == sys::ESP_ERR_NVS_NOT_FOUND => return Ok(None),
        Err(e) => return Err(e.to_string()),
    };
    let mut buf = vec![0u8; len];
    ns.read_blob(&key, &mut buf).map_err(|e| e.to_string())?;
    String::from_utf8(buf).map(Some).map_err(|_| "not text".into())
}

/// Store a string setting (None: remove it).
pub(crate) fn set_str(ns: &Namespace, key: &str, value: Option<&str>) -> Result<(), EspError> {
    let Some(key) = Key::new(key) else { return Ok(()) };
    match value {
        Some(v) => ns.set_blob(&key, v.as_bytes())?,
        None => {
            let _ = ns.erase_key(&key);
        }
    }
    ns.commit()
}

/// Turn `sink` on or off (and keep it so).
pub(crate) fn set_sink(sink: Sink, on: bool) -> Result<(), EspError> {
    if on {
        ensure_task()?;
    }
    let _settings = lock(&SETTINGS); // the sinks stored are the sinks on
    let sinks = if on {
        SINKS.fetch_or(sink as u8, Ordering::Relaxed) | sink as u8
    } else {
        SINKS.fetch_and(!(sink as u8), Ordering::Relaxed) & !(sink as u8)
    };
    set_str(&settings()?, "sinks", Some(&sinks.to_string()))
}

/// Start the sinks stored on (at boot): those this build has (a build without Wi-Fi
/// turns the TCP and UDP sinks of a Wi-Fi build off).
pub(crate) fn start() -> Result<(), EspError> {
    let ns = settings()?;
    let sinks = get_str(&ns, "sinks").and_then(|s| s.parse::<u8>().ok()).unwrap_or(0) & SINKS_BUILT;
    if sinks != 0 {
        ensure_task()?;
        SINKS.store(sinks, Ordering::Relaxed);
    }
    Ok(())
}

/// The factory reset: every sink off, and the trace's settings deleted (the Wi-Fi
/// network, the UDP address and the allowlist with them).
pub(crate) fn factory_reset() -> Result<(), EspError> {
    let _settings = lock(&SETTINGS);
    SINKS.store(0, Ordering::Relaxed);
    #[cfg(esp_idf_euicc_wifi_trace)]
    crate::wifi_trace::factory_reset();
    let ns = settings()?;
    ns.erase_all()?;
    ns.commit()
}

/// Every sink off.
fn all_off() -> Result<(), String> {
    [Sink::Usb, Sink::Tcp, Sink::Udp].into_iter().try_for_each(|s| set_sink(s, false)).map_err(|e| e.to_string())
}

#[cfg(not(esp_idf_euicc_wifi_trace))]
const NO_WIFI: &str = "no Wi-Fi in this build (CONFIG_EUICC_WIFI_TRACE)";

/// The trace's state, for the SIM Toolkit menu.
pub(crate) fn state() -> TraceState {
    let (records, dropped) = counts();
    TraceState {
        usb: sink_on(Sink::Usb),
        tcp: sink_on(Sink::Tcp),
        udp: if sink_on(Sink::Udp) { udp_address() } else { None },
        allow: allowlist(),
        records,
        dropped,
    }
}

/// The address of the UDP sink.
#[cfg(esp_idf_euicc_wifi_trace)]
fn udp_address() -> Option<String> {
    crate::wifi_trace::udp_address()
}

#[cfg(not(esp_idf_euicc_wifi_trace))]
fn udp_address() -> Option<String> {
    None
}

/// The TCP clients allowed (None: any).
#[cfg(esp_idf_euicc_wifi_trace)]
fn allowlist() -> Option<String> {
    crate::wifi_trace::allowlist()
}

#[cfg(not(esp_idf_euicc_wifi_trace))]
fn allowlist() -> Option<String> {
    None
}

/// A change of the SIM Toolkit menu's.
pub(crate) fn change(change: TraceChange<'_>) -> Result<(), String> {
    match change {
        TraceChange::Usb(on) => set_sink(Sink::Usb, on).map_err(|e| e.to_string()),
        TraceChange::Off => all_off(),
        #[cfg(esp_idf_euicc_wifi_trace)]
        TraceChange::Tcp(on) => crate::wifi_trace::set_tcp(on),
        #[cfg(esp_idf_euicc_wifi_trace)]
        TraceChange::Udp(addr) => crate::wifi_trace::set_udp(addr),
        #[cfg(esp_idf_euicc_wifi_trace)]
        TraceChange::Allow(list) => crate::wifi_trace::set_allowlist(list),
        #[cfg(not(esp_idf_euicc_wifi_trace))]
        TraceChange::Tcp(_) | TraceChange::Udp(_) | TraceChange::Allow(_) => Err(NO_WIFI.into()),
    }
}

// ------------------------------------------------------------------ console

const USAGE: &str = "trace [usb on|off]   (Wi-Fi builds: trace tcp on|off, trace udp <ip>[:port]|off, \
                     trace allow <address>[/<prefix>],...|off, trace off)";

/// The console's "trace ...": the sinks; without arguments, what is on and the counts.
pub(crate) fn console(args: &str) {
    let words: Vec<&str> = args.split_whitespace().collect();
    let result: Result<(), String> = match words.as_slice() {
        [] => Ok(()),
        ["usb", on @ ("on" | "off")] => set_sink(Sink::Usb, *on == "on").map_err(|e| e.to_string()),
        ["off"] => all_off(),
        #[cfg(esp_idf_euicc_wifi_trace)]
        ["tcp", on @ ("on" | "off")] => crate::wifi_trace::set_tcp(*on == "on"),
        #[cfg(esp_idf_euicc_wifi_trace)]
        ["udp", "off"] => crate::wifi_trace::set_udp(None),
        #[cfg(esp_idf_euicc_wifi_trace)]
        ["udp", addr] => crate::wifi_trace::set_udp(Some(addr)),
        #[cfg(esp_idf_euicc_wifi_trace)]
        ["allow"] => Ok(()),
        #[cfg(esp_idf_euicc_wifi_trace)]
        ["allow", "off"] => crate::wifi_trace::set_allowlist(None),
        #[cfg(esp_idf_euicc_wifi_trace)]
        ["allow", list @ ..] => crate::wifi_trace::set_allowlist(Some(&list.join(","))),
        #[cfg(not(esp_idf_euicc_wifi_trace))]
        ["tcp" | "udp" | "allow", ..] => Err(NO_WIFI.into()),
        _ => Err(USAGE.into()),
    };
    let (made, dropped) = counts();
    let on = |s| if sink_on(s) { "on" } else { "off" };
    outln!(
        "trace: usb {}, tcp {}, udp {}; {made} records, {dropped} dropped",
        on(Sink::Usb),
        on(Sink::Tcp),
        on(Sink::Udp)
    );
    #[cfg(esp_idf_euicc_wifi_trace)]
    crate::wifi_trace::status();
    match result {
        Ok(()) => outln!("OK"),
        Err(e) => outln!("ERR {e}"),
    }
}

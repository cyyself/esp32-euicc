//! The serial console on UART0 (on the ESP32-C6: its USB Serial/JTAG port): status, provisioning and identity, BLE and menu settings, machine-readable
//! APDU access for the tests ("apdu <hex>", "cardreset", "flush" -> "R:<hex>").

use std::io::{Read, Write};
use std::time::Duration;

#[cfg(not(esp_idf_esp_console_usb_serial_jtag))]
use esp_idf_svc::sys;
use esp_idf_svc::sys::EspError;
use euicc::platform::{Hex, Level};

use crate::card::{self, Job, Op};
use crate::idf::rtos::{self, TaskSpec};
#[cfg(not(esp_idf_esp_console_usb_serial_jtag))]
use crate::idf::uart;
#[cfg(esp_idf_esp_console_usb_serial_jtag)]
use crate::idf::usb_serial_jtag;

/// The console task.
pub(crate) const TASK: TaskSpec = TaskSpec { name: c"console", stack: 6144, priority: None, core: None };
/// The console UART (UART0: the USB-UART bridge of the boards).
#[cfg(not(esp_idf_esp_console_usb_serial_jtag))]
const UART: sys::uart_port_t = sys::uart_port_t_UART_NUM_0;
/// The console driver's receive buffer: long APDU lines arrive at once.
const RX_BUFFER: usize = 2048;
/// The USB Serial/JTAG driver's transmit buffer (a UART console writes straight
/// to its FIFO).
#[cfg(esp_idf_esp_console_usb_serial_jtag)]
const TX_BUFFER: usize = 1024;
/// The longest command line; a longer one is refused (never acted on truncated).
const LINE_MAX: usize = 1399;
/// The most bytes of an "apdu" command (a short command APDU fits).
const APDU_MAX: usize = 300;
/// The longest list of "aram <list>".
const ARAM_LIST_MAX: usize = 399;
/// How long the console sleeps when no input is there.
const IDLE_POLL: Duration = Duration::from_millis(20);

/// The bytes of an "apdu" argument: hex digits, white space around them
/// ignored.  None if it is not whole bytes of hex or longer than [`APDU_MAX`]
/// bytes: an APDU is sent whole or not at all.
fn parse_apdu(hex: &str) -> Option<Vec<u8>> {
    let hex = hex.trim().as_bytes();
    if hex.len() % 2 != 0 || hex.len() / 2 > APDU_MAX {
        return None;
    }
    let digit = |c: u8| char::from(c).to_digit(16).map(|d| d as u8);
    hex.chunks_exact(2).map(|pair| Some(digit(pair[0])? << 4 | digit(pair[1])?)).collect()
}

/// The console as terminal: "R:<hex>" (the answer), "R:OK" for flush,
/// "R:BUSY" while a terminal session runs.
fn console_apdu(op: Op) {
    let flush = matches!(op, Op::Flush);
    let mut out = std::io::stdout().lock();
    // the line is formatted first, then written: the UART write runs on a
    // shallow stack
    let line = match card::request(op) {
        Ok(answer) => format!("R:{}{}", if flush { "OK" } else { "" }, Hex(&answer)),
        Err(_) => "R:BUSY".to_owned(),
    };
    let _ = writeln!(out, "{line}");
    let _ = out.flush();
}

/// Every other line goes to the core's console (provisioning, identity, BLE
/// and menu commands), run by the card task: the core knows its commands
/// ([`euicc::Euicc::console_command`]), so an unknown line takes one round
/// trip through the card task's queue too (served between the terminal's
/// commands, as the others).
fn console_core(line: &str) {
    let reply = card::request(Op::Console(line.into()));
    let mut out = std::io::stdout().lock();
    let _ = match reply {
        Err(_) => writeln!(out, "ERR busy"),
        Ok(text) if text.is_empty() => writeln!(out, "unknown command '{line}'"),
        Ok(text) => out.write_all(&text),
    };
    let _ = out.flush();
}

/// "aram <sha1>[,<sha1>|*...]", or "aram -" to go back to the build default.
fn set_aram(list: &str) {
    if list.len() > ARAM_LIST_MAX {
        println!("aram: list too long");
        return;
    }
    let list = if list == "-" { String::new() } else { list.to_owned() };
    let shown = if list.is_empty() { "(build default)".to_owned() } else { list.clone() };
    // reported once the card task has stored them
    match card::call(move |euicc| euicc.set_aram_hashes(&list)) {
        Ok(Ok(())) => println!("ARA-M rules set to '{shown}'"),
        Ok(Err(e)) => println!("aram: {e}"),
        Err(_) => println!("ERR busy"),
    }
}

fn set_log_level(level: &str) {
    match level.parse::<u8>().ok().and_then(|n| Level::try_from(n).ok()) {
        Some(parsed) if level.len() == 1 => card::post(Job::LogLevel(parsed)),
        _ => println!("log: 0 (errors) to 3 (debug)"),
    }
}

fn command(line: &str) {
    match line.split_once(' ') {
        None => match line {
            "status" => card::post(Job::Status),
            "selftest" => {
                println!("self test of the card core (credentials, BPP crypto, Milenage, SAIP, APDUs, storage)");
                card::post(Job::Selftest);
            }
            "cardreset" => console_apdu(Op::Reset),
            "flush" => console_apdu(Op::Flush),
            "factory-reset" => card::post(Job::FactoryReset),
            "" => {}
            _ => console_core(line),
        },
        Some(("apdu", hex)) => match parse_apdu(hex) {
            Some(capdu) => console_apdu(Op::Apdu(capdu)),
            None => println!("R:"), // no answer: nothing was sent
        },
        Some(("aram", list)) => set_aram(list),
        Some(("log", level)) => set_log_level(level),
        Some(_) => console_core(line),
    }
    let _ = std::io::stdout().flush();
}

/// A command line being typed.
struct LineBuffer {
    line: Vec<u8>,
    /// the line is longer than [`LINE_MAX`]: refused when it ends
    overflow: bool,
}

/// A command line longer than [`LINE_MAX`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct LineTooLong;

impl LineBuffer {
    /// Take one input byte: the line it ended, if it ended one.
    fn push(&mut self, byte: u8) -> Option<Result<String, LineTooLong>> {
        if byte == b'\r' || byte == b'\n' {
            let line =
                if self.overflow { Err(LineTooLong) } else { Ok(String::from_utf8_lossy(&self.line).into_owned()) };
            self.line.clear();
            self.overflow = false;
            return Some(line);
        }
        if self.line.len() < LINE_MAX {
            self.line.push(byte);
        } else {
            self.overflow = true; // never act on a truncated line
        }
        None
    }
}

fn console_task() {
    println!(
        "\nconsole: 'status', 'eid', 'id', 'prov ...', 'ble [on|off|...]', 'stk [on|off]', 'selftest', \
         'factory-reset', 'log <0-3>', 'aram [<sha1|*|community,...>|-]'"
    );
    let _ = std::io::stdout().flush();
    let mut buffer = LineBuffer { line: Vec::with_capacity(LINE_MAX + 1), overflow: false };
    let mut stdin = std::io::stdin();
    let mut byte = [0u8; 1];
    loop {
        match stdin.read(&mut byte) {
            Ok(1) => {}
            _ => {
                std::thread::sleep(IDLE_POLL);
                continue;
            }
        }
        match buffer.push(byte[0]) {
            None => {}
            Some(Ok(line)) => command(&line),
            Some(Err(LineTooLong)) => println!("ERR line too long (max {LINE_MAX} characters)"),
        }
    }
}

/// Buffered, blocking console input (long APDU lines), then the console task.
pub(crate) fn start() -> Result<(), EspError> {
    // should it fail, the console polls
    if let Err(e) = install_driver() {
        log::warn!(target: "console", "console driver: {e}; the console polls");
    }
    rtos::spawn_task(&TASK, console_task)
}

/// The console's driver: UART0's.
#[cfg(not(esp_idf_esp_console_usb_serial_jtag))]
fn install_driver() -> Result<(), EspError> {
    uart::install_console(UART, RX_BUFFER)
}

/// The console's driver: the USB Serial/JTAG port's (`CONFIG_ESP_CONSOLE_USB_SERIAL_JTAG`).
#[cfg(esp_idf_esp_console_usb_serial_jtag)]
fn install_driver() -> Result<(), EspError> {
    usb_serial_jtag::install_console(RX_BUFFER, TX_BUFFER)
}

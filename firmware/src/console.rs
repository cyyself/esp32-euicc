//! The serial console on UART0 (on the ESP32-C6: its USB Serial/JTAG port): status,
//! provisioning and identity, BLE and menu settings, the trace, and machine-readable
//! APDU access for the tests ("apdu <hex>", "cardreset", "flush" -> "R:<hex>").
//! "help" lists the commands.  What is typed is echoed (backspace and Ctrl-C work;
//! "echo off" stops it until the next restart): a script that reads the replies
//! skips the echo of its own line.

use std::io::{BufRead, Write};
use std::sync::atomic::{AtomicBool, Ordering};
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
use crate::trace;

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

/// What is typed is echoed ("echo on|off"; on after a restart).
static ECHO: AtomicBool = AtomicBool::new(true);

/// "help": the commands of every build ...
const HELP: &str = "\
status                  profiles, CLK, RAM, stacks (in the log)
eid                     the EID
id                      MAC, EID and the credential sets
selftest                the core's self test (in the log)
log <0-3>               the log level: 0 errors .. 3 debug
ble                     the Bluetooth settings; ble on|off, ble txpower <dBm>|-,
                        ble protocol <p>[,<p>...]|-, ble name [<p>] <name>|-,
                        ble password [<p>] <password>|-
                        (p: 9esim linklan estk estkred beesim)
stk [on|off]            the SIM Toolkit menu
aram [<sha1>,...|*|community|-]  the ARA-M rules (which Android apps may use the eUICC)
prov begin|put|keygen|commit|abort|default  the identity (tools/euicc_prov.py)
factory-reset           delete the profiles, notifications and settings, the trace's and
                        Wi-Fi's too (not the identity)
apdu <hex>              an APDU to the card, as the terminal: R:<response>
cardreset               a card reset, as the terminal: R:<ATR>
flush                   write the card's files to flash: R:OK
trace                   the APDU trace for Wireshark (docs/trace.md); trace usb on|off,
                        trace off (every sink)
";
/// ... of a Wi-Fi build ...
#[cfg(esp_idf_euicc_wifi_trace)]
const HELP_WIFI: &str = "                        trace tcp on|off (pcapng to a TCP client, port 4729),
                        trace allow <address>[/<prefix>],...|off (the TCP clients allowed),
                        trace udp <ip>[:<port>]|off (GSMTAP datagrams)
wifi                    Wi-Fi: its state; wifi on|off, wifi scan,
                        wifi <ssid> [<password>] (the network; Wi-Fi on; an SSID with
                        spaces in double quotes: wifi \"My Net\" pw), wifi forget
";
/// ... of a build with the relay ...
#[cfg(esp_idf_euicc_iso7816_relay)]
const HELP_RELAY: &str = "\
relay                   the relay: its state; relay <ip>[:<port>] (the phone uses the
                        SIM of a computer that runs iso7816_relay.py: docs/trace.md), relay on|off,
                        relay forget (the address); relay serve <address>[/<prefix>],...|off
                        (lend this card to these boards, while no phone uses it here)
";
/// ... and of the console itself.
const HELP_CONSOLE: &str = "\
echo [on|off]           echo what is typed (on after a restart)
help                    this list
";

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
        outln!("aram: list too long");
        return;
    }
    let list = if list == "-" { String::new() } else { list.to_owned() };
    let shown = if list.is_empty() { "(build default)".to_owned() } else { list.clone() };
    // reported once the card task has stored them
    match card::call(move |euicc| euicc.set_aram_hashes(&list)) {
        Ok(Ok(())) => outln!("ARA-M rules set to '{shown}'"),
        Ok(Err(e)) => outln!("aram: {e}"),
        Err(_) => outln!("ERR busy"),
    }
}

/// "wifi <ssid> [<password>]", "wifi off": the network the Wi-Fi trace joins.
#[cfg(esp_idf_euicc_wifi_trace)]
fn wifi(args: &str) {
    crate::wifi_trace::console(args);
}

#[cfg(not(esp_idf_euicc_wifi_trace))]
fn wifi(_args: &str) {
    outln!("ERR no Wi-Fi in this build (CONFIG_EUICC_WIFI_TRACE)");
}

/// "relay", "relay <ip>[:<port>]", "relay on|off", "relay forget": the relay.
#[cfg(esp_idf_euicc_iso7816_relay)]
fn relay(args: &str) {
    crate::iso7816_relay::console(args);
}

#[cfg(not(esp_idf_euicc_iso7816_relay))]
fn relay(_args: &str) {
    outln!("ERR no relay in this build (CONFIG_EUICC_ISO7816_RELAY)");
}

/// "help".
fn help() {
    let mut out = std::io::stdout().lock();
    let _ = out.write_all(HELP.as_bytes());
    #[cfg(esp_idf_euicc_wifi_trace)]
    let _ = out.write_all(HELP_WIFI.as_bytes());
    #[cfg(esp_idf_euicc_iso7816_relay)]
    let _ = out.write_all(HELP_RELAY.as_bytes());
    let _ = out.write_all(HELP_CONSOLE.as_bytes());
}

/// "echo [on|off]".
fn set_echo(args: &str) {
    match args {
        "on" | "off" => ECHO.store(args == "on", Ordering::Relaxed),
        "" => {}
        _ => {
            outln!("ERR usage: echo [on|off]");
            return;
        }
    }
    outln!("echo {}", if ECHO.load(Ordering::Relaxed) { "on" } else { "off" });
}

fn set_log_level(level: &str) {
    match level.parse::<u8>().ok().and_then(|n| Level::try_from(n).ok()) {
        Some(parsed) if level.len() == 1 => card::post(Job::LogLevel(parsed)),
        _ => outln!("log: 0 (errors) to 3 (debug)"),
    }
}

fn command(line: &str) {
    match line.split_once(' ') {
        None => match line {
            "status" => card::post(Job::Status),
            "selftest" => {
                outln!("self test of the card core (credentials, BPP crypto, Milenage, SAIP, APDUs, storage)");
                card::post(Job::Selftest);
            }
            "cardreset" => console_apdu(Op::Reset),
            "flush" => console_apdu(Op::Flush),
            "factory-reset" => card::post(Job::FactoryReset),
            "trace" => trace::console(""),
            "wifi" => wifi(""),
            "relay" => relay(""),
            "help" | "?" => help(),
            "echo" => set_echo(""),
            "" => {}
            _ => console_core(line),
        },
        Some(("apdu", hex)) => match parse_apdu(hex) {
            Some(capdu) => console_apdu(Op::Apdu(capdu)),
            None => outln!("R:"), // no answer: nothing was sent
        },
        Some(("aram", list)) => set_aram(list),
        Some(("log", level)) => set_log_level(level),
        Some(("trace", args)) => trace::console(args),
        Some(("wifi", args)) => wifi(args),
        Some(("relay", args)) => relay(args),
        Some(("echo", args)) => set_echo(args.trim()),
        Some(_) => console_core(line),
    }
    let _ = std::io::stdout().flush();
}

/// A command line being typed: what to echo, backspace, Ctrl-C; the escape
/// sequences of the cursor keys are dropped.
#[derive(Default)]
struct LineEditor {
    line: Vec<u8>,
    /// the line is longer than [`LINE_MAX`]: refused when it ends
    overflow: bool,
    /// the last byte was CR: a LF after it ends no second line
    after_cr: bool,
    escape: Escape,
}

/// Where the editor is in an escape sequence (ESC [ ... final byte, ESC O x).
#[derive(Default, Clone, Copy, PartialEq, Eq)]
enum Escape {
    #[default]
    None,
    Esc,
    Csi,
    Ss3,
}

/// A command line longer than [`LINE_MAX`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct LineTooLong;

const BACKSPACE: u8 = 0x08;
const DELETE: u8 = 0x7F;
const CTRL_C: u8 = 0x03;
const ESC: u8 = 0x1B;

impl LineEditor {
    /// Take one input byte, adding what it shows to `echo`: the line it ended, if it
    /// ended one.
    fn push(&mut self, byte: u8, echo: &mut Vec<u8>) -> Option<Result<String, LineTooLong>> {
        let after_cr = core::mem::replace(&mut self.after_cr, byte == b'\r');
        if self.escape != Escape::None && byte < 0x20 {
            // a control character ends an escape sequence and does what it does
            // (Ctrl-C cancels the line, Enter ends it, ESC starts a new sequence)
            self.escape = Escape::None;
        }
        match self.escape {
            Escape::Esc => {
                self.escape = match byte {
                    b'[' => Escape::Csi,
                    b'O' => Escape::Ss3,
                    _ => Escape::None,
                };
                return None;
            }
            Escape::Csi => {
                if (0x40..=0x7E).contains(&byte) {
                    self.escape = Escape::None; // its final byte
                }
                return None;
            }
            Escape::Ss3 => {
                self.escape = Escape::None;
                return None;
            }
            Escape::None => {}
        }
        match byte {
            b'\n' if after_cr => None, // CR LF: one line end
            b'\r' | b'\n' => {
                echo.push(b'\n');
                let line =
                    if self.overflow { Err(LineTooLong) } else { Ok(String::from_utf8_lossy(&self.line).into_owned()) };
                self.line.clear();
                self.overflow = false;
                Some(line)
            }
            BACKSPACE | DELETE => {
                if !self.overflow && !self.line.is_empty() {
                    // a whole UTF-8 character
                    while self.line.pop().is_some_and(|b| b & 0xC0 == 0x80) {}
                    echo.extend_from_slice(b"\x08 \x08");
                }
                None
            }
            CTRL_C => {
                echo.extend_from_slice(b"^C\n");
                self.line.clear();
                self.overflow = false;
                None
            }
            ESC => {
                self.escape = Escape::Esc;
                None
            }
            b'\t' | 0x20..=0x7E | 0x80..=0xFF => {
                let byte = if byte == b'\t' { b' ' } else { byte };
                if self.line.len() < LINE_MAX {
                    self.line.push(byte);
                    echo.push(byte);
                } else {
                    self.overflow = true; // never act on a truncated line
                }
                None
            }
            _ => None, // other control characters
        }
    }
}

/// Write the echo collected (if echo is on).
fn write_echo(echo: &mut Vec<u8>) {
    if !echo.is_empty() && ECHO.load(Ordering::Relaxed) {
        let mut out = std::io::stdout().lock();
        let _ = out.write_all(echo);
        let _ = out.flush();
    }
    echo.clear();
}

fn console_task() {
    outln!("\nconsole: 'help' lists the commands");
    let _ = std::io::stdout().flush();
    let mut editor = LineEditor { line: Vec::with_capacity(LINE_MAX + 1), ..LineEditor::default() };
    let mut input = std::io::stdin().lock();
    let mut echo = Vec::new();
    loop {
        // what has arrived, echoed as one write (a line pasted or sent by a script)
        let chunk = match input.fill_buf() {
            Ok(chunk) if !chunk.is_empty() => chunk.to_vec(),
            _ => {
                std::thread::sleep(IDLE_POLL);
                continue;
            }
        };
        input.consume(chunk.len());
        for byte in chunk {
            match editor.push(byte, &mut echo) {
                None => {}
                Some(line) => {
                    write_echo(&mut echo); // the line's echo before its reply
                    match line {
                        Ok(line) => command(&line),
                        Err(LineTooLong) => outln!("ERR line too long (max {LINE_MAX} characters)"),
                    }
                }
            }
        }
        write_echo(&mut echo);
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

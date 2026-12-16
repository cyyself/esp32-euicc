//! ISO/IEC 7816-3 T=0, the card side.
//!
//! Command TPDU: CLA INS P1 P2 P3.  If the command carries data, the card
//! answers with the INS byte (ACK) and receives P3 bytes.  Responses with
//! data to case-4 commands are announced with '61xx' and fetched with
//! GET RESPONSE; case-2 commands with a wrong Le get '6Cxx'.
//!
//! [`session`] is the byte level on the SIM contacts.  It sends the ATR,
//! handles PPS, receives command TPDUs, sends procedure bytes, through a
//! [`T0Io`] the platform implements (UART / GPIOs on the ESP32, a scripted
//! terminal in the tests).  A PPS that selects T=1 hands the session to
//! [`super::t1`], on the same transport.
//!
//! The APDU level (61xx, 6Cxx, GET RESPONSE) is freeEUICC's
//! ([`freeeuicc::transport::apdu`]): the card ([`T0Card`], implemented for
//! [`crate::Euicc`]) answers each command as T=0 passes it.

use alloc::vec::Vec;
use core::convert::Infallible;
use core::fmt;

use freeeuicc::apdu::{Ins, Response, Sw};
use freeeuicc::transport::apdu;
pub use freeeuicc::transport::apdu::{CommandData, DataFetch, LE_MAX, RESPONSE_MAX};

use crate::{logi, logw};

/// PPSS, the first byte of a PPS request (ISO/IEC 7816-3 9.2); never a CLA.
pub(crate) const PPSS: u8 = 0xFF;
/// PPS0: PPS1 follows (ISO/IEC 7816-3 9.2).
pub(crate) const PPS0_PPS1: u8 = 0x10;
/// PPS0: PPS2 follows.
const PPS0_PPS2: u8 = 0x20;
/// PPS0: PPS3 follows.
const PPS0_PPS3: u8 = 0x40;
/// PPS0: the protocol proposed (T).
const PPS0_PROTOCOL: u8 = 0x0F;
/// The protocols a PPS may select: T=0, and T=1 if the ATR offers it.
const PROTOCOL_T0: u8 = 0;
const PROTOCOL_T1: u8 = 1;
/// The shortest and the longest PPS request: PPSS, PPS0, PPS1..3, PCK.
pub(crate) const PPS_LEN: core::ops::RangeInclusive<usize> = 3..=6;

/// SW1 of '61xx': response bytes are available for GET RESPONSE.
pub(crate) const SW1_BYTES_AVAILABLE: u8 = 0x61;
/// SW1 of '6Cxx': wrong Le; SW2 is the length available.
pub(crate) const SW1_WRONG_LE: u8 = 0x6C;

/// How long a PPS byte or the rest of a command header may take.
const BYTE_TIMEOUT_MS: u32 = 1000;
/// How long the command data after the ACK may take.
const DATA_TIMEOUT_MS: u32 = 2000;

/// Fi of an Fi index (the high nibble of TA1 / PPS1, ISO/IEC 7816-3 table 7);
/// 0: reserved.
const FI: [u16; 16] = [372, 372, 558, 744, 1116, 1488, 1860, 0, 0, 512, 768, 1024, 1536, 2048, 0, 0];
/// Di of a Di index (the low nibble, ISO/IEC 7816-3 table 8); 0: reserved.
const DI: [u8; 16] = [0, 1, 2, 4, 8, 16, 32, 64, 12, 20, 0, 0, 0, 0, 0, 0];
/// F and D until a PPS changes them (Fd, Dd).
const F_DEFAULT: u16 = 372;
const D_DEFAULT: u8 = 1;

/// CLA b7: a further interindustry class (ISO/IEC 7816-4 5.4.1).
const CLA_FURTHER_INTERINDUSTRY: u8 = 0x40;
/// The channel bits of a further interindustry class: channels 4 to 19.
const CLA_FURTHER_CHANNEL: u8 = 0x0F;
/// The channel bits of a first interindustry class: channels 0 to 3.
const CLA_FIRST_CHANNEL: u8 = 0x03;

/// The class byte of a GET RESPONSE on the channel of `cla`: the channel
/// bits only, no secure messaging or chaining.
pub(crate) fn channel_class(cla: u8) -> u8 {
    if cla & CLA_FURTHER_INTERINDUSTRY != 0 {
        CLA_FURTHER_INTERINDUSTRY | (cla & CLA_FURTHER_CHANNEL)
    } else {
        cla & CLA_FIRST_CHANNEL
    }
}

/// The check byte PCK of a PPS request or answer: the XOR of its bytes; a
/// request with its PCK XORs to zero (ISO/IEC 7816-3 9.2).
pub(crate) fn pck(bytes: &[u8]) -> u8 {
    bytes.iter().fold(0, |a, b| a ^ b)
}

/// A whole PPS request (PPSS PPS0 [PPS1] [PPS2] [PPS3] PCK) proposes T=0,
/// the protocol of the card: PPS0 names the bytes it has (ISO/IEC 7816-3 9.2).
pub(crate) fn pps_request_for_t0(request: &[u8]) -> bool {
    let Some(&pps0) = request.get(1) else { return false };
    let optional = [PPS0_PPS1, PPS0_PPS2, PPS0_PPS3].iter().filter(|&&bit| pps0 & bit != 0).count();
    pps0 & PPS0_PROTOCOL == 0 && request.len() == 3 + optional
}

/// Errors of the byte transport; [`session`] returns the one that ended it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum T0Error {
    /// RST asserted / the card deactivated.
    Reset,
    /// The terminal sent nothing in time.
    Timeout,
    /// The transport failed.
    Io,
}

impl fmt::Display for T0Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            T0Error::Reset => "reset",
            T0Error::Timeout => "timeout",
            T0Error::Io => "error",
        })
    }
}

/// The byte transport of the SIM contacts, implemented by the platform: the
/// UART on the I/O line of the ESP32-S3 firmware, a scripted terminal in the
/// tests.  T=1 ([`super::t1`]) runs on it too.
pub trait T0Io {
    /// Receive exactly `buf.len()` bytes within `timeout_ms`.
    fn receive(&mut self, buf: &mut [u8], timeout_ms: u32) -> Result<(), T0Error>;
    /// Transmit bytes (blocking until queued).
    fn send(&mut self, bytes: &[u8]) -> Result<(), T0Error>;
    /// The new clock rate conversion integer F and baud rate adjustment
    /// integer D (ISO/IEC 7816-3 7.1: the bit rate is the clock * D / F),
    /// after a successful PPS.
    fn set_rate(&mut self, _f: u16, _d: u8) {}
    /// Called around command processing (true: processing started), so the
    /// platform can send NULL procedure bytes ('60') while it takes long (in
    /// T=1: S(WTX request) blocks, see [`T0Io::set_t1`]).
    fn set_busy(&mut self, _busy: bool) {}
    /// The session runs T=1 from now on (a PPS selected it).  While the card is
    /// busy the platform keeps
    /// the terminal waiting with `wait.request`, an S(WTX request) block, at
    /// least once a BWT, and reads the terminal's answer to each (S(WTX
    /// response)) itself: the engine never sees those blocks.  A terminal block
    /// that comes while the card works (an R-block once BWT ran out) is dropped.
    fn set_t1(&mut self, _wait: &super::t1::WaitExtension) {}
    /// One etu of the session in nanoseconds (F / (D * f)), if the platform
    /// knows the clock: T=1 times a block's characters with it.
    fn etu_ns(&self) -> Option<u32> {
        None
    }
    /// Wait for the first byte of the terminal's next command, however long
    /// it takes.  While nothing arrives the platform calls `idle` now and
    /// then: the core's background work (host interface requests, storage).
    fn wait_command(&mut self, idle: &mut dyn FnMut()) -> Result<u8, T0Error>;
}

/// A command header: CLA INS P1 P2 P3 (ISO/IEC 7816-3 10.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    pub cla: u8,
    pub ins: Ins,
    pub p1: u8,
    pub p2: u8,
    /// Lc or Le, which the header does not tell (see [`CommandData`])
    pub p3: u8,
}

impl Header {
    /// The length of a header.
    pub(crate) const LEN: usize = 5;

    pub(crate) fn to_bytes(self) -> [u8; Header::LEN] {
        [self.cla, self.ins.0, self.p1, self.p2, self.p3]
    }

    /// The header at the APDU level.
    pub fn apdu(self) -> apdu::Header {
        apdu::Header::new(self.to_bytes())
    }

    /// The header of one at the APDU level.
    pub fn from_apdu(h: apdu::Header) -> Header {
        let [cla, ins, p1, p2, p3] = h.to_bytes();
        Header { cla, ins: Ins(ins), p1, p2, p3 }
    }
}

/// The card as the T=0 and T=1 sessions see it: implemented for the board's
/// card ([`crate::Euicc`]), and by the firmware for a session it relays to
/// another card.
pub trait T0Card {
    /// One command of a T=0 session, as T=0 passes it: its header and `data`
    /// when P3 is Lc ([`T0Card::command_data`]), else `fetch` receives it on
    /// demand.  The answer as T=0 gives it ([`apdu::command`]): the data of a
    /// case 2 command, '61xx', '6Cxx'.
    fn command(&mut self, header: &Header, data: Option<&[u8]>, fetch: Option<&mut dyn DataFetch>) -> Response;
    /// What P3 of this command header is (a GET RESPONSE's, a command
    /// re-issued after '6Cxx': Le).
    fn command_data(&mut self, header: &Header) -> CommandData;
    /// One command APDU of a T=1 session, as it came: its response data with
    /// the status word, an answer longer than Ne continued by GET RESPONSE
    /// ([`apdu::command_t1`]).
    fn command_t1(&mut self, capdu: &[u8]) -> Response;
    /// The answer to reset.
    fn atr(&mut self) -> Vec<u8>;
    /// The card reset of a new session: called by [`session`] right after the
    /// ATR is sent.
    fn card_reset(&mut self);
    /// TA1 of the ATR (the Fi and Di offered): the limit for PPS.
    fn ta1(&self) -> u8;
    /// The ATR offers T=1 as well as T=0: a PPS may select it.  The default:
    /// T=0 only.
    fn offers_t1(&self) -> bool {
        false
    }
    /// Background work while the terminal is idle between commands (see
    /// [`T0Io::wait_command`]); the firmware serves its host requests here.
    fn idle(&mut self) {}
    /// An exchange of the [`session`] is over (its last byte sent): for a trace
    /// of what went over the line.  Called on the session's time between
    /// commands, so it must not wait.  The default: nothing.
    fn trace(&mut self, _exchange: Exchange<'_>) {}
}

/// What the terminal and the card exchanged in a [`session`], as it went over
/// the line (procedure bytes left out): see [`T0Card::trace`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Exchange<'a> {
    /// The answer to reset.
    Atr(&'a [u8]),
    /// A PPS: the terminal's request and the card's answer (empty: none; the
    /// terminal then resets the card).
    Pps { request: &'a [u8], answer: &'a [u8] },
    /// One command (a TPDU): its header, the data after the ACK in either
    /// direction (P3 bytes to the card, or the answer's data to the terminal),
    /// and the status word.
    Command { header: [u8; Header::LEN], to_card: &'a [u8], to_terminal: &'a [u8], sw: [u8; 2] },
}

/// Command data received on demand in a T=0 session.
struct Lazy<'a> {
    io: &'a mut dyn T0Io,
    ins: u8,
    received: bool,
    /// a copy of the data fetched (for [`T0Card::trace`]): its first bytes
    copy: &'a mut [u8],
}

impl DataFetch for Lazy<'_> {
    fn fetch(&mut self, buf: &mut [u8]) -> bool {
        if self.received {
            return false;
        }
        self.io.set_busy(false);
        // ACK: send the data
        let received = self.io.send(&[self.ins]).and_then(|()| self.io.receive(buf, DATA_TIMEOUT_MS));
        self.io.set_busy(true);
        if received.is_err() {
            return false; // (the session sees the transport's error next)
        }
        self.received = true;
        let n = buf.len().min(self.copy.len());
        self.copy[..n].copy_from_slice(&buf[..n]);
        true
    }
}

/// The most GET RESPONSE commands [`t1_over_t0`] sends for one command: the
/// longest answer, 256 bytes each.
const T0_FETCHES_MAX: usize = RESPONSE_MAX / LE_MAX + 1;

/// [`apdu::command_t1`] for a card that answers as on T=0 (another card
/// behind the relay): each command passed as T=0 TPDUs ([`t1_over_t0`]), the
/// card's [`apdu::ApduCard::process_apdu`] taking one TPDU.
pub fn command_t1_over_t0<C: apdu::ApduCard + ?Sized>(card: &mut C, capdu: &[u8]) -> Response {
    struct OverT0<'a, C: ?Sized>(&'a mut C);
    impl<C: apdu::ApduCard + ?Sized> apdu::ApduCard for OverT0<'_, C> {
        fn response_state(&mut self) -> &mut apdu::State {
            self.0.response_state()
        }
        fn interface(&self) -> freeeuicc::transport::Interface {
            self.0.interface()
        }
        fn process_apdu(&mut self, capdu: &[u8], max: usize, _: Option<&mut dyn DataFetch>) -> Response {
            t1_over_t0(&mut |tpdu| self.0.process_apdu(tpdu, max, None), capdu)
        }
    }
    apdu::command_t1(&mut OverT0(card), capdu, RESPONSE_MAX)
}

/// A T=1 command for a card that answers as on T=0 (another card behind the
/// relay): the command as a T=0 TPDU (without Le), and what the transport
/// layer of a T=0 terminal does with the answer (ETSI TS 102 221 7.3.1, annex
/// C): for '6Cxx' the command again with that Le (a command without Le too:
/// P3 '00' is Le on T=0), for '61xx' GET RESPONSE, and for a warning ('62xx',
/// '63xx') to a case 4 command GET RESPONSE too, whose data then comes with
/// the warning.  The whole answer is fetched: [`apdu::command_t1`] keeps what
/// goes beyond Ne, with the final status word.  Without Le the answer goes as
/// it is ('61xx': the terminal may fetch the data).  `transmit` passes one
/// T=0 command (a TPDU) to the card: its answer.
pub fn t1_over_t0(transmit: &mut dyn FnMut(&[u8]) -> Response, capdu: &[u8]) -> Response {
    let Some((header, data, ne)) = apdu::parse_short(capdu) else {
        return Response::status(Sw::WRONG_LENGTH);
    };
    let header = Header::from_apdu(header);
    let mut tpdu = [0u8; Header::LEN + LE_MAX];
    tpdu[..Header::LEN].copy_from_slice(&header.to_bytes());
    let data = data.unwrap_or_default();
    let len = Header::LEN + data.len().min(LE_MAX);
    tpdu[Header::LEN..len].copy_from_slice(&data[..len - Header::LEN]);
    let Response { data: mut answer, mut sw } = transmit(&tpdu[..len]);
    if answer.is_empty() && data.is_empty() && sw.sw1() == SW1_WRONG_LE {
        // case 2 (or a command without Le that has data to give): again with the
        // Le the card named
        tpdu[Header::LEN - 1] = sw.sw2();
        return transmit(&tpdu[..Header::LEN]);
    }
    if !answer.is_empty() {
        return Response { data: answer, sw };
    }
    if ne == 0 {
        return Response::status(sw);
    }
    let warning = (!data.is_empty() && sw.is_warning()).then_some(sw);
    let le_of = |sw2: u8| if sw2 == 0 { LE_MAX } else { usize::from(sw2) };
    let mut le = match sw.sw1() {
        SW1_BYTES_AVAILABLE => Some(le_of(sw.sw2())),
        _ if warning.is_some() => Some(LE_MAX),
        _ => None,
    };
    for _ in 0..T0_FETCHES_MAX {
        let Some(want) = le.filter(|_| answer.len() + 2 < RESPONSE_MAX) else { break };
        let get = [channel_class(header.cla), Ins::GET_RESPONSE.0, 0, 0, want as u8]; // (256: '00')
        let more = transmit(&get);
        le = match more.sw.sw1() {
            SW1_WRONG_LE if more.data.is_empty() => Some(le_of(more.sw.sw2())), // GET RESPONSE again, that Le
            SW1_BYTES_AVAILABLE if !more.data.is_empty() => Some(le_of(more.sw.sw2())),
            _ => None,
        };
        answer.extend_from_slice(&more.data);
        sw = more.sw;
    }
    if let Some(warning) = warning {
        if answer.is_empty() || sw.is_ok() {
            sw = warning; // the data, if any, with the case 4 command's warning
        }
    }
    Response { data: answer, sw }
}

// ------------------------------------------------------------- byte level

/// F and D of a TA1 (or PPS1): the fastest speed a card offers; None if reserved.
pub fn rate_of_ta1(ta1: u8) -> Option<(u16, u8)> {
    let (f, d) = (FI[usize::from(ta1 >> 4)], DI[usize::from(ta1 & 0x0F)]);
    (f != 0 && d != 0).then_some((f, d))
}

/// F and D of PPS1 if the card offers them (TA1 of its ATR).
fn pps1_rate(ta1: u8, pps1: u8) -> Option<(u16, u8)> {
    let (fi, di) = (usize::from(pps1 >> 4), usize::from(pps1 & 0x0F));
    let (max_fi, max_di) = (usize::from(ta1 >> 4), usize::from(ta1 & 0x0F));
    let (f, d, max_d) = (FI[fi], DI[di], DI[max_di]);
    (f != 0 && d != 0 && fi <= max_fi && max_d != 0 && d <= max_d).then_some((f, d))
}

/// The rest of a PPS request (PPSS received) and the answer to it.
/// The bytes of a PPS exchange, for [`Exchange::Pps`]: at most PPSS, PPS0,
/// PPS1-3 and PCK from the terminal, PPSS, PPS0, PPS1 and PCK from the card.
struct PpsBytes {
    request: [u8; 6],
    request_len: usize,
    answer: [u8; 4],
    answer_len: usize,
}

impl PpsBytes {
    fn push(&mut self, byte: u8) {
        if self.request_len < self.request.len() {
            self.request[self.request_len] = byte;
            self.request_len += 1;
        }
    }
}

/// The PPS exchange (PPSS received) and the protocol it selected (None: the
/// request was not answered, the terminal resets the card).
fn negotiate_pps(ta1: u8, t1: bool, io: &mut dyn T0Io) -> Result<(PpsBytes, Option<u8>), T0Error> {
    let mut pps = PpsBytes { request: [0; 6], request_len: 0, answer: [0; 4], answer_len: 0 };
    pps.push(PPSS);
    let mut byte = [0u8; 1];
    io.receive(&mut byte, BYTE_TIMEOUT_MS)?;
    let pps0 = byte[0];
    pps.push(pps0);
    let mut check = PPSS ^ pps0;
    let mut pps1 = None;
    for bit in [PPS0_PPS1, PPS0_PPS2, PPS0_PPS3] {
        if pps0 & bit != 0 {
            io.receive(&mut byte, BYTE_TIMEOUT_MS)?;
            pps.push(byte[0]);
            check ^= byte[0];
            if bit == PPS0_PPS1 {
                pps1 = Some(byte[0]);
            }
        }
    }
    io.receive(&mut byte, BYTE_TIMEOUT_MS)?; // PCK
    pps.push(byte[0]);
    check ^= byte[0];
    let protocol = pps0 & PPS0_PROTOCOL;
    if check != 0 || !(protocol == PROTOCOL_T0 || (protocol == PROTOCOL_T1 && t1)) {
        logw!("PPS rejected (bad PCK or protocol T={})", protocol);
        return Ok((pps, None)); // no answer: the terminal will reset
    }
    // PPS2 and PPS3 are not answered; PPS1 if the card supports it
    let mut reply = [PPSS, protocol, 0, 0];
    let (len, (f, d)) = match pps1.and_then(|p| pps1_rate(ta1, p).map(|rate| (p, rate))) {
        Some((p, rate)) => {
            reply[1] |= PPS0_PPS1;
            reply[2] = p;
            (3, rate)
        }
        None => (2, (F_DEFAULT, D_DEFAULT)),
    };
    reply[len] = pck(&reply[..len]);
    io.send(&reply[..=len])?;
    io.set_rate(f, d);
    logi!("PPS: T={} F={} D={}", protocol, f, d);
    pps.answer = reply;
    pps.answer_len = len + 1;
    Ok((pps, Some(protocol)))
}

/// INS '6X' and '9X' are not instructions (they would be procedure bytes,
/// ISO/IEC 7816-3 10.3).
fn is_invalid_ins(ins: Ins) -> bool {
    matches!(ins.0 & 0xF0, 0x60 | 0x90)
}

/// One card session: send the ATR, an optional PPS, then process commands
/// until the transport reports a reset or an error, which is returned.
pub fn session<C: T0Card + ?Sized>(card: &mut C, io: &mut dyn T0Io) -> T0Error {
    match serve(card, io) {
        Ok(never) => match never {},
        Err(e) => e,
    }
}

fn serve<C: T0Card + ?Sized>(card: &mut C, io: &mut dyn T0Io) -> Result<Infallible, T0Error> {
    let atr = card.atr();
    io.send(&atr)?;
    card.trace(Exchange::Atr(&atr));
    // The ATR has to start within 40000 clock cycles after RST; anything slow
    // (e.g. loading another profile's file system) happens after it.  The
    // terminal's first bytes are buffered by the transport meanwhile.
    card.card_reset();

    let mut first = true;
    let mut data = [0u8; LE_MAX];
    loop {
        let cla = io.wait_command(&mut || card.idle())?;
        if first && cla == PPSS {
            first = false;
            let (pps, protocol) = negotiate_pps(card.ta1(), card.offers_t1(), io)?;
            card.trace(Exchange::Pps {
                request: &pps.request[..pps.request_len],
                answer: &pps.answer[..pps.answer_len],
            });
            if protocol == Some(PROTOCOL_T1) {
                return super::t1::serve(card, io);
            }
            continue;
        }
        first = false;
        let mut rest = [0u8; Header::LEN - 1];
        match io.receive(&mut rest, BYTE_TIMEOUT_MS) {
            Ok(()) => {}
            Err(T0Error::Timeout) => continue, // incomplete header (noise?): resynchronise
            Err(e) => return Err(e),
        }
        if cla == PPSS {
            continue; // not a valid CLA: resynchronise
        }
        let [ins, p1, p2, p3] = rest;
        let header = Header { cla, ins: Ins(ins), p1, p2, p3 };
        let kind = card.command_data(&header);
        let has_data = kind == CommandData::Lc && p3 != 0;
        let lazy = kind == CommandData::OnDemand && p3 != 0;
        if is_invalid_ins(header.ins) {
            let sw = Sw::INS_NOT_SUPPORTED.to_bytes();
            io.send(&sw)?;
            card.trace(Exchange::Command { header: header.to_bytes(), to_card: &[], to_terminal: &[], sw });
            continue;
        }
        let received = &mut data[..usize::from(p3)];
        if has_data {
            io.send(&[ins])?; // ACK
            match io.receive(received, DATA_TIMEOUT_MS) {
                Ok(()) => {}
                Err(T0Error::Timeout) => continue,
                Err(e) => return Err(e),
            }
        }
        io.set_busy(true);
        let (response, fetched) = if lazy {
            let mut fetch = Lazy { io: &mut *io, ins, received: false, copy: &mut *received };
            let response = card.command(&header, None, Some(&mut fetch));
            (response, fetch.received)
        } else {
            (card.command(&header, has_data.then_some(&*received), None), has_data)
        };
        io.set_busy(false);
        if !response.data.is_empty() {
            io.send(&[ins])?;
            io.send(&response.data)?;
        }
        let sw = response.sw.to_bytes();
        io.send(&sw)?;
        let to_card = if fetched { &*received } else { &[] };
        card.trace(Exchange::Command { header: header.to_bytes(), to_card, to_terminal: &response.data, sw });
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::transport::Interface;
    use alloc::collections::VecDeque;
    use alloc::format;
    use alloc::vec;
    use std::string::String;

    /// A response APDU as data and status word.
    pub(crate) fn response_of(mut apdu: Vec<u8>) -> Response {
        let n = apdu.len();
        assert!(n >= 2, "a response APDU has SW1 SW2");
        let sw = Sw::new(apdu[n - 2], apdu[n - 1]);
        apdu.truncate(n - 2);
        Response { data: apdu, sw }
    }

    /// A small card behind the T=0 engine: canned answers by command, and a
    /// test applet (INS 01 echo, 02 counter, 03 store, 04 read) on CLA 80
    /// once selected, which receives its data lazily.
    pub(crate) struct FakeCard {
        pub(crate) state: apdu::State,
        pub(crate) iface: Interface,
        pub(crate) resets: usize,
        /// (command prefix, answer); first match wins
        pub(crate) canned: Vec<(Vec<u8>, Vec<u8>)>,
        pub(crate) applet: bool,
        pub(crate) stored: Vec<u8>,
        pub(crate) calls: Vec<Vec<u8>>,
        /// replay: answers in order (each with the command expected)
        pub(crate) replay: VecDeque<(Vec<u8>, Vec<u8>)>,
        /// what [`T0Card::trace`] was given, in hex: "ATR ...", "PPS req > answer",
        /// "header to_card > to_terminal sw"
        pub(crate) traced: Vec<String>,
        /// the ATR offers T=1
        pub(crate) t1: bool,
    }

    impl FakeCard {
        pub(crate) fn new() -> Self {
            FakeCard {
                state: apdu::State::default(),
                iface: Interface::Terminal,
                resets: 0,
                canned: Vec::new(),
                applet: false,
                stored: Vec::new(),
                calls: Vec::new(),
                replay: VecDeque::new(),
                traced: Vec::new(),
                t1: false,
            }
        }
        pub(crate) fn answer(&mut self, prefix: &str, resp: &str) {
            self.canned.push((hex::decode(prefix).unwrap(), hex::decode(resp).unwrap()));
        }
    }

    pub(crate) const ATR: [u8; 18] =
        [0x3b, 0x9a, 0x96, 0x80, 0x3f, 0x02, 0x82, 0x80, 0x31, 0xe0, 0x73, 0xfe, 0x21, 0x1f, 0x82, 0x90, 0x00, 0xc3];

    impl apdu::ApduCard for FakeCard {
        fn response_state(&mut self) -> &mut apdu::State {
            &mut self.state
        }
        fn interface(&self) -> Interface {
            self.iface
        }
        fn process_apdu(&mut self, c: &[u8], max: usize, fetch: Option<&mut dyn DataFetch>) -> Response {
            assert_eq!(max, RESPONSE_MAX);
            if c.len() >= 2 && c[1] == 0xC0 && !self.applet && self.replay.is_empty() {
                // GET RESPONSE with nothing pending reaches the card: the UICC answers
                // 6985 (uicc.rs) when no applet is selected (a replay answers it itself)
                return Response::status(Sw::CONDITIONS_NOT_SATISFIED);
            }
            self.calls.push(c.to_vec());
            if let Some((want, ans)) = self.replay.pop_front() {
                assert_eq!(hex::encode(c), hex::encode(&want), "command sequence");
                return response_of(ans);
            }
            let out: Vec<u8> = if c[0] == 0x80 && self.applet {
                match c[1] {
                    0x01 | 0x03 => {
                        let mut d = vec![0u8; c[4] as usize];
                        if !fetch.unwrap().fetch(&mut d) {
                            vec![0x6F, 0x00]
                        } else if c[1] == 0x03 {
                            self.stored = d;
                            vec![0x90, 0x00]
                        } else {
                            let mut v = d;
                            v.extend_from_slice(&[0x90, 0x00]);
                            v
                        }
                    }
                    0x02 => vec![0x00, 0x06, 0x90, 0x00],
                    0x04 => {
                        let mut v = self.stored.clone();
                        v.extend_from_slice(&[0x90, 0x00]);
                        v
                    }
                    _ => vec![0x6D, 0x00],
                }
            } else if c.len() >= 4 && c[1] == 0xA4 && c[2] == 0x04 && c.get(5..) == Some(&[0xF0, 0, 0, 0, 1, 1][..]) {
                self.applet = true;
                vec![0x01, 0x02, 0x90, 0x00]
            } else if let Some((_, a)) = self.canned.iter().find(|(p, _)| c.starts_with(p)) {
                if a == &[0xEE] {
                    // a long answer: 300 bytes
                    let mut v: Vec<u8> = (0..300u32).map(|i| i as u8).collect();
                    v.extend_from_slice(&[0x90, 0x00]);
                    v
                } else {
                    a.clone()
                }
            } else {
                vec![0x6D, 0x00]
            };
            response_of(out)
        }
    }

    impl T0Card for FakeCard {
        fn command(&mut self, h: &Header, data: Option<&[u8]>, fetch: Option<&mut dyn DataFetch>) -> Response {
            apdu::command(self, &h.apdu(), data, fetch)
        }
        fn command_t1(&mut self, capdu: &[u8]) -> Response {
            command_t1_over_t0(self, capdu) // a card of T=0 only
        }
        fn command_data(&mut self, h: &Header) -> CommandData {
            let lc = |yes: bool| if yes { CommandData::Lc } else { CommandData::None };
            // GET RESPONSE, a command re-issued after 6Cxx: case 2 whatever its INS
            if h.ins == Ins::GET_RESPONSE || self.state.is_reissue(self.iface, &h.apdu()) {
                return CommandData::None;
            }
            if h.cla == 0x80 && self.applet {
                return match h.ins.0 {
                    0xB0 | 0xB2 | 0xC0 | 0xCA | 0x84 | 0x12 | 0xF2 | 0x70 => CommandData::None,
                    _ if h.p3 != 0 => CommandData::OnDemand,
                    _ => CommandData::None,
                };
            }
            // the UICC's table (`Euicc::command_case`)
            match h.ins.0 {
                0xA4 => lc(!(h.p1 == 0x03 && h.p3 == 0)),
                0xD6 | 0xDC | 0xA2 | 0x32 | 0x24 | 0x26 | 0x28 | 0x88 | 0x10 | 0xC2 | 0x14 | 0xE2 | 0xAA | 0xDB
                | 0x73 | 0x75 | 0x76 => CommandData::Lc,
                0x20 | 0x2C | 0x44 | 0x04 => lc(h.p3 != 0),
                0xCB => lc(h.p2 & 0x80 != 0),
                _ => CommandData::None,
            }
        }
        fn atr(&mut self) -> Vec<u8> {
            ATR.to_vec()
        }
        fn card_reset(&mut self) {
            self.resets += 1;
            self.applet = false;
            self.state.clear(self.iface);
        }
        fn ta1(&self) -> u8 {
            0x96
        }
        fn offers_t1(&self) -> bool {
            self.t1
        }
        fn trace(&mut self, exchange: Exchange<'_>) {
            self.traced.push(match exchange {
                Exchange::Atr(atr) => format!("ATR {}", hex::encode(atr)),
                Exchange::Pps { request, answer } => {
                    format!("PPS {} > {}", hex::encode(request), hex::encode(answer))
                }
                Exchange::Command { header, to_card, to_terminal, sw } => format!(
                    "{} {} > {} {}",
                    hex::encode(header),
                    hex::encode(to_card),
                    hex::encode(to_terminal),
                    hex::encode(sw)
                ),
            });
        }
    }

    /// A scripted terminal.
    pub(crate) struct Script {
        pub(crate) input: Vec<u8>,
        pub(crate) pos: usize,
        pub(crate) out: Vec<u8>,
        pub(crate) rate: Option<(u16, u8)>,
        pub(crate) busy: Vec<bool>,
        /// what [`T0Io::set_t1`] was given last
        pub(crate) t1: Option<crate::transport::t1::WaitExtension>,
        /// input positions where the line goes quiet: a receive with a timeout
        /// that reaches one times out there
        pub(crate) gaps: Vec<usize>,
    }

    impl Script {
        pub(crate) fn new(input: &[u8]) -> Self {
            Script {
                input: input.to_vec(),
                pos: 0,
                out: Vec::new(),
                rate: None,
                busy: Vec::new(),
                t1: None,
                gaps: Vec::new(),
            }
        }
    }

    impl T0Io for Script {
        fn receive(&mut self, buf: &mut [u8], timeout_ms: u32) -> Result<(), T0Error> {
            let quiet = self.gaps.iter().copied().filter(|&g| g >= self.pos && g < self.pos + buf.len()).min();
            if let Some(gap) = quiet.filter(|_| timeout_ms != 0) {
                self.pos = gap; // the bytes before the gap came, and are lost with the timeout
                return Err(T0Error::Timeout);
            }
            let bytes = self.input.get(self.pos..self.pos + buf.len()).ok_or(T0Error::Reset)?;
            buf.copy_from_slice(bytes);
            self.pos += buf.len();
            Ok(())
        }
        fn send(&mut self, bytes: &[u8]) -> Result<(), T0Error> {
            self.out.extend_from_slice(bytes);
            Ok(())
        }
        fn set_rate(&mut self, f: u16, d: u8) {
            self.rate = Some((f, d));
        }
        fn set_busy(&mut self, b: bool) {
            self.busy.push(b);
        }
        fn set_t1(&mut self, wait: &crate::transport::t1::WaitExtension) {
            self.t1 = Some(*wait);
        }
        fn wait_command(&mut self, _idle: &mut dyn FnMut()) -> Result<u8, T0Error> {
            let mut b = [0u8; 1];
            self.receive(&mut b, 0)?;
            Ok(b[0])
        }
    }

    #[test]
    fn byte_level() {
        let mut c = FakeCard::new();
        let fl = 0x20u8;
        c.answer("00A40004023F00", &(String::from("62") + &"11".repeat(fl as usize - 1) + "9000"));
        c.answer("00B0000000", "6986");
        let script = [
            0xFF, 0x10, 0x96, 0x79, // PPS: F=512 D=32
            0x00, 0xA4, 0x00, 0x04, 0x02, // SELECT header
            0x3F, 0x00, // data after ACK
            0x00, 0xC0, 0x00, 0x00, fl, // GET RESPONSE
            0x00, 0xB0, 0x00, 0x00, 0x00, // READ BINARY on a DF -> error
        ];
        let mut io = Script::new(&script);
        assert_eq!(session(&mut c, &mut io), T0Error::Reset);
        assert_eq!(c.resets, 1);
        let out = &io.out;
        assert_eq!(&out[..ATR.len()], ATR);
        let mut o = ATR.len();
        assert_eq!(&out[o..o + 4], [0xFF, 0x10, 0x96, 0x79]);
        o += 4;
        assert_eq!(io.rate, Some((512, 32)));
        assert_eq!(out[o], 0xA4); // ACK
        o += 1;
        assert_eq!(&out[o..o + 2], [0x61, fl]);
        o += 2;
        assert_eq!(out[o], 0xC0); // ACK for GET RESPONSE
        o += 1;
        assert_eq!(out[o], 0x62);
        o += fl as usize;
        assert_eq!(&out[o..o + 2], [0x90, 0x00]);
        o += 2;
        assert_eq!(&out[o..o + 2], [0x69, 0x86]);
        o += 2;
        assert_eq!(o, out.len());
        assert_eq!(io.busy, [true, false, true, false, true, false]);
        // the trace: what went over the line, procedure bytes left out
        let fci = String::from("62") + &"11".repeat(fl as usize - 1);
        assert_eq!(
            c.traced,
            [
                format!("ATR {}", hex::encode(ATR)),
                "PPS ff109679 > ff109679".into(),
                "00a4000402 3f00 >  6120".into(),
                format!("00c0000020  > {fci} 9000"),
                "00b0000000  >  6986".into(),
            ]
        );
    }

    #[test]
    fn trace_lazy_data_and_invalid_ins() {
        let mut c = FakeCard::new();
        let script = [
            0x00, 0xA4, 0x04, 0x00, 0x06, 0xF0, 0, 0, 0, 1, 1, // SELECT the test applet (Lc)
            0x80, 0x03, 0x00, 0x00, 0x02, 0xAB, 0xCD, // store: its data fetched on demand
            0x80, 0x04, 0x00, 0x00, 0x02, // read it back (case 2)
            0x00, 0x60, 0x00, 0x00, 0x00, // INS 60: not an instruction
        ];
        let mut io = Script::new(&script);
        assert_eq!(session(&mut c, &mut io), T0Error::Reset);
        assert_eq!(
            c.traced[1..],
            [
                "00a4040006 f00000000101 >  6102",
                "8003000002 abcd >  9000",
                "8004000002  > abcd 9000",
                "0060000000  >  6d00",
            ]
        );
    }

    #[test]
    fn trace_rejected_pps() {
        let mut c = FakeCard::new();
        // PCK wrong: no answer (the terminal resets)
        let mut io = Script::new(&[0xFF, 0x10, 0x96, 0x00]);
        session(&mut c, &mut io);
        assert_eq!(c.traced[1..], ["PPS ff109600 > "]);
    }

    #[test]
    fn pps() {
        let run = |script: &[u8]| {
            let mut c = FakeCard::new();
            let mut io = Script::new(script);
            session(&mut c, &mut io);
            (io.out[ATR.len()..].to_vec(), io.rate)
        };
        // F=512 D=32 within TA1 0x96
        assert_eq!(run(&[0xFF, 0x10, 0x96, 0x79]), (vec![0xFF, 0x10, 0x96, 0x79], Some((512, 32))));
        // D=64 above TA1: refused, the default
        assert_eq!(run(&[0xFF, 0x10, 0x97, 0x78]), (vec![0xFF, 0x00, 0xFF], Some((372, 1))));
        // no PPS1
        assert_eq!(run(&[0xFF, 0x00, 0xFF]), (vec![0xFF, 0x00, 0xFF], Some((372, 1))));
        // PPS2 and PPS3 are read, not answered
        assert_eq!(run(&[0xFF, 0x70, 0x11, 0x01, 0x02, 0xFF ^ 0x70 ^ 0x11 ^ 0x01 ^ 0x02]).0, [0xFF, 0x10, 0x11, 0xFE]);
        // bad PCK or T=1: no answer
        assert_eq!(run(&[0xFF, 0x10, 0x96, 0x78]), (vec![], None));
        assert_eq!(run(&[0xFF, 0x01, 0xFE]), (vec![], None));
        // PPS only as the first byte
        assert_eq!(run(&[0x00, 0x70, 0x00, 0x00, 0x00, 0xFF, 0x00, 0xFF]).0, [0x6D, 0x00]);
    }

    #[test]
    fn invalid_ins_and_resync() {
        let mut c = FakeCard::new();
        let script = [
            0x00, 0x60, 0x00, 0x00, 0x00, // INS 6x
            0x00, 0x92, 0x00, 0x00, 0x00, // INS 9x
            0xFF, 0x00, 0x00, 0x00, 0x00, // not a CLA
            0x00, 0x70, 0x00, 0x00, 0x01,
        ];
        c.answer("0070000001", "019000");
        let mut io = Script::new(&script);
        session(&mut c, &mut io);
        assert_eq!(&io.out[ATR.len()..], [0x6D, 0x00, 0x6D, 0x00, 0x70, 0x01, 0x90, 0x00]);
    }

    #[test]
    fn applet_lazy_receive() {
        // byte-level T=0 to an applet
        let mut c = FakeCard::new();
        let script = [
            0x00, 0xA4, 0x04, 0x00, 0x06, 0xF0, 0x00, 0x00, 0x00, 0x01, 0x01, // SELECT applet
            0x80, 0x02, 0x00, 0x00, 0x00, // counter, P3=0
            0x80, 0x02, 0x00, 0x00, 0x02, // re-issued
            0x80, 0x03, 0x00, 0x00, 0x02, 0xAA, 0xBB, // store 2 bytes
            0x80, 0x04, 0x00, 0x00, 0x02, // case 2, P3=Le=2
            0x80, 0x01, 0x00, 0x00, 0x03, 0x11, 0x22, 0x33, // echo: case 4
            0x00, 0xC0, 0x00, 0x00, 0x03, // GET RESPONSE
        ];
        let mut io = Script::new(&script);
        assert_eq!(session(&mut c, &mut io), T0Error::Reset);
        let want = [
            0xA4, 0x61, 0x02, // SELECT
            0x6C, 0x02, 0x02, 0x00, 0x06, 0x90, 0x00, // 6Cxx, re-issue
            0x03, 0x90, 0x00, // lazy ACK, store
            0x04, 0xAA, 0xBB, 0x90, 0x00, // case 2 with P3 != 0
            0x01, 0x61, 0x03, // lazy ACK, echo -> 61xx
            0xC0, 0x11, 0x22, 0x33, 0x90, 0x00,
        ];
        assert_eq!(hex::encode(&io.out[ATR.len()..]), hex::encode(want));
        // the busy indication is lifted while the data is received
        assert_eq!(&io.busy[6..12], [true, false, true, false, true, false]);
    }

    #[test]
    fn transport_errors() {
        // incomplete header: resynchronise on timeout, end on another error
        struct Io2(usize);
        impl T0Io for Io2 {
            fn receive(&mut self, buf: &mut [u8], _timeout_ms: u32) -> Result<(), T0Error> {
                self.0 += 1;
                match self.0 {
                    1 => {
                        buf.fill(0);
                        Ok(())
                    }
                    2 => Err(T0Error::Timeout),
                    _ => Err(T0Error::Io),
                }
            }
            fn send(&mut self, _bytes: &[u8]) -> Result<(), T0Error> {
                Ok(())
            }
            fn wait_command(&mut self, _idle: &mut dyn FnMut()) -> Result<u8, T0Error> {
                let mut b = [0u8; 1];
                self.receive(&mut b, 0)?;
                Ok(b[0])
            }
        }
        let mut c = FakeCard::new();
        assert_eq!(session(&mut c, &mut Io2(0)), T0Error::Io);
    }

    /// hex, "-" for nothing
    pub(crate) fn unhex(s: &str) -> Vec<u8> {
        if s == "-" {
            Vec::new()
        } else {
            hex::decode(s).unwrap()
        }
    }

    /// The C library's T0_ERR_* code of the vectors.
    fn error_of_code(code: &str) -> T0Error {
        match code {
            "-1" => T0Error::Reset,
            "-2" => T0Error::Timeout,
            "-3" => T0Error::Io,
            _ => panic!("T0_ERR code {code}"),
        }
    }

    /// Differential vectors from the C library (testdata/t0/vectors.txt,
    /// made by testdata/t0/gen.py with build-host/libeuicc_host.so): the
    /// card's APDU answers (euicc_process_apdu) are replayed, the T=0 layer's
    /// outputs must be those of t0_transceive / t0_session.
    #[test]
    fn differential_c() {
        let text = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/t0/vectors.txt"));
        let mut c = FakeCard::new();
        let mut n = 0;
        for line in text.lines() {
            let f: Vec<&str> = line.split_whitespace().collect();
            match f.first().copied() {
                Some("new") => c = FakeCard::new(),
                Some("iface") => c.iface = Interface::from_index(f[1].parse().unwrap()).unwrap(),
                Some("card") => c.replay.push_back((hex::decode(f[1]).unwrap(), hex::decode(f[2]).unwrap())),
                Some("x") => {
                    let r = apdu::transceive(&mut c, &unhex(f[1]), f[3].parse().unwrap());
                    let got = r.map(|r| r.to_bytes()).unwrap_or_default();
                    assert_eq!(hex::encode(got), hex::encode(unhex(f[2])), "{line}");
                    n += 1;
                }
                Some("session") => {
                    let mut io = Script::new(&hex::decode(f[1]).unwrap());
                    let r = session(&mut c, &mut io);
                    assert_eq!(r, error_of_code(f[3]));
                    assert_eq!(hex::encode(&io.out), f[2].to_lowercase(), "{line}");
                    n += 1;
                }
                _ => {}
            }
            if f.first() == Some(&"x") || f.first() == Some(&"session") {
                assert!(c.replay.is_empty(), "every recorded command was executed: {line}");
            }
        }
        assert!(n > 20, "{n} vectors");
    }

    /// T=1 over T=0: a command without Le whose answer has data ('6Cxx' to P3
    /// '00'): sent again with that Le, its data the answer (not '6Cxx' on T=1)
    #[test]
    fn t1_over_t0_without_le() {
        let mut sent = Vec::new();
        let mut transmit = |tpdu: &[u8]| {
            sent.push(hex::encode(tpdu));
            match tpdu[4] {
                0 => response_of(vec![0x6C, 0x28]),
                n => response_of([vec![0xAB; usize::from(n)], vec![0x90, 0x00]].concat()),
            }
        };
        let r = t1_over_t0(&mut transmit, &[0x80, 0xF2, 0x00, 0x00]);
        assert_eq!((r.data.len(), r.sw.0), (0x28, 0x9000));
        assert_eq!(sent, ["80f2000000", "80f2000028"]);
    }
}


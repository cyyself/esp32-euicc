//! ISO/IEC 7816-3 T=1, the card side: the half-duplex block transmission
//! protocol (ISO/IEC 7816-3 11).
//!
//! The ATR offers T=0 first, then T=1 (`TD2`: IFSC, BWI and CWI); a terminal
//! selects T=1 with a PPS, and [`super::t0::session`] then runs [`serve`] on
//! the same byte transport ([`T0Io`]).  Without a PPS the session stays T=0.
//!
//! A block is its prologue (NAD, PCB, LEN), its information field INF (LEN
//! bytes) and its epilogue, the LRC (the ATR has no TC3: no CRC).
//!
//! * I-blocks carry the APDUs, chained (the M bit) when longer than the
//!   receiver's information field size: the card's IFSC, the terminal's IFSD.
//!   Their send sequence numbers N(S) alternate, one count for each side.
//! * R-blocks acknowledge a chained I-block, or ask for the last block again
//!   (an invalid one, or none in time); N(R) is the N(S) expected.
//! * S-blocks: IFS (the terminal's IFSD), RESYNCH, ABORT, and WTX: the card
//!   asks for more time.  The platform sends those while the card works, as it
//!   sends NULL bytes in T=0 ([`T0Io::set_t1`]).
//!
//! The APDUs are short ones (Lc and Le of one byte).  The response data comes
//! with the status word ([`super::t0::command_t1`]).

use core::convert::Infallible;

use super::t0::{self, Exchange, Header, T0Card, T0Error, T0Io, LE_MAX};
use crate::apdu::{Ins, Response, Sw};
use crate::platform::Hex;
use crate::{logd, logi, logw};

/// IFSC, TA3 of the ATR: the largest information field the card receives, 254
/// (the most there is).
pub(crate) const IFSC: u8 = 254;
/// BWI: the block waiting time BWT = 11 etu + 2^BWI * 960 * Fd / f (about 1.2 s
/// at 4.8 MHz), the longest the terminal waits for the card's next block.
const BWI: u8 = 4;
/// CWI: the character waiting time CWT = 11 + 2^CWI etu (43 etu) between the
/// characters of a block.
const CWI: u8 = 5;
const CWT_ETU: u64 = 11 + (1 << CWI);
/// TB3 of the ATR: BWI and CWI.
pub(crate) const TB_BWI_CWI: u8 = (BWI << 4) | CWI;
/// Fd, the clock rate conversion integer BWT counts in, whatever the PPS chose.
const FD: u32 = 372;
/// The work waiting time unit of BWT, in Fd clocks.
const BWT_UNIT: u32 = 960;
/// IFSD until an S(IFS request) of the terminal's changes it.
const IFSD_DEFAULT: usize = 32;
/// After an invalid block the card waits for the line to be quiet this long
/// (the rest of the block over) before its R-block, so as not to send into it.
const QUIET_MS: u32 = 10;

/// The longest the rest of a block, `bytes` long, may take: CWT for each
/// character (the most from one character's leading edge to the next) and
/// 20 ms for the polling.  `etu_ns`: the etu of the session, if the transport
/// knows it; else 3 ms a character (F=372 down to a 1.5 MHz clock).
fn rest_timeout_ms(bytes: usize, etu_ns: Option<u32>) -> u32 {
    let per_character_us = etu_ns.map_or(3000, |etu| u64::from(etu) * CWT_ETU / 1000);
    20 + u32::try_from(bytes as u64 * per_character_us / 1000).unwrap_or(u32::MAX)
}

/// NAD, PCB, LEN.
const PROLOGUE: usize = 3;
/// The epilogue: the LRC.
const EPILOGUE: usize = 1;
/// The largest LEN (255 is reserved).
const LEN_MAX: usize = 254;
/// The largest block.
pub const BLOCK_MAX: usize = PROLOGUE + LEN_MAX + EPILOGUE;
/// The longest short command APDU: CLA INS P1 P2, Lc, 255 bytes of data, Le.
const APDU_MAX: usize = 4 + 1 + 255 + 1;

/// PCB b8 b7: '0x' an I-block, '10' an R-block, '11' an S-block.
const PCB_KIND: u8 = 0xC0;
const PCB_I_MASK: u8 = 0x80;
const PCB_R: u8 = 0x80;
const PCB_S: u8 = 0xC0;
/// I-block: its N(S), and M: more data follows (chaining).
const I_NS: u8 = 0x40;
const I_MORE: u8 = 0x20;
/// I-block b5..b1: RFU (0).
const I_RFU: u8 = 0x1F;
/// R-block: b6 is 0; N(R), and the error (b4..b1).
const R_B6: u8 = 0x20;
const R_NR: u8 = 0x10;
const R_ERROR: u8 = 0x0F;
const R_OK: u8 = 0x00;
const R_EDC_ERROR: u8 = 0x01;
const R_OTHER_ERROR: u8 = 0x02;
/// S-block: a response (b6), and what it is (b5..b1).
const S_RESPONSE: u8 = 0x20;
const S_KIND: u8 = 0x1F;
const S_RESYNCH: u8 = 0x00;
const S_IFS: u8 = 0x01;
const S_ABORT: u8 = 0x02;
const S_WTX: u8 = 0x03;
/// The WTX multiplier the card asks for: one more BWT each time.
const WTX_MULTIPLIER: u8 = 1;
/// The length of an S(WTX request).
pub const WTX_REQUEST_LEN: usize = PROLOGUE + 1 + EPILOGUE;

/// The LRC of a block: the XOR of its bytes; a block with its LRC XORs to zero.
fn lrc(bytes: &[u8]) -> u8 {
    t0::pck(bytes)
}

/// The NAD of every block: SAD = DAD = 0, the only addresses of a card without
/// several logical interfaces (ETSI TS 102 221 7.2.3.2.1.1); a block with
/// another is invalid.
const NAD: u8 = 0;

/// What the platform needs to keep a T=1 terminal waiting while the card works
/// ([`T0Io::set_t1`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WaitExtension {
    /// S(WTX request) for one more BWT.  Each is answered with S(WTX response)
    /// with the same multiplier; anything else asks for it again (ETSI TS 102
    /// 221 7.2.3.4.2).  The card waits for that answer before its next block
    /// (the firmware: a while, then it sends its block).
    pub request: [u8; WTX_REQUEST_LEN],
    /// BWT in clock cycles, without its 11 etu: 2^BWI * 960 * Fd.
    pub bwt_clocks: u32,
}

impl WaitExtension {
    fn new() -> WaitExtension {
        let mut request = [NAD, PCB_S | S_WTX, 1, WTX_MULTIPLIER, 0];
        request[WTX_REQUEST_LEN - 1] = lrc(&request[..WTX_REQUEST_LEN - 1]);
        WaitExtension { request, bwt_clocks: (1 << BWI) * BWT_UNIT * FD }
    }
}

/// The length of a block (prologue, INF and LRC) from its prologue; None for a
/// LEN of 255 (reserved).
pub fn block_len(prologue: &[u8; PROLOGUE]) -> Option<usize> {
    let len = usize::from(prologue[2]);
    (len <= LEN_MAX).then_some(PROLOGUE + len + EPILOGUE)
}

/// The prologue of an I-block: the terminal waits for the card's answer to it,
/// at most a BWT.
pub fn is_i_block(prologue: &[u8; PROLOGUE]) -> bool {
    let [nad, pcb, len] = *prologue;
    nad == NAD && pcb & PCB_I_MASK == 0 && pcb & I_RFU == 0 && len <= IFSC
}

/// The terminal's answer to an S(WTX request).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WtxAnswer {
    /// S(WTX response): one more BWT from its end.
    Granted,
    /// Not its S(WTX response): the request is to be sent again.
    Again,
    /// Another S-block request (RESYNCH, ABORT, IFS).
    Other,
}

/// What the terminal answered an S(WTX request) with, `block` the whole block:
/// an S(WTX response) with the multiplier asked for grants it; an R-block, an
/// invalid block or another S(WTX response) ask for the request again; any
/// other block is the terminal's own business.
pub fn wtx_answer(block: &[u8]) -> WtxAnswer {
    match parse(block) {
        Some(Block::S { kind: S_WTX, response: true, inf: &[WTX_MULTIPLIER] }) => WtxAnswer::Granted,
        Some(Block::S { kind: S_WTX, response: true, .. } | Block::R { .. }) | None => WtxAnswer::Again,
        Some(_) => WtxAnswer::Other,
    }
}

/// A valid block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Block<'a> {
    I { ns: bool, more: bool, inf: &'a [u8] },
    R { nr: bool },
    S { kind: u8, response: bool, inf: &'a [u8] },
}

/// A received block (prologue, INF, LRC) if it is valid: the LRC right, LEN
/// as long as the rest, and within IFSC for an I-block, the PCB a defined one.
fn parse(block: &[u8]) -> Option<Block<'_>> {
    let (&[nad, pcb, len], rest) = block.split_first_chunk::<PROLOGUE>()?;
    let len = usize::from(len);
    if nad != NAD || rest.len() != len + EPILOGUE || lrc(block) != 0 {
        return None;
    }
    let inf = &rest[..len];
    match pcb & PCB_KIND {
        PCB_R => {
            (pcb & R_B6 == 0 && pcb & R_ERROR <= R_OTHER_ERROR && len == 0).then_some(Block::R { nr: pcb & R_NR != 0 })
        }
        PCB_S => {
            let kind = pcb & S_KIND;
            let fits = match kind {
                S_RESYNCH | S_ABORT => len == 0,
                S_IFS | S_WTX => len == 1,
                _ => false,
            };
            fits.then_some(Block::S { kind, response: pcb & S_RESPONSE != 0, inf })
        }
        _ => (pcb & I_RFU == 0 && len <= usize::from(IFSC)).then_some(Block::I {
            ns: pcb & I_NS != 0,
            more: pcb & I_MORE != 0,
            inf,
        }),
    }
}

/// A block to send.
#[derive(Clone, Copy)]
struct Out {
    bytes: [u8; BLOCK_MAX],
    len: usize,
}

impl Out {
    const NONE: Out = Out { bytes: [0; BLOCK_MAX], len: 0 };

    fn new(nad: u8, pcb: u8, inf: &[u8]) -> Out {
        let mut out = Out::NONE;
        let n = inf.len().min(LEN_MAX);
        out.bytes[..PROLOGUE].copy_from_slice(&[nad, pcb, n as u8]);
        out.bytes[PROLOGUE..PROLOGUE + n].copy_from_slice(&inf[..n]);
        out.len = PROLOGUE + n + EPILOGUE;
        out.bytes[out.len - 1] = lrc(&out.bytes[..out.len - 1]);
        out
    }

    fn as_slice(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

/// A block received: valid, or invalid with the error the R-block names.
enum Received<'a> {
    Block(Block<'a>),
    Invalid(u8),
}

/// How an S-block request of the terminal's left the exchange in progress.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Control {
    /// it goes on (IFS)
    Continue,
    /// it is dropped (ABORT, RESYNCH)
    Dropped,
}

/// The state of the link.
struct Link {
    /// the largest INF the terminal receives
    ifsd: usize,
    /// N(S) of the card's next I-block
    ns: bool,
    /// N(S) of the terminal's next I-block
    expected: bool,
    /// the card's last block, for a retransmission
    last: Out,
    /// the card's last I-block (an R-block or S-block may have followed it)
    last_i: Out,
}

impl Link {
    fn new() -> Link {
        Link { ifsd: IFSD_DEFAULT, ns: false, expected: false, last: Out::NONE, last_i: Out::NONE }
    }

    /// The terminal's next block.  `idle`: the terminal may take its time (the
    /// next command), the card's background work runs meanwhile.
    fn receive<'b, C: T0Card + ?Sized>(
        &mut self,
        card: &mut C,
        io: &mut dyn T0Io,
        buf: &'b mut [u8; BLOCK_MAX],
        idle: bool,
    ) -> Result<Received<'b>, T0Error> {
        buf[0] = if idle { io.wait_command(&mut || card.idle())? } else { io.wait_command(&mut || {})? };
        // cut short: the line is quiet already
        let incomplete = |e: T0Error| if e == T0Error::Timeout { Ok(Received::Invalid(R_OTHER_ERROR)) } else { Err(e) };
        if let Err(e) = io.receive(&mut buf[1..PROLOGUE], rest_timeout_ms(PROLOGUE - 1, io.etu_ns())) {
            if e == T0Error::Timeout {
                logd!("T=1 terminal: {:02X}, then the prologue cut short", buf[0]);
            }
            return incomplete(e);
        }
        let mut prologue = [0; PROLOGUE];
        prologue.copy_from_slice(&buf[..PROLOGUE]);
        let Some(len) = block_len(&prologue) else {
            logd!("T=1 terminal: {} (LEN 255)", Hex(&prologue));
            wait_quiet(io)?;
            return Ok(Received::Invalid(R_OTHER_ERROR));
        };
        if let Err(e) = io.receive(&mut buf[PROLOGUE..len], rest_timeout_ms(len - PROLOGUE, io.etu_ns())) {
            if e == T0Error::Timeout {
                logd!("T=1 terminal: {}, then the block cut short", Hex(&prologue));
            }
            return incomplete(e);
        }
        let buf: &'b [u8; BLOCK_MAX] = buf;
        let block = &buf[..len];
        logd!("T=1 terminal: {}", Hex(block));
        let error = if lrc(block) != 0 { R_EDC_ERROR } else { R_OTHER_ERROR };
        let Some(block) = parse(block) else {
            wait_quiet(io)?; // (a LEN that was wrong: more may come)
            return Ok(Received::Invalid(error));
        };
        Ok(Received::Block(block))
    }

    fn send(&mut self, io: &mut dyn T0Io, pcb: u8, inf: &[u8]) -> Result<(), T0Error> {
        self.last = Out::new(NAD, pcb, inf);
        if pcb & PCB_I_MASK == 0 {
            self.last_i = self.last;
        }
        put(io, self.last.as_slice())
    }

    /// An R-block: N(R) the terminal's next N(S), and `error`.
    fn send_r(&mut self, io: &mut dyn T0Io, error: u8) -> Result<(), T0Error> {
        let nr = if self.expected { R_NR } else { 0 };
        self.send(io, PCB_R | nr | error, &[])
    }

    /// The card's last block is an R-block.
    fn last_was_r(&self) -> bool {
        self.last.len != 0 && self.last.bytes[1] & PCB_KIND == PCB_R
    }

    /// The terminal's R-block, N(R) `nr`, asks for a block (ETSI TS 102 221
    /// 7.2.3.4.2): the card's last I-block, not yet acknowledged, if `nr` is its
    /// N(S), whatever blocks followed it (an R-block for a corrupt block, an
    /// S-block response); else the card's last R-block again.  Otherwise (after
    /// an S-block response, or an I-block the terminal acknowledged) its own
    /// block went missing: an R-block asks for it.
    fn resend(&mut self, io: &mut dyn T0Io, nr: bool) -> Result<(), T0Error> {
        if self.last_i.len != 0 && nr == (self.last_i.bytes[1] & I_NS != 0) {
            return put(io, self.last_i.as_slice());
        }
        if self.last_was_r() {
            return put(io, self.last.as_slice());
        }
        self.send_r(io, R_OTHER_ERROR)
    }

    /// An invalid block: the card's last R-block again, else an R-block naming
    /// the error (ETSI TS 102 221 7.2.3.4.2).
    fn reject(&mut self, io: &mut dyn T0Io, error: u8) -> Result<(), T0Error> {
        if self.last_was_r() {
            return put(io, self.last.as_slice());
        }
        self.send_r(io, error)
    }

    /// Answer an S-block request of the terminal's.
    fn answer_s(&mut self, io: &mut dyn T0Io, kind: u8, inf: &[u8]) -> Result<Control, T0Error> {
        match (kind, inf) {
            (S_IFS, &[ifsd @ 1..=254]) => {
                self.ifsd = usize::from(ifsd);
                self.send(io, PCB_S | S_RESPONSE | S_IFS, inf)?;
                Ok(Control::Continue)
            }
            (S_RESYNCH, _) => {
                // the sequence numbers start again; the IFSD the terminal set stays
                // (ETSI TS 102 221 7.2.3.3), but not above the default, which
                // ISO/IEC 7816-3 goes back to
                let ifsd = self.ifsd.min(IFSD_DEFAULT);
                *self = Link::new();
                self.ifsd = ifsd;
                self.send(io, PCB_S | S_RESPONSE | S_RESYNCH, &[])?;
                logi!("T=1: resynchronised");
                Ok(Control::Dropped)
            }
            (S_ABORT, _) => {
                self.last_i = Out::NONE; // the chain it belonged to is over
                self.send(io, PCB_S | S_RESPONSE | S_ABORT, &[])?;
                Ok(Control::Dropped)
            }
            // an IFS outside 1..254, or S(WTX request): only the card asks for time
            _ => {
                self.send_r(io, R_OTHER_ERROR)?;
                Ok(Control::Continue)
            }
        }
    }

    /// Send the response APDU, chained in blocks of IFSD, each but the last
    /// acknowledged by the terminal; ABORT or RESYNCH drop the rest.
    fn send_response<C: T0Card + ?Sized>(
        &mut self,
        card: &mut C,
        io: &mut dyn T0Io,
        buf: &mut [u8; BLOCK_MAX],
        rapdu: &[u8],
    ) -> Result<(), T0Error> {
        let mut sent = 0;
        loop {
            let n = (rapdu.len() - sent).min(self.ifsd);
            let more = sent + n < rapdu.len();
            let pcb = if self.ns { I_NS } else { 0 } | if more { I_MORE } else { 0 };
            self.send(io, pcb, &rapdu[sent..sent + n])?;
            self.ns = !self.ns;
            if !more {
                return Ok(());
            }
            // the terminal acknowledges with R(N(R) = the card's next N(S))
            loop {
                match self.receive(card, io, buf, false)? {
                    // an R-block asks for the I-block its N(R) names (ETSI TS 102 221
                    // 7.2.3.4.2): the next one, whatever its error bits say
                    Received::Block(Block::R { nr, .. }) if nr == self.ns => break,
                    Received::Block(Block::R { nr, .. }) => self.resend(io, nr)?,
                    Received::Invalid(error) => self.reject(io, error)?,
                    Received::Block(Block::S { kind, response: false, inf }) => {
                        if self.answer_s(io, kind, inf)? == Control::Dropped {
                            return Ok(());
                        }
                    }
                    Received::Block(Block::S { response: true, .. }) => {}
                    // the terminal's turn is an R-block
                    Received::Block(Block::I { .. }) => self.reject(io, R_OTHER_ERROR)?,
                }
            }
            sent += n;
        }
    }
}

/// Send one of the card's blocks (logged at debug level).
fn put(io: &mut dyn T0Io, block: &[u8]) -> Result<(), T0Error> {
    logd!("T=1 card: {}", Hex(block));
    io.send(block)
}

/// Wait for the line to be quiet (no byte for [`QUIET_MS`]), at most a block's
/// worth of bytes.
fn wait_quiet(io: &mut dyn T0Io) -> Result<(), T0Error> {
    let mut byte = [0u8; 1];
    for _ in 0..BLOCK_MAX {
        match io.receive(&mut byte, QUIET_MS) {
            Ok(()) => {}
            Err(T0Error::Timeout) => return Ok(()),
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// A command APDU (short, case 1 to 4): its header (P3 Lc, or Le), its data,
/// and Ne (0: no Le); None if its length fits no case.
fn parse_apdu(capdu: &[u8]) -> Option<(Header, Option<&[u8]>, usize)> {
    let &[cla, ins, p1, p2, ref body @ ..] = capdu else { return None };
    let header = |p3| Header { cla, ins: Ins(ins), p1, p2, p3 };
    let ne = |le: u8| if le == 0 { LE_MAX } else { usize::from(le) };
    match *body {
        [] => Some((header(0), None, 0)),
        [le] => Some((header(le), None, ne(le))),
        [lc, ref rest @ ..] if lc != 0 => {
            let lc_len = usize::from(lc);
            match rest.len() {
                n if n == lc_len => Some((header(lc), Some(rest), 0)),
                n if n == lc_len + 1 => Some((header(lc), Some(&rest[..lc_len]), ne(rest[lc_len]))),
                _ => None,
            }
        }
        _ => None, // Lc 0: an extended length, not supported
    }
}

/// One T=1 session on `io` (the PPS that selected T=1 answered), until the
/// transport reports a reset or an error, which is returned.
pub(super) fn serve<C: T0Card + ?Sized>(card: &mut C, io: &mut dyn T0Io) -> Result<Infallible, T0Error> {
    logi!("T=1: IFSC {}, BWI {}, CWI {}", IFSC, BWI, CWI);
    let mut link = Link::new();
    io.set_t1(&WaitExtension::new());
    let mut buf = [0u8; BLOCK_MAX];
    let mut apdu = [0u8; APDU_MAX];
    let mut apdu_len = 0;
    let mut too_long = false;
    loop {
        match link.receive(card, io, &mut buf, apdu_len == 0)? {
            Received::Invalid(error) => link.reject(io, error)?,
            Received::Block(Block::I { ns, more, inf }) => {
                if ns != link.expected {
                    link.reject(io, R_OTHER_ERROR)?;
                    continue;
                }
                link.expected = !link.expected;
                link.last_i = Out::NONE; // the terminal's I-block acknowledges the card's last
                match apdu.get_mut(apdu_len..apdu_len + inf.len()) {
                    Some(room) if !too_long => {
                        room.copy_from_slice(inf);
                        apdu_len += inf.len();
                    }
                    _ => too_long = true,
                }
                if more {
                    link.send_r(io, R_OK)?; // the next part, please
                    continue;
                }
                let capdu = &apdu[..apdu_len];
                io.set_busy(true);
                let parsed = if too_long { None } else { parse_apdu(capdu) };
                let (header, response) = match parsed {
                    Some((header, data, ne)) => (header, t0::command_t1(card, capdu, &header, data, ne)),
                    None => {
                        let mut h = [0u8; 4];
                        let n = capdu.len().min(4);
                        h[..n].copy_from_slice(&capdu[..n]);
                        let p3 = capdu.get(4).copied().unwrap_or(0);
                        let header = Header { cla: h[0], ins: Ins(h[1]), p1: h[2], p2: h[3], p3 };
                        (header, Response::status(Sw::WRONG_LENGTH))
                    }
                };
                io.set_busy(false);
                link.send_response(card, io, &mut buf, &response.to_bytes())?;
                // the APDU as it was sent: after the header (P3 Lc, or Le) its data and Le
                card.trace(Exchange::Command {
                    header: header.to_bytes(),
                    to_card: capdu.get(Header::LEN..).unwrap_or_default(),
                    to_terminal: &response.data,
                    sw: response.sw.to_bytes(),
                });
                apdu_len = 0;
                too_long = false;
            }
            // the card's last block did not arrive
            Received::Block(Block::R { nr, .. }) => link.resend(io, nr)?,
            Received::Block(Block::S { kind, response: false, inf }) => {
                if link.answer_s(io, kind, inf)? == Control::Dropped {
                    apdu_len = 0;
                    too_long = false;
                }
            }
            // a response, none was asked for (a WTX answer the platform left)
            Received::Block(Block::S { response: true, .. }) => logw!("T=1: an S-block response, none was due"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::t0::tests::{FakeCard, Script};
    use alloc::format;
    use alloc::string::String;
    use alloc::vec;
    use alloc::vec::Vec;

    /// A block of NAD 0.
    fn block(pcb: u8, inf: &[u8]) -> Vec<u8> {
        Out::new(0, pcb, inf).as_slice().to_vec()
    }

    fn i(ns: bool, more: bool, inf: &[u8]) -> Vec<u8> {
        block(if ns { I_NS } else { 0 } | if more { I_MORE } else { 0 }, inf)
    }

    fn r(nr: bool, error: u8) -> Vec<u8> {
        block(PCB_R | if nr { R_NR } else { 0 } | error, &[])
    }

    fn hex(s: &str) -> Vec<u8> {
        hex::decode(s).unwrap()
    }

    /// PPS for T=1 at F=512 D=32.
    const PPS_T1: [u8; 4] = [0xFF, 0x11, 0x96, 0xFF ^ 0x11 ^ 0x96];

    /// A card that offers T=1, its answers: SELECT MF (a 32-byte FCP), a
    /// 300-byte answer, READ BINARY 6986.
    fn card() -> FakeCard {
        let mut c = FakeCard::new();
        c.t1 = true;
        c.answer("00A40004023F00", &(String::from("62") + &"11".repeat(31) + "9000"));
        c.answer("80CA0000", "EE"); // 300 bytes, 9000
        c.answer("00B0000000", "6986");
        c
    }

    /// Run a session: the terminal's bytes (after the ATR), and what the card
    /// sent after the ATR and the PPS answer.  The line is quiet after each of
    /// the terminal's blocks.
    fn run(c: &mut FakeCard, blocks: &[Vec<u8>]) -> (Vec<u8>, Script) {
        let mut input = PPS_T1.to_vec();
        let mut gaps = vec![input.len()];
        for b in blocks {
            input.extend_from_slice(b);
            gaps.push(input.len());
        }
        let mut io = Script::new(&input);
        io.gaps = gaps;
        assert_eq!(t0::session(c, &mut io), T0Error::Reset);
        let atr = c.atr();
        assert_eq!(io.out[..atr.len()], atr[..]);
        assert_eq!(io.out[atr.len()..atr.len() + 4], PPS_T1, "the PPS answered");
        let out = io.out[atr.len() + 4..].to_vec();
        (out, io)
    }

    fn cat(blocks: &[Vec<u8>]) -> Vec<u8> {
        blocks.concat()
    }

    #[test]
    fn apdus() {
        let mut c = card();
        let fcp: Vec<u8> = hex(&(String::from("62") + &"11".repeat(31)));
        let (out, io) = run(
            &mut c,
            &[
                block(PCB_S | S_IFS, &[0xFE]),             // IFSD 254
                i(false, false, &hex("00A40004023F0000")), // case 4, Le 256
                i(true, false, &hex("00B0000000")),        // case 2
                i(false, false, &hex("00A40004023F0010")), // case 4, Le 16: the rest by GET RESPONSE
                i(true, false, &hex("00C0000000")),        // Le 256: what is left
                i(false, false, &hex("00A4")),             // no case
            ],
        );
        let mut want = vec![block(PCB_S | S_RESPONSE | S_IFS, &[0xFE])];
        want.push(i(false, false, &[&fcp[..], &[0x90, 0x00]].concat()));
        want.push(i(true, false, &[0x69, 0x86]));
        want.push(i(false, false, &[&fcp[..16], &[0x61, 0x10]].concat()));
        want.push(i(true, false, &[&fcp[16..], &[0x90, 0x00]].concat()));
        want.push(i(false, false, &[0x67, 0x00]));
        assert_eq!(hex::encode(&out), hex::encode(cat(&want)));
        assert_eq!(io.rate, Some((512, 32)));
        // the platform keeps the terminal waiting with S(WTX request), multiplier 1
        let wait = io.t1.unwrap();
        assert_eq!(wait.request, [0x00, 0xC3, 0x01, 0x01, 0xC3]);
        assert_eq!(wait.bwt_clocks, 16 * 960 * 372);
        assert_eq!(io.busy, [true, false].repeat(5));
        // traced as sent: the header (P3 Lc or Le), then the data and Le
        assert_eq!(c.traced[2], format!("00a4000402 3f0000 > {} 9000", hex::encode(&fcp)));
        assert_eq!(c.traced[3], "00b0000000  >  6986");
    }

    #[test]
    fn chaining_both_ways() {
        let mut c = card();
        // the terminal chains a case 4 APDU (5 + 64 + 1 bytes) in blocks of 32
        let mut apdu = hex("80E2910040");
        apdu.extend((0..64u8).collect::<Vec<u8>>());
        apdu.push(0);
        c.answer("80E29100", "9000");
        let (out, _) = run(
            &mut c,
            &[
                i(false, true, &apdu[..32]),
                i(true, true, &apdu[32..64]),
                i(false, false, &apdu[64..]),
                // a 300-byte answer, Ne 256, IFSD 32: nine blocks, each but the last
                // acknowledged with N(R) = the card's next N(S)
                i(true, false, &hex("80CA000000")),
                r(false, R_OK),
                r(true, R_EDC_ERROR), // names the next block: acknowledges, whatever its error bits
                r(false, R_OK),
                r(false, R_OTHER_ERROR), // the 4th block (N(S) 0) again
                r(true, R_OK),
                r(false, R_OK),
                r(true, R_OK),
                r(false, R_OK),
                r(true, R_OK),
            ],
        );
        let store = c.calls.iter().find(|call| call[1] == 0xE2).unwrap();
        assert_eq!(store[..], apdu[..5 + 64], "the APDU in one piece, without Le");
        let answer: Vec<u8> = (0..300u32).map(|n| n as u8).chain([0x90, 0x00]).collect();
        let mut want = vec![r(true, R_OK), r(false, R_OK), i(false, false, &[0x90, 0x00])];
        // 256 bytes and 61 2C: 8 blocks of 32 and one of 2
        let first: Vec<u8> = answer[..256].iter().copied().chain([0x61, 0x2C]).collect();
        let mut ns = true;
        for (n, part) in first.chunks(32).enumerate() {
            let more = n < 8;
            want.push(i(ns, more, part));
            if n == 3 {
                want.push(i(ns, more, part)); // sent again
            }
            ns = !ns;
        }
        assert_eq!(hex::encode(&out), hex::encode(cat(&want)));
    }

    #[test]
    fn errors() {
        let mut c = card();
        let mut bad = i(false, false, &hex("00B0000000"));
        *bad.last_mut().unwrap() ^= 1;
        let (out, _) = run(
            &mut c,
            &[
                bad,                                 // LRC wrong: R(0, EDC error)
                i(true, false, &hex("00B0000000")),  // N(S) 1, 0 expected: that R-block again
                i(false, false, &hex("00B0000000")), // answered
                r(false, R_EDC_ERROR),               // the answer did not arrive: again
                block(PCB_S | S_WTX, &[1]),          // only the card asks for time
                block(PCB_S | S_IFS, &[0]),          // IFSD 0
                block(PCB_S | S_RESYNCH, &[]),       // N(S) 0 for both again
                i(false, false, &hex("00B0000000")),
                block(PCB_S | S_RESPONSE | S_WTX, &[1]), // a stray answer: ignored
            ],
        );
        let answer = i(false, false, &[0x69, 0x86]);
        let want = [
            r(false, R_EDC_ERROR),
            r(false, R_EDC_ERROR),
            answer.clone(),
            answer.clone(),
            r(true, R_OTHER_ERROR),
            r(true, R_OTHER_ERROR),
            block(PCB_S | S_RESPONSE | S_RESYNCH, &[]),
            answer,
        ];
        assert_eq!(hex::encode(&out), hex::encode(cat(&want)));
    }

    #[test]
    fn retransmission_by_nr() {
        let mut c = card();
        let mut bad_r = r(false, R_EDC_ERROR);
        *bad_r.last_mut().unwrap() ^= 1;
        let (out, _) = run(
            &mut c,
            &[
                i(false, false, &hex("00B0000000")),
                bad_r,                         // the terminal's R(0) arrives corrupt: R(1, EDC)
                r(false, R_EDC_ERROR),         // again: the answer, I(0), not the card's R-block
                block(PCB_S | S_IFS, &[0x40]), // then an S-block between
                r(false, R_OTHER_ERROR),       // still I(0)
                i(true, true, &hex("80E2")),   // a chain begins: R(0) acknowledges it
                r(true, R_OTHER_ERROR),        // N(R) 1, the card's next N(S): the R-block again
            ],
        );
        let answer = i(false, false, &[0x69, 0x86]);
        let ack = r(false, R_OK);
        let want = [
            answer.clone(),
            r(true, R_EDC_ERROR),
            answer.clone(),
            block(PCB_S | S_RESPONSE | S_IFS, &[0x40]),
            answer,
            ack.clone(),
            ack,
        ];
        assert_eq!(hex::encode(&out), hex::encode(cat(&want)));
    }

    #[test]
    fn blocks_cut_short() {
        let mut c = card();
        let (out, _) = run(
            &mut c,
            &[
                vec![0x00, 0x00, 0x05, 0x00, 0xB0], // LEN 5, 2 bytes come: R(0, other error)
                vec![0x00, 0x00, 0xFF, 0x11, 0x22], // LEN 255 (reserved): the rest waited out
                vec![0x00, 0x00],                   // the prologue cut short
                i(false, false, &hex("00B0000000")),
            ],
        );
        let other = r(false, R_OTHER_ERROR);
        let want = [other.clone(), other.clone(), other, i(false, false, &[0x69, 0x86])];
        assert_eq!(hex::encode(&out), hex::encode(cat(&want)));
    }

    #[test]
    fn a_card_that_answers_as_on_t0() {
        // the other card behind the relay: 61xx and 6Cxx, which the card resolves
        let mut c = card();
        let fcp = String::from("62") + &"11".repeat(25);
        for (command, answer) in [
            ("00A40004023F00", "611A".into()),
            ("00C000001A", fcp.clone() + "9000"),
            ("00B0000000", "6C10".into()),
            ("00B0000010", "22".repeat(16) + "9000"),
            ("00A40004023F00", "611A".into()), // Le 16: all fetched, 16 bytes now
            ("00C000001A", "11".repeat(26) + "9000"),
        ] {
            c.replay.push_back((hex(command), hex(&answer)));
        }
        let (out, _) = run(
            &mut c,
            &[
                i(false, false, &hex("00A40004023F0000")),
                i(true, false, &hex("00B0000000")),
                i(false, false, &hex("00A40004023F0010")),
                i(true, false, &hex("00C000000A")), // the rest, from the card's buffer
            ],
        );
        let want = [
            i(false, false, &hex(&(fcp + "9000"))),
            i(true, false, &hex(&("22".repeat(16) + "9000"))),
            i(false, false, &hex(&("11".repeat(16) + "610A"))),
            i(true, false, &hex(&("11".repeat(10) + "9000"))),
        ];
        assert_eq!(hex::encode(&out), hex::encode(cat(&want)));
        assert!(c.replay.is_empty());
    }

    #[test]
    fn invalid_blocks() {
        let mut c = card();
        let mut nad = i(false, false, &hex("00B0000000"));
        nad[0] = 0x21; // SAD 1, DAD 2: only 0 is supported
        *nad.last_mut().unwrap() ^= 0x21;
        let rfu = block(0x01, &hex("00B0000000")); // an I-block's b1 is RFU
        let r_rfu = block(PCB_R | 0x03, &[]); // R-block error 3: RFU
        let (out, _) = run(
            &mut c,
            &[
                nad,
                rfu,
                i(false, true, &[0u8; 254]), // a chain: R(1) acknowledges
                r_rfu,                       // invalid: R(1) again
                i(true, false, &hex("00")),  // a 255-byte APDU: wrong length
                // the terminal's next I-block went missing: its R(1) asks for the card's
                // next I-block; the card asks for the missing one
                r(true, R_OTHER_ERROR),
            ],
        );
        let want = [
            r(false, R_OTHER_ERROR),
            r(false, R_OTHER_ERROR),
            r(true, R_OK),
            r(true, R_OK),
            i(false, false, &[0x67, 0x00]),
            r(false, R_OTHER_ERROR),
        ];
        assert_eq!(hex::encode(&out), hex::encode(cat(&want)));
    }

    #[test]
    fn r_blocks_after_s_blocks_and_acknowledged_answers() {
        let mut c = card();
        let (out, _) = run(
            &mut c,
            &[
                block(PCB_S | S_IFS, &[0xFE]),
                r(false, R_OTHER_ERROR), // its I-block went missing: an R-block, not the S-response
                i(false, false, &hex("00B0000000")),
                i(true, true, &hex("80E2")), // acknowledges the answer I(0)
                r(false, R_OTHER_ERROR),     // not the old answer: the R-block again
            ],
        );
        let want = [
            block(PCB_S | S_RESPONSE | S_IFS, &[0xFE]),
            r(false, R_OTHER_ERROR),
            i(false, false, &[0x69, 0x86]),
            r(false, R_OK),
            r(false, R_OK),
        ];
        assert_eq!(hex::encode(&out), hex::encode(cat(&want)));
    }

    #[test]
    fn resynch_keeps_a_smaller_ifsd() {
        let mut c = card();
        let (out, _) = run(
            &mut c,
            &[
                block(PCB_S | S_IFS, &[8]),
                block(PCB_S | S_RESYNCH, &[]),
                i(false, false, &hex("00A40004023F0000")), // a 34-byte answer in blocks of 8
                r(true, R_OK),
                r(false, R_OK),
                r(true, R_OK),
                r(false, R_OK),
            ],
        );
        let rapdu = hex(&(String::from("62") + &"11".repeat(31) + "9000"));
        let mut want = vec![block(PCB_S | S_RESPONSE | S_IFS, &[8]), block(PCB_S | S_RESPONSE | S_RESYNCH, &[])];
        let mut ns = false;
        for (n, part) in rapdu.chunks(8).enumerate() {
            want.push(i(ns, n < 4, part));
            ns = !ns;
        }
        assert_eq!(hex::encode(&out), hex::encode(cat(&want)));
    }

    #[test]
    fn without_le_61xx() {
        // case 3 (as LPAs send ES10 commands): the data by GET RESPONSE, as on T=0
        let mut c = card();
        let blocks = [
            block(PCB_S | S_IFS, &[0xFE]),
            i(false, false, &hex("00A40004023F00")),
            i(true, false, &hex("00C00000")), // GET RESPONSE without Le: announced again, kept
            i(false, false, &hex("00C0000020")),
        ];
        let (out, _) = run(&mut c, &blocks);
        let fcp = hex(&(String::from("62") + &"11".repeat(31) + "9000"));
        let want = [
            block(PCB_S | S_RESPONSE | S_IFS, &[0xFE]),
            i(false, false, &[0x61, 0x20]),
            i(true, false, &[0x61, 0x20]),
            i(false, false, &fcp),
        ];
        assert_eq!(hex::encode(&out), hex::encode(cat(&want)));
    }

    #[test]
    fn a_t0_card_with_a_warning() {
        // TS 102 221 annex C: a case 4 command's warning, its data by GET RESPONSE
        let mut c = card();
        let fcp = String::from("62") + &"11".repeat(25);
        for (command, answer) in
            [("00A40004022F05", "6283".into()), ("00C0000000", "6C1A".into()), ("00C000001A", fcp.clone() + "9000")]
        {
            c.replay.push_back((hex(command), hex(&answer)));
        }
        // the same with Le 16: the warning ends the rest, from the card's buffer
        for (command, answer) in
            [("00A40004022F05", "6283".into()), ("00C0000000", "6C1A".into()), ("00C000001A", fcp.clone() + "9000")]
        {
            c.replay.push_back((hex(command), hex(&answer)));
        }
        let (out, _) = run(
            &mut c,
            &[
                i(false, false, &hex("00A40004022F0500")),
                i(true, false, &hex("00A40004022F0510")),
                i(false, false, &hex("00C000000A")),
            ],
        );
        let fcp = hex(&fcp);
        let want = [
            i(false, false, &[&fcp[..], &[0x62, 0x83]].concat()),
            i(true, false, &[&fcp[..16], &[0x61, 0x0A]].concat()),
            i(false, false, &[&fcp[16..], &[0x62, 0x83]].concat()),
        ];
        assert_eq!(hex::encode(&out), hex::encode(cat(&want)));
        assert!(c.replay.is_empty());
    }

    #[test]
    fn abort_and_too_long() {
        let mut c = card();
        let mut long = hex("80E29100FF");
        long.extend([0u8; 255]);
        long.extend([0u8; 2]); // two bytes beyond the longest APDU
        let (out, _) = run(
            &mut c,
            &[
                // the terminal aborts the card's chain
                i(false, false, &hex("80CA000000")),
                block(PCB_S | S_ABORT, &[]),
                i(true, true, &long[..254]),
                i(false, false, &long[254..]),
            ],
        );
        let answer: Vec<u8> = (0..32u8).collect();
        let want = [
            i(false, true, &answer),
            block(PCB_S | S_RESPONSE | S_ABORT, &[]),
            r(false, R_OK),
            i(true, false, &[0x67, 0x00]),
        ];
        assert_eq!(hex::encode(&out), hex::encode(cat(&want)));
    }

    #[test]
    fn without_t1_the_pps_is_not_answered() {
        let mut c = FakeCard::new();
        let mut io = Script::new(&PPS_T1);
        assert_eq!(t0::session(&mut c, &mut io), T0Error::Reset);
        assert_eq!(io.out, c.atr(), "the ATR alone");
        assert!(io.t1.is_none());
    }

    #[test]
    fn platform_helpers() {
        let wait = WaitExtension::new();
        assert_eq!(block_len(&[0, 0xC3, 1]), Some(5));
        assert_eq!(block_len(&[0, 0, 255]), None);
        assert!(is_i_block(&[0, 0x40, 0]) && !is_i_block(&[0, 0x80, 0]));
        assert_eq!(wtx_answer(&block(PCB_S | S_RESPONSE | S_WTX, &[1])), WtxAnswer::Granted);
        assert_eq!(wtx_answer(&r(false, R_EDC_ERROR)), WtxAnswer::Again);
        assert_eq!(wtx_answer(&block(PCB_S | S_RESPONSE | S_WTX, &[2])), WtxAnswer::Again, "another multiplier");
        assert_eq!(wtx_answer(&block(PCB_S | S_RESYNCH, &[])), WtxAnswer::Other);
        assert_eq!(wait.request, [0x00, 0xC3, 0x01, 0x01, 0xC3]);
        assert_eq!(parse_apdu(&hex("0070000001")).map(|(h, d, ne)| (h.p3, d.is_some(), ne)), Some((1, false, 1)));
        assert_eq!(parse_apdu(&hex("00A4000C023F00")).map(|(h, _, ne)| (h.p3, ne)), Some((2, 0)));
        assert!(parse_apdu(&hex("00A40000000002")).is_none(), "extended length");
        assert!(parse_apdu(&hex("00A4000C023F")).is_none());
    }
}

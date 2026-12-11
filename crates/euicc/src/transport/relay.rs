//! The relay (the firmware's `CONFIG_EUICC_ISO7816_RELAY`, docs/trace.md): the
//! terminal's card sessions answered by another chip, for tests: this core running on a
//! computer (`tools/iso7816_relay.py`), another board's eUICC, or a chip in a PC/SC reader.
//! This module is what a board needs for it: the frames it exchanges with the computer
//! over TCP, what P3 of a command is when the other card answers it, and the other end
//! too, for a board that lends its own card to another board ([`Lender`]).
//!
//! The board relays each command TPDU as the terminal sent it (the header, and the
//! data after the ACK) and the other card's answer as it came (its data and status
//! word, '61xx' and '6Cxx' too: the terminal's GET RESPONSE and the command it sends
//! again go to the other card as well).  The T=0 engine of the board talks to the
//! terminal ([`super::t0::session`]); `iso7816_relay.py` sends the TPDU through PC/SC
//! (T=0) to its card.
//!
//! A frame, both ways: its kind (1 byte), the length of its payload (2 bytes,
//! big-endian), the payload.  The board asks, `iso7816_relay.py` answers, one frame for
//! one: [`Message::Hello`] -> [`Message::HelloAnswer`], [`Message::Reset`] ->
//! [`Message::Atr`], [`Message::Apdu`] -> [`Message::Response`], [`Message::Ping`]
//! -> [`Message::Pong`], or [`Message::Error`] to any of them.  The answers carry
//! the card's session: a number that changes whenever the card is reset or
//! connected again, so a board that connects again in the middle of a session sees
//! whether the card it left is still the same.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use super::t0::{CommandData, Header};
use crate::apdu::Ins;
pub use crate::uicc::stk::relayed::RelayedMenu;

/// The TCP port `iso7816_relay.py` listens on by default (ISO/IEC 7816).
pub const PORT: u16 = 7816;
/// The version of the protocol in [`Message::Hello`].
pub const VERSION: u8 = 1;
/// The length of a frame's header: kind and length.
pub const HEADER_LEN: usize = 3;
/// The longest payload either end accepts: a command TPDU (5 + 255 bytes), an
/// answer (256 + 2), an ATR (33), a reader's name or an error message (cut to fit).
pub const PAYLOAD_MAX: usize = 1024;

const KIND_HELLO: u8 = 0x01;
const KIND_RESET: u8 = 0x02;
const KIND_APDU: u8 = 0x03;
const KIND_PING: u8 = 0x04;
const KIND_HELLO_ANSWER: u8 = 0x81;
const KIND_ATR: u8 = 0x82;
const KIND_RESPONSE: u8 = 0x83;
const KIND_PONG: u8 = 0x84;
const KIND_ERROR: u8 = 0xEE;

/// A frame's message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Message<'a> {
    /// Board: the first frame of a connection, with the protocol's version.
    Hello { version: u8 },
    /// Board: reset the card (a new session of the terminal's).
    Reset,
    /// Board: a command TPDU to the card.
    Apdu(&'a [u8]),
    /// Board: is the connection there, and the card's session the same?
    Ping,
    /// `iso7816_relay.py`: its version, the card's session, the reader's name.
    HelloAnswer { version: u8, session: u32, reader: &'a str },
    /// `iso7816_relay.py`: the card was reset: its new session and its ATR.
    Atr { session: u32, atr: &'a [u8] },
    /// `iso7816_relay.py`: the card's answer to [`Message::Apdu`]: its data, SW1 SW2.
    Response(&'a [u8]),
    /// `iso7816_relay.py`: the card's session.
    Pong { session: u32 },
    /// `iso7816_relay.py`: the request failed (no card, the reader failed, ...).
    Error(&'a str),
}

/// A frame that is not one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameError {
    /// The kind is unknown.
    Kind(u8),
    /// The payload is longer than [`PAYLOAD_MAX`].
    TooLong(usize),
    /// The payload does not fit the kind.
    Payload(u8),
}

impl fmt::Display for FrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FrameError::Kind(k) => write!(f, "unknown frame kind {k:#04x}"),
            FrameError::TooLong(n) => write!(f, "frame of {n} bytes (at most {PAYLOAD_MAX})"),
            FrameError::Payload(k) => write!(f, "malformed frame of kind {k:#04x}"),
        }
    }
}

/// The kind and the payload length of a frame's header.
pub fn parse_header(header: [u8; HEADER_LEN]) -> Result<(u8, usize), FrameError> {
    let len = usize::from(u16::from_be_bytes([header[1], header[2]]));
    if len > PAYLOAD_MAX {
        return Err(FrameError::TooLong(len));
    }
    Ok((header[0], len))
}

/// Take the first frame off `received`, if it is whole: its kind and payload.
pub fn take_frame(received: &mut Vec<u8>) -> Result<Option<(u8, Vec<u8>)>, FrameError> {
    let Some(&header) = received.first_chunk::<HEADER_LEN>() else { return Ok(None) };
    let (kind, len) = parse_header(header)?;
    let Some(payload) = received.get(HEADER_LEN..HEADER_LEN + len).map(<[u8]>::to_vec) else { return Ok(None) };
    received.drain(..HEADER_LEN + len);
    Ok(Some((kind, payload)))
}

/// The longest prefix of `s` of at most `max` bytes that ends on a character.
fn cut(s: &str, max: usize) -> &str {
    let mut end = s.len().min(max);
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

impl<'a> Message<'a> {
    /// The message of a frame: its kind and payload.
    pub fn decode(kind: u8, payload: &'a [u8]) -> Result<Message<'a>, FrameError> {
        let bad = FrameError::Payload(kind);
        let session = |p: &[u8]| p.get(..4).map(|s| u32::from_be_bytes([s[0], s[1], s[2], s[3]]));
        let text = |p: &'a [u8]| core::str::from_utf8(p).map_err(|_| bad);
        Ok(match kind {
            KIND_HELLO => match payload {
                &[version] => Message::Hello { version },
                _ => return Err(bad),
            },
            KIND_RESET if payload.is_empty() => Message::Reset,
            // a TPDU: the header at least
            KIND_APDU if payload.len() >= Header::LEN => Message::Apdu(payload),
            KIND_PING if payload.is_empty() => Message::Ping,
            KIND_HELLO_ANSWER => {
                let (&version, rest) = payload.split_first().ok_or(bad)?;
                let session = session(rest).ok_or(bad)?;
                Message::HelloAnswer { version, session, reader: text(&rest[4..])? }
            }
            KIND_ATR => Message::Atr { session: session(payload).ok_or(bad)?, atr: &payload[4..] },
            // SW1 SW2 at least
            KIND_RESPONSE if payload.len() >= 2 => Message::Response(payload),
            KIND_PONG if payload.len() == 4 => Message::Pong { session: session(payload).ok_or(bad)? },
            KIND_ERROR => Message::Error(text(payload)?),
            KIND_RESET | KIND_APDU | KIND_PING | KIND_RESPONSE | KIND_PONG => return Err(bad),
            _ => return Err(FrameError::Kind(kind)),
        })
    }

    /// The frame: header and payload.  A reader's name or an error message longer
    /// than fits is cut; a TPDU, an answer or an ATR has to fit ([`PAYLOAD_MAX`]).
    pub fn encode(&self) -> Vec<u8> {
        let mut payload = Vec::new();
        let kind = match self {
            Message::Hello { version } => {
                payload.push(*version);
                KIND_HELLO
            }
            Message::Reset => KIND_RESET,
            Message::Apdu(tpdu) => {
                payload.extend_from_slice(tpdu);
                KIND_APDU
            }
            Message::Ping => KIND_PING,
            Message::HelloAnswer { version, session, reader } => {
                payload.push(*version);
                payload.extend_from_slice(&session.to_be_bytes());
                payload.extend_from_slice(cut(reader, PAYLOAD_MAX - 5).as_bytes());
                KIND_HELLO_ANSWER
            }
            Message::Atr { session, atr } => {
                payload.extend_from_slice(&session.to_be_bytes());
                payload.extend_from_slice(atr);
                KIND_ATR
            }
            Message::Response(rapdu) => {
                payload.extend_from_slice(rapdu);
                KIND_RESPONSE
            }
            Message::Pong { session } => {
                payload.extend_from_slice(&session.to_be_bytes());
                KIND_PONG
            }
            Message::Error(text) => {
                payload.extend_from_slice(cut(text, PAYLOAD_MAX).as_bytes());
                KIND_ERROR
            }
        };
        let len = u16::try_from(payload.len()).unwrap_or(u16::MAX);
        let mut frame = Vec::with_capacity(HEADER_LEN + payload.len());
        frame.push(kind);
        frame.extend_from_slice(&len.to_be_bytes());
        frame.extend_from_slice(&payload);
        frame
    }
}

/// A card a board lends ([`Lender`]).  An error says why the card cannot be used: the
/// session on it is over.
pub trait LentCard {
    /// Reset the card for the other board's terminal: its ATR.
    fn reset(&mut self) -> Result<Vec<u8>, String>;
    /// A command TPDU of the session the last [`reset`](Self::reset) began: the answer.
    fn transmit(&mut self, tpdu: &[u8]) -> Result<Vec<u8>, String>;
    /// The card can be used, and is as the last reset's session left it.
    fn check(&mut self) -> Result<(), String>;
}

/// The end that has the card: the answers to the other board's requests, as
/// `tools/iso7816_relay.py` gives them.
pub struct Lender {
    session: u32,
    /// the card was reset, and has not failed since
    usable: bool,
}

impl Lender {
    /// `session`: a random number, so that a board that had a session before a restart
    /// sees it is gone.
    pub fn new(session: u32) -> Lender {
        Lender { session, usable: false }
    }

    /// The card's session is over: another board has it now, or the card failed.
    pub fn end_session(&mut self) {
        self.session = self.session.wrapping_add(1);
        self.usable = false;
    }

    /// The answer, a frame, to the request `kind` with `payload`; `name`: the card's,
    /// as the other board shows it.
    pub fn answer(&mut self, card: &mut dyn LentCard, name: &str, kind: u8, payload: &[u8]) -> Vec<u8> {
        match Message::decode(kind, payload) {
            Ok(request) => self.request(card, name, request),
            Err(e) => Err(format!("{e}")),
        }
        .unwrap_or_else(|e| Message::Error(&e).encode())
    }

    fn request(&mut self, card: &mut dyn LentCard, name: &str, request: Message<'_>) -> Result<Vec<u8>, String> {
        Ok(match request {
            Message::Hello { version: VERSION } => {
                // a board is only told of a card that works: one that failed is tried
                // again here, not by a session of its terminal's
                if self.check(card).is_err() {
                    self.reset(card)?;
                }
                Message::HelloAnswer { version: VERSION, session: self.session, reader: name }.encode()
            }
            Message::Hello { version } => return Err(format!("protocol version {version}, not {VERSION}")),
            Message::Ping => {
                self.check(card)?;
                Message::Pong { session: self.session }.encode()
            }
            Message::Reset => {
                let atr = self.reset(card)?;
                Message::Atr { session: self.session, atr: &atr }.encode()
            }
            Message::Apdu(tpdu) => {
                if !self.usable {
                    return Err("the card was not reset since its last session".into());
                }
                match card.transmit(tpdu) {
                    Ok(rapdu) if (2..=PAYLOAD_MAX).contains(&rapdu.len()) => Message::Response(&rapdu).encode(),
                    Ok(rapdu) => {
                        self.end_session();
                        return Err(format!("an answer of {} bytes", rapdu.len()));
                    }
                    Err(e) => {
                        self.end_session();
                        return Err(e);
                    }
                }
            }
            _ => return Err("not a request".into()),
        })
    }

    fn reset(&mut self, card: &mut dyn LentCard) -> Result<Vec<u8>, String> {
        self.end_session();
        let atr = card.reset()?;
        self.usable = true;
        Ok(atr)
    }

    fn check(&mut self, card: &mut dyn LentCard) -> Result<(), String> {
        if !self.usable {
            return Err("the card was not reset since its last session".into());
        }
        card.check().inspect_err(|_| self.end_session())
    }
}

/// The commands that are always case 1 or 2 (P3 is Le, or 0): READ BINARY / RECORD,
/// GET RESPONSE, GET DATA, GET CHALLENGE, MANAGE CHANNEL (ISO/IEC 7816-4), FETCH and
/// GET IDENTITY (ETSI TS 102 221).  (STATUS and RETRIEVE DATA: see [`command_data`].)
const WITHOUT_DATA: [Ins; 8] = [
    Ins::READ_BINARY,
    Ins::READ_RECORD,
    Ins::GET_RESPONSE,
    Ins::GET_DATA,
    Ins::GET_CHALLENGE,
    Ins::MANAGE_CHANNEL,
    Ins::FETCH,
    Ins::GET_IDENTITY,
];

/// STATUS: P1 of the UICC's (TS 102 221 11.1.2) is 0 to 2; GlobalPlatform's GET
/// STATUS, the same INS, names in P1's high bits what to list, and has data.
const GET_STATUS_P1: u8 = 0xF0;
/// RETRIEVE DATA: P2 b8, the first block, which carries the tag (TS 102 221 11.3.1).
const RETRIEVE_FIRST_BLOCK: u8 = 0x80;

/// The class says secure messaging: the command then carries data, its MAC at least
/// (ISO/IEC 7816-4 5.4.1: b4 b3 of a first, b6 of a further interindustry class, and
/// the same of GlobalPlatform's, '84' ...; not in the GSM SIM's 'A0').
fn secure_messaging(cla: u8) -> bool {
    match cla {
        0x00..=0x0F | 0x80..=0x8F => cla & 0x0C != 0,
        0x40..=0x7F | 0xC0..=0xFE => cla & 0x20 != 0,
        _ => false,
    }
}

/// What P3 of a command is when the other card answers it.  T=0 cannot tell case 2
/// from case 3 by the header, and the board cannot ask the other card: the commands
/// that never carry data are known (ISO/IEC 7816-4, ETSI TS 102 221, GlobalPlatform);
/// any other carries P3 bytes of data, if P3 is not 0 (SELECT, UPDATE, VERIFY,
/// AUTHENTICATE, ENVELOPE, STORE DATA, ...; an applet's own commands mostly).
///
/// A command guessed wrong hangs the exchange either way, but not alike: a case 2
/// command taken for case 3 waits for data the terminal never sends (the board gives
/// up after a while, the terminal resets the card), while the other way round the
/// reader would send a header without the data the card waits for, which can leave
/// the card (and some readers) stuck until they are reset.
pub fn command_data(header: &Header) -> CommandData {
    let lc = |yes: bool| if yes { CommandData::Lc } else { CommandData::None };
    let p3 = header.p3 != 0;
    match header.ins {
        _ if secure_messaging(header.cla) => lc(p3),
        Ins::STATUS => lc(p3 && header.p1 & GET_STATUS_P1 != 0),
        Ins::RETRIEVE_DATA => lc(p3 && header.p2 & RETRIEVE_FIRST_BLOCK != 0),
        ins if WITHOUT_DATA.contains(&ins) => CommandData::None,
        _ => lc(p3),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::apdu::Response;
    use crate::transport::t0::tests::{unhex, Script};
    use crate::transport::t0::{self, DataFetch, Exchange, State, T0Card, T0Error};
    use crate::transport::Interface;
    use alloc::collections::VecDeque;
    use alloc::string::ToString;

    fn header(h: &str) -> Header {
        let b = unhex(h);
        Header { cla: b[0], ins: Ins(b[1]), p1: b[2], p2: b[3], p3: b[4] }
    }

    #[test]
    fn frames_round_trip() {
        let messages = [
            Message::Hello { version: VERSION },
            Message::Reset,
            Message::Apdu(&[0x00, 0xA4, 0x00, 0x04, 0x02, 0x3F, 0x00]),
            Message::Ping,
            Message::HelloAnswer { version: 1, session: 0x0102_0304, reader: "Alcor Link AK9563 01 00" },
            Message::Atr { session: 7, atr: &[0x3B, 0x9F, 0x96] },
            Message::Response(&[0x61, 0x1F]),
            Message::Pong { session: u32::MAX },
            Message::Error("no card"),
        ];
        for m in messages {
            let frame = m.encode();
            let (kind, len) = parse_header(frame[..HEADER_LEN].try_into().unwrap()).unwrap();
            assert_eq!(len, frame.len() - HEADER_LEN);
            assert_eq!(Message::decode(kind, &frame[HEADER_LEN..]), Ok(m));
        }
        assert_eq!(Message::Reset.encode(), [0x02, 0, 0]);
        assert_eq!(Message::Pong { session: 0x0A0B_0C0D }.encode(), [0x84, 0, 4, 0x0A, 0x0B, 0x0C, 0x0D]);
    }

    #[test]
    fn frames_refused() {
        assert_eq!(parse_header([0x03, 0x04, 0x01]), Err(FrameError::TooLong(1025)));
        assert_eq!(Message::decode(0x55, &[]), Err(FrameError::Kind(0x55)));
        assert_eq!(Message::decode(KIND_APDU, &[0, 0xA4, 0]), Err(FrameError::Payload(KIND_APDU)));
        assert_eq!(Message::decode(KIND_RESPONSE, &[0x90]), Err(FrameError::Payload(KIND_RESPONSE)));
        assert_eq!(Message::decode(KIND_RESET, &[0]), Err(FrameError::Payload(KIND_RESET)));
        assert_eq!(Message::decode(KIND_HELLO_ANSWER, &[1, 0, 0]), Err(FrameError::Payload(KIND_HELLO_ANSWER)));
        assert_eq!(Message::decode(KIND_ERROR, &[0xFF]), Err(FrameError::Payload(KIND_ERROR)));
        // a long reader name or message is cut on a character
        let long = "é".repeat(PAYLOAD_MAX);
        let frame = Message::Error(&long).encode();
        assert_eq!(frame.len() - HEADER_LEN, PAYLOAD_MAX);
        let frame = Message::HelloAnswer { version: 1, session: 0, reader: &long }.encode();
        assert!(frame.len() - HEADER_LEN <= PAYLOAD_MAX);
        let (kind, _) = parse_header(frame[..HEADER_LEN].try_into().unwrap()).unwrap();
        assert!(Message::decode(kind, &frame[HEADER_LEN..]).is_ok());
    }

    /// A card to lend that a phone of the board's own may take.
    #[derive(Default)]
    struct Lent {
        taken: bool,
        resets: u32,
        commands: Vec<Vec<u8>>,
    }

    impl LentCard for Lent {
        fn reset(&mut self) -> Result<Vec<u8>, String> {
            self.check()?;
            self.resets += 1;
            Ok(unhex("3b9f96"))
        }
        fn transmit(&mut self, tpdu: &[u8]) -> Result<Vec<u8>, String> {
            self.check()?;
            self.commands.push(tpdu.to_vec());
            Ok(unhex("611a"))
        }
        fn check(&mut self) -> Result<(), String> {
            if self.taken {
                return Err("a phone uses this card".into());
            }
            Ok(())
        }
    }

    #[test]
    fn lends_a_card() {
        let (mut lender, mut card) = (Lender::new(u32::MAX), Lent::default());
        let mut ask = |card: &mut Lent, request: Message<'_>| {
            // the request as it arrives, in two parts
            let frame = request.encode();
            let mut received = frame[..2].to_vec();
            assert_eq!(take_frame(&mut received), Ok(None));
            received.extend_from_slice(&frame[2..]);
            received.push(0x55); // (of the next one)
            let (kind, payload) = take_frame(&mut received).unwrap().unwrap();
            assert_eq!(received, [0x55]);
            let mut answer = lender.answer(card, "eUICC", kind, &payload);
            let (kind, payload) = take_frame(&mut answer).unwrap().unwrap();
            assert!(answer.is_empty());
            (kind, payload)
        };
        let error = |text: &str| (KIND_ERROR, text.as_bytes().to_vec());
        let select = [0x00, 0xA4, 0x00, 0x04, 0x02, 0x3F, 0x00];
        // the phone has it: not ready, and nothing reaches it
        card.taken = true;
        assert_eq!(ask(&mut card, Message::Hello { version: VERSION }), error("a phone uses this card"));
        assert_eq!(ask(&mut card, Message::Apdu(&select)).0, KIND_ERROR);
        card.taken = false;
        let (kind, hello) = ask(&mut card, Message::Hello { version: VERSION });
        assert_eq!(Message::decode(kind, &hello), Ok(Message::HelloAnswer { version: 1, session: 1, reader: "eUICC" }));
        let (kind, atr) = ask(&mut card, Message::Reset);
        assert_eq!(Message::decode(kind, &atr), Ok(Message::Atr { session: 2, atr: &unhex("3b9f96") }));
        assert_eq!(ask(&mut card, Message::Apdu(&select)), (KIND_RESPONSE, unhex("611a")));
        // a connection made again finds the same session
        assert_eq!(
            ask(&mut card, Message::Hello { version: VERSION }),
            (kind - 1, hello[..1].iter().copied().chain([0, 0, 0, 2]).chain(*b"eUICC").collect())
        );
        assert_eq!((card.resets, card.commands.len()), (2, 1));
        // the phone took it meanwhile: the session is over, also once it is free again
        card.taken = true;
        assert_eq!(ask(&mut card, Message::Ping), error("a phone uses this card"));
        card.taken = false;
        assert_eq!(ask(&mut card, Message::Ping).0, KIND_ERROR);
        assert_eq!(ask(&mut card, Message::Apdu(&select)).0, KIND_ERROR);
        assert_eq!(card.commands.len(), 1);
        assert_eq!(ask(&mut card, Message::Reset).0, KIND_ATR);
        assert_eq!(ask(&mut card, Message::Pong { session: 1 }), error("not a request"));
        assert_eq!(ask(&mut card, Message::Hello { version: 9 }), error("protocol version 9, not 1"));
    }

    #[test]
    fn command_cases() {
        let none = CommandData::None;
        let lc = CommandData::Lc;
        for (h, want) in [
            ("00A4000402", lc),   // SELECT by FID
            ("00A4030400", none), // SELECT the parent
            ("00B000000A", none), // READ BINARY
            ("00B2010400", none), // READ RECORD
            ("00D6000002", lc),   // UPDATE BINARY
            ("0020000108", lc),   // VERIFY
            ("0020000100", none), // VERIFY: the PIN's state
            ("0088008122", lc),   // AUTHENTICATE
            ("80F2000C00", none), // STATUS
            ("80F2400002", lc),   // GlobalPlatform GET STATUS
            ("80CB008005", lc),   // RETRIEVE DATA, the first block
            ("80CB000000", none), // ... the next ones
            ("8012000020", none), // FETCH
            ("8010000017", lc),   // TERMINAL PROFILE
            ("80C2000010", lc),   // ENVELOPE
            ("0070000001", none), // MANAGE CHANNEL: open
            ("80E2910006", lc),   // STORE DATA
            ("A0A4000002", lc),   // a GSM SIM's SELECT
            ("A088000010", lc),   // RUN GSM ALGORITHM
            ("8150000008", lc),   // an applet's command with data
            ("8150000000", none), // ... without
            ("84CA006608", lc),   // GET DATA with a MAC
            ("80CA006600", none), // ... without
            ("81F2000C1E", none), // STATUS on channel 1
            ("C1B0000010", none), // READ BINARY on channel 5
        ] {
            assert_eq!(command_data(&header(h)), want, "{h}");
        }
    }

    /// The board in a relayed session, as the T=0 engine sees it: each command to
    /// the other card (`card`: the TPDU it expects, and its answer), the engine's
    /// command cases those of the relay.
    struct Relayed {
        t0: State,
        card: VecDeque<(Vec<u8>, Vec<u8>)>,
        traced: Vec<String>,
    }

    impl T0Card for Relayed {
        fn t0_state(&mut self) -> &mut State {
            &mut self.t0
        }
        fn interface(&self) -> Interface {
            Interface::Terminal
        }
        fn process_apdu(&mut self, tpdu: &[u8], _max: usize, fetch: Option<&mut dyn DataFetch>) -> Response {
            assert!(fetch.is_none(), "the relay receives the data at once");
            let (want, answer) = self.card.pop_front().expect("a command the other card expects");
            assert_eq!(hex::encode(tpdu), hex::encode(want), "the TPDU relayed");
            t0::tests::response_of(answer)
        }
        fn command_data(&mut self, header: &Header) -> CommandData {
            command_data(header)
        }
        fn atr(&mut self) -> Vec<u8> {
            t0::tests::ATR.to_vec()
        }
        fn card_reset(&mut self) {}
        fn ta1(&self) -> u8 {
            0x96
        }
        fn trace(&mut self, e: Exchange<'_>) {
            if let Exchange::Command { header, to_card, to_terminal, sw } = e {
                let (h, c, t, s) =
                    (hex::encode(header), hex::encode(to_card), hex::encode(to_terminal), hex::encode(sw));
                self.traced.push(alloc::format!("{h} {c} > {t} {s}"));
            }
        }
    }

    /// The terminal's TPDUs reach the other card as they were sent, and its answers
    /// the terminal: '61xx' and the GET RESPONSE after it, '6Cxx' and the command
    /// again, an error status word.
    #[test]
    fn session_relays_tpdus() {
        let fcp = "621a8202782183027fff".to_string() + &"00".repeat(16); // 26 bytes
        let mut card = Relayed { t0: State::default(), card: VecDeque::new(), traced: Vec::new() };
        for (tpdu, answer) in [
            ("00a40004027fff", "611a".to_string()), // SELECT (case 3): 61xx
            ("00c000001a", fcp.clone() + "9000"),   // GET RESPONSE
            ("00b0000020", "6c0a".into()),          // READ BINARY, Le too long
            ("00b000000a", "98102030405060708090".to_string() + "9000"), // ... with Le = 10
            ("00880081111011121314151617181920212223242526", "9862".into()), // AUTHENTICATE: an error
            ("80f2000c00", "9000".into()),          // STATUS (case 1)
        ] {
            card.card.push_back((unhex(tpdu), unhex(&answer)));
        }
        let script = unhex(concat!(
            "00a4000402",
            "7fff",
            "00c000001a",
            "00b0000020",
            "00b000000a",
            "0088008111",
            "1011121314151617181920212223242526",
            "80f2000c00",
        ));
        let mut io = Script::new(&script);
        assert_eq!(t0::session(&mut card, &mut io), T0Error::Reset);
        assert!(card.card.is_empty(), "every command relayed");
        let mut want = t0::tests::ATR.to_vec();
        want.extend(unhex("a4611a")); // ACK, then 61 1A
        want.push(0xC0); // ACK of GET RESPONSE
        want.extend(unhex(&(fcp + "9000")));
        want.extend(unhex("6c0a"));
        want.push(0xB0);
        want.extend(unhex("981020304050607080909000"));
        want.extend(unhex("889862")); // ACK, the data, the error
        want.extend(unhex("9000"));
        assert_eq!(hex::encode(&io.out), hex::encode(&want));
        assert_eq!(card.traced.len(), 6);
        assert_eq!(card.traced[4], "0088008111 1011121314151617181920212223242526 >  9862");
    }
}

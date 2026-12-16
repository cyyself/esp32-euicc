//! The relay (the firmware's `CONFIG_EUICC_VPCD_CLIENT`, docs/trace.md): the
//! terminal's card sessions answered by another chip, for tests: this core running on a
//! computer (`tools/vpcd_server.py`), another board's eUICC, or a chip in a PC/SC reader.
//! This module is what a board needs for it: the messages it exchanges over TCP, what
//! P3 of a command is when the other card answers it, and the other end too, for a
//! board that lends its own card to another board ([`Lender`]).
//!
//! The messages are those of vsmartcard's virtual smart card reader (vpcd, the PC/SC
//! driver, and vicc, the card): the board is the reader, the other end the card (a
//! vicc), which listens (vicc's "reversed" mode; `vicc --type relay --reversed` of
//! vsmartcard passes them to a computer's PC/SC card too).  A message: the length of its
//! payload (2 bytes, big-endian) and the payload.  The reader's: a control byte
//! ([`Request::PowerOff`], [`Request::PowerOn`], [`Request::Reset`], [`Request::GetAtr`]) or
//! a command APDU; the card answers GET ATR with its ATR and a command with its answer
//! (data, SW1 SW2), nothing else.  A card that cannot answer closes the connection.
//!
//! The board relays each command TPDU as the terminal sent it (the header, and the
//! data after the ACK: a short APDU of case 1, 2 or 3) and the other card's answer as
//! it came (its data and status word, '61xx' and '6Cxx' too: the terminal's GET RESPONSE
//! and the command it sends again go to the other card as well).  The T=0 engine of
//! the board talks to the terminal ([`super::t0::session`]).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

pub use super::relayed::RelayedMenu;
use super::t0::{CommandData, Header};
use freeeuicc::apdu::Ins;

/// The TCP port the card's end listens on by default (vpcd's).
pub const PORT: u16 = 35963;
/// The length of a message's header: the length of its payload.
pub const HEADER_LEN: usize = 2;
/// The longest payload either end accepts: a command TPDU (5 + 255 bytes), an answer
/// (256 + 2), an ATR (33).
pub const PAYLOAD_MAX: usize = 1024;

/// The shortest command APDU (case 1: CLA INS P1 P2).
const APDU_MIN: usize = 4;
/// The control bytes of the reader (vpcd).
const POWER_OFF: u8 = 0x00;
const POWER_ON: u8 = 0x01;
const RESET: u8 = 0x02;
const GET_ATR: u8 = 0x04;

/// A message of the reader's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Request<'a> {
    /// The card is powered off: its session is over.
    PowerOff,
    /// The card is powered on: a new session (no answer).
    PowerOn,
    /// The card is reset: a new session (no answer).
    Reset,
    /// The card's ATR, please.
    GetAtr,
    /// A command TPDU to the card: its answer, please.
    Apdu(&'a [u8]),
}

/// A message that is not one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameError {
    /// Longer than [`PAYLOAD_MAX`].
    TooLong(usize),
    /// A request that is no control byte and no command header.
    Payload(usize),
}

impl fmt::Display for FrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FrameError::TooLong(n) => write!(f, "a message of {n} bytes (at most {PAYLOAD_MAX})"),
            FrameError::Payload(n) => write!(f, "a request of {n} bytes: no command"),
        }
    }
}

/// A message of this payload.
pub fn frame(payload: &[u8]) -> Vec<u8> {
    let len = u16::try_from(payload.len()).unwrap_or(u16::MAX);
    let mut frame = Vec::with_capacity(HEADER_LEN + payload.len());
    frame.extend_from_slice(&len.to_be_bytes());
    frame.extend_from_slice(payload);
    frame
}

/// Take the first message off `received`, if it is whole: its payload.
pub fn take_frame(received: &mut Vec<u8>) -> Result<Option<Vec<u8>>, FrameError> {
    let Some(&header) = received.first_chunk::<HEADER_LEN>() else { return Ok(None) };
    let len = usize::from(u16::from_be_bytes(header));
    if len > PAYLOAD_MAX {
        return Err(FrameError::TooLong(len));
    }
    let Some(payload) = received.get(HEADER_LEN..HEADER_LEN + len).map(<[u8]>::to_vec) else { return Ok(None) };
    received.drain(..HEADER_LEN + len);
    Ok(Some(payload))
}

impl<'a> Request<'a> {
    /// The request of a message's payload.
    pub fn decode(payload: &'a [u8]) -> Result<Request<'a>, FrameError> {
        Ok(match payload {
            [POWER_OFF] => Request::PowerOff,
            [POWER_ON] => Request::PowerOn,
            [RESET] => Request::Reset,
            [GET_ATR] => Request::GetAtr,
            // a command: CLA INS P1 P2 at least (the board's TPDUs have P3 too)
            apdu if apdu.len() >= APDU_MIN => Request::Apdu(apdu),
            other => return Err(FrameError::Payload(other.len())),
        })
    }

    /// The message.
    pub fn encode(&self) -> Vec<u8> {
        match self {
            Request::PowerOff => frame(&[POWER_OFF]),
            Request::PowerOn => frame(&[POWER_ON]),
            Request::Reset => frame(&[RESET]),
            Request::GetAtr => frame(&[GET_ATR]),
            Request::Apdu(tpdu) => frame(tpdu),
        }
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
    /// The other board powered the card off: its session is over.
    fn power_off(&mut self) {}
}

/// The end that has the card (a vicc): the answers to the other board's requests, as
/// `tools/vpcd_server.py` gives them.
#[derive(Default)]
pub struct Lender {
    /// the card's ATR since its last reset; None: not reset since its last session
    atr: Option<Vec<u8>>,
    /// the other board powered the card off: it has no session (its ATR stays
    /// the answer to GET ATR, as a card's in a reader that is off)
    off: bool,
}

impl Lender {
    pub fn new() -> Lender {
        Lender::default()
    }

    /// A new connection: the card stays as it is (GET ATR finds it so), but the
    /// session of the connection before is over: a command needs a reset first.
    pub fn new_connection(&mut self) {
        if self.atr.is_some() {
            self.off = true;
        }
    }

    /// The card's session is over: another board has it now, or the card failed.
    pub fn end_session(&mut self) {
        self.atr = None;
        self.off = false;
    }

    /// The answer to the request of `payload`: a message to send, or None (a power or
    /// reset request).  An error: the connection is to be closed (the card cannot be
    /// used, its session is over; or the request is none).
    pub fn answer(&mut self, card: &mut dyn LentCard, payload: &[u8]) -> Result<Option<Vec<u8>>, String> {
        let request = Request::decode(payload).map_err(|e| alloc::format!("{e}"))?;
        Ok(match request {
            Request::PowerOff => {
                self.off = true; // (not reset by GET ATR then: POWER ON resets it)
                card.power_off();
                None
            }
            Request::PowerOn | Request::Reset => {
                self.reset(card)?;
                None
            }
            Request::GetAtr => {
                // a board is only told of a card that works: one that failed (or that
                // was not reset yet) is reset here, not by a session of its terminal's;
                // one powered off stays off (reset only to learn its ATR)
                let off = self.off;
                match self.atr.is_some() && self.check(card).is_ok() {
                    true => self.atr.as_deref().map(frame),
                    false => {
                        let atr = self.reset(card)?;
                        if off {
                            self.off = true;
                            card.power_off();
                        }
                        Some(frame(&atr))
                    }
                }
            }
            Request::Apdu(tpdu) => {
                if self.atr.is_none() || self.off {
                    return Err("the card was not reset since its last session".into());
                }
                match card.transmit(tpdu) {
                    Ok(rapdu) if (2..=PAYLOAD_MAX).contains(&rapdu.len()) => Some(frame(&rapdu)),
                    Ok(rapdu) => {
                        self.end_session();
                        return Err(alloc::format!("an answer of {} bytes", rapdu.len()));
                    }
                    Err(e) => {
                        self.end_session();
                        return Err(e);
                    }
                }
            }
        })
    }

    fn reset(&mut self, card: &mut dyn LentCard) -> Result<Vec<u8>, String> {
        self.end_session();
        let atr = card.reset()?;
        self.atr = Some(atr.clone());
        Ok(atr)
    }

    fn check(&mut self, card: &mut dyn LentCard) -> Result<(), String> {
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
    use crate::transport::t0::{self, DataFetch, Exchange, T0Card, T0Error};
    use crate::transport::Interface;
    use alloc::collections::VecDeque;
    use alloc::string::ToString;
    use freeeuicc::transport::apdu::{self, ApduCard, State};

    fn header(h: &str) -> Header {
        let b = unhex(h);
        Header { cla: b[0], ins: Ins(b[1]), p1: b[2], p2: b[3], p3: b[4] }
    }

    #[test]
    fn messages() {
        let requests = [
            Request::PowerOff,
            Request::PowerOn,
            Request::Reset,
            Request::GetAtr,
            Request::Apdu(&[0x00, 0xA4, 0x00, 0x04, 0x02, 0x3F, 0x00]),
        ];
        for r in requests {
            let mut received = r.encode();
            let payload = take_frame(&mut received).unwrap().unwrap();
            assert!(received.is_empty());
            assert_eq!(Request::decode(&payload), Ok(r));
        }
        assert_eq!(Request::Reset.encode(), [0, 1, 0x02]);
        assert_eq!(Request::GetAtr.encode(), [0, 1, 0x04]);
        assert_eq!(frame(&[0x90, 0x00]), [0, 2, 0x90, 0x00]);
        // refused: too long, no command
        assert_eq!(take_frame(&mut alloc::vec![0x04, 0x01]), Err(FrameError::TooLong(1025)));
        assert_eq!(Request::decode(&[0x03]), Err(FrameError::Payload(1)));
        assert_eq!(Request::decode(&[0, 0xA4, 0]), Err(FrameError::Payload(3)));
        assert_eq!(Request::decode(&[0, 0x70, 0x80, 1]), Ok(Request::Apdu(&[0, 0x70, 0x80, 1])), "case 1");
        assert_eq!(Request::decode(&[]), Err(FrameError::Payload(0)));
    }

    /// A card to lend that a phone of the board's own may take.
    #[derive(Default)]
    struct Lent {
        taken: bool,
        resets: u32,
        commands: Vec<Vec<u8>>,
        powered_off: u32,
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
        fn power_off(&mut self) {
            self.powered_off += 1;
        }
    }

    /// The answer's payload of `request` to `lender`.
    fn ask1(lender: &mut Lender, card: &mut Lent, request: Request<'_>) -> Result<Option<Vec<u8>>, String> {
        let mut message = request.encode();
        let payload = take_frame(&mut message).unwrap().unwrap();
        lender.answer(card, &payload).map(|a| a.map(|mut a| take_frame(&mut a).unwrap().unwrap()))
    }

    /// A new connection finds the card as it was (GET ATR) but needs a reset
    /// before a command; a card powered off before any ATR is reset to learn it,
    /// and stays off
    #[test]
    fn new_connection_and_power_off() {
        let (mut lender, mut card) = (Lender::new(), Lent::default());
        let select = [0x00, 0xA4, 0x00, 0x04, 0x02, 0x3F, 0x00];
        assert_eq!(ask1(&mut lender, &mut card, Request::Reset), Ok(None));
        assert_eq!(ask1(&mut lender, &mut card, Request::Apdu(&select)), Ok(Some(unhex("611a"))));
        lender.new_connection();
        assert_eq!(ask1(&mut lender, &mut card, Request::GetAtr), Ok(Some(unhex("3b9f96"))));
        assert!(ask1(&mut lender, &mut card, Request::Apdu(&select)).is_err(), "the session before is over");
        assert_eq!(card.resets, 1);
        let (mut lender, mut card) = (Lender::new(), Lent::default());
        assert_eq!(ask1(&mut lender, &mut card, Request::PowerOff), Ok(None));
        assert_eq!(ask1(&mut lender, &mut card, Request::GetAtr), Ok(Some(unhex("3b9f96"))));
        assert!(ask1(&mut lender, &mut card, Request::Apdu(&select)).is_err(), "still off");
        assert_eq!((card.resets, card.powered_off), (1, 2), "told again after the reset");
    }

    #[test]
    fn lends_a_card() {
        let (mut lender, mut card) = (Lender::new(), Lent::default());
        let mut ask = |card: &mut Lent, request: Request<'_>| {
            // the request as it arrives, in two parts
            let message = request.encode();
            let mut received = message[..1].to_vec();
            assert_eq!(take_frame(&mut received), Ok(None));
            received.extend_from_slice(&message[1..]);
            received.push(0x55); // (of the next one)
            let payload = take_frame(&mut received).unwrap().unwrap();
            assert_eq!(received, [0x55]);
            lender.answer(card, &payload).map(|answer| {
                answer.map(|mut a| {
                    let payload = take_frame(&mut a).unwrap().unwrap();
                    assert!(a.is_empty());
                    payload
                })
            })
        };
        let select = [0x00, 0xA4, 0x00, 0x04, 0x02, 0x3F, 0x00];
        // the phone has it: not ready, and nothing reaches it
        card.taken = true;
        assert_eq!(ask(&mut card, Request::GetAtr), Err("a phone uses this card".into()));
        assert!(ask(&mut card, Request::Apdu(&select)).is_err());
        card.taken = false;
        assert_eq!(ask(&mut card, Request::GetAtr), Ok(Some(unhex("3b9f96"))), "reset for the ATR");
        assert_eq!(ask(&mut card, Request::Reset), Ok(None));
        assert_eq!(ask(&mut card, Request::GetAtr), Ok(Some(unhex("3b9f96"))));
        assert_eq!(ask(&mut card, Request::Apdu(&select)), Ok(Some(unhex("611a"))));
        // a ping (GET ATR) finds the same session
        assert_eq!(ask(&mut card, Request::GetAtr), Ok(Some(unhex("3b9f96"))));
        assert_eq!((card.resets, card.commands.len()), (2, 1));
        // the phone took it meanwhile: the session is over, also once it is free again
        card.taken = true;
        assert!(ask(&mut card, Request::Apdu(&select)).is_err());
        card.taken = false;
        assert!(ask(&mut card, Request::Apdu(&select)).is_err());
        assert_eq!(card.commands.len(), 1);
        assert_eq!(ask(&mut card, Request::PowerOn), Ok(None));
        assert_eq!(ask(&mut card, Request::Apdu(&select)), Ok(Some(unhex("611a"))));
        assert_eq!(ask(&mut card, Request::PowerOff), Ok(None));
        assert_eq!(card.powered_off, 1, "the card was told");
        assert!(ask(&mut card, Request::Apdu(&select)).is_err(), "powered off");
        // a reader's presence poll (GET ATR) leaves it off: its last ATR, no reset
        let resets = card.resets;
        assert_eq!(ask(&mut card, Request::GetAtr), Ok(Some(unhex("3b9f96"))));
        assert_eq!(card.resets, resets);
        assert!(ask(&mut card, Request::Apdu(&select)).is_err(), "still off");
        assert_eq!(ask(&mut card, Request::PowerOn), Ok(None));
        assert_eq!((card.resets, ask(&mut card, Request::Apdu(&select))), (resets + 1, Ok(Some(unhex("611a")))));

        assert!(lender.answer(&mut card, &[0x03]).is_err(), "no request");
        assert!(lender.answer(&mut card, &[0, 0x70, 0x80]).is_err(), "no command");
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

    impl ApduCard for Relayed {
        fn response_state(&mut self) -> &mut State {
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
    }

    impl T0Card for Relayed {
        fn command(&mut self, h: &Header, data: Option<&[u8]>, fetch: Option<&mut dyn DataFetch>) -> Response {
            apdu::command(self, &h.apdu(), data, fetch)
        }
        fn command_t1(&mut self, capdu: &[u8]) -> Response {
            apdu::command_t1(self, capdu, t0::RESPONSE_MAX)
        }
        fn command_data(&mut self, header: &Header) -> CommandData {
            if header.ins == Ins::GET_RESPONSE || self.t0.is_reissue(Interface::Terminal, &header.apdu()) {
                return CommandData::None;
            }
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

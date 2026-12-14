//! USB CCID (Chip/Smart Card Interface Devices, rev. 1.1) device-side message
//! engine: makes the eUICC appear as a smart-card reader with the card
//! inserted.  Transport independent (USB bulk endpoints on the ESP32-S3,
//! GemPC-Twin serial framing in the host tests).
//!
//! APDUs go to the USB host interface of the core ([`crate::transport::USB`] through
//! [`CardPort`]), so the reader can be used while a phone uses the card
//! through its SIM contacts.

use alloc::vec::Vec;

use crate::apdu::{Ins, Sw};
use crate::logd;
use crate::transport::t0::{self, PPS0_PPS1, PPSS, PPS_LEN, SW1_BYTES_AVAILABLE, SW1_WRONG_LE};
use crate::transport::CardPort;

/// The length of a message header (CCID 6.1, 6.2).
pub const HEADER_LEN: usize = 10;
/// dwMaxCCIDMessageLength: a header and a short command APDU (CCID 5.1).
pub const MAX_MESSAGE_LEN: usize = HEADER_LEN + 261;
/// The length of the CCID class descriptor (CCID 5.1).
pub const CLASS_DESCRIPTOR_LEN: usize = 54;
/// The room an answer needs after its header: an ATR (at most 33 bytes) and
/// some to spare.
const MIN_ANSWER_ROOM: usize = 40;
/// The longest response of one XfrBlock at the short APDU level: 256 bytes
/// and SW1 SW2.
const SHORT_RESPONSE_MAX: usize = 258;
/// The shortest command APDU: CLA INS P1 P2 (case 1).
const MIN_COMMAND_LEN: usize = 4;

/// The clock the reader reports (kHz).
const CLOCK_KHZ: u32 = 4000;
/// The bit rate at the default F and D: 4 MHz / 372.
const DEFAULT_RATE: u32 = 10752;
/// The highest bit rate: F 372, D 32 at 4 MHz.
const MAX_RATE: u32 = 344086;
/// bProtocolNum of T=0, the only protocol.
const PROTOCOL_T0: u8 = 0;
/// bPowerSelect: automatic voltage selection, 3.0 V (CCID 6.1.1).
const POWER_SELECT_AUTOMATIC: u8 = 0x00;
const POWER_SELECT_3V: u8 = 0x02;
/// bClockStatus of a SlotStatus: the clock is running (CCID 6.2.2).
const CLOCK_RUNNING: u8 = 0x00;

/// Class-specific control requests with data (CCID 5.3); ABORT has none.
const GET_CLOCK_FREQUENCIES: u8 = 0x02;
const GET_DATA_RATES: u8 = 0x03;

// The class descriptor (CCID 5.1).
const DESCRIPTOR_TYPE_CCID: u8 = 0x21;
/// bcdCCID: release 1.10
const BCD_CCID: u16 = 0x0110;
/// bVoltageSupport: 3.0 V
const VOLTAGE_3V: u8 = 0x02;
/// dwProtocols: T=0
const PROTOCOLS_T0: u32 = 0x0000_0001;
/// dwFeatures: automatic parameter configuration from the ATR, voltage
/// selection, clock frequency change, baud rate change, PPS
const FEATURE_AUTO_PARAMETERS: u32 = 0x0000_0002;
const FEATURE_AUTO_VOLTAGE: u32 = 0x0000_0008;
const FEATURE_AUTO_CLOCK: u32 = 0x0000_0010;
const FEATURE_AUTO_BAUD: u32 = 0x0000_0020;
const FEATURE_AUTO_PPS: u32 = 0x0000_0080;
/// dwFeatures: the exchange level
const FEATURE_TPDU: u32 = 0x0001_0000;
const FEATURE_SHORT_APDU: u32 = 0x0002_0000;
/// bClassGetResponse / bClassEnvelope: echo the class of the APDU
const CLASS_ECHO: u8 = 0xFF;

/// PC_to_RDR message types (CCID 6.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
enum Command {
    SetParameters = 0x61,
    IccPowerOn = 0x62,
    IccPowerOff = 0x63,
    GetSlotStatus = 0x65,
    Secure = 0x69,
    T0Apdu = 0x6A,
    Escape = 0x6B,
    GetParameters = 0x6C,
    ResetParameters = 0x6D,
    IccClock = 0x6E,
    XfrBlock = 0x6F,
    Mechanical = 0x71,
    Abort = 0x72,
    SetDataRateAndClockFrequency = 0x73,
}

impl Command {
    const ALL: [Command; 14] = [
        Command::SetParameters,
        Command::IccPowerOn,
        Command::IccPowerOff,
        Command::GetSlotStatus,
        Command::Secure,
        Command::T0Apdu,
        Command::Escape,
        Command::GetParameters,
        Command::ResetParameters,
        Command::IccClock,
        Command::XfrBlock,
        Command::Mechanical,
        Command::Abort,
        Command::SetDataRateAndClockFrequency,
    ];

    fn from_u8(v: u8) -> Option<Command> {
        Command::ALL.into_iter().find(|&c| c as u8 == v)
    }

    /// The message type of the reply (CCID 6.2, table 6.2-1).
    fn reply(self) -> Reply {
        match self {
            Command::IccPowerOn | Command::XfrBlock | Command::Secure => Reply::DataBlock,
            Command::GetParameters | Command::ResetParameters | Command::SetParameters => Reply::Parameters,
            Command::Escape => Reply::Escape,
            Command::SetDataRateAndClockFrequency => Reply::DataRateAndClockFrequency,
            _ => Reply::SlotStatus,
        }
    }
}

/// RDR_to_PC message types (CCID 6.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
enum Reply {
    DataBlock = 0x80,
    SlotStatus = 0x81,
    Parameters = 0x82,
    Escape = 0x83,
    DataRateAndClockFrequency = 0x84,
}

/// bmICCStatus, bits 0-1 of bStatus (CCID 6.2.6): the card is always present.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
enum IccStatus {
    Active = 0x00,
    Inactive = 0x01,
}

/// bmCommandStatus, bits 6-7 of bStatus (CCID 6.2.6): the command failed.
const COMMAND_FAILED: u8 = 0x40;

/// bError of a failed command (CCID 6.2.6): an error code, or the offset of
/// the message field that is wrong.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
enum SlotError {
    CommandNotSupported = 0x00,
    /// dwLength (offset 1) does not match the message
    BadLength = 0x01,
    /// bSlot (offset 5): there is one slot
    BadSlot = 0x05,
    /// the message-specific byte at offset 7: bPowerSelect, bProtocolNum
    BadParameter = 0x07,
    /// ICC_MUTE: the card does not answer (the slot is off)
    IccMute = 0xFE,
}

/// How a command ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Outcome {
    Done,
    Failed(SlotError),
}

/// Exchange level reported in the class descriptor (dwFeatures).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
#[repr(u8)]
pub enum Level {
    /// the host does T=0 (PPS, 61xx) itself
    #[default]
    Tpdu = 0,
    /// the host sends complete short APDUs
    ShortApdu = 1,
}

/// The T=0 protocol data structure of GetParameters / SetParameters
/// (CCID 6.1.7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct T0Parameters {
    /// bmFindexDindex: Fi and Di, as TA1
    findex_dindex: u8,
    /// bmTCCKST0: the convention (direct)
    tcck: u8,
    /// bGuardTimeT0: the extra guard time
    guard_time: u8,
    /// bWaitingIntegerT0: WI
    waiting_integer: u8,
    /// bClockStop: not allowed
    clock_stop: u8,
}

impl T0Parameters {
    const LEN: usize = 5;
    /// Fi 372, Di 1; direct convention; no extra guard time; WI 10; no clock stop
    const DEFAULT: T0Parameters =
        T0Parameters { findex_dindex: 0x11, tcck: 0x00, guard_time: 0x00, waiting_integer: 0x0A, clock_stop: 0x00 };

    fn from_bytes(b: [u8; T0Parameters::LEN]) -> T0Parameters {
        let [findex_dindex, tcck, guard_time, waiting_integer, clock_stop] = b;
        T0Parameters { findex_dindex, tcck, guard_time, waiting_integer, clock_stop }
    }

    fn to_bytes(self) -> [u8; T0Parameters::LEN] {
        [self.findex_dindex, self.tcck, self.guard_time, self.waiting_integer, self.clock_stop]
    }
}

/// A PC_to_RDR message (CCID 6.1): its header fields and data.
struct Message<'a> {
    message_type: u8,
    /// dwLength
    length: u32,
    slot: u8,
    sequence: u8,
    /// the first message-specific byte (bPowerSelect, bProtocolNum)
    parameter: u8,
    data: &'a [u8],
}

impl Message<'_> {
    fn parse(m: &[u8]) -> Option<Message<'_>> {
        let (header, data) = (m.get(..HEADER_LEN)?, m.get(HEADER_LEN..)?);
        let &[message_type, l0, l1, l2, l3, slot, sequence, parameter, _, _] = header else {
            return None;
        };
        Some(Message { message_type, length: u32::from_le_bytes([l0, l1, l2, l3]), slot, sequence, parameter, data })
    }
}

/// The reader: its exchange level, the slot and the T=0 parameters.
#[derive(Clone, Debug)]
pub struct Ccid {
    level: Level,
    icc: IccStatus,
    params: T0Parameters,
}

impl Default for Ccid {
    fn default() -> Self {
        Ccid::new(Level::default())
    }
}

/// Short APDU level: the reader completes T=0 exchanges itself (6Cxx
/// re-issue, 61xx GET RESPONSE), so the host gets the whole response with the
/// final status word.  At most `room` bytes; None if the card did not take a
/// command.
fn exchange_short_apdu<C: CardPort + ?Sized>(card: &mut C, capdu: &[u8], room: usize) -> Option<Vec<u8>> {
    // one short response APDU per XfrBlock (dwMaxCCIDMessageLength)
    let cap = room.min(SHORT_RESPONSE_MAX);
    if let [_, _, _, _, lc, data @ ..] = capdu {
        let lc = usize::from(*lc);
        if !data.is_empty() && (lc == 0 || (data.len() != lc && data.len() != lc + 1)) {
            // not a valid short APDU (Lc 0: extended length)
            return Some(Sw::WRONG_LENGTH.to_bytes().to_vec());
        }
    }
    let mut response = card.transceive(crate::transport::USB, capdu, cap)?;
    // case 2, and case 1 (4 bytes, sent as P3 = 0) of a command that has data to
    // return: re-issued with the length the card asks for, which delivers the
    // kept answer (the command is not executed twice)
    if let (&[SW1_WRONG_LE, le], &[cla, ins, p1, p2, ..]) = (&response[..], capdu) {
        if capdu.len() <= t0::Header::LEN {
            response = card.transceive(crate::transport::USB, &[cla, ins, p1, p2, le], cap)?;
        }
    }
    let class = capdu.first().map_or(0, |&cla| t0::channel_class(cla));
    while let [.., SW1_BYTES_AVAILABLE, le] = response[..] {
        let want = if le != 0 { usize::from(le) } else { 256 };
        let kept = response.len() - 2;
        if kept + want + 2 > cap {
            break; // leave the 61xx to the host
        }
        let get_response = [class, Ins::GET_RESPONSE.0, 0x00, 0x00, le];
        let more = card.transceive(crate::transport::USB, &get_response, cap - kept)?;
        response.truncate(kept);
        response.extend_from_slice(&more);
        if more.len() <= 2 {
            // a status word without data (an applet answering 61xx to GET RESPONSE
            // itself): no progress, so the host gets it instead of a busy loop
            break;
        }
    }
    Some(response)
}

impl Ccid {
    /// A reader of the exchange level: the slot is off, the parameters the
    /// defaults.
    pub fn new(level: Level) -> Self {
        Ccid { level, icc: IccStatus::Inactive, params: T0Parameters::DEFAULT }
    }

    /// The RDR_to_PC answer to message `m`.
    fn reply(&self, reply: Reply, m: &Message<'_>, outcome: Outcome, specific: u8, data: &[u8]) -> Vec<u8> {
        let (command_status, error) = match outcome {
            Outcome::Done => (0, 0),
            Outcome::Failed(e) => (COMMAND_FAILED, e as u8),
        };
        let mut r = Vec::with_capacity(HEADER_LEN + data.len());
        r.push(reply as u8);
        r.extend_from_slice(&(data.len() as u32).to_le_bytes());
        r.push(m.slot);
        r.push(m.sequence);
        r.push(command_status | self.icc as u8);
        r.push(error);
        r.push(specific);
        r.extend_from_slice(data);
        r
    }

    fn failed(&self, reply: Reply, m: &Message<'_>, error: SlotError) -> Vec<u8> {
        self.reply(reply, m, Outcome::Failed(error), 0, &[])
    }

    fn slot_status(&self, m: &Message<'_>) -> Vec<u8> {
        self.reply(Reply::SlotStatus, m, Outcome::Done, CLOCK_RUNNING, &[])
    }

    fn parameters(&self, m: &Message<'_>) -> Vec<u8> {
        self.reply(Reply::Parameters, m, Outcome::Done, PROTOCOL_T0, &self.params.to_bytes())
    }

    /// One PC_to_RDR message: the RDR_to_PC answer, at most `max` bytes.  None
    /// if the message is malformed beyond answering, or `max` leaves too
    /// little room for an answer (50 bytes).
    pub fn process<C: CardPort + ?Sized>(&mut self, card: &mut C, message: &[u8], max: usize) -> Option<Vec<u8>> {
        if max < HEADER_LEN + MIN_ANSWER_ROOM {
            return None;
        }
        let room = max - HEADER_LEN;
        let m = Message::parse(message)?;
        let command = Command::from_u8(m.message_type);
        let reply = command.map_or(Reply::SlotStatus, Command::reply);
        if m.length as usize != m.data.len() {
            return Some(self.failed(reply, &m, SlotError::BadLength));
        }
        if m.slot != 0 {
            return Some(self.failed(reply, &m, SlotError::BadSlot)); // a single slot
        }
        let Some(command) = command else {
            return Some(self.failed(Reply::SlotStatus, &m, SlotError::CommandNotSupported));
        };
        let d = m.data;
        Some(match command {
            Command::IccPowerOn => {
                if !matches!(m.parameter, POWER_SELECT_AUTOMATIC | POWER_SELECT_3V) {
                    return Some(self.failed(Reply::DataBlock, &m, SlotError::BadParameter));
                }
                card.reset_interface(crate::transport::USB);
                self.icc = IccStatus::Active;
                let mut atr = card.atr();
                atr.truncate(room);
                logd!("CCID: power on");
                self.reply(Reply::DataBlock, &m, Outcome::Done, 0, &atr)
            }
            Command::IccPowerOff => {
                self.icc = IccStatus::Inactive;
                card.reset_interface(crate::transport::USB);
                self.slot_status(&m)
            }
            Command::GetSlotStatus | Command::Abort => self.slot_status(&m),
            Command::IccClock | Command::Mechanical | Command::T0Apdu | Command::Secure => {
                self.failed(Reply::SlotStatus, &m, SlotError::CommandNotSupported)
            }
            Command::XfrBlock => {
                if self.icc == IccStatus::Inactive {
                    return Some(self.failed(Reply::DataBlock, &m, SlotError::IccMute));
                }
                if d.is_empty() {
                    return Some(self.reply(Reply::DataBlock, &m, Outcome::Done, 0, &[]));
                }
                if self.level == Level::Tpdu && d[0] == PPSS && PPS_LEN.contains(&d.len()) && t0::pck(d) == 0 {
                    // PPS exchange done by the host: the card accepts it (echo); one for
                    // another protocol than T=0, or whose PPS0 names other bytes than it
                    // has, the card does not answer (ISO/IEC 7816-3 9.3)
                    if !t0::pps_request_for_t0(d) {
                        return Some(self.failed(Reply::DataBlock, &m, SlotError::IccMute));
                    }
                    if d[1] & PPS0_PPS1 != 0 {
                        // PPS1: Fi and Di
                        self.params.findex_dindex = d[2];
                    }
                    return Some(self.reply(Reply::DataBlock, &m, Outcome::Done, 0, d));
                }
                if d.len() < MIN_COMMAND_LEN {
                    return Some(self.failed(Reply::DataBlock, &m, SlotError::BadLength));
                }
                let response = match self.level {
                    Level::ShortApdu => exchange_short_apdu(card, d, room),
                    Level::Tpdu => card.transceive(crate::transport::USB, d, room),
                };
                match response {
                    Some(response) => self.reply(Reply::DataBlock, &m, Outcome::Done, 0, &response),
                    None => self.failed(Reply::DataBlock, &m, SlotError::IccMute), // the card took no command
                }
            }
            Command::GetParameters => self.parameters(&m),
            Command::ResetParameters => {
                self.params = T0Parameters::DEFAULT;
                self.parameters(&m)
            }
            Command::SetParameters => {
                if m.parameter != PROTOCOL_T0 {
                    return Some(self.reply(
                        Reply::Parameters,
                        &m,
                        Outcome::Failed(SlotError::BadParameter),
                        PROTOCOL_T0,
                        &[],
                    ));
                }
                if let Some(&p) = d.first_chunk::<{ T0Parameters::LEN }>() {
                    self.params = T0Parameters::from_bytes(p);
                }
                self.parameters(&m)
            }
            Command::SetDataRateAndClockFrequency => {
                // dwClockFrequency (kHz), dwDataRate: the clock offered, the rate asked for
                let rate = d.get(4..8).map_or(DEFAULT_RATE, |r| u32::from_le_bytes([r[0], r[1], r[2], r[3]]));
                let mut answer = [0u8; 8];
                answer[..4].copy_from_slice(&CLOCK_KHZ.to_le_bytes());
                answer[4..].copy_from_slice(&rate.to_le_bytes());
                self.reply(Reply::DataRateAndClockFrequency, &m, Outcome::Done, 0, &answer)
            }
            Command::Escape => self.failed(Reply::Escape, &m, SlotError::CommandNotSupported),
        })
    }

    /// The CCID class descriptor (CCID 5.1).
    pub fn class_descriptor(&self) -> [u8; CLASS_DESCRIPTOR_LEN] {
        let level = match self.level {
            Level::Tpdu => FEATURE_TPDU,
            Level::ShortApdu => FEATURE_SHORT_APDU,
        };
        let features = FEATURE_AUTO_PARAMETERS
            | FEATURE_AUTO_VOLTAGE
            | FEATURE_AUTO_CLOCK
            | FEATURE_AUTO_BAUD
            | FEATURE_AUTO_PPS
            | level;
        let mut d = Vec::with_capacity(CLASS_DESCRIPTOR_LEN);
        d.push(CLASS_DESCRIPTOR_LEN as u8); // bLength
        d.push(DESCRIPTOR_TYPE_CCID); // bDescriptorType
        d.extend_from_slice(&BCD_CCID.to_le_bytes()); // bcdCCID
        d.push(0); // bMaxSlotIndex: one slot
        d.push(VOLTAGE_3V); // bVoltageSupport
        d.extend_from_slice(&PROTOCOLS_T0.to_le_bytes()); // dwProtocols
        d.extend_from_slice(&CLOCK_KHZ.to_le_bytes()); // dwDefaultClock
        d.extend_from_slice(&CLOCK_KHZ.to_le_bytes()); // dwMaximumClock
        d.push(0); // bNumClockSupported
        d.extend_from_slice(&DEFAULT_RATE.to_le_bytes()); // dwDataRate
        d.extend_from_slice(&MAX_RATE.to_le_bytes()); // dwMaxDataRate
        d.push(0); // bNumDataRatesSupported
        d.extend_from_slice(&0u32.to_le_bytes()); // dwMaxIFSD: T=0 only
        d.extend_from_slice(&0u32.to_le_bytes()); // dwSynchProtocols
        d.extend_from_slice(&0u32.to_le_bytes()); // dwMechanical
        d.extend_from_slice(&features.to_le_bytes()); // dwFeatures
        d.extend_from_slice(&(MAX_MESSAGE_LEN as u32).to_le_bytes()); // dwMaxCCIDMessageLength
        d.push(CLASS_ECHO); // bClassGetResponse
        d.push(CLASS_ECHO); // bClassEnvelope
        d.extend_from_slice(&0u16.to_le_bytes()); // wLcdLayout: none
        d.push(0); // bPINSupport: none
        d.push(1); // bMaxCCIDBusySlots
        let mut descriptor = [0u8; CLASS_DESCRIPTOR_LEN];
        descriptor.copy_from_slice(&d);
        descriptor
    }
}

/// The length a PC_to_RDR message header announces (CCID 6.1, dwLength).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MessageLength {
    /// The whole message, header and data: at most [`MAX_MESSAGE_LEN`] bytes.
    Fits(usize),
    /// More data than a message of [`MAX_MESSAGE_LEN`] bytes holds: the
    /// number of data bytes announced, to be discarded.  Given the header
    /// alone, [`Ccid::process`] answers the message with a length error.
    Oversized(usize),
}

/// The length of the message whose header is `header` (for the framing of
/// the bulk-OUT transfers).
pub fn message_length(header: &[u8; HEADER_LEN]) -> MessageLength {
    let [_, l0, l1, l2, l3, ..] = *header;
    let data = usize::try_from(u32::from_le_bytes([l0, l1, l2, l3])).unwrap_or(usize::MAX);
    // compared as data lengths: no wrap on a 32-bit target
    if data > MAX_MESSAGE_LEN - HEADER_LEN {
        MessageLength::Oversized(data)
    } else {
        MessageLength::Fits(HEADER_LEN + data)
    }
}

/// The data of a class-specific control request (CCID 5.3, by bRequest);
/// None for ABORT and the others, which have none.
pub fn control_request(request: u8) -> Option<[u8; 4]> {
    match request {
        GET_CLOCK_FREQUENCIES => Some(CLOCK_KHZ.to_le_bytes()),
        GET_DATA_RATES => Some(DEFAULT_RATE.to_le_bytes()),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::t0::tests::{unhex, FakeCard, ATR};
    use crate::transport::t0::T0Card;
    use crate::transport::Interface;
    use alloc::vec;

    /// The host interfaces of a fake card: T=0 reader semantics on its own iface.
    pub(crate) struct Port {
        pub(crate) card: FakeCard,
        pub(crate) resets: Vec<Interface>,
        pub(crate) log: Vec<(Interface, Vec<u8>)>,
    }

    impl CardPort for Port {
        fn transceive(&mut self, iface: Interface, capdu: &[u8], max: usize) -> Option<Vec<u8>> {
            self.log.push((iface, capdu.to_vec()));
            let prev = core::mem::replace(&mut self.card.iface, iface);
            let r = freeeuicc::transport::apdu::transceive(&mut self.card, capdu, max);
            self.card.iface = prev;
            r.map(|r| r.to_bytes())
        }
        fn reset_interface(&mut self, iface: Interface) {
            self.resets.push(iface);
            self.card.state.clear(iface);
        }
        fn atr(&mut self) -> Vec<u8> {
            self.card.atr()
        }
    }

    fn msg(typ: u8, data: &[u8], seq: u8) -> Vec<u8> {
        let n = data.len();
        let mut m = vec![typ, n as u8, (n >> 8) as u8, 0, 0, 0, seq, 0, 0, 0];
        m.extend_from_slice(data);
        m
    }

    fn run(c: &mut Ccid, p: &mut Port, typ: u8, data: &[u8], seq: u8) -> Vec<u8> {
        c.process(p, &msg(typ, data, seq), MAX_MESSAGE_LEN + 600).unwrap_or_default()
    }

    #[test]
    fn message_lengths() {
        let header = |m: Vec<u8>| -> [u8; HEADER_LEN] { m[..HEADER_LEN].try_into().unwrap() };
        assert_eq!(message_length(&header(msg(0x6F, &[0; 5], 1))), MessageLength::Fits(HEADER_LEN + 5));
        assert_eq!(message_length(&header(msg(0x6F, &[0; 261], 1))), MessageLength::Fits(MAX_MESSAGE_LEN));
        assert_eq!(message_length(&header(msg(0x6F, &[0; 262], 1))), MessageLength::Oversized(262));
        let mut h = header(msg(0x6F, &[], 1));
        h[1..5].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(message_length(&h), MessageLength::Oversized(u32::MAX as usize));
        // an oversized message's header alone: a length error with its bSeq
        let (mut c, mut p) = (Ccid::new(Level::ShortApdu), port());
        let h = header(msg(0x6F, &[0; 300], 7));
        let answer = c.process(&mut p, &h, MAX_MESSAGE_LEN + 600).unwrap();
        assert_eq!(hex::encode(&answer), "80000000000007410100");
        // as with dwLength FFFFFFFF
        let mut forged = h;
        forged[1..5].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(c.process(&mut p, &forged, MAX_MESSAGE_LEN + 600).unwrap(), answer);
        assert!(p.log.is_empty());
    }

    fn port() -> Port {
        let mut card = FakeCard::new();
        card.answer("0070000001", "019000");
        card.answer("01A4040010", "9000");
        card.answer("81E2910006", &(std::string::String::from("BF3E125A10") + &"89".repeat(16) + "9000"));
        card.answer("0070800100", "9000");
        card.answer("00CA", "EE"); // 300 bytes
        card.answer("00B2", "AABB9000");
        Port { card, resets: Vec::new(), log: Vec::new() }
    }

    #[test]
    fn reader() {
        // against a fake card
        let mut p = port();
        let mut c = Ccid::new(Level::ShortApdu);
        let desc = c.class_descriptor();
        assert_eq!(desc[0], 54);
        assert_eq!(desc[1], 0x21);
        assert!(desc[42] & 0x02 != 0);
        let r = run(&mut c, &mut p, 0x6F, &[0x00, 0xA4, 0x00, 0x00], 1); // XfrBlock before power on
        assert!(r.len() == 10 && r[0] == 0x80 && r[7] & 0x40 != 0 && r[8] == 0xFE);
        let r = run(&mut c, &mut p, 0x62, &[], 2);
        assert_eq!(r.len(), 10 + ATR.len());
        assert!(r[0] == 0x80 && r[6] == 2 && r[7] == 0 && r[10..] == ATR);
        assert_eq!(p.resets, [crate::transport::USB]);
        let r = run(&mut c, &mut p, 0x65, &[], 3);
        assert!(r.len() == 10 && r[0] == 0x81 && r[7] == 0);
        let r = run(&mut c, &mut p, 0x6C, &[], 4);
        assert!(r.len() == 15 && r[0] == 0x82 && r[9] == 0);
        let r = run(&mut c, &mut p, 0x6F, &hex::decode("0070000001").unwrap(), 5);
        assert!(r.len() == 13 && r[10] == 1 && r[11] == 0x90);
        run(&mut c, &mut p, 0x6F, &hex::decode("01A4040010A0000005591010FFFFFFFF8900000100").unwrap(), 6);
        // short APDU level: no 61xx
        let r = run(&mut c, &mut p, 0x6F, &hex::decode("81E2910006BF3E035C015A").unwrap(), 7);
        assert!(r.len() == 10 + 0x17 && r[15..31] == [0x89; 16] && r[r.len() - 2] == 0x90);
        // case 4 with Le
        let r = run(&mut c, &mut p, 0x6F, &hex::decode("81E2910006BF3E035C015A00").unwrap(), 8);
        assert!(r.len() == 10 + 0x17 && r[r.len() - 2] == 0x90);
        // not a short APDU
        let r = run(&mut c, &mut p, 0x6F, &hex::decode("81E2910006BF3E035C015A0000").unwrap(), 8);
        assert!(r.len() == 12 && r[10] == 0x67);
        let r = run(&mut c, &mut p, 0x6F, &hex::decode("81E2910000AA").unwrap(), 8); // Lc 0: extended
        assert_eq!(r[10..], [0x67, 0x00]);
        let r = run(&mut c, &mut p, 0x6F, &hex::decode("0070800100").unwrap(), 9);
        assert!(r.len() == 12 && r[10] == 0x90);
        assert!(p.log.iter().all(|(i, _)| *i == crate::transport::USB));
        // power off: XfrBlock fails again
        run(&mut c, &mut p, 0x63, &[], 10);
        let r = run(&mut c, &mut p, 0x6F, &hex::decode("00A4000C023F00").unwrap(), 11);
        assert!(r[7] & 0x40 != 0 && r[8] == 0xFE);
    }

    #[test]
    fn short_apdu_completion() {
        let mut p = port();
        let mut c = Ccid::new(Level::ShortApdu);
        run(&mut c, &mut p, 0x62, &[], 1);
        // case 2 with a wrong Le: re-issued, the kept answer delivered
        p.log.clear();
        let r = run(&mut c, &mut p, 0x6F, &hex::decode("00B2010400").unwrap(), 2);
        assert_eq!(r[10..], [0xAA, 0xBB, 0x90, 0x00]);
        assert_eq!(p.log.len(), 2);
        assert_eq!(p.card.calls.iter().filter(|c| c[1] == 0xB2).count(), 1);
        // case 1 (4 bytes) too
        let r = run(&mut c, &mut p, 0x6F, &hex::decode("00B20104").unwrap(), 3);
        assert_eq!(r[10..], [0xAA, 0xBB, 0x90, 0x00]);
        // more than fits one response: 256 bytes and 61 2C left to the host
        let r = run(&mut c, &mut p, 0x6F, &hex::decode("00CA000000").unwrap(), 4);
        assert_eq!(r.len(), 10 + 258);
        assert_eq!(r[r.len() - 2..], [0x61, 0x2C]);
        let r = run(&mut c, &mut p, 0x6F, &hex::decode("00C000002C").unwrap(), 5);
        assert_eq!(r.len(), 10 + 46);
        // case 4: GET RESPONSE chained until it does not fit
        let r = run(&mut c, &mut p, 0x6F, &hex::decode("00CA000001AA").unwrap(), 6);
        assert_eq!(r.len(), 10 + 258);
        assert_eq!(r[r.len() - 2..], [0x61, 0x2C]);
    }

    #[test]
    fn tpdu_level_and_messages() {
        let mut p = port();
        let mut c = Ccid::new(Level::Tpdu);
        let desc = c.class_descriptor();
        assert_eq!(desc[42], 0x01);
        run(&mut c, &mut p, 0x62, &[], 1);
        // T=0 seen by the host: 61xx
        let r = run(&mut c, &mut p, 0x6F, &hex::decode("00CA000001AA").unwrap(), 2);
        assert_eq!(r[10..], [0x61, 0x00]);
        // PPS echo, parameters follow
        let r = run(&mut c, &mut p, 0x6F, &[0xFF, 0x10, 0x96, 0x79], 3);
        assert_eq!(r[10..], [0xFF, 0x10, 0x96, 0x79]);
        let r = run(&mut c, &mut p, 0x6C, &[], 4);
        assert_eq!(r[10..], [0x96, 0x00, 0x00, 0x0A, 0x00]);
        let r = run(&mut c, &mut p, 0x6F, &[0xFF, 0x10], 5); // too short
        assert_eq!(r[7..9], [0x40, 0x01]);
        let r = run(&mut c, &mut p, 0x6F, &[], 5); // empty
        assert_eq!(r.len(), 10);
        assert_eq!(r[7], 0);
        // ResetParameters / SetParameters
        let r = run(&mut c, &mut p, 0x6D, &[], 6);
        assert_eq!(r[10..], T0Parameters::DEFAULT.to_bytes());
        let r = run(&mut c, &mut p, 0x61, &[0x95, 0, 0, 0x0A, 0], 7);
        assert_eq!(r[10..], [0x95, 0, 0, 0x0A, 0]);
        let mut m = msg(0x61, &[0x95, 0, 0, 0x0A, 0, 0, 0], 8);
        m[7] = 1; // T=1
        assert_eq!(c.process(&mut p, &m, 64).unwrap(), [0x82, 0, 0, 0, 0, 0, 8, 0x40, 0x07, 0]);
        // SetDataRateAndClock
        let r = run(&mut c, &mut p, 0x73, &[0, 0, 0, 0, 0x00, 0x2A, 0, 0], 9);
        assert_eq!(r[10..], [0xA0, 0x0F, 0, 0, 0x00, 0x2A, 0, 0]);
        let r = run(&mut c, &mut p, 0x73, &[], 9);
        assert_eq!(r[14..18], DEFAULT_RATE.to_le_bytes());
        // Escape, unsupported, bad length, other slot, bPowerSelect
        assert_eq!(run(&mut c, &mut p, 0x6B, &[], 10)[..10], [0x83, 0, 0, 0, 0, 0, 10, 0x40, 0, 0]);
        assert_eq!(run(&mut c, &mut p, 0x6A, &[], 11)[..10], [0x81, 0, 0, 0, 0, 0, 11, 0x40, 0, 0]);
        assert_eq!(run(&mut c, &mut p, 0x99, &[], 11)[..10], [0x81, 0, 0, 0, 0, 0, 11, 0x40, 0, 0]);
        let mut m = msg(0x62, &[], 12);
        m[1] = 1;
        assert_eq!(c.process(&mut p, &m, 64).unwrap(), [0x80, 0, 0, 0, 0, 0, 12, 0x40, 0x01, 0]);
        let mut m = msg(0x6C, &[], 13);
        m[5] = 1;
        assert_eq!(c.process(&mut p, &m, 64).unwrap(), [0x82, 0, 0, 0, 0, 1, 13, 0x40, 0x05, 0]);
        let mut m = msg(0x62, &[], 14);
        m[7] = 1;
        assert_eq!(c.process(&mut p, &m, 64).unwrap(), [0x80, 0, 0, 0, 0, 0, 14, 0x40, 0x07, 0]);
        // too short to answer
        assert_eq!(c.process(&mut p, &m[..9], 64), None);
        assert_eq!(c.process(&mut p, &m, 49), None);
        // control requests
        assert_eq!(control_request(2), Some(CLOCK_KHZ.to_le_bytes()));
        assert_eq!(control_request(3), Some(DEFAULT_RATE.to_le_bytes()));
        assert_eq!(control_request(1), None);
    }

    /// review: a PPS for another protocol than T=0, or one whose PPS0 names
    /// bytes it lacks, is not answered (ISO/IEC 7816-3 9.3): the reader reports
    /// the card mute, the parameters stay
    #[test]
    fn pps_for_t0_only() {
        let mut p = port();
        let mut c = Ccid::new(Level::Tpdu);
        run(&mut c, &mut p, 0x62, &[], 1);
        for pps in [&[0xFF, 0x01, 0xFE][..], &[0xFF, 0x10, 0xEF]] {
            assert_eq!(t0::pck(pps), 0);
            assert_eq!(run(&mut c, &mut p, 0x6F, pps, 2), [0x80, 0, 0, 0, 0, 0, 2, 0x40, 0xFE, 0]);
        }
        assert_eq!(run(&mut c, &mut p, 0x6C, &[], 3)[10..], T0Parameters::DEFAULT.to_bytes());
        assert_eq!(run(&mut c, &mut p, 0x6F, &[0xFF, 0x10, 0x96, 0x79], 4)[10..], [0xFF, 0x10, 0x96, 0x79]);
        assert!(p.log.is_empty(), "no PPS reached the card as an APDU");
    }

    /// review: a command the card did not take is a failed XfrBlock (the card
    /// mute), not an empty response
    #[test]
    fn card_without_answer() {
        struct Mute;
        impl CardPort for Mute {
            fn transceive(&mut self, _iface: Interface, _capdu: &[u8], _max: usize) -> Option<Vec<u8>> {
                None
            }
            fn reset_interface(&mut self, _iface: Interface) {}
            fn atr(&mut self) -> Vec<u8> {
                ATR.to_vec()
            }
        }
        for level in [Level::Tpdu, Level::ShortApdu] {
            let mut c = Ccid::new(level);
            c.process(&mut Mute, &msg(0x62, &[], 1), 600).unwrap();
            let r = c.process(&mut Mute, &msg(0x6F, &hex::decode("00B0000002").unwrap(), 2), 600).unwrap();
            assert_eq!(r, [0x80, 0, 0, 0, 0, 0, 2, 0x40, 0xFE, 0], "{level:?}");
        }
    }

    /// Differential vectors from the C library (testdata/ccid/vectors.txt, see
    /// testdata/t0/gen.py): the card's answers are replayed; the messages must
    /// be those of ccid_process.
    #[test]
    fn differential_c() {
        let text = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/ccid/vectors.txt"));
        let mut p = Port { card: FakeCard::new(), resets: Vec::new(), log: Vec::new() };
        let mut c = Ccid::default();
        let mut n = 0;
        for line in text.lines() {
            let f: Vec<&str> = line.split_whitespace().collect();
            match f.first().copied() {
                Some("new") => {
                    p = Port { card: FakeCard::new(), resets: Vec::new(), log: Vec::new() };
                    c = Ccid::new(if f[1] == "1" { Level::ShortApdu } else { Level::Tpdu });
                }
                Some("card") => p.card.replay.push_back((hex::decode(f[1]).unwrap(), hex::decode(f[2]).unwrap())),
                Some("desc") => assert_eq!(hex::encode(c.class_descriptor()), f[1].to_lowercase()),
                Some("m") => {
                    let answer = c.process(&mut p, &unhex(f[1]), f[3].parse().unwrap()).unwrap_or_default();
                    assert_eq!(hex::encode(answer), hex::encode(unhex(f[2])), "{line}");
                    assert!(p.card.replay.is_empty(), "{line}");
                    n += 1;
                }
                _ => {}
            }
        }
        assert!(n > 20, "{n} vectors");
    }
}

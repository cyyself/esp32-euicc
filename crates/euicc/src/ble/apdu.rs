//! The BLE protocols that carry plain APDUs, with no authentication and no
//! encryption, as NekokoLPA2 speaks them (lib/adapter/ble/):
//!
//! * ESTKme: GATT service 0x4553, write 0x6D65, notify 0x544B
//!   (red_ble_adapter.dart).  Messages cmd | length (LE16) | data:
//!   02 claim ("ESTKme"), 03 power on (answer: the ATR), 04 APDU (answer: the
//!   R-APDU); each answer repeats the command byte.
//! * ESTKme RED: the same service; messages are USB CCID ones
//!   (red_ble2_adapter.dart): PC_to_RDR_IccPowerOn -> DataBlock with the ATR,
//!   PC_to_RDR_XfrBlock -> DataBlock with the R-APDU, GetSlotStatus /
//!   IccPowerOff -> SlotStatus.
//! * BeeSIM: GATT service 0xAE30, write 0xAE01, notify 0xAE02
//!   (bee_sim_adapter.dart).  A message is sent in frames
//!   total | index (1-based) | data; it is an APDU (answer: the R-APDU),
//!   A0 3E .. (power) or A0 3F .. (reset of the card session), both answered
//!   90 00.
//!
//! On the ESTKme service both forms are accepted, told apart by the first byte
//! of each message (01..0F: ESTKme, CCID message types: ESTKme RED): the
//! [`Estk`] engine.  BeeSIM is the [`BeeSim`] engine.
//!
//! APDUs go to the card's BLE host interface ([`BleCard`]); notifications to
//! the client through [`BleLink`].

use alloc::vec::Vec;

use super::engine::{BleCard, BleLink, BleProtocol};
use crate::apdu::Sw;

/// A short command APDU.
const APDU_MAX: usize = 261;
/// A short response.
const RAPDU_MAX: usize = 256 + 2;
/// The shortest command APDU passed to the card: CLA INS P1 P2.
const APDU_MIN: usize = 4;
/// The longest message received.
const MSG_MAX: usize = ccid::HEADER + APDU_MAX + 16;
/// The longest message sent.
const OUT_MAX: usize = ccid::HEADER + RAPDU_MAX + 8;
/// The smallest notification used (the default ATT MTU - 3).
const FRAME_MIN: usize = 20;

/// The ESTKme form: command | length (LE16) | data.
mod estk {
    use core::ops::RangeInclusive;

    pub(crate) const HEADER: usize = 3;
    /// The command bytes of the form (other bytes start CCID messages).
    pub(crate) const COMMANDS: RangeInclusive<u8> = 0x01..=0x0F;
    /// Power on: the answer is the ATR.
    pub(crate) const POWER_ON: u8 = 0x03;
    /// An APDU: the answer is the R-APDU.
    pub(crate) const APDU: u8 = 0x04;
}

/// USB CCID messages (CCID 1.1, 6.1 and 6.2), the ESTKme RED form:
/// type | dwLength (LE32) | slot | sequence | 3 bytes | data.
mod ccid {
    use core::ops::RangeInclusive;

    pub(crate) const HEADER: usize = 10;
    /// The PC_to_RDR message types.
    pub(crate) const TYPES: RangeInclusive<u8> = 0x61..=0x73;
    pub(crate) const SET_PARAMETERS: u8 = 0x61;
    pub(crate) const ICC_POWER_ON: u8 = 0x62;
    pub(crate) const ICC_POWER_OFF: u8 = 0x63;
    pub(crate) const GET_SLOT_STATUS: u8 = 0x65;
    pub(crate) const SECURE: u8 = 0x69;
    pub(crate) const ESCAPE: u8 = 0x6B;
    pub(crate) const GET_PARAMETERS: u8 = 0x6C;
    pub(crate) const RESET_PARAMETERS: u8 = 0x6D;
    pub(crate) const XFR_BLOCK: u8 = 0x6F;
    pub(crate) const SET_DATA_RATE_AND_CLOCK_FREQUENCY: u8 = 0x73;
    /// The RDR_to_PC message types.
    pub(crate) const DATA_BLOCK: u8 = 0x80;
    pub(crate) const SLOT_STATUS: u8 = 0x81;
    pub(crate) const PARAMETERS: u8 = 0x82;
    pub(crate) const ESCAPE_REPLY: u8 = 0x83;
    pub(crate) const DATA_RATE_AND_CLOCK_FREQUENCY: u8 = 0x84;
    /// Header offsets; bProtocolNum is the first message-specific byte of
    /// SetParameters.
    pub(crate) const LENGTH_AT: usize = 1;
    pub(crate) const SLOT_AT: usize = 5;
    pub(crate) const SEQUENCE_AT: usize = 6;
    pub(crate) const PROTOCOL_AT: usize = 7;
    /// The reader's only slot.
    pub(crate) const SLOT: u8 = 0;
    /// bProtocolNum: T=0, the only protocol of the slot.
    pub(crate) const PROTOCOL_T0: u8 = 0;
    /// bStatus: bmICCStatus (present and active / inactive) | bmCommandStatus (failed).
    pub(crate) const ICC_ACTIVE: u8 = 0x00;
    pub(crate) const ICC_INACTIVE: u8 = 0x01;
    pub(crate) const COMMAND_FAILED: u8 = 0x40;
    /// bError (6.2.6): no error / the card does not answer / of a command
    /// not supported or a wrong field: the field's offset, 0 (bMessageType),
    /// 5 (bSlot: no such slot), 7 (bProtocolNum).
    pub(crate) const NO_ERROR: u8 = 0x00;
    pub(crate) const ICC_MUTE: u8 = 0xFE;
    pub(crate) const WRONG_TYPE: u8 = 0x00;
    pub(crate) const WRONG_SLOT: u8 = SLOT_AT as u8;
    pub(crate) const WRONG_PROTOCOL: u8 = PROTOCOL_AT as u8;
    /// The T=0 protocol data structure (6.1.7): Fi/Di 0x11, no TCCKS, guard
    /// time 0, WI 10, no clock stop.
    pub(crate) const PARAMETERS_T0: [u8; 5] = [0x11, 0x00, 0x00, 0x0A, 0x00];

    /// The RDR_to_PC message type that answers PC_to_RDR message type `t`,
    /// also when it fails (6.2, Table 6.2-1).
    pub(crate) fn reply_type(t: u8) -> u8 {
        match t {
            ICC_POWER_ON | XFR_BLOCK | SECURE => DATA_BLOCK,
            GET_PARAMETERS | RESET_PARAMETERS | SET_PARAMETERS => PARAMETERS,
            ESCAPE => ESCAPE_REPLY,
            SET_DATA_RATE_AND_CLOCK_FREQUENCY => DATA_RATE_AND_CLOCK_FREQUENCY,
            _ => SLOT_STATUS,
        }
    }
}

/// BeeSIM: the power (3E) and reset (3F) commands, A0 xx ..
mod bee {
    pub(crate) const CLA: u8 = 0xA0;
    pub(crate) const POWER: u8 = 0x3E;
    pub(crate) const RESET: u8 = 0x3F;
    /// A frame: total | index (1-based) | data.
    pub(crate) const HEADER: usize = 2;
    /// The most data of a frame.
    pub(crate) const PART_MAX: usize = 244;
}

fn clamp_frame(max_frame: usize) -> usize {
    max_frame.max(FRAME_MIN)
}

/// The R-APDU of `c` ('6F00' if the card could not take it).
fn card_apdu(card: &mut dyn BleCard, c: &[u8]) -> Vec<u8> {
    let r = if c.len() >= APDU_MIN { card.transceive(c, RAPDU_MAX) } else { Vec::new() };
    if r.len() < 2 {
        return Sw::UNKNOWN.to_bytes().to_vec();
    }
    r
}

/// A message in notifications of up to the frame size (ESTKme, ESTKme RED).
fn send_split(link: &mut dyn BleLink, frame: usize, m: &[u8]) {
    for chunk in m.chunks(frame) {
        link.notify(chunk);
    }
}

/// Not the start of a message, or one too long.
struct Garbage;

/// The length of the message at the start of `b`; None if more bytes are
/// needed to tell.
fn message_len(b: &[u8]) -> Result<Option<usize>, Garbage> {
    let Some(&first) = b.first() else { return Ok(None) };
    let total = match first {
        t if estk::COMMANDS.contains(&t) => {
            let Some(h) = b.get(..estk::HEADER) else { return Ok(None) };
            estk::HEADER + usize::from(u16::from_le_bytes([h[1], h[2]]))
        }
        t if ccid::TYPES.contains(&t) => {
            let Some(h) = b.get(..ccid::HEADER) else { return Ok(None) };
            let at = ccid::LENGTH_AT;
            let len = u32::from_le_bytes([h[at], h[at + 1], h[at + 2], h[at + 3]]);
            match usize::try_from(len) {
                Ok(len) if len <= APDU_MAX => ccid::HEADER + len,
                _ => return Err(Garbage),
            }
        }
        _ => return Err(Garbage),
    };
    if total > MSG_MAX {
        return Err(Garbage);
    }
    Ok(Some(total))
}

/// A CCID reply to `req`: its slot and sequence, `status`, `error`, `data`.
fn ccid_reply(typ: u8, req: &[u8], status: u8, error: u8, data: &[u8]) -> Vec<u8> {
    let mut o = Vec::with_capacity(ccid::HEADER + data.len());
    o.push(typ);
    o.extend_from_slice(&(data.len() as u32).to_le_bytes());
    // byte 9: bChainParameter 0 (DataBlock), bClockStatus 0 (running),
    // bProtocolNum 0 (T=0), bRFU (Escape)
    o.extend_from_slice(&[req[ccid::SLOT_AT], req[ccid::SEQUENCE_AT], status, error, 0x00]);
    o.extend_from_slice(data);
    o
}

/// The engine of the ESTKme service: ESTKme and ESTKme RED.
pub(crate) struct Estk {
    active: bool,
    frame: usize,
    /// the messages being received
    input: Vec<u8>,
    /// ESTKme RED: the card is powered (the slot is active)
    powered: bool,
}

impl Estk {
    /// No session.
    pub(crate) fn new() -> Self {
        Estk { active: false, frame: FRAME_MIN, input: Vec::with_capacity(MSG_MAX), powered: false }
    }

    /// The ATR of a new card session, at most `max` bytes.
    fn power_on(card: &mut dyn BleCard, max: usize) -> Vec<u8> {
        let mut atr = card.power_on();
        atr.truncate(max);
        atr
    }

    /// An ESTKme message (cmd | length | data): the answer repeats the command.
    fn estk_message(&mut self, link: &mut dyn BleLink, card: &mut dyn BleCard, m: &[u8]) {
        let cmd = m[0];
        let data = match cmd {
            estk::POWER_ON => Self::power_on(card, OUT_MAX - estk::HEADER),
            estk::APDU => card_apdu(card, &m[estk::HEADER..]),
            _ => Vec::new(), // 02 claim, others: acknowledged
        };
        let mut out = Vec::with_capacity(estk::HEADER + data.len());
        out.push(cmd);
        out.extend_from_slice(&(data.len() as u16).to_le_bytes());
        out.extend_from_slice(&data);
        send_split(link, self.frame, &out);
    }

    /// An ESTKme RED message (CCID).
    fn red_message(&mut self, link: &mut dyn BleLink, card: &mut dyn BleCard, m: &[u8]) {
        use ccid::*;
        let icc = if self.powered { ICC_ACTIVE } else { ICC_INACTIVE };
        let mute = |m: &[u8]| ccid_reply(DATA_BLOCK, m, COMMAND_FAILED | ICC_INACTIVE, ICC_MUTE, &[]);
        let failed = |m: &[u8], error: u8| ccid_reply(reply_type(m[0]), m, COMMAND_FAILED | icc, error, &[]);
        let reply = match m[0] {
            // one slot: a message for another one does not reach the card
            _ if m[SLOT_AT] != SLOT => failed(m, WRONG_SLOT),
            ICC_POWER_ON => {
                let atr = Self::power_on(card, OUT_MAX - HEADER);
                self.powered = !atr.is_empty();
                if self.powered {
                    ccid_reply(DATA_BLOCK, m, ICC_ACTIVE, NO_ERROR, &atr)
                } else {
                    mute(m) // no ATR: the slot stays inactive
                }
            }
            ICC_POWER_OFF => {
                // the card's session ends with its power, as at the next power on
                card.reset();
                self.powered = false;
                ccid_reply(SLOT_STATUS, m, ICC_INACTIVE, NO_ERROR, &[])
            }
            GET_SLOT_STATUS => ccid_reply(SLOT_STATUS, m, icc, NO_ERROR, &[]),
            XFR_BLOCK if !self.powered => mute(m),
            XFR_BLOCK => {
                let r = card_apdu(card, &m[HEADER..]);
                ccid_reply(DATA_BLOCK, m, ICC_ACTIVE, NO_ERROR, &r)
            }
            // the slot's protocol is T=0 alone
            SET_PARAMETERS if m[PROTOCOL_AT] != PROTOCOL_T0 => failed(m, WRONG_PROTOCOL),
            // T=0 for all three
            GET_PARAMETERS | RESET_PARAMETERS | SET_PARAMETERS => {
                ccid_reply(PARAMETERS, m, icc, NO_ERROR, &PARAMETERS_T0)
            }
            ESCAPE => failed(m, NO_ERROR), // none
            _ => failed(m, WRONG_TYPE),    // not supported
        };
        send_split(link, self.frame, &reply);
    }

    /// The complete messages at the start of the input; Err if it does not
    /// start a message, or one too long.
    fn process(&mut self, link: &mut dyn BleLink, card: &mut dyn BleCard) -> Result<(), Garbage> {
        while !self.input.is_empty() {
            let Some(total) = message_len(&self.input)? else { return Ok(()) };
            if self.input.len() < total {
                return Ok(());
            }
            let m: Vec<u8> = self.input.drain(..total).collect();
            if ccid::TYPES.contains(&m[0]) {
                self.red_message(link, card, &m);
            } else {
                self.estk_message(link, card, &m);
            }
        }
        Ok(())
    }
}

impl BleProtocol for Estk {
    /// The session starts with a reset card, powered if it answered
    /// (NekokoLPA2's RED claim comes first).
    fn connected(&mut self, _link: &mut dyn BleLink, _card: &mut dyn BleCard, max_frame: usize, card_present: bool) {
        self.frame = clamp_frame(max_frame);
        self.active = true;
        self.powered = card_present;
        self.input.clear();
    }

    fn set_max_frame(&mut self, max_frame: usize) {
        self.frame = clamp_frame(max_frame);
    }

    /// A write may end one message and start the next: taken in as much as
    /// fits, message by message.
    fn rx(&mut self, link: &mut dyn BleLink, card: &mut dyn BleCard, mut data: &[u8]) {
        if !self.active {
            return;
        }
        while !data.is_empty() {
            let k = (MSG_MAX - self.input.len()).min(data.len());
            self.input.extend_from_slice(&data[..k]);
            data = &data[k..];
            if self.process(link, card).is_err() || (!data.is_empty() && self.input.len() == MSG_MAX) {
                // garbage, or longer than any message: start over with the next write
                self.input.clear();
                return;
            }
        }
    }

    fn disconnected(&mut self) {
        self.active = false;
        self.input.clear();
    }
}

/// The BeeSIM engine.
pub(crate) struct BeeSim {
    active: bool,
    frame: usize,
    /// the message being received
    input: Vec<u8>,
    /// the frames of the message being received: their total and the next
    /// index; None: none started
    expected: Option<(u8, u8)>,
}

impl BeeSim {
    /// No session.
    pub(crate) fn new() -> Self {
        BeeSim { active: false, frame: FRAME_MIN, input: Vec::with_capacity(MSG_MAX), expected: None }
    }

    fn restart(&mut self) {
        self.input.clear();
        self.expected = None;
    }

    /// `m` in frames total | index | part, parts of up to the frame size - 2.
    fn send(&self, link: &mut dyn BleLink, m: &[u8]) {
        let part = (self.frame - bee::HEADER).min(bee::PART_MAX);
        let Ok(total) = u8::try_from(m.len().div_ceil(part).max(1)) else {
            return; // cannot happen with short APDUs
        };
        let mut frame = Vec::with_capacity(bee::HEADER + part);
        let mut parts = m.chunks(part);
        for index in 1..=total {
            frame.clear();
            frame.extend_from_slice(&[total, index]);
            frame.extend_from_slice(parts.next().unwrap_or_default());
            link.notify(&frame);
        }
    }

    fn message(&self, link: &mut dyn BleLink, card: &mut dyn BleCard, m: &[u8]) {
        match m {
            [bee::CLA, c @ (bee::POWER | bee::RESET), ..] => {
                if *c == bee::RESET {
                    card.power_on(); // a new card session, as after a refresh
                }
                self.send(link, &Sw::OK.to_bytes()); // power: always on here
            }
            _ => self.send(link, &card_apdu(card, m)),
        }
    }
}

impl BleProtocol for BeeSim {
    fn connected(&mut self, _link: &mut dyn BleLink, _card: &mut dyn BleCard, max_frame: usize, _card_present: bool) {
        self.frame = clamp_frame(max_frame);
        self.active = true;
        self.restart();
    }

    fn set_max_frame(&mut self, max_frame: usize) {
        self.frame = clamp_frame(max_frame);
    }

    fn rx(&mut self, link: &mut dyn BleLink, card: &mut dyn BleCard, data: &[u8]) {
        let [total, index, part @ ..] = data else { return }; // not a frame
        let (total, index) = (*total, *index);
        if !self.active || total == 0 || index == 0 || index > total {
            return; // not a frame
        }
        if index == 1 {
            self.restart();
        } else if self.expected != Some((total, index)) {
            self.restart(); // out of sequence: the message is lost, the app times out and retries
            return;
        }
        if self.input.len() + part.len() > MSG_MAX {
            self.restart();
            return;
        }
        self.input.extend_from_slice(part);
        self.expected = Some((total, index.wrapping_add(1)));
        if index == total {
            let m = core::mem::take(&mut self.input);
            self.restart();
            self.message(link, card, &m);
            self.input = m;
            self.input.clear();
        }
    }

    fn disconnected(&mut self) {
        self.active = false;
        self.restart();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ble::engine::tests::{card, Card, Rec, ATR};
    use crate::ble::{Engines, Proto};
    use alloc::string::String;
    use alloc::vec;

    fn estk(cmd: u8, d: &[u8]) -> Vec<u8> {
        let mut m = vec![cmd, d.len() as u8, (d.len() >> 8) as u8];
        m.extend_from_slice(d);
        m
    }

    fn ccid(t: u8, seq: u8, d: &[u8]) -> Vec<u8> {
        let n = d.len() as u32;
        let mut m = vec![t];
        m.extend_from_slice(&n.to_le_bytes());
        m.extend_from_slice(&[0, seq, 0, 0, 0]);
        m.extend_from_slice(d);
        m
    }

    fn connected_estk(mf: usize, l: &mut Rec, c: &mut Card) -> Estk {
        let mut e = Estk::new();
        e.connected(l, c, mf, true);
        e
    }

    #[test]
    fn message_lengths() {
        assert!(estk::COMMANDS.contains(&0x02) && !estk::COMMANDS.contains(&0x10));
        assert!(matches!(message_len(&[]), Ok(None)));
        assert!(matches!(message_len(&[0x04, 0x02]), Ok(None)));
        assert!(matches!(message_len(&[0x04, 0x02, 0x01]), Ok(Some(261))));
        assert!(matches!(message_len(&[0x04, 0xFF, 0x01]), Err(Garbage)));
        assert!(matches!(message_len(&ccid(0x6F, 0, &[0; 5])), Ok(Some(15))));
        assert!(matches!(message_len(&ccid(0x6F, 0, &[0; 5])[..9]), Ok(None)));
        assert!(matches!(message_len(&[0x6F, 6, 1, 0, 0, 0, 0, 0, 0, 0]), Err(Garbage)));
        assert!(matches!(message_len(&[0xEE]), Err(Garbage)));
    }

    #[test]
    fn estk_messages() {
        let mut e = Estk::new();
        let (mut l, mut c) = (Rec::default(), card());
        e.rx(&mut l, &mut c, &estk(0x02, b"ESTKme"));
        assert!(l.frames.is_empty(), "not connected");
        for mf in [182, 20] {
            e.connected(&mut l, &mut c, mf, true);
            e.rx(&mut l, &mut c, &estk(0x02, b"ESTKme"));
            assert_eq!(l.take(), [0x02, 0, 0]);
            e.rx(&mut l, &mut c, &estk(0x03, &[]));
            let r = l.take();
            assert_eq!(r[..3], [0x03, ATR.len() as u8, 0]);
            assert_eq!(r[3..], ATR);
            // a long answer, split in frames
            e.rx(&mut l, &mut c, &estk(0x04, &[0x81, 0xCA, 0x00, 0x01, 0x00]));
            assert!(l.frames.iter().all(|f| f.len() <= mf));
            let r = l.take();
            assert_eq!(r[..3], [0x04, 0x02, 0x01]);
            assert_eq!(r.len(), 3 + 258);
            assert_eq!(r[r.len() - 2..], [0x90, 0x00]);
        }
        assert!(c.rmax.iter().all(|&m| m == RAPDU_MAX));
        // unknown command acknowledged, stray byte skipped
        e.rx(&mut l, &mut c, &estk(0x07, &[]));
        assert_eq!(l.take(), [0x07, 0, 0]);
        e.rx(&mut l, &mut c, &[0xEE]);
        assert!(l.frames.is_empty());
        // a message in pieces of any size
        let req = estk(0x04, &hex::decode("81E2910006BF3E035C015A").unwrap());
        for b in &req[..req.len() - 1] {
            e.rx(&mut l, &mut c, &[*b]);
            assert!(l.frames.is_empty());
        }
        e.rx(&mut l, &mut c, &req[req.len() - 1..]);
        assert_eq!(l.take(), estk(0x04, &hex::decode("BF3E035C015A9000").unwrap()));
        // one write ending a long message and starting the next: both answered
        let mut big = estk(0x04, &[0x81, 0xCA, 0x00, 0x00, 0xFF]);
        big[1] = 6;
        big.push(0x00);
        let mut w = big[..4].to_vec();
        w.extend_from_slice(&big[4..]);
        w.extend_from_slice(&req[..5]);
        e.rx(&mut l, &mut c, &w);
        e.rx(&mut l, &mut c, &req[5..]);
        let r = l.take();
        assert_eq!(r.len(), 3 + 257 + 8 + 3);
        // too long: dropped
        e.rx(&mut l, &mut c, &estk(0x04, &[0u8; 300]));
        assert!(l.frames.is_empty());
        // a short APDU the card could not take: 6F00
        e.rx(&mut l, &mut c, &estk(0x04, &[0x00, 0xEE, 0x00]));
        assert_eq!(l.take(), [0x04, 0x02, 0x00, 0x6F, 0x00]);
        e.rx(&mut l, &mut c, &estk(0x04, &[0x00, 0xEE, 0x00, 0x00]));
        assert_eq!(l.take(), [0x04, 0x02, 0x00, 0x6F, 0x00]);
        e.disconnected();
        e.rx(&mut l, &mut c, &estk(0x02, &[]));
        assert!(l.frames.is_empty());
    }

    #[test]
    fn red_messages() {
        let (mut l, mut c) = (Rec::default(), card());
        let mut e = connected_estk(20, &mut l, &mut c);
        e.rx(&mut l, &mut c, &ccid(0x62, 1, &[]));
        let r = l.take();
        assert_eq!(r[..10], [0x80, 18, 0, 0, 0, 0, 1, 0, 0, 0]);
        assert_eq!(r[10..], ATR);
        e.rx(&mut l, &mut c, &ccid(0x6F, 2, &[0x00, 0x70, 0x00, 0x00, 0x01]));
        assert_eq!(l.take(), [0x80, 3, 0, 0, 0, 0, 2, 0, 0, 0, 0x01, 0x90, 0x00]);
        e.rx(&mut l, &mut c, &ccid(0x65, 7, &[]));
        assert_eq!(l.take(), [0x81, 0, 0, 0, 0, 0, 7, 0, 0, 0]);
        e.rx(&mut l, &mut c, &ccid(0x63, 8, &[]));
        assert_eq!(l.take(), [0x81, 0, 0, 0, 0, 0, 8, 1, 0, 0]);
        e.rx(&mut l, &mut c, &ccid(0x6F, 9, &hex::decode("00A4040000").unwrap()));
        assert_eq!(l.take(), [0x80, 0, 0, 0, 0, 0, 9, 0x41, 0xFE, 0]);
        e.rx(&mut l, &mut c, &ccid(0x6A, 10, &[]));
        assert_eq!(l.take(), [0x81, 0, 0, 0, 0, 0, 10, 0x41, 0, 0]);
        e.rx(&mut l, &mut c, &ccid(0x6C, 11, &[]));
        assert_eq!(l.take(), [0x82, 5, 0, 0, 0, 0, 11, 1, 0, 0, 0x11, 0, 0, 0x0A, 0]);
        e.rx(&mut l, &mut c, &ccid(0x6B, 12, &[]));
        assert_eq!(l.take(), [0x83, 0, 0, 0, 0, 0, 12, 0x41, 0, 0]);
        // no ATR: failed, ICC_MUTE, stays off
        c.atr_len = 0;
        e.rx(&mut l, &mut c, &ccid(0x62, 13, &[0x01]));
        assert_eq!(l.take(), [0x80, 0, 0, 0, 0, 0, 13, 0x41, 0xFE, 0]);
        c.atr_len = ATR.len();
        e.rx(&mut l, &mut c, &ccid(0x62, 14, &[0x01]));
        assert_eq!(l.take().len(), 10 + 18);
        assert_eq!(c.resets, 4, "three power ons and the power off");
        // the ESTKme form on the same service, and a CCID length beyond a short APDU
        e.rx(&mut l, &mut c, &estk(0x02, b"ESTKme"));
        assert_eq!(l.take(), [0x02, 0, 0]);
        let mut m = ccid(0x6F, 15, &[]);
        m[1] = 0x06;
        m[2] = 0x01;
        e.rx(&mut l, &mut c, &m);
        assert!(l.frames.is_empty());
        e.rx(&mut l, &mut c, &ccid(0x65, 16, &[]));
        assert_eq!(l.take(), [0x81, 0, 0, 0, 0, 0, 16, 0, 0, 0]);
    }

    /// CCID 1.1: one slot (bError 5 for another), the session ends with the
    /// power off, T=0 alone (SetParameters of T=1: bError 7), and every
    /// message answered with its own reply type (Table 6.2-1), failed or not.
    #[test]
    fn red_slots_power_and_reply_types() {
        let (mut l, mut c) = (Rec::default(), card());
        let mut e = connected_estk(20, &mut l, &mut c);
        let on_slot = |t: u8, slot: u8, seq: u8, d: &[u8]| {
            let mut m = ccid(t, seq, d);
            m[5] = slot;
            m
        };
        for (t, reply) in [(0x62, 0x80), (0x6F, 0x80), (0x65, 0x81), (0x63, 0x81), (0x6C, 0x82)] {
            e.rx(&mut l, &mut c, &on_slot(t, 1, 3, &[]));
            assert_eq!(l.take(), [reply, 0, 0, 0, 0, 1, 3, 0x40, 0x05, 0], "{t:02X} for slot 1");
        }
        assert!(c.apdus.is_empty() && c.resets == 0, "no card access for slot 1");
        // power off: the card's session (its channels) ends
        e.rx(&mut l, &mut c, &ccid(0x63, 4, &[]));
        assert_eq!((l.take(), c.resets), (vec![0x81, 0, 0, 0, 0, 0, 4, 1, 0, 0], 1));
        // SetParameters: T=1 refused, T=0 answered
        let mut t1 = ccid(0x61, 5, &[0x11, 0x10, 0x00, 0x4D, 0x00, 0xFE, 0x00]);
        t1[7] = 1;
        e.rx(&mut l, &mut c, &t1);
        assert_eq!(l.take(), [0x82, 0, 0, 0, 0, 0, 5, 0x41, 0x07, 0]);
        e.rx(&mut l, &mut c, &ccid(0x61, 6, &ccid::PARAMETERS_T0));
        assert_eq!(l.take(), [&[0x82, 5, 0, 0, 0, 0, 6, 1, 0, 0][..], &ccid::PARAMETERS_T0].concat());
        // not supported: Secure in a DataBlock, SetDataRateAndClockFrequency in
        // its own reply, T0APDU in a SlotStatus
        for (t, reply) in [(0x69, 0x80), (0x73, 0x84), (0x6A, 0x81), (0x64, 0x81)] {
            e.rx(&mut l, &mut c, &ccid(t, 7, &[]));
            assert_eq!(l.take(), [reply, 0, 0, 0, 0, 0, 7, 0x41, 0, 0], "{t:02X}");
        }
        // a session whose power on gave no ATR: the slot is inactive
        let mut engines = Engines::new();
        c.atr_len = 0;
        engines.connect(Proto::EstkRed, &mut l, &mut c, 20);
        engines.rx(&mut l, &mut c, &ccid(0x65, 8, &[]));
        assert_eq!(l.take(), [0x81, 0, 0, 0, 0, 0, 8, 1, 0, 0]);
        engines.rx(&mut l, &mut c, &ccid(0x6F, 9, &[0x00, 0x70, 0x00, 0x00, 0x01]));
        assert_eq!(l.take(), [0x80, 0, 0, 0, 0, 0, 9, 0x41, 0xFE, 0]);
        assert!(c.apdus.is_empty());
    }

    #[test]
    fn bee_messages() {
        let mut e = BeeSim::new();
        let (mut l, mut c) = (Rec::default(), card());
        e.rx(&mut l, &mut c, &[1, 1, 0xA0, 0x3E, 0, 0, 0]);
        assert!(l.frames.is_empty(), "not connected");
        e.connected(&mut l, &mut c, 23, true);
        e.rx(&mut l, &mut c, &[1, 1, 0xA0, 0x3E, 0, 0, 0]);
        assert_eq!(l.frames, [vec![1, 1, 0x90, 0x00]]);
        l.frames.clear();
        e.rx(&mut l, &mut c, &[1, 1, 0xA0, 0x3F, 0, 0, 0]);
        assert_eq!(l.take(), [1, 1, 0x90, 0x00]);
        assert_eq!(c.resets, 1);
        // an answer in frames of 21 data bytes
        e.rx(&mut l, &mut c, &[1, 1, 0x81, 0xCA, 0, 0, 0x30]);
        assert_eq!(l.frames.len(), 3);
        assert_eq!(l.frames[0][..2], [3, 1]);
        assert_eq!(l.frames[2][..2], [3, 3]);
        assert_eq!(l.frames[0].len(), 23);
        let d: Vec<u8> = l.frames.iter().flat_map(|f| f[2..].to_vec()).collect();
        l.frames.clear();
        assert_eq!(d.len(), 0x32);
        // a message in frames; out of order: dropped
        let apdu = hex::decode("81E2910006BF3E035C015A").unwrap();
        e.rx(&mut l, &mut c, &[2, 1, apdu[0], apdu[1], apdu[2], apdu[3]]);
        e.rx(&mut l, &mut c, &[[2u8, 2].as_slice(), &apdu[4..]].concat());
        assert_eq!(l.take(), [1, 1, 0xBF, 0x3E, 0x03, 0x5C, 0x01, 0x5A, 0x90, 0x00]);
        e.rx(&mut l, &mut c, &[3, 2, 0, 0]);
        e.rx(&mut l, &mut c, &[3, 1, 0, 0]);
        e.rx(&mut l, &mut c, &[3, 3, 0, 0]);
        e.rx(&mut l, &mut c, &[1]);
        e.rx(&mut l, &mut c, &[1, 2, 0]);
        e.rx(&mut l, &mut c, &[0, 0, 0]);
        assert!(l.frames.is_empty());
        // too long for a message
        e.rx(&mut l, &mut c, &[[2u8, 1].as_slice(), &[0u8; 200]].concat());
        e.rx(&mut l, &mut c, &[[2u8, 2].as_slice(), &[0u8; 200]].concat());
        assert!(l.frames.is_empty());
        // an empty message: the card cannot take it
        e.rx(&mut l, &mut c, &[1, 1]);
        assert_eq!(l.take(), [1, 1, 0x6F, 0x00]);
        e.disconnected();
        e.rx(&mut l, &mut c, &[1, 1, 0xA0, 0x3E, 0, 0, 0]);
        assert!(l.frames.is_empty());
    }

    /// Differential vectors from the C library (testdata/ble/bleapdu.txt, made
    /// by testdata/ble/gen.py: the C engine with the same fake card), through
    /// the engines' dispatch (a session of ESTKme or BeeSIM).
    #[test]
    fn differential_c() {
        let text = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/ble/bleapdu.txt"));
        let mut e = Engines::new();
        let (mut l, mut c) = (Rec::default(), card());
        let mut n = 0;
        for line in text.lines() {
            let f: Vec<&str> = line.split_whitespace().collect();
            match f.first().copied() {
                Some("connect") => {
                    let p = if f[1] == "1" { Proto::BeeSim } else { Proto::Estk };
                    e.connect(p, &mut l, &mut c, f[2].parse().unwrap());
                }
                Some("disconnect") => e.disconnect(&mut c),
                Some("mtu") => e.set_max_frame(f[1].parse().unwrap()),
                Some("atr") => c.atr_len = f[1].parse().unwrap(),
                Some("w") => {
                    e.rx(&mut l, &mut c, &hex::decode(f[1]).unwrap());
                    let got: Vec<String> = l.frames.drain(..).map(hex::encode).collect();
                    let want: Vec<String> = f[2..].iter().filter(|s| **s != "-").map(|s| s.to_lowercase()).collect();
                    assert_eq!(got, want, "{line}");
                    n += 1;
                }
                _ => {}
            }
        }
        assert!(n > 30, "{n} vectors");
    }
}

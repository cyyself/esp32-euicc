//! "BLE-eSIM" management protocol (Linksfield / Linklan cards) as NekokoLPA2
//! implements it (lib/adapter/ble/linklan_adapter.dart), so the app can manage
//! the eUICC over Bluetooth LE.
//!
//! GATT: Nordic UART service, write 6E400002, notify 6E400003.  NekokoLPA2
//! recognizes the card by a name containing "BLE-eSIM".
//!
//! Wire: frames are a 2-byte big-endian length + a protobuf message, split over
//! GATT writes / notifications.  {1: cmd, 2: payload}; replies may carry
//! {3: security protocol}, {2: ciphertext} or {5: error}.
//!
//! Session: any request in clear is answered with a challenge
//! `{3: {2: {1: devRandom[16]}}}`.  The client proves the password:
//!
//! ```text
//!   PSK   = HMAC-SHA256(password, "SecurePbChannel")
//!   mac   = HMAC-SHA256(PSK, "SecurePbChannel" || devRandom || cliRandom)
//!   proof = HMAC-SHA256(mac[0..16], cliRandom || 0^32)
//! ```
//!
//! and the card answers `{3: {3: {1: nonce[12], 2: aad, 3: proof'}}}` with
//! proof' = HMAC-SHA256(mac[0..16], nonce || aad || 0^32).  Then every request
//! is {1: 3, 2: {1: counter, 2: AES-CCM(mac[16..32], nonce + counter, aad,
//! {1: cmd, 2: payload})}} with a 4-byte tag; the reply is encrypted with the
//! same nonce.  (Reusing the request's nonce for the reply is the protocol's
//! design; it is kept for compatibility.)
//!
//! Commands inside the session: 0 = device info, 2 = SCARD (APDU bridge):
//!
//! ```text
//!   {1: 1, 2: {1: AID as hex text}}           open a channel and select the AID
//!   {1: 2, 3: channel}                        close it
//!   {1: 3, 4: {1: ch, 2: cla, 3: ins, 4: p1, 5: p2, 6: p3, 7: data as hex text}}
//! ```
//!
//! (integers zigzag-encoded).  APDUs go to the card's BLE host interface
//! ([`BleCard`]); notifications through [`BleLink`].

use alloc::vec::Vec;

use super::engine::{BleCard, BleLink, BleProtocol, PasswordLock};
use super::Proto;
use crate::apdu::{Ins, Sw};
use crate::crypto;
use crate::platform::{plat, RandomError};
use crate::{logi, logw};

/// The longest message received: a 255-byte APDU as hex text, encrypted.
const MAX_FRAME_IN: usize = 1100;
/// The longest reply before encryption.
const MAX_MSG_OUT: usize = 600;
/// The longest message sent (an encrypted reply).
const MAX_MSG_SENT: usize = MAX_MSG_OUT + 64;
/// A frame's length prefix (big endian).
const LENGTH_LEN: usize = 2;
/// Wrong passwords per connection.
const MAX_FAILURES: u8 = 3;
/// The AES-CCM tag.
const TAG_LEN: usize = 4;
/// How far a request's counter may jump ahead.
const MAX_COUNTER_STEP: u32 = 1000;
/// The notification sizes the engine uses.
const FRAME_MIN: usize = 20;
const FRAME_MAX: usize = 244;
/// The challenge's and the client's random, the session nonce and AAD.
const RANDOM_LEN: usize = 16;
const NONCE_LEN: usize = 12;
const AAD_LEN: usize = 16;
/// The proofs: HMAC-SHA256.
const PROOF_LEN: usize = 32;
/// The key derivation's label (without a NUL).
const LABEL: &[u8] = b"SecurePbChannel";

/// The commands ({1: command}).
const CMD_DEVICE: u32 = 0;
const CMD_SCARD: u32 = 2;
const CMD_SECURITY: u32 = 3;

/// The result of a command that worked ({2: result}).
const RESULT_OK: u32 = 0;

/// The results of a command that did not work ({2: result}).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
enum CommandError {
    /// SCARD open: no free channel; close: the channel did not close
    Failed = 1,
    /// a request the card does not know, or with wrong values
    BadRequest = 2,
}

/// The errors the card answers with ({5: error}).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
enum Error {
    /// not a message of the protocol
    Format = 2,
    /// a frame or a reply too long
    TooLong = 3,
    /// too many wrong passwords
    Locked = 4,
    /// a request that is not of the session (counter, ciphertext)
    Session = 5,
}

/// The SCARD requests ({1: request}).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ScardRequest {
    Open = 1,
    Close = 2,
    Transmit = 3,
}

impl ScardRequest {
    fn from_u32(v: u32) -> Option<ScardRequest> {
        match v {
            1 => Some(ScardRequest::Open),
            2 => Some(ScardRequest::Close),
            3 => Some(ScardRequest::Transmit),
            _ => None,
        }
    }
}

/// The field numbers of the messages.
mod field {
    /// A frame: {1: command, 2: payload}; the card's also {3: security}, {5: error}.
    pub(crate) mod frame {
        pub(crate) const COMMAND: u32 = 1;
        pub(crate) const PAYLOAD: u32 = 2;
        pub(crate) const SECURITY: u32 = 3;
        pub(crate) const ERROR: u32 = 5;
    }
    /// The payload of a security command: {1: counter, 2: ciphertext} or {3: handshake}.
    pub(crate) mod security {
        pub(crate) const COUNTER: u32 = 1;
        pub(crate) const CIPHERTEXT: u32 = 2;
        pub(crate) const HANDSHAKE: u32 = 3;
    }
    /// The client's handshake: {2: {1: client random, 2: proof}}.
    pub(crate) mod handshake {
        pub(crate) const AUTH: u32 = 2;
        pub(crate) const CLIENT_RANDOM: u32 = 1;
        pub(crate) const PROOF: u32 = 2;
    }
    /// The card's security replies: {2: {1: device random}} (the challenge),
    /// {3: {1: nonce, 2: aad, 3: proof}} (the session).
    pub(crate) mod reply {
        pub(crate) const CHALLENGE: u32 = 2;
        pub(crate) const DEVICE_RANDOM: u32 = 1;
        pub(crate) const SESSION: u32 = 3;
        pub(crate) const NONCE: u32 = 1;
        pub(crate) const AAD: u32 = 2;
        pub(crate) const PROOF: u32 = 3;
    }
    /// A command's reply: {1: command, 2: result}.
    pub(crate) mod result {
        pub(crate) const COMMAND: u32 = 1;
        pub(crate) const RESULT: u32 = 2;
    }
    /// SCARD: {1: request, 2: {1: AID}, 3: channel, 4: {1: channel, 2: CLA,
    /// 3: INS, 4: P1, 5: P2, 6: P3, 7: data}}; the reply {1: request,
    /// 2: result, 3: {1: channel (packed)}, 4: {1: SW1, 2: SW2, 3: data}}.
    pub(crate) mod scard {
        pub(crate) const REQUEST: u32 = 1;
        pub(crate) const OPEN: u32 = 2;
        pub(crate) const AID: u32 = 1;
        pub(crate) const CLOSE_CHANNEL: u32 = 3;
        pub(crate) const TRANSMIT: u32 = 4;
        pub(crate) const CHANNEL: u32 = 1;
        pub(crate) const CLA: u32 = 2;
        pub(crate) const INS: u32 = 3;
        pub(crate) const P1: u32 = 4;
        pub(crate) const P2: u32 = 5;
        pub(crate) const P3: u32 = 6;
        pub(crate) const DATA: u32 = 7;
        pub(crate) const OPENED: u32 = 3;
        pub(crate) const OPENED_CHANNEL: u32 = 1;
        pub(crate) const RESPONSE: u32 = 4;
        pub(crate) const SW1: u32 = 1;
        pub(crate) const SW2: u32 = 2;
        pub(crate) const RESPONSE_DATA: u32 = 3;
    }
}

// ------------------------------------------------------------- protobuf

/// Protobuf wire types.
const WIRE_VARINT: u32 = 0;
const WIRE_FIXED64: u32 = 1;
const WIRE_BYTES: u32 = 2;
const WIRE_FIXED32: u32 = 5;
/// The field number is above the wire type's 3 bits.
const KEY_SHIFT: u32 = 3;
const WIRE_MASK: u32 = 0x07;
/// varint: 7 bits per byte, 0x80 = more follow; at most 10 bytes for 64 bits,
/// the tenth holding the top one.
const VARINT_MORE: u8 = 0x80;
const VARINT_BITS: u8 = 0x7F;
const VARINT_MAX_SHIFT: u32 = 70;
const VARINT_LAST_SHIFT: u32 = 63;
const VARINT_LAST_BITS: u8 = 0x01;

/// A protobuf message being written; with a limit, bytes beyond it are
/// dropped and the message marked as overflowed.
struct Writer {
    b: Vec<u8>,
    max: usize,
    overflowed: bool,
}

impl Writer {
    /// A message of a bounded size.
    fn new() -> Self {
        Writer { b: Vec::new(), max: usize::MAX, overflowed: false }
    }

    /// A message of at most `max` bytes.
    fn with_limit(max: usize) -> Self {
        Writer { b: Vec::with_capacity(max), max, overflowed: false }
    }

    fn byte(&mut self, v: u8) {
        if self.b.len() < self.max {
            self.b.push(v);
        } else {
            self.overflowed = true;
        }
    }

    fn varint(&mut self, mut v: u32) {
        loop {
            let c = (v & u32::from(VARINT_BITS)) as u8;
            v >>= 7;
            if v == 0 {
                self.byte(c);
                break;
            }
            self.byte(c | VARINT_MORE);
        }
    }

    fn int(&mut self, field: u32, v: u32) {
        self.varint(field << KEY_SHIFT | WIRE_VARINT);
        self.varint(v);
    }

    fn bytes(&mut self, field: u32, d: &[u8]) {
        self.varint(field << KEY_SHIFT | WIRE_BYTES);
        self.varint(d.len() as u32);
        for &x in d {
            self.byte(x);
        }
    }

    /// The message (what fitted).
    fn into_bytes(self) -> Vec<u8> {
        self.b
    }
}

/// A field's value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Value<'a> {
    Int(u32),
    Bytes(&'a [u8]),
}

/// Not a protobuf message (a truncated or unknown field).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Malformed;

/// Reads a message.
struct Reader<'a> {
    b: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    /// A varint of up to 64 bits: the value of a field the reader skips.
    fn varint64(&mut self) -> Result<u64, Malformed> {
        let mut r: u64 = 0;
        let mut shift = 0;
        while shift < VARINT_MAX_SHIFT {
            let c = *self.b.get(self.pos).ok_or(Malformed)?;
            self.pos += 1;
            if shift == VARINT_LAST_SHIFT && c & VARINT_BITS > VARINT_LAST_BITS {
                return Err(Malformed); // more than 64 bits
            }
            r |= u64::from(c & VARINT_BITS) << shift;
            if c & VARINT_MORE == 0 {
                return Ok(r);
            }
            shift += 7;
        }
        Err(Malformed)
    }

    /// A varint of up to 32 bits: a key, a length, the value of a field the
    /// reader looks for (all of 32 bits).
    fn varint(&mut self) -> Result<u32, Malformed> {
        u32::try_from(self.varint64()?).map_err(|_| Malformed)
    }

    fn skip(&mut self, n: usize) -> Result<&'a [u8], Malformed> {
        let s = self.b.get(self.pos..self.pos.checked_add(n).ok_or(Malformed)?).ok_or(Malformed)?;
        self.pos += n;
        Ok(s)
    }
}

/// The last occurrence of `field` in message `b` (None: absent).
fn find(b: &[u8], field: u32) -> Result<Option<Value<'_>>, Malformed> {
    const FIXED64: usize = 8;
    const FIXED32: usize = 4;
    let mut r = Reader { b, pos: 0 };
    let mut found = None;
    while r.pos < b.len() {
        let key = r.varint()?;
        let value = match key & WIRE_MASK {
            WIRE_VARINT => match u32::try_from(r.varint64()?) {
                Ok(v) => Value::Int(v),
                Err(_) if key >> KEY_SHIFT != field => continue, // another field: skipped
                Err(_) => return Err(Malformed),
            },
            WIRE_BYTES => {
                let n = r.varint()? as usize;
                Value::Bytes(r.skip(n)?)
            }
            WIRE_FIXED64 => {
                r.skip(FIXED64)?;
                continue;
            }
            WIRE_FIXED32 => {
                r.skip(FIXED32)?;
                continue;
            }
            _ => return Err(Malformed),
        };
        if key >> KEY_SHIFT == field {
            found = Some(value);
        }
    }
    Ok(found)
}

/// A bytes field; None if absent, not bytes, or the message is malformed.
fn get_bytes(b: &[u8], field: u32) -> Option<&[u8]> {
    match find(b, field) {
        Ok(Some(Value::Bytes(d))) => Some(d),
        _ => None,
    }
}

/// An integer field; 0 if absent, not an integer, or the message is malformed.
fn get_int(b: &[u8], field: u32) -> u32 {
    match find(b, field) {
        Ok(Some(Value::Int(v))) => v,
        _ => 0,
    }
}

/// An integer field of a request: 0 if absent (the protobuf default);
/// BadRequest if the request is malformed or the field is not an integer.
fn request_int(b: &[u8], field: u32) -> Result<u32, CommandError> {
    match find(b, field) {
        Ok(None) => Ok(0),
        Ok(Some(Value::Int(v))) => Ok(v),
        _ => Err(CommandError::BadRequest),
    }
}

/// A bytes field of a request: empty if absent; BadRequest if the request is
/// malformed or the field is not bytes.
fn request_bytes(b: &[u8], field: u32) -> Result<&[u8], CommandError> {
    match find(b, field) {
        Ok(None) => Ok(&[]),
        Ok(Some(Value::Bytes(d))) => Ok(d),
        _ => Err(CommandError::BadRequest),
    }
}

/// ZigZag encoding of a signed integer.
fn zigzag(v: i32) -> u32 {
    ((v << 1) ^ (v >> 31)) as u32
}

fn unzigzag(v: u32) -> i32 {
    ((v >> 1) as i32) ^ -((v & 1) as i32)
}

// ------------------------------------------------------- APDU bridge helpers

/// MANAGE CHANNEL P1: open / close (ETSI TS 102 221 11.1.17).
const MANAGE_CHANNEL_OPEN: u8 = 0x00;
const MANAGE_CHANNEL_CLOSE: u8 = 0x80;
/// The class of the bridge's own commands: interindustry, channel 0.
const CLA: u8 = 0x00;
/// SELECT P1: by DF name (AID).
const SELECT_BY_NAME: u8 = 0x04;
/// The highest logical channel (ETSI TS 102 221 10.1.1: 0..19).
const MAX_CHANNEL: u8 = 19;
/// SW1 '61': response bytes are available (GET RESPONSE).
const SW1_BYTES_AVAILABLE: u8 = 0x61;
/// The shortest and longest AID (ISO/IEC 7816-4 8.2.1.2: 5 to 16 bytes).
const AID_MIN: usize = 5;
const AID_MAX: usize = 16;
/// The response capacity: 256 data bytes, the status word and two more.
const RESPONSE_MAX: usize = 258 + 2;
/// The data of a short APDU.
const DATA_MAX: usize = 255;

/// The class byte of `cla` on logical channel `channel` (ISO/IEC 7816-4
/// 5.4.1, ETSI TS 102 221 10.1.1): channels 0..3 in b2-b1 of the first
/// interindustry coding, channels 4..19 as 0x40 | (channel - 4) of the further
/// one.  Both keep b8 (the proprietary classes) and b5 (command chaining); the
/// further coding indicates secure messaging (b4-b3 of the first) in b6.  A
/// `cla` in the further coding (b7 set: the client passed the APDU's class
/// for a channel 4..19) has its secure messaging in b6.
fn class_byte(cla: u8, channel: u8) -> u8 {
    const BASIC_KEEP: u8 = 0xBC;
    const PROPRIETARY: u8 = 0x80;
    const CHAINING: u8 = 0x10;
    const BASIC_SECURE_MESSAGING: u8 = 0x0C;
    /// b4-b3 '10': secure messaging, command header not processed (the one
    /// the further coding's b6 stands for)
    const BASIC_SECURE_MESSAGING_HEADER_NOT_PROCESSED: u8 = 0x08;
    const FURTHER: u8 = 0x40;
    const FURTHER_SECURE_MESSAGING: u8 = 0x20;
    const FIRST_FURTHER: u8 = 4;
    const FURTHER_MASK: u8 = 0x0F;
    let further = cla & FURTHER != 0;
    let secure_messaging = cla & if further { FURTHER_SECURE_MESSAGING } else { BASIC_SECURE_MESSAGING } != 0;
    match (channel < FIRST_FURTHER, further) {
        (true, false) => cla & BASIC_KEEP | channel,
        (true, true) => {
            let sm = if secure_messaging { BASIC_SECURE_MESSAGING_HEADER_NOT_PROCESSED } else { 0 };
            cla & (PROPRIETARY | CHAINING) | sm | channel
        }
        (false, _) => {
            let sm = if secure_messaging { FURTHER_SECURE_MESSAGING } else { 0 };
            cla & (PROPRIETARY | CHAINING) | FURTHER | sm | (channel - FIRST_FURTHER) & FURTHER_MASK
        }
    }
}

/// A header byte of a transmit request: the unsigned value, or the signed one
/// of a Java client (-128..=-1 for 0x80..=0xFF).
fn header_byte(v: i32) -> Option<u8> {
    (i32::from(i8::MIN)..=i32::from(u8::MAX)).contains(&v).then_some(v as u8)
}

/// Hex text as bytes; None if odd, longer than `max` bytes or not hex.
fn unhex(s: &[u8], max: usize) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 || s.len() / 2 > max {
        return None;
    }
    let digit = |c: u8| char::from(c).to_digit(16);
    s.chunks_exact(2).map(|p| Some((digit(p[0])? << 4 | digit(p[1])?) as u8)).collect()
}

/// The nonce of a request's counter: the session nonce + counter (big
/// endian, 96 bits).
fn nonce_for(base: &[u8; NONCE_LEN], counter: u32) -> [u8; NONCE_LEN] {
    let mut wide = [0u8; 16];
    wide[16 - NONCE_LEN..].copy_from_slice(base);
    let sum = u128::from_be_bytes(wide).wrapping_add(u128::from(counter)).to_be_bytes();
    let mut nonce = [0u8; NONCE_LEN];
    nonce.copy_from_slice(&sum[16 - NONCE_LEN..]);
    nonce
}

/// The keys of an established session.
struct Keys {
    key: [u8; 16],
    nonce: [u8; NONCE_LEN],
    aad: [u8; AAD_LEN],
    /// the last request's counter
    counter: u32,
}

impl Drop for Keys {
    fn drop(&mut self) {
        self.key.fill(0);
    }
}

/// Where a connection is.
enum Session {
    /// No challenge outstanding.
    Idle,
    /// The challenge with the device random is outstanding.
    Challenged { device_random: [u8; RANDOM_LEN] },
    /// The client proved the password: requests are encrypted.
    Established(Keys),
}

/// The BLE-eSIM engine.
pub(crate) struct Linklan {
    /// the key of the password (of the connection)
    psk: [u8; 32],
    max_frame: usize,
    /// the frames received, not yet complete
    rx: Vec<u8>,
    /// bytes of an oversized frame still to discard
    skip: usize,
    session: Session,
    /// wrong passwords on this connection
    failures: u8,
    /// failures across connections
    lock: PasswordLock,
    /// test hooks: random bytes to use instead of the platform's; no random
    /// numbers at all
    #[cfg(test)]
    rng: alloc::collections::VecDeque<u8>,
    #[cfg(test)]
    rng_fails: bool,
}

impl Linklan {
    /// No session, no password yet (it is fetched at every connection).
    pub(crate) fn new() -> Self {
        Linklan {
            psk: [0; 32],
            max_frame: FRAME_MIN,
            rx: Vec::with_capacity(LENGTH_LEN + MAX_FRAME_IN),
            skip: 0,
            session: Session::Idle,
            failures: 0,
            lock: PasswordLock::default(),
            #[cfg(test)]
            rng: Default::default(),
            #[cfg(test)]
            rng_fails: false,
        }
    }

    fn random(&mut self, buf: &mut [u8]) -> Result<(), RandomError> {
        #[cfg(test)]
        {
            if self.rng_fails {
                return Err(RandomError);
            }
            if !self.rng.is_empty() {
                for b in buf.iter_mut() {
                    *b = self.rng.pop_front().expect("test random bytes");
                }
                return Ok(());
            }
        }
        crypto::random(buf)
    }

    fn set_password(&mut self, password: &str) {
        self.psk = crypto::hmac_sha256(password.as_bytes(), LABEL, &[]);
    }

    #[cfg(test)]
    fn authenticated(&self) -> bool {
        matches!(self.session, Session::Established(_))
    }

    /// tests: forget the failures of earlier connections
    #[cfg(test)]
    fn clear_lock(&mut self) {
        self.lock.clear();
    }

    // ---------------------------------------------------------- transport

    fn send_msg(&self, link: &mut dyn BleLink, m: &[u8]) {
        if m.len() > MAX_MSG_SENT {
            return;
        }
        let mut frame = Vec::with_capacity(LENGTH_LEN + m.len());
        frame.extend_from_slice(&(m.len() as u16).to_be_bytes());
        frame.extend_from_slice(m);
        for chunk in frame.chunks(self.max_frame) {
            link.notify(chunk);
        }
    }

    fn send_error(&self, link: &mut dyn BleLink, error: Error) {
        let mut p = Writer::new();
        p.int(field::frame::ERROR, error as u32);
        self.send_msg(link, &p.into_bytes());
    }

    /// A security reply {3: content}.
    fn send_security(&self, link: &mut dyn BleLink, content: &[u8]) {
        let mut p = Writer::new();
        p.bytes(field::frame::SECURITY, content);
        self.send_msg(link, &p.into_bytes());
    }

    /// A new challenge; none without random numbers (a predictable one would
    /// let a recorded proof be replayed): the client times out.
    fn send_challenge(&mut self, link: &mut dyn BleLink) {
        let mut device_random = [0u8; RANDOM_LEN];
        if self.random(&mut device_random).is_err() {
            self.session = Session::Idle;
            logw!("BLE-eSIM: no random numbers, no challenge");
            return;
        }
        self.session = Session::Challenged { device_random };
        let mut a = Writer::new();
        a.bytes(field::reply::DEVICE_RANDOM, &device_random);
        let mut s = Writer::new();
        s.bytes(field::reply::CHALLENGE, &a.into_bytes());
        self.send_security(link, &s.into_bytes());
    }

    // ----------------------------------------------------------- security

    fn handle_auth(&mut self, link: &mut dyn BleLink, handshake: &[u8]) {
        use field::handshake::*;
        let parsed = get_bytes(handshake, AUTH)
            .and_then(|auth| Some((get_bytes(auth, CLIENT_RANDOM)?, get_bytes(auth, PROOF)?)));
        let Some((client_random, proof)) = parsed.filter(|(c, p)| c.len() == RANDOM_LEN && p.len() == PROOF_LEN) else {
            self.send_error(link, Error::Format);
            return;
        };
        if self.failures >= MAX_FAILURES || self.lock.locked(plat().millis()) {
            self.send_error(link, Error::Locked);
            return;
        }
        let Session::Challenged { device_random } = self.session else {
            // no challenge outstanding: start over
            self.send_challenge(link);
            return;
        };
        self.session = Session::Idle;
        // the session's nonce and AAD: no session without random numbers (the
        // challenge is used up; the client times out)
        let (mut nonce, mut aad) = ([0u8; NONCE_LEN], [0u8; AAD_LEN]);
        if self.random(&mut nonce).and_then(|()| self.random(&mut aad)).is_err() {
            logw!("BLE-eSIM: no random numbers, no session");
            return;
        }
        let zeros = [0u8; PROOF_LEN];
        let randoms = [LABEL, device_random.as_slice(), client_random].concat();
        let mut mac = crypto::hmac_sha256(&self.psk, &randoms, &[]);
        let (mac_key, session_key) = mac.split_at(16);
        let expected = crypto::hmac_sha256(mac_key, client_random, &zeros);
        let diff = expected.iter().zip(proof).fold(0u8, |d, (a, b)| d | (a ^ b));
        let mut session_proof = [0u8; PROOF_LEN];
        if diff != 0 {
            // Wrong password.  Answer with a session config whose proof cannot
            // verify (random, so it reveals nothing about the password): the app
            // then reports a wrong password, as with a real card, instead of a
            // refused handshake.  No session is established.  (Without random
            // numbers the proof stays zeros, which does not verify either.)
            self.failures += 1;
            self.lock.failed(plat().millis());
            logw!("BLE-eSIM: wrong password ({}/{})", self.failures, MAX_FAILURES);
            let _ = self.random(&mut session_proof);
        } else {
            self.failures = 0;
            self.lock.clear();
            let mut key = [0u8; 16];
            key.copy_from_slice(session_key);
            self.session = Session::Established(Keys { key, nonce, aad, counter: 0 });
            session_proof = crypto::hmac_sha256(mac_key, &[nonce.as_slice(), &aad].concat(), &zeros);
        }
        mac.fill(0);

        let mut c = Writer::new();
        c.bytes(field::reply::NONCE, &nonce);
        c.bytes(field::reply::AAD, &aad);
        c.bytes(field::reply::PROOF, &session_proof);
        let mut s = Writer::new();
        s.bytes(field::reply::SESSION, &c.into_bytes());
        self.send_security(link, &s.into_bytes());
        if matches!(self.session, Session::Established(_)) {
            logi!("BLE-eSIM: session established");
        }
    }

    // ---------------------------------------------------------- APDU bridge

    /// One APDU on the card's interface (6F00 if the card could not take it).
    fn apdu(card: &mut dyn BleCard, c: &[u8]) -> Vec<u8> {
        card.transceive(c, RESPONSE_MAX)
    }

    /// The reply of a SCARD request `q`: {1: request, 2: result[, 3 or 4: its data]}.
    fn scard(card: &mut dyn BleCard, q: &[u8], p: &mut Writer) {
        use field::scard;
        let request = get_int(q, scard::REQUEST);
        p.int(scard::REQUEST, request);
        let reply = match ScardRequest::from_u32(request) {
            Some(ScardRequest::Open) => Self::scard_open(card, q).map(|opened| Some((scard::OPENED, opened))),
            Some(ScardRequest::Close) => u8::try_from(get_int(q, scard::CLOSE_CHANNEL))
                .ok()
                .filter(|channel| (1..=MAX_CHANNEL).contains(channel))
                .ok_or(CommandError::BadRequest)
                .and_then(|channel| Self::scard_close(card, channel))
                .map(|()| None),
            Some(ScardRequest::Transmit) => get_bytes(q, scard::TRANSMIT)
                .ok_or(CommandError::BadRequest)
                .and_then(|t| Self::scard_transmit(card, t))
                .map(|response| Some((scard::RESPONSE, response))),
            None => Err(CommandError::BadRequest),
        };
        match reply {
            Ok(data) => {
                p.int(field::result::RESULT, RESULT_OK);
                if let Some((f, d)) = data {
                    p.bytes(f, &d);
                }
            }
            Err(e) => p.int(field::result::RESULT, e as u32),
        }
    }

    /// Close logical channel `channel`.
    fn scard_close(card: &mut dyn BleCard, channel: u8) -> Result<(), CommandError> {
        let close = [CLA, Ins::MANAGE_CHANNEL.0, MANAGE_CHANNEL_CLOSE, channel, 0x00];
        if Self::apdu(card, &close) == Sw::OK.to_bytes() {
            Ok(())
        } else {
            Err(CommandError::Failed)
        }
    }

    /// Open a logical channel and select the AID on it: {1: channel (packed)}.
    fn scard_open(card: &mut dyn BleCard, q: &[u8]) -> Result<Vec<u8>, CommandError> {
        use field::scard;
        // P2 0: the card assigns the channel; Le 1: its number
        const OPEN: [u8; 5] = [CLA, Ins::MANAGE_CHANNEL.0, MANAGE_CHANNEL_OPEN, 0x00, 0x01];
        let aid = get_bytes(q, scard::OPEN).and_then(|o| get_bytes(o, scard::AID)).and_then(|a| unhex(a, AID_MAX));
        let aid = aid.filter(|a| a.len() >= AID_MIN).ok_or(CommandError::BadRequest)?;
        let channel = match Self::apdu(card, &OPEN).as_slice() {
            &[channel, sw1, sw2] if Sw::new(sw1, sw2).is_ok() => channel,
            _ => return Err(CommandError::Failed), // no free channel
        };
        let select =
            [&[class_byte(CLA, channel), Ins::SELECT.0, SELECT_BY_NAME, 0x00, aid.len() as u8][..], &aid].concat();
        let r = Self::apdu(card, &select);
        let selected = match r.len().checked_sub(2) {
            Some(n) => Sw::new(r[n], r[n + 1]).is_ok() || r[n] == SW1_BYTES_AVAILABLE,
            None => false,
        };
        if !selected {
            // the channel is closed again, whatever the card answers
            let _ = Self::scard_close(card, channel);
            return Err(CommandError::BadRequest);
        }
        let mut packed = Writer::new();
        packed.varint(zigzag(i32::from(channel)));
        let mut opened = Writer::new();
        opened.bytes(scard::OPENED_CHANNEL, &packed.into_bytes());
        Ok(opened.into_bytes())
    }

    /// One APDU of a transmit request `t`: {1: SW1, 2: SW2, 3: data}.  A
    /// malformed request, or a header value that is not a byte (signed or
    /// unsigned), is a BadRequest (P3 may be 256: Le '00'; it is read for a
    /// command without data only).
    fn scard_transmit(card: &mut dyn BleCard, t: &[u8]) -> Result<Vec<u8>, CommandError> {
        use field::scard;
        /// The Le of 256 bytes, P3 '00' (ISO/IEC 7816-4 5.1).
        const LE_256: i32 = 256;
        let value = |f: u32| request_int(t, f).map(unzigzag);
        let byte = |f: u32| header_byte(value(f)?).ok_or(CommandError::BadRequest);
        let hex = request_bytes(t, scard::DATA)?;
        let data = unhex(hex, DATA_MAX).ok_or(CommandError::BadRequest)?;
        let channel = u8::try_from(value(scard::CHANNEL)?)
            .ok()
            .filter(|&ch| ch <= MAX_CHANNEL)
            .ok_or(CommandError::BadRequest)?;
        let cla = class_byte(byte(scard::CLA)?, channel);
        let mut c = Vec::with_capacity(5 + data.len());
        c.extend_from_slice(&[cla, byte(scard::INS)?, byte(scard::P1)?, byte(scard::P2)?]);
        if data.is_empty() {
            // case 1/2: P3 = Le
            c.push(match value(scard::P3)? {
                LE_256 => 0,
                v => header_byte(v).ok_or(CommandError::BadRequest)?,
            });
        } else {
            c.push(data.len() as u8); // case 3 (the bridge has a single P3)
            c.extend_from_slice(&data);
        }
        let mut r = Self::apdu(card, &c);
        if r.len() < 2 {
            r = Sw::UNKNOWN.to_bytes().to_vec();
        }
        let (body, sw) = r.split_at(r.len() - 2);
        let mut response = Writer::new();
        response.int(scard::SW1, zigzag(i32::from(sw[0])));
        response.int(scard::SW2, zigzag(i32::from(sw[1])));
        if !body.is_empty() {
            response.bytes(scard::RESPONSE_DATA, body);
        }
        Ok(response.into_bytes())
    }

    fn handle_encrypted(&mut self, link: &mut dyn BleLink, card: &mut dyn BleCard, counter: u32, ct: &[u8]) {
        let Session::Established(keys) = &self.session else {
            self.send_challenge(link); // the client re-handshakes on this challenge
            return;
        };
        let fresh = counter > keys.counter && counter - keys.counter <= MAX_COUNTER_STEP;
        if !fresh || ct.len() < TAG_LEN || ct.len() - TAG_LEN > MAX_FRAME_IN {
            self.send_error(link, Error::Session);
            return;
        }
        let nonce = nonce_for(&keys.nonce, counter);
        let Some(plain) = crypto::aes_ccm_open(&keys.key, &nonce, &keys.aad, ct) else {
            self.send_error(link, Error::Session);
            return;
        };
        if let Session::Established(keys) = &mut self.session {
            keys.counter = counter;
        }
        let cmd = get_int(&plain, field::frame::COMMAND);
        let payload = get_bytes(&plain, field::frame::PAYLOAD).unwrap_or(&[]);
        let mut o = Writer::with_limit(MAX_MSG_OUT);
        match cmd {
            CMD_SCARD => Self::scard(card, payload, &mut o),
            CMD_DEVICE => {
                o.int(field::result::COMMAND, CMD_DEVICE);
                o.int(field::result::RESULT, RESULT_OK);
            }
            _ => {
                o.int(field::result::COMMAND, cmd);
                o.int(field::result::RESULT, CommandError::BadRequest as u32);
            }
        }
        if o.overflowed {
            self.send_error(link, Error::TooLong);
            return;
        }
        let Session::Established(keys) = &self.session else { return };
        let enc = crypto::aes_ccm_seal(&keys.key, &nonce, &keys.aad, &o.into_bytes());
        let mut p = Writer::new();
        p.int(field::frame::COMMAND, CMD_SECURITY);
        p.bytes(field::frame::PAYLOAD, &enc);
        self.send_msg(link, &p.into_bytes());
    }

    fn handle(&mut self, link: &mut dyn BleLink, card: &mut dyn BleCard, m: &[u8]) {
        let Ok(command) = find(m, field::frame::COMMAND) else {
            self.send_error(link, Error::Format);
            return;
        };
        let cmd = match command {
            Some(Value::Int(v)) => v,
            _ => CMD_DEVICE,
        };
        if let (CMD_SECURITY, Some(payload)) = (cmd, get_bytes(m, field::frame::PAYLOAD)) {
            use field::security::*;
            if let Some(handshake) = get_bytes(payload, HANDSHAKE) {
                self.handle_auth(link, handshake);
            } else if let Some(ct) = get_bytes(payload, CIPHERTEXT) {
                self.handle_encrypted(link, card, get_int(payload, COUNTER), ct);
            } else {
                self.send_error(link, Error::Format);
            }
            return;
        }
        // anything in clear (the device-info request) starts a new session
        if self.failures >= MAX_FAILURES {
            self.send_error(link, Error::Locked);
            return;
        }
        self.send_challenge(link);
    }
}

impl BleProtocol for Linklan {
    /// A new session, with the password of the settings in effect.
    fn connected(&mut self, _link: &mut dyn BleLink, card: &mut dyn BleCard, max_frame: usize, _card_present: bool) {
        let settings = card.protocol_settings(Proto::Linklan);
        self.set_password(settings.password());
        self.disconnected();
        self.set_max_frame(max_frame);
    }

    fn set_max_frame(&mut self, max_frame: usize) {
        self.max_frame = max_frame.clamp(FRAME_MIN, FRAME_MAX);
    }

    /// The frames in `data` (they may span writes, and a write may hold several).
    fn rx(&mut self, link: &mut dyn BleLink, card: &mut dyn BleCard, mut data: &[u8]) {
        while !data.is_empty() {
            if self.skip > 0 {
                // the rest of an oversized frame
                let n = data.len().min(self.skip);
                data = &data[n..];
                self.skip -= n;
                continue;
            }
            let n = data.len().min(LENGTH_LEN + MAX_FRAME_IN - self.rx.len());
            self.rx.extend_from_slice(&data[..n]);
            data = &data[n..];
            while let Some(&[hi, lo]) = self.rx.get(..LENGTH_LEN) {
                let len = usize::from(u16::from_be_bytes([hi, lo]));
                if len > MAX_FRAME_IN {
                    self.skip = len - (self.rx.len() - LENGTH_LEN);
                    self.rx.clear(); // resynchronise after the discarded frame
                    self.send_error(link, Error::TooLong);
                    break;
                }
                if self.rx.len() < LENGTH_LEN + len {
                    break;
                }
                let message: Vec<u8> = self.rx.drain(..LENGTH_LEN + len).skip(LENGTH_LEN).collect();
                self.handle(link, card, &message);
            }
        }
    }

    fn disconnected(&mut self) {
        self.rx.clear();
        self.skip = 0;
        self.session = Session::Idle;
        self.failures = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ble::engine::tests::{card, proto_settings, Card, Rec};
    use alloc::string::String;

    /// The client side (tools/linklan_client.py).
    struct Client {
        psk: [u8; 32],
        key: [u8; 16],
        nonce: [u8; 12],
        aad: [u8; 16],
        counter: u32,
        asm: Vec<u8>,
    }

    fn frame(cmd: u32, payload: &[u8]) -> Vec<u8> {
        let mut p = Writer::new();
        p.int(1, cmd);
        if !payload.is_empty() {
            p.bytes(2, payload);
        }
        p.into_bytes()
    }

    fn pbi(field: u32, v: u32) -> Vec<u8> {
        let mut p = Writer::new();
        p.int(field, v);
        p.into_bytes()
    }

    fn pbb(field: u32, d: &[u8]) -> Vec<u8> {
        let mut p = Writer::new();
        p.bytes(field, d);
        p.into_bytes()
    }

    /// A card whose BLE-eSIM password is `password`.
    fn card_pw(password: &str) -> Card {
        Card { linklan: proto_settings("BLE-eSIM-ESP32-1A2B3C", password), ..card() }
    }

    impl Client {
        fn new(password: &str) -> Self {
            Client {
                psk: crypto::hmac_sha256(password.as_bytes(), LABEL, &[]),
                key: [0; 16],
                nonce: [0; 12],
                aad: [0; 16],
                counter: 0,
                asm: Vec::new(),
            }
        }

        /// send a message, the reply message (assembled from the notifications)
        fn send(&mut self, e: &mut Linklan, l: &mut Rec, c: &mut Card, m: &[u8], chunk: usize) -> Vec<u8> {
            let mut w = (m.len() as u16).to_be_bytes().to_vec();
            w.extend_from_slice(m);
            for part in w.chunks(chunk) {
                e.rx(l, c, part);
            }
            assert!(l.frames.iter().all(|f| f.len() <= e.max_frame));
            self.asm.extend(l.take());
            let n = (self.asm[0] as usize) << 8 | self.asm[1] as usize;
            let msg = self.asm[2..2 + n].to_vec();
            self.asm.drain(..2 + n);
            msg
        }

        fn connect(&mut self, e: &mut Linklan, l: &mut Rec, c: &mut Card, cli: [u8; 16]) -> Result<(), Vec<u8>> {
            let r = self.send(e, l, c, &frame(CMD_DEVICE, &pbi(1, 1)), 180);
            let sec = get_bytes(&r, 3).unwrap();
            let dev = get_bytes(get_bytes(sec, 2).unwrap(), 1).unwrap().to_vec();
            let mut lr = LABEL.to_vec();
            lr.extend_from_slice(&dev);
            lr.extend_from_slice(&cli);
            let mac = crypto::hmac_sha256(&self.psk, &lr, &[]);
            let proof = crypto::hmac_sha256(&mac[..16], &cli, &[0; 32]);
            let auth = [pbb(1, &cli), pbb(2, &proof)].concat();
            let r = self.send(e, l, c, &frame(CMD_SECURITY, &pbb(3, &pbb(2, &auth))), 180);
            let Some(sec) = get_bytes(&r, 3) else { return Err(r) };
            let cfg = get_bytes(sec, 3).unwrap();
            let nonce = get_bytes(cfg, 1).unwrap();
            let aad = get_bytes(cfg, 2).unwrap();
            let upd = get_bytes(cfg, 3).unwrap();
            let want = crypto::hmac_sha256(&mac[..16], &[nonce, aad].concat(), &[0; 32]);
            if upd != want {
                return Err(r);
            }
            self.key.copy_from_slice(&mac[16..]);
            self.nonce.copy_from_slice(nonce);
            self.aad.copy_from_slice(aad);
            self.counter = 0;
            Ok(())
        }

        fn request(
            &mut self,
            e: &mut Linklan,
            l: &mut Rec,
            c: &mut Card,
            cmd: u32,
            payload: &[u8],
        ) -> Result<Vec<u8>, Vec<u8>> {
            self.counter += 1;
            let nonce = nonce_for(&self.nonce, self.counter);
            let ct = crypto::aes_ccm_seal(&self.key, &nonce, &self.aad, &frame(cmd, payload));
            let m = frame(CMD_SECURITY, &[pbi(1, self.counter), pbb(2, &ct)].concat());
            let r = self.send(e, l, c, &m, 180);
            match get_bytes(&r, 2) {
                Some(enc) => Ok(crypto::aes_ccm_open(&self.key, &nonce, &self.aad, enc).unwrap()),
                None => Err(r),
            }
        }

        fn transmit(&mut self, e: &mut Linklan, l: &mut Rec, c: &mut Card, ch: i32, apdu: &[u8]) -> Vec<u8> {
            let data = if apdu.len() > 5 { &apdu[5..] } else { &[][..] };
            let hex: String = data.iter().map(|b| std::format!("{b:02X}")).collect();
            let mut t = Vec::new();
            for (f, v) in [
                (1, ch),
                (2, i32::from(apdu[0])),
                (3, i32::from(apdu[1])),
                (4, i32::from(apdu[2])),
                (5, i32::from(apdu[3])),
                (6, i32::from(apdu[4])),
            ] {
                if v != 0 {
                    t.extend(pbi(f, zigzag(v)));
                }
            }
            if !data.is_empty() {
                t.extend(pbb(7, hex.as_bytes()));
            }
            let r = self.request(e, l, c, CMD_SCARD, &[pbi(1, 3), pbb(4, &t)].concat()).unwrap();
            let inner = get_bytes(&r, 4).unwrap();
            let mut out = get_bytes(inner, 3).unwrap_or(&[]).to_vec();
            out.push(unzigzag(get_int(inner, 1)) as u8);
            out.push(unzigzag(get_int(inner, 2)) as u8);
            out
        }
    }

    #[test]
    fn protobuf_helpers() {
        assert_eq!(zigzag(0), 0);
        assert_eq!(zigzag(1), 2);
        assert_eq!(zigzag(-1), 1);
        assert_eq!(zigzag(-3), 5);
        assert_eq!((zigzag(i32::MAX), zigzag(i32::MIN)), (u32::MAX - 1, u32::MAX));
        assert_eq!(unzigzag(5), -3);
        assert_eq!(unzigzag(2), 1);
        assert_eq!(unzigzag(u32::MAX), i32::MIN);
        assert_eq!(class_byte(0x80, 1), 0x81);
        assert_eq!(class_byte(0x80, 5), 0xC1);
        assert_eq!(class_byte(0x83, 0), 0x80);
        assert_eq!(class_byte(0x00, 25), 0x45);
        // command chaining and secure messaging on the further channels
        assert_eq!((class_byte(0x10, 1), class_byte(0x10, 4), class_byte(0x90, 4)), (0x11, 0x50, 0xD0));
        assert_eq!((class_byte(0x0C, 2), class_byte(0x08, 4), class_byte(0x84, 6)), (0x0E, 0x60, 0xE2));
        assert_eq!(class_byte(0xFF, 19), 0xFF);
        let m = [0x08, 0x96, 0x01, 0x12, 0x02, 0xAA, 0xBB, 0x19, 1, 2, 3, 4, 5, 6, 7, 8, 0x25, 1, 2, 3, 4, 0x08, 0x05];
        assert_eq!(get_int(&m, 1), 5); // the last occurrence
        assert_eq!(get_bytes(&m, 2), Some(&[0xAA, 0xBB][..]));
        assert!(get_bytes(&m, 1).is_none());
        assert_eq!(get_int(&m, 2), 0);
        assert_eq!(find(&m, 9), Ok(None));
        assert_eq!(find(&[0x12, 0x05, 0x00], 1), Err(Malformed));
        assert_eq!(find(&[0x0B], 1), Err(Malformed)); // wire type 3
        assert_eq!(find(&[0x08, 0x80], 1), Err(Malformed));
        assert_eq!(find(&[0x08, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x01], 1), Err(Malformed));
        // 32 bits at most: a fifth byte above 0x0F is 2^32 or more
        assert_eq!(find(&[0x08, 0xFF, 0xFF, 0xFF, 0xFF, 0x0F], 1), Ok(Some(Value::Int(u32::MAX))));
        assert_eq!(find(&[0x08, 0x80, 0x80, 0x80, 0x80, 0x10], 1), Err(Malformed));
        // review: but another field's varint is skipped up to 64 bits (2^32 was Malformed)
        let unknown = [0x08, 0x80, 0x80, 0x80, 0x80, 0x10, 0x10, 0x05];
        assert_eq!(find(&unknown, 2), Ok(Some(Value::Int(5))));
        assert_eq!(get_int(&unknown, 2), 5);
        let max = [0x08, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x01];
        assert_eq!(find(&max, 2), Ok(None));
        let mut beyond = max;
        beyond[10] = 0x02; // 2^64
        assert_eq!(find(&beyond, 2), Err(Malformed));
        let mut eleven = max.to_vec();
        eleven[10] = 0x81;
        eleven.push(0x00);
        assert_eq!(find(&eleven, 2), Err(Malformed));
        // keys and lengths stay 32-bit
        assert_eq!(find(&[0x80, 0x80, 0x80, 0x80, 0x10, 0x00], 2), Err(Malformed));
        assert_eq!(find(&[0x12, 0x80, 0x80, 0x80, 0x80, 0x10], 1), Err(Malformed));
        assert_eq!(find(&[0x09, 1, 2, 3], 1), Err(Malformed)); // a short fixed64
        let mut p = Writer::with_limit(4);
        p.bytes(1, &[1, 2]);
        assert!(!p.overflowed);
        p.byte(0);
        assert!(p.overflowed && p.b.len() == 4);
        assert_eq!(unhex(b"a0Ff", 2), Some(std::vec![0xA0, 0xFF]));
        assert_eq!(unhex(b"a0F", 2), None);
        assert_eq!(unhex(b"a0FF00", 2), None);
        assert_eq!(unhex(b"g0", 2), None);
        assert_eq!(unhex(b"", 2), Some(Vec::new()));
        assert_eq!(nonce_for(&[0xFF; 12], 1), [0; 12]);
        assert_eq!(nonce_for(&[0; 12], 0x01020304)[8..], [1, 2, 3, 4]);
        let mut n = [0u8; 12];
        n[11] = 0xFF;
        assert_eq!(nonce_for(&n, 1)[10..], [1, 0]);
    }

    #[test]
    fn session() {
        crate::platform::testing::init();
        let mut e = Linklan::new();
        let (mut l, mut c) = (Rec::default(), card_pw("482916"));
        for mf in [182, 20] {
            e.connected(&mut l, &mut c, mf, true);
            let mut cl = Client::new("482916");
            cl.connect(&mut e, &mut l, &mut c, [7; 16]).unwrap();
            assert!(e.authenticated());
            // the device request inside the session
            assert_eq!(cl.request(&mut e, &mut l, &mut c, CMD_DEVICE, &pbi(1, 1)).unwrap(), [0x08, 0x00, 0x10, 0x00]);
            // open a channel on the ISD-R
            let r = cl
                .request(
                    &mut e,
                    &mut l,
                    &mut c,
                    CMD_SCARD,
                    &[pbi(1, 1), pbb(2, &pbb(1, b"A0000005591010FFFFFFFF8900000100"))].concat(),
                )
                .unwrap();
            assert_eq!(r, [0x08, 0x01, 0x10, 0x00, 0x1A, 0x03, 0x0A, 0x01, 0x02]);
            let n = c.apdus.len();
            assert_eq!(c.apdus[n - 2], [0x00, 0x70, 0x00, 0x00, 0x01]);
            assert_eq!(c.apdus[n - 1][..5], [0x01, 0xA4, 0x04, 0x00, 0x10]);
            // APDUs, a long answer
            let r = cl.transmit(&mut e, &mut l, &mut c, 1, &hex::decode("80E2910006BF3E035C015A").unwrap());
            assert_eq!(r, hex::decode("BF3E035C015A9000").unwrap());
            assert_eq!(*c.apdus.last().unwrap(), hex::decode("81E2910006BF3E035C015A").unwrap());
            let r = cl.transmit(&mut e, &mut l, &mut c, 5, &hex::decode("80CA000000").unwrap());
            assert_eq!(r.len(), 258);
            assert_eq!(*c.apdus.last().unwrap(), [0xC1, 0xCA, 0x00, 0x00, 0x00]);
            // a card without an answer: 6F00
            assert_eq!(cl.transmit(&mut e, &mut l, &mut c, 0, &hex::decode("00EE000000").unwrap()), [0x6F, 0x00]);
            // close
            let r = cl.request(&mut e, &mut l, &mut c, CMD_SCARD, &[pbi(1, 2), pbi(3, 1)].concat()).unwrap();
            assert_eq!(r, [0x08, 0x02, 0x10, 0x00]);
            assert_eq!(*c.apdus.last().unwrap(), [0x00, 0x70, 0x80, 0x01, 0x00]);
            // unknown command, unknown SCARD request, bad channel, bad AID
            assert_eq!(cl.request(&mut e, &mut l, &mut c, 7, &[]).unwrap(), [0x08, 0x07, 0x10, 0x02]);
            assert_eq!(cl.request(&mut e, &mut l, &mut c, CMD_SCARD, &pbi(1, 9)).unwrap(), [0x08, 0x09, 0x10, 0x02]);
            for ch in [20, -1] {
                let t = pbi(1, zigzag(ch));
                let r = cl.request(&mut e, &mut l, &mut c, CMD_SCARD, &[pbi(1, 3), pbb(4, &t)].concat()).unwrap();
                assert_eq!(r, [0x08, 0x03, 0x10, 0x02]);
            }
            assert_eq!(
                cl.request(&mut e, &mut l, &mut c, CMD_SCARD, &[pbi(1, 1), pbb(2, &pbb(1, b"A0000005"))].concat())
                    .unwrap(),
                [0x08, 0x01, 0x10, 0x02]
            );
            // an AID that does not select: the channel is closed again
            let r = cl
                .request(&mut e, &mut l, &mut c, CMD_SCARD, &[pbi(1, 1), pbb(2, &pbb(1, b"B0000005591010"))].concat())
                .unwrap();
            assert_eq!(r, [0x08, 0x01, 0x10, 0x02]);
            assert_eq!(*c.apdus.last().unwrap(), [0x00, 0x70, 0x80, 0x01, 0x00]);
        }
        assert!(c.rmax.iter().all(|&m| m == 260));
    }

    #[test]
    fn wrong_password_replay_and_framing() {
        crate::platform::testing::init();
        let mut e = Linklan::new();
        let (mut l, mut c) = (Rec::default(), card_pw("482916"));
        e.connected(&mut l, &mut c, 182, true);
        for _ in 0..3 {
            let mut cl = Client::new("000000");
            assert!(cl.connect(&mut e, &mut l, &mut c, [1; 16]).is_err());
            // no session: an encrypted request is answered with a challenge
            let r = cl.send(&mut e, &mut l, &mut c, &frame(CMD_SECURITY, &[pbi(1, 1), pbb(2, &[0; 20])].concat()), 180);
            assert!(get_bytes(get_bytes(&r, 3).unwrap(), 2).is_some());
        }
        // locked on this connection
        let mut cl = Client::new("482916");
        let r = cl.send(&mut e, &mut l, &mut c, &frame(CMD_DEVICE, &pbi(1, 1)), 180);
        assert_eq!(r, [0x28, Error::Locked as u8]);
        // and, for 10 s, on a new connection as well (the right password does not help)
        e.connected(&mut l, &mut c, 182, true);
        assert!(Client::new("482916").connect(&mut e, &mut l, &mut c, [2; 16]).is_err());
        crate::platform::testing::advance(10_000);
        e.connected(&mut l, &mut c, 182, true);
        cl.connect(&mut e, &mut l, &mut c, [2; 16]).unwrap();
        // a replayed counter / a tampered ciphertext end in error 5
        cl.request(&mut e, &mut l, &mut c, CMD_DEVICE, &[]).unwrap();
        cl.counter -= 1;
        assert_eq!(cl.request(&mut e, &mut l, &mut c, CMD_DEVICE, &[]).unwrap_err(), [0x28, 5]);
        cl.counter += 1001;
        assert_eq!(cl.request(&mut e, &mut l, &mut c, CMD_DEVICE, &[]).unwrap_err(), [0x28, 5]);
        cl.counter -= 996;
        let nonce = nonce_for(&cl.nonce, cl.counter);
        let mut ct = crypto::aes_ccm_seal(&cl.key, &nonce, &cl.aad, &frame(CMD_DEVICE, &[]));
        ct[0] ^= 1;
        let r = cl.send(&mut e, &mut l, &mut c, &frame(CMD_SECURITY, &[pbi(1, cl.counter), pbb(2, &ct)].concat()), 180);
        assert_eq!(r, [0x28, 5]);
        let r = cl.send(
            &mut e,
            &mut l,
            &mut c,
            &frame(CMD_SECURITY, &[pbi(1, cl.counter), pbb(2, &[1, 2, 3])].concat()),
            180,
        );
        assert_eq!(r, [0x28, 5]);
        assert!(cl.request(&mut e, &mut l, &mut c, CMD_DEVICE, &[]).is_ok());
        // format errors
        assert_eq!(cl.send(&mut e, &mut l, &mut c, &[0x0B], 180), [0x28, 2]);
        assert_eq!(cl.send(&mut e, &mut l, &mut c, &frame(CMD_SECURITY, &pbi(7, 1)), 180), [0x28, 2]);
        assert_eq!(cl.send(&mut e, &mut l, &mut c, &frame(CMD_SECURITY, &pbb(3, &pbi(1, 1))), 180), [0x28, 2]);
        // an auth without a challenge outstanding: a new challenge
        let r = cl.send(
            &mut e,
            &mut l,
            &mut c,
            &frame(CMD_SECURITY, &pbb(3, &pbb(2, &[pbb(1, &[0; 16]), pbb(2, &[0; 32])].concat()))),
            180,
        );
        assert!(get_bytes(&r, 3).is_some());
        assert!(!e.authenticated());
        // an oversized frame is refused and the stream resynchronises
        e.rx(&mut l, &mut c, &[0x13, 0x88]);
        e.rx(&mut l, &mut c, &[0; 30]);
        assert_eq!(l.take(), [0, 2, 0x28, 3]);
        e.rx(&mut l, &mut c, &[0; 4970]);
        assert!(l.frames.is_empty());
        cl.connect(&mut e, &mut l, &mut c, [3; 16]).unwrap();
        // a message in one-byte writes, two messages in one write
        let m = frame(CMD_DEVICE, &pbi(1, 1));
        let r = cl.send(&mut e, &mut l, &mut c, &m, 1);
        assert!(get_bytes(&r, 3).is_some());
        let mut w = Vec::new();
        for _ in 0..2 {
            w.extend_from_slice(&(m.len() as u16).to_be_bytes());
            w.extend_from_slice(&m);
        }
        e.rx(&mut l, &mut c, &w);
        assert_eq!(l.frames.len(), 2);
        e.disconnected();
        assert!(!e.authenticated());
    }

    /// A SCARD request that is malformed, or whose values are not bytes (a
    /// channel to close: 1 to 19), is a BadRequest and sends nothing to the
    /// card; P3 256 is Le '00'.
    #[test]
    fn strict_scard_requests() {
        crate::platform::testing::init();
        let mut e = Linklan::new();
        let (mut l, mut c) = (Rec::default(), card_pw("482916"));
        e.connected(&mut l, &mut c, 182, true);
        let mut cl = Client::new("482916");
        cl.connect(&mut e, &mut l, &mut c, [9; 16]).unwrap();
        let mut transmit = |cl: &mut Client, e: &mut Linklan, c: &mut Card, t: &[u8]| {
            cl.request(e, &mut l, c, CMD_SCARD, &[pbi(1, 3), pbb(4, t)].concat()).unwrap()
        };
        let bad = [0x08, 0x03, 0x10, 0x02];
        // a truncated varint at the end of the transmit request
        assert_eq!(transmit(&mut cl, &mut e, &mut c, &[&pbi(3, zigzag(0xCA))[..], &[0x10, 0x80]].concat()), bad);
        // INS 257, P1 -129 (below a signed byte), CLA 256; data as an integer
        for t in [pbi(3, zigzag(257)), pbi(4, zigzag(-129)), pbi(2, zigzag(256)), pbi(7, 1), pbi(6, zigzag(257))] {
            assert_eq!(transmit(&mut cl, &mut e, &mut c, &t), bad, "{t:02X?}");
        }
        assert!(c.apdus.is_empty(), "nothing reached the card");
        // P3 256: Le '00'
        let t = [pbi(2, zigzag(0x80)), pbi(3, zigzag(0xCA)), pbi(6, zigzag(256))].concat();
        let r = transmit(&mut cl, &mut e, &mut c, &t);
        assert_eq!(c.apdus.last().unwrap(), &[0x80, 0xCA, 0x00, 0x00, 0x00]);
        assert_eq!(get_bytes(get_bytes(&r, 4).unwrap(), 3).unwrap().len(), 256);
        // close: channel 0, 20 and 257 are not channels to close
        let n = c.apdus.len();
        for ch in [0, 20, 257] {
            let r = cl.request(&mut e, &mut l, &mut c, CMD_SCARD, &[pbi(1, 2), pbi(3, ch)].concat()).unwrap();
            assert_eq!(r, [0x08, 0x02, 0x10, 0x02], "close {ch}");
        }
        assert_eq!(c.apdus.len(), n);
    }

    /// review: the header values of a transmit request are bytes as a Java
    /// client (the vendor app) sends them, signed (-128..=-1 for 0x80..=0xFF),
    /// or unsigned; P3 is only read for a command without data (case 3: the
    /// data's length)
    #[test]
    fn signed_header_bytes() {
        crate::platform::testing::init();
        let mut e = Linklan::new();
        let (mut l, mut c) = (Rec::default(), card_pw("482916"));
        e.connected(&mut l, &mut c, 182, true);
        let mut cl = Client::new("482916");
        cl.connect(&mut e, &mut l, &mut c, [9; 16]).unwrap();
        let mut transmit = |cl: &mut Client, e: &mut Linklan, c: &mut Card, t: &[u8]| {
            cl.request(e, &mut l, c, CMD_SCARD, &[pbi(1, 3), pbb(4, t)].concat()).unwrap()
        };
        // 80 E2 91 00 06 BF3E035C015A with (byte) 0x80, (byte) 0xE2, (byte) 0x91
        let signed = |v: u8| zigzag(i32::from(v as i8));
        let header = [pbi(2, signed(0x80)), pbi(3, signed(0xE2)), pbi(4, signed(0x91))].concat();
        let t = [&header[..], &pbi(6, zigzag(6)), &pbb(7, b"BF3E035C015A")].concat();
        let r = transmit(&mut cl, &mut e, &mut c, &t);
        assert_eq!(get_int(&r, 2), 0, "not a BadRequest");
        assert_eq!(c.apdus.last().unwrap(), &hex::decode("80E2910006BF3E035C015A").unwrap());
        // case 3: P3 is not read (the bridge has a single P3: the data's length)
        let t = [&header[..], &pbi(6, zigzag(300)), &pbb(7, b"BF3E035C015A")].concat();
        assert_eq!(get_int(&transmit(&mut cl, &mut e, &mut c, &t), 2), 0);
        assert_eq!(c.apdus.len(), 2);
        // case 2: a signed P3, Le 0xFF
        let t = [pbi(2, signed(0x80)), pbi(3, signed(0xCA)), pbi(6, signed(0xFF))].concat();
        transmit(&mut cl, &mut e, &mut c, &t);
        assert_eq!(c.apdus.last().unwrap(), &[0x80, 0xCA, 0x00, 0x00, 0xFF]);
    }

    /// review: a class byte already coded for its channel (the client passes
    /// the APDU's CLA) keeps its secure messaging and chaining, those of the
    /// further coding when b7 is set
    #[test]
    fn class_byte_of_a_coded_class() {
        // further coding in, channels 4..19 out: as given
        assert_eq!(class_byte(0xDF, 19), 0xDF); // chaining, channel 19 (was 0xFF: SM from the channel bits)
        assert_eq!(class_byte(0xE0, 4), 0xE0); // secure messaging, channel 4 (was 0xC0)
        assert_eq!(class_byte(0x50, 7), 0x53);
        // further coding in, channels 0..3 out: SM as b4-b3 '10' (TS 102 221 10.1.1)
        assert_eq!(class_byte(0xE0, 1), 0x89); // was 0xA1
        assert_eq!(class_byte(0x5F, 2), 0x12);
    }

    /// Without random numbers there is no challenge and no session (a
    /// predictable challenge or nonce would defeat the proofs).
    #[test]
    fn no_random_no_session() {
        crate::platform::testing::init();
        let mut e = Linklan::new();
        let (mut l, mut c) = (Rec::default(), card_pw("482916"));
        e.connected(&mut l, &mut c, 182, true);
        e.rng_fails = true;
        let m = frame(CMD_DEVICE, &pbi(1, 1));
        e.rx(&mut l, &mut c, &[&(m.len() as u16).to_be_bytes()[..], &m].concat());
        assert!(l.frames.is_empty() && matches!(e.session, Session::Idle), "no challenge");
        // a challenge made, then no random numbers for the session's nonce
        e.rng_fails = false;
        let mut cl = Client::new("482916");
        let r = cl.send(&mut e, &mut l, &mut c, &m, 180);
        let device_random = get_bytes(get_bytes(get_bytes(&r, 3).unwrap(), 2).unwrap(), 1).unwrap().to_vec();
        let cli = [5u8; 16];
        let mac = crypto::hmac_sha256(&cl.psk, &[LABEL, &device_random, &cli].concat(), &[]);
        let proof = crypto::hmac_sha256(&mac[..16], &cli, &[0; 32]);
        let auth = [pbb(1, &cli), pbb(2, &proof)].concat();
        e.rng_fails = true;
        let w = frame(CMD_SECURITY, &pbb(3, &pbb(2, &auth)));
        e.rx(&mut l, &mut c, &[&(w.len() as u16).to_be_bytes()[..], &w].concat());
        assert!(l.frames.is_empty() && !e.authenticated(), "no session");
        assert_eq!(e.failures, 0, "not a wrong password");
    }

    /// Differential vectors from the C library (testdata/ble/llble.txt, made
    /// by testdata/ble/gen.py): the C engine's notifications with the same
    /// random bytes and the same fake card.
    #[test]
    fn differential_c() {
        crate::platform::testing::init();
        let text = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/ble/llble.txt"));
        let mut e = Linklan::new();
        let (mut l, mut c) = (Rec::default(), card());
        let mut n = 0;
        // the C engine takes the password when it is set; this one at every
        // connection, from the settings: both are given it
        let password = |e: &mut Linklan, c: &mut Card, pw: &str| {
            e.set_password(pw);
            c.linklan = proto_settings("", pw);
        };
        for line in text.lines() {
            let f: Vec<&str> = line.split_whitespace().collect();
            match f.first().copied() {
                Some("init") => {
                    e = Linklan::new();
                    password(&mut e, &mut c, f.get(1).copied().unwrap_or(""));
                }
                Some("password") => password(&mut e, &mut c, f.get(1).copied().unwrap_or("")),
                Some("connect") => {
                    e.clear_lock(); // the C engine has no lockout across connections
                    e.connected(&mut l, &mut c, f[1].parse().unwrap(), true)
                }
                Some("disconnect") => e.disconnected(),
                Some("mtu") => e.set_max_frame(f[1].parse().unwrap()),
                Some("rand") => e.rng.extend(hex::decode(f[1]).unwrap()),
                Some("w") => {
                    e.rx(&mut l, &mut c, &hex::decode(f[1]).unwrap());
                    let got: Vec<String> = l.frames.drain(..).map(hex::encode).collect();
                    let want: Vec<String> = f[3..].iter().map(|s| s.to_lowercase()).collect();
                    assert_eq!(got, want, "{line}");
                    assert_eq!(e.authenticated(), f[2] == "1", "{line}");
                    assert!(e.rng.is_empty(), "random bytes used as by C: {line}");
                    n += 1;
                }
                _ => {}
            }
        }
        assert!(n > 20, "{n} vectors");
    }
}

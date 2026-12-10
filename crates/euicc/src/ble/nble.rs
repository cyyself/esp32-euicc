//! "NBLE" BLE management protocol as used by 9eSIM cards and understood by
//! NekokoLPA2 (lib/adapter/ble/nble_sim_adapter.dart), so the app can manage
//! the eUICC over Bluetooth LE while a phone uses it through its SIM contacts.
//!
//! GATT: Nordic UART service 6E400001-B5A3-F393-E0A9-E50E24DCCA9E,
//! write 6E400002 (app -> card), notify 6E400003 (card -> app).
//! Advertised name and password: [`crate::ble`] ("9eSIM" + 6 hex digits, the
//! only form NekokoLPA2 lists).
//!
//! Authentication: the card notifies E0 || 3DES-ECB(K, block16); the app
//! decrypts, increments the little-endian counter in bytes 7..8, re-encrypts
//! and writes E0 || block.  K = (last 2 name chars + 6-hex password) x 3 ||
//! 00000000 (2-key 3DES).  Default password: the 6-char name suffix reversed.
//!
//! APDUs: payload counter || APDU || sum16 (big endian) split into frames
//! with a header byte (0x20 = last) | sequence (5 bits); answers use the same
//! framing with the request's counter.  They go to the card's BLE host
//! interface ([`BleCard`]), which also gives the name and password and stores
//! the rename command's ones; notifications and the re-advertising after a
//! rename go through [`BleLink`].

use alloc::string::String;
use alloc::vec::Vec;
use core::ops::Range;

use super::engine::{BleCard, BleLink, BleProtocol, PasswordLock};
use super::Proto;
use crate::apdu::Sw;
use crate::crypto;
use crate::platform::{plat, RandomError};
use crate::{logi, logw};

/// A short command APDU: header, P3, 255 data bytes, Le.
const MAX_APDU: usize = 5 + 255 + 1;
/// The longest response passed on.
const MAX_RESP: usize = 600;
/// Failed handshakes per connection.
const MAX_FAILURES: u8 = 3;
/// A request: counter, APDU, checksum.
const REQUEST_MAX: usize = 1 + MAX_APDU + 2;
/// The shortest request: counter, an APDU header (4 bytes), checksum.
const REQUEST_MIN: usize = 1 + 4 + 2;
/// The notification sizes the engine uses (frame header + data).
const FRAME_MIN: usize = 8;
const FRAME_MAX: usize = 244;
/// The size before the ATT MTU is known (23 - 3).
const FRAME_DEFAULT: usize = 20;

/// Handshake messages (the challenge, the client's proof, the answer) start
/// with this byte.
const HANDSHAKE: u8 = 0xE0;
/// The challenge: two 3DES blocks.
const CHALLENGE_LEN: usize = 16;
/// The challenge's counter, which the client increments (little endian).
const CHALLENGE_COUNTER: Range<usize> = 7..9;
/// The handshake answers: the proof verifies / it does not (as 9eSIM cards).
const PROOF_OK: Sw = Sw::OK;
const PROOF_WRONG: Sw = Sw::INCORRECT_P1P2;
/// The rename command's answer when the new name cannot be stored.
const NOT_STORED: Sw = Sw::MEMORY_PROBLEM;

/// Frame header: the last frame of a message.
const LAST_FRAME: u8 = 0x20;
/// Frame header: the frame's sequence number.
const SEQUENCE: u8 = 0x1F;

/// The commands of the 9eSIM writer the engine answers itself.
mod vendor {
    /// CLA of the mode commands.
    pub(crate) const CLA_MODE: u8 = 0xFE;
    /// Get the mode: answered "eUICC".
    pub(crate) const INS_GET_MODE: u8 = 0x0D;
    /// Set the mode: always eUICC here.
    pub(crate) const INS_SET_MODE: u8 = 0x0C;
    /// The mode answered: eUICC.
    pub(crate) const MODE_EUICC: u8 = 0x02;
    /// CLA INS of the idle ping.
    pub(crate) const IDLE_PING: [u8; 2] = [0x99, 0x98];
    /// Rename / new password: CLA 30 or 80, INS 27, then P3 = 9 and the
    /// marker 111111 before the name's digits (3 bytes) and the password (3).
    pub(crate) const CLA_RENAME: [u8; 2] = [0x30, 0x80];
    pub(crate) const INS_RENAME: u8 = 0x27;
    pub(crate) const RENAME_LEN: usize = 14;
    pub(crate) const RENAME_MARKER: [u8; 4] = [0x09, 0x11, 0x11, 0x11];
    /// Where the marker, the name's digits and the password are.
    pub(crate) const MARKER_AT: usize = 4;
    pub(crate) const DIGITS_AT: usize = 8;
    pub(crate) const PASSWORD_AT: usize = 11;
    /// The new name's digits and the password: bytes of 2 hex digits each.
    pub(crate) const DIGIT_BYTES: usize = 3;
}

/// Where a connection is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Session {
    /// No connection, or no challenge could be made (no random numbers):
    /// writes are ignored.
    Disconnected,
    /// The challenge (in clear) is outstanding; `failures` wrong proofs on
    /// this connection.
    Challenged { challenge: [u8; CHALLENGE_LEN], failures: u8 },
    /// The client proved the password: its messages are requests.
    Authenticated,
}

/// The 9eSIM engine.
pub(crate) struct Nble {
    /// the 3DES key of the connection
    key: [u8; 16],
    session: Session,
    /// failures across connections
    lock: PasswordLock,
    max_frame: usize,
    /// the request being received
    request: Vec<u8>,
    next_seq: u8,
    /// Swallowing the rest of an oversized request, then answering it with
    /// this counter.  (A frame with sequence 0 ends it, as does the end of
    /// the connection.)
    overflow: Option<u8>,
    /// test hooks: random bytes to use instead of the platform's; no random
    /// numbers at all
    #[cfg(test)]
    rng: alloc::collections::VecDeque<u8>,
    #[cfg(test)]
    rng_fails: bool,
}

fn clamp_frame(max_frame: usize) -> usize {
    max_frame.clamp(FRAME_MIN, FRAME_MAX)
}

/// The checksum of a request and an answer: the bytes' sum, 16 bits.
fn sum16(d: &[u8]) -> u16 {
    d.iter().fold(0u16, |s, &b| s.wrapping_add(u16::from(b)))
}

/// 3DES-ECB (2-key) of whole blocks, in place.
fn des_ecb(key: &[u8; 16], encrypt: bool, b: &mut [u8]) {
    const BLOCK: usize = 8;
    for block in b.chunks_exact_mut(BLOCK) {
        // ECB == CBC with a zero IV, block by block; a 16-byte key and whole
        // blocks: it cannot fail
        let _ = crypto::des_cbc(key, encrypt, block);
    }
}

/// A hex digit's value; 0 for anything else (as 9eSIM cards derive the key).
fn nibble(c: u8) -> u8 {
    char::from(c).to_digit(16).map_or(0, |d| d as u8)
}

/// `bytes` as upper-case hex digits.
fn hex_upper(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    bytes.iter().flat_map(|&b| [HEX[usize::from(b >> 4)], HEX[usize::from(b & 0x0F)]]).map(char::from).collect()
}

/// The handshake answer of `sw`.
fn handshake_answer(sw: Sw) -> [u8; 3] {
    let [sw1, sw2] = sw.to_bytes();
    [HANDSHAKE, sw1, sw2]
}

impl Nble {
    /// No connection.  (The key is derived from the current name and password
    /// at every connection.)
    pub(crate) fn new() -> Self {
        Nble {
            key: [0; 16],
            session: Session::Disconnected,
            lock: PasswordLock::default(),
            max_frame: FRAME_DEFAULT,
            request: Vec::with_capacity(REQUEST_MAX),
            next_seq: 0,
            overflow: None,
            #[cfg(test)]
            rng: Default::default(),
            #[cfg(test)]
            rng_fails: false,
        }
    }

    /// The advertised name.
    fn name(card: &mut dyn BleCard) -> String {
        card.protocol_settings(Proto::NineEsim).name().into()
    }

    #[cfg(test)]
    fn authenticated(&self) -> bool {
        self.session == Session::Authenticated
    }

    /// tests: forget the failures of earlier connections
    #[cfg(test)]
    fn clear_lock(&mut self) {
        self.lock.clear();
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

    fn derive_key(&mut self, card: &mut dyn BleCard) {
        // authBase = the last 2 name characters + the password: 8 hex digits = 4 bytes
        let settings = card.protocol_settings(Proto::NineEsim);
        let name = settings.name().as_bytes();
        let mut base = [0u8; 8];
        match name.len().checked_sub(2) {
            Some(i) => base[..2].copy_from_slice(&name[i..]),
            None => base[..2].copy_from_slice(b"00"),
        }
        for (b, &c) in base[2..].iter_mut().zip(settings.password().as_bytes()) {
            *b = c;
        }
        let mut digits = [0u8; 4];
        for (v, pair) in digits.iter_mut().zip(base.chunks_exact(2)) {
            *v = nibble(pair[0]) << 4 | nibble(pair[1]);
        }
        for part in self.key[..12].chunks_exact_mut(digits.len()) {
            part.copy_from_slice(&digits);
        }
        self.key[12..].fill(0);
    }

    /// A new challenge; `failures` wrong proofs so far on this connection.
    /// None without random numbers (a predictable challenge would let a
    /// recorded proof be replayed): the client times out.
    fn send_challenge(&mut self, link: &mut dyn BleLink, failures: u8) {
        let mut challenge = [0u8; CHALLENGE_LEN];
        if self.random(&mut challenge).is_err() {
            self.session = Session::Disconnected;
            logw!("BLE: no random numbers, no challenge");
            return;
        }
        let mut frame = [HANDSHAKE; 1 + CHALLENGE_LEN];
        frame[1..].copy_from_slice(&challenge);
        des_ecb(&self.key, true, &mut frame[1..]);
        link.notify(&frame);
        self.session = Session::Challenged { challenge, failures };
    }

    fn handshake(&mut self, link: &mut dyn BleLink, d: &[u8]) {
        let Session::Challenged { challenge, failures } = self.session else { return };
        let Some(proof) = d.get(1..1 + CHALLENGE_LEN) else {
            link.notify(&handshake_answer(PROOF_WRONG));
            return;
        };
        if failures >= MAX_FAILURES || self.lock.locked(plat().millis()) {
            // no more proofs on this connection, or a lockout after wrong
            // passwords on earlier ones: the proof is not even checked
            link.notify(&handshake_answer(PROOF_WRONG));
            return;
        }
        let mut p = [0u8; CHALLENGE_LEN];
        p.copy_from_slice(proof);
        des_ecb(&self.key, false, &mut p);
        let counter =
            |b: &[u8; CHALLENGE_LEN]| u16::from_le_bytes([b[CHALLENGE_COUNTER.start], b[CHALLENGE_COUNTER.end - 1]]);
        let (before, after) = (..CHALLENGE_COUNTER.start, CHALLENGE_COUNTER.end..);
        let rest_same = p[before] == challenge[before] && p[after.clone()] == challenge[after];
        if rest_same && counter(&p) == counter(&challenge).wrapping_add(1) {
            self.session = Session::Authenticated;
            self.lock.clear();
            link.notify(&handshake_answer(PROOF_OK));
            logi!("BLE: client authenticated");
        } else {
            logw!("BLE: authentication failed (wrong password)");
            link.notify(&handshake_answer(PROOF_WRONG));
            // let the app retry with another password, a few times per connection
            let failures = failures + 1;
            self.lock.failed(plat().millis());
            if failures < MAX_FAILURES {
                self.send_challenge(link, failures);
            } else {
                self.session = Session::Challenged { challenge, failures };
            }
        }
    }

    /// An answer: counter || response || sum16, in frames.
    fn send_response(&self, link: &mut dyn BleLink, counter: u8, resp: &[u8]) {
        let resp = &resp[..resp.len().min(MAX_RESP)];
        let mut body = Vec::with_capacity(resp.len() + 3);
        body.push(counter);
        body.extend_from_slice(resp);
        let sum = sum16(&body);
        body.extend_from_slice(&sum.to_be_bytes());
        let chunk = self.max_frame - 1;
        let frames = body.len().div_ceil(chunk);
        let mut frame = Vec::with_capacity(self.max_frame);
        for (i, part) in body.chunks(chunk).enumerate() {
            let last = if i + 1 == frames { LAST_FRAME } else { 0 };
            frame.clear();
            frame.push(last | (i & usize::from(SEQUENCE)) as u8);
            frame.extend_from_slice(part);
            link.notify(&frame);
        }
    }

    /// The commands of the 9eSIM writer: their answer, None for an APDU for
    /// the card.
    fn vendor(link: &mut dyn BleLink, card: &mut dyn BleCard, a: &[u8]) -> Option<Vec<u8>> {
        use vendor::*;
        let ok = Sw::OK.to_bytes().to_vec();
        match a {
            [CLA_MODE, INS_GET_MODE, _, _, ..] => Some([&[MODE_EUICC][..], &ok].concat()),
            [CLA_MODE, INS_SET_MODE, _, _, ..] => Some(ok),
            [cla, ins, ..] if [*cla, *ins] == IDLE_PING => Some(ok),
            [cla, INS_RENAME, ..]
                if a.len() == RENAME_LEN && CLA_RENAME.contains(cla) && a[MARKER_AT..DIGITS_AT] == RENAME_MARKER =>
            {
                let digits = hex_upper(&a[DIGITS_AT..DIGITS_AT + DIGIT_BYTES]);
                let password = hex_upper(&a[PASSWORD_AT..PASSWORD_AT + DIGIT_BYTES]);
                // stored; applies from the next connection
                if card.rename_nine_esim(&digits, &password).is_err() {
                    logw!("BLE: not renamed (the settings could not be stored)");
                    return Some(NOT_STORED.to_bytes().to_vec());
                }
                let name = Self::name(card);
                logi!("BLE: renamed to {}", name);
                link.renamed(&name);
                Some(ok)
            }
            _ => None,
        }
    }

    /// The request received: a command of the writer, else an APDU for the card.
    fn execute(&self, link: &mut dyn BleLink, card: &mut dyn BleCard, request: &[u8]) {
        if request.len() < REQUEST_MIN {
            return;
        }
        let (body, checksum) = request.split_at(request.len() - 2);
        let counter = body[0];
        if sum16(body) != u16::from_be_bytes([checksum[0], checksum[1]]) {
            logw!("BLE: checksum error");
            // the app gets an error instead of a timeout
            self.send_response(link, counter, &Sw::WRONG_DATA.to_bytes());
            return;
        }
        let apdu = &body[1..];
        let mut resp = Self::vendor(link, card, apdu).unwrap_or_else(|| card.transceive(apdu, MAX_RESP));
        if resp.len() < 2 {
            // no answer from the card (e.g. out of memory)
            resp = Sw::UNKNOWN.to_bytes().to_vec();
        }
        self.send_response(link, counter, &resp);
    }

    /// A frame of a request (after the handshake).
    fn request_frame(&mut self, link: &mut dyn BleLink, card: &mut dyn BleCard, d: &[u8]) {
        // longer than a short APDU
        const TOO_LONG: [u8; 2] = Sw::WRONG_LENGTH.to_bytes();
        let Some((&header, payload)) = d.split_first() else { return };
        let (seq, last) = (header & SEQUENCE, header & LAST_FRAME != 0);
        // sequence 0 starts a request, except as the next frame of one of more
        // than 32 frames (the sequence number wraps after 31), also of one that
        // is being swallowed
        let wrapped = seq == 0 && self.next_seq == 0 && (!self.request.is_empty() || self.overflow.is_some());
        if seq == 0 && !wrapped {
            self.start_request();
        }
        if seq != self.next_seq {
            self.start_request();
            return;
        }
        let next_seq = (seq + 1) & SEQUENCE;
        if let Some(counter) = self.overflow {
            // swallow the rest of an oversized request, then answer
            self.next_seq = next_seq;
            if last {
                self.send_response(link, counter, &TOO_LONG);
                self.start_request();
            }
            return;
        }
        if self.request.len() + payload.len() > REQUEST_MAX {
            let counter = self.request.first().or(payload.first()).copied().unwrap_or(0);
            self.start_request();
            if last {
                self.send_response(link, counter, &TOO_LONG);
            } else {
                self.overflow = Some(counter);
                self.next_seq = next_seq;
            }
            return;
        }
        self.request.extend_from_slice(payload);
        self.next_seq = next_seq;
        if last {
            let request = core::mem::take(&mut self.request);
            self.execute(link, card, &request);
            self.request = request;
            // the next request starts with sequence 0
            self.start_request();
        }
    }

    /// Wait for the first frame (sequence 0) of a request.
    fn start_request(&mut self) {
        self.request.clear();
        self.next_seq = 0;
        self.overflow = None;
    }
}

impl BleProtocol for Nble {
    /// Derives the key from the current name and password, sends the challenge.
    fn connected(&mut self, link: &mut dyn BleLink, card: &mut dyn BleCard, max_frame: usize, _card_present: bool) {
        self.max_frame = clamp_frame(max_frame);
        self.start_request();
        self.derive_key(card);
        self.send_challenge(link, 0);
    }

    fn set_max_frame(&mut self, max_frame: usize) {
        self.max_frame = clamp_frame(max_frame);
    }

    fn rx(&mut self, link: &mut dyn BleLink, card: &mut dyn BleCard, d: &[u8]) {
        match self.session {
            Session::Disconnected => {}
            Session::Challenged { .. } => {
                if d.first() == Some(&HANDSHAKE) {
                    self.handshake(link, d);
                }
            }
            Session::Authenticated => self.request_frame(link, card, d),
        }
    }

    fn disconnected(&mut self) {
        self.session = Session::Disconnected;
        self.start_request();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ble::engine::tests::{card, proto_settings, Card, Rec};
    use alloc::vec;

    fn card9(name: &str, password: &str) -> Card {
        Card { cfg9: proto_settings(name, password), ..card() }
    }

    /// tools/nble_client.py build_auth_key
    fn auth_key(name: &str, password_hex: &str) -> [u8; 16] {
        let base = std::format!("{}{}", &name[name.len() - 2..], password_hex);
        let mut k = [0u8; 16];
        k[..12].copy_from_slice(&hex::decode(base.repeat(3)).unwrap());
        k
    }

    /// the client's answer to a challenge
    fn answer(key: &[u8; 16], ch: &[u8]) -> Vec<u8> {
        let mut p = ch[1..17].to_vec();
        des_ecb(key, false, &mut p);
        let c = u16::from_le_bytes([p[7], p[8]]).wrapping_add(1);
        p[7..9].copy_from_slice(&c.to_le_bytes());
        des_ecb(key, true, &mut p);
        [&[0xE0][..], &p].concat()
    }

    /// tools/nble_client.py encode_frames
    fn encode(counter: u8, apdu: &[u8], max_write: usize) -> Vec<Vec<u8>> {
        let mut body = vec![counter];
        body.extend_from_slice(apdu);
        let s = sum16(&body);
        body.extend_from_slice(&s.to_be_bytes());
        let chunk = max_write - 1;
        let mut frames = Vec::new();
        for (seq, part) in body.chunks(chunk).enumerate() {
            let last = (seq + 1) * chunk >= body.len();
            frames.push([&[(if last { 0x20 } else { 0 }) | (seq as u8 & 0x1F)][..], part].concat());
        }
        frames
    }

    fn decode(frames: &[Vec<u8>]) -> (u8, Vec<u8>) {
        let mut buf = Vec::new();
        for (i, f) in frames.iter().enumerate() {
            assert_eq!(f[0] & 0x1F, i as u8 & 0x1F);
            assert_eq!(f[0] & 0x20 != 0, i == frames.len() - 1);
            buf.extend_from_slice(&f[1..]);
        }
        let n = buf.len();
        assert_eq!(sum16(&buf[..n - 2]).to_be_bytes(), buf[n - 2..]);
        (buf[0], buf[1..n - 2].to_vec())
    }

    fn xmit(e: &mut Nble, l: &mut Rec, c: &mut Card, counter: u8, apdu: &[u8]) -> Vec<u8> {
        for f in encode(counter, apdu, 101) {
            e.rx(l, c, &f);
        }
        let frames: Vec<Vec<u8>> = l.frames.drain(..).collect();
        assert!(frames.iter().all(|f| f.len() <= e.max_frame));
        let (cnt, r) = decode(&frames);
        assert_eq!(cnt, counter);
        r
    }

    #[test]
    fn helpers() {
        assert_eq!(hex_upper(&[0xAB, 0x0C, 0xDE]), "AB0CDE");
        assert_eq!((nibble(b'7'), nibble(b'a'), nibble(b'F'), nibble(b'g'), nibble(0)), (7, 10, 15, 0, 0));
        assert_eq!(handshake_answer(PROOF_WRONG), [0xE0, 0x6A, 0x86]);
        assert_eq!(sum16(&[0xFF; 300]), (300 * 0xFF) as u16);
    }

    #[test]
    fn handshake_and_apdus() {
        crate::platform::testing::init();
        let mut e = Nble::new();
        let (mut l, mut c) = (Rec::default(), card9("9eSIM1A2B3C", "C3B2A1"));
        e.rx(&mut l, &mut c, &[0xE0; 17]);
        assert!(l.frames.is_empty(), "not connected");
        e.connected(&mut l, &mut c, 182, true);
        assert_eq!(l.frames.len(), 1);
        assert_eq!(l.frames[0].len(), 17);
        let key = auth_key("9eSIM1A2B3C", "C3B2A1");
        assert_eq!(e.key, key);
        // wrong password: 6A86 and a new challenge
        let ch = l.frames.remove(0);
        e.rx(&mut l, &mut c, &answer(&auth_key("9eSIM1A2B3C", "000000"), &ch));
        assert_eq!(l.frames[0], [0xE0, 0x6A, 0x86]);
        assert!(!e.authenticated());
        let ch = l.frames.remove(1);
        l.frames.clear();
        // a short handshake, then data before authentication: ignored
        e.rx(&mut l, &mut c, &[0xE0, 1, 2]);
        assert_eq!(l.frames, [vec![0xE0, 0x6A, 0x86]]);
        l.frames.clear();
        e.rx(&mut l, &mut c, &[0x20, 0, 0x80, 0xF2, 0, 0, 0]);
        e.rx(&mut l, &mut c, &[]);
        assert!(l.frames.is_empty());
        e.rx(&mut l, &mut c, &answer(&key, &ch));
        assert_eq!(l.frames, [vec![0xE0, 0x90, 0x00]]);
        assert!(e.authenticated());
        l.frames.clear();
        // vendor commands and APDUs
        assert_eq!(xmit(&mut e, &mut l, &mut c, 0, &hex::decode("FE0D000001").unwrap()), [0x02, 0x90, 0x00]);
        assert_eq!(xmit(&mut e, &mut l, &mut c, 1, &hex::decode("FE0C000001").unwrap()), [0x90, 0x00]);
        assert_eq!(xmit(&mut e, &mut l, &mut c, 2, &hex::decode("99980000FB0000").unwrap()), [0x90, 0x00]);
        assert!(c.apdus.is_empty());
        assert_eq!(xmit(&mut e, &mut l, &mut c, 3, &hex::decode("0070000001").unwrap()), [0x01, 0x90, 0x00]);
        let r = xmit(&mut e, &mut l, &mut c, 4, &hex::decode("81CA000000").unwrap());
        assert_eq!(r.len(), 258);
        assert!(c.rmax.iter().all(|&m| m == MAX_RESP));
        // a long APDU spans several frames
        let r = xmit(&mut e, &mut l, &mut c, 5, &[&hex::decode("81E29101C8").unwrap()[..], &[0x55; 200]].concat());
        assert_eq!(r.len(), 202);
        // the card does not answer: 6F00
        assert_eq!(xmit(&mut e, &mut l, &mut c, 6, &hex::decode("00EE000000").unwrap()), [0x6F, 0x00]);
        // oversized request: 6700; bad checksum: 6A80
        assert_eq!(
            xmit(&mut e, &mut l, &mut c, 7, &[&hex::decode("80E29100FF").unwrap()[..], &[0; 300]].concat()),
            [0x67, 0x00]
        );
        let mut f = encode(8, &hex::decode("80F2000000").unwrap(), 101);
        let last = f.last_mut().unwrap();
        *last.last_mut().unwrap() ^= 0x55;
        e.rx(&mut l, &mut c, &f[0]);
        let frames: Vec<Vec<u8>> = l.frames.drain(..).collect();
        assert_eq!(decode(&frames), (8, vec![0x6A, 0x80]));
        // too short to be a request; frames out of sequence are dropped
        e.rx(&mut l, &mut c, &[0x20, 9, 0x80, 0xF2]);
        e.rx(&mut l, &mut c, &[0x01, 9, 0x80, 0xF2]);
        e.rx(&mut l, &mut c, &[0x22, 9, 0x80, 0xF2]);
        assert!(l.frames.is_empty());
        e.disconnected();
        assert!(!e.authenticated());
        e.rx(&mut l, &mut c, &answer(&key, &ch));
        assert!(l.frames.is_empty(), "disconnected");
    }

    #[test]
    fn rename_and_failures() {
        crate::platform::testing::init();
        let mut e = Nble::new();
        let (mut l, mut c) = (Rec::default(), card9("9eSIM1A2B3C", "C3B2A1"));
        e.connected(&mut l, &mut c, 23, true);
        let ch = l.frames.remove(0);
        e.rx(&mut l, &mut c, &answer(&e.key.clone(), &ch));
        l.frames.clear();
        let r = xmit(&mut e, &mut l, &mut c, 0, &hex::decode("3027000009111111ABCDEF123456").unwrap());
        assert_eq!(r, [0x90, 0x00]);
        assert_eq!(c.set9, [(String::from("ABCDEF"), String::from("123456"))]);
        assert_eq!(l.names, ["9eSIMABCDEF"]);
        assert_eq!(Nble::name(&mut c), "9eSIMABCDEF");
        // not 14 bytes, or another marker: an APDU for the card
        xmit(&mut e, &mut l, &mut c, 1, &hex::decode("3027000009111111ABCDEF12345600").unwrap());
        xmit(&mut e, &mut l, &mut c, 2, &hex::decode("8027000009111112ABCDEF123456").unwrap());
        assert_eq!(c.apdus.len(), 2);
        // the next connection uses the new name and password; 3 attempts at most
        e.disconnected();
        e.connected(&mut l, &mut c, 23, true);
        assert_eq!(e.key, auth_key("9eSIMABCDEF", "123456"));
        for i in 0..3 {
            let ch = l.frames.pop().unwrap();
            l.frames.clear();
            e.rx(&mut l, &mut c, &answer(&[0; 16], &ch));
            assert_eq!(l.frames[0], [0xE0, 0x6A, 0x86]);
            assert_eq!(l.frames.len(), if i < 2 { 2 } else { 1 });
        }
        // a name too short for the key: '0' characters
        let mut c = card9("A", "");
        e.connected(&mut l, &mut c, 1, true);
        assert_eq!(e.max_frame, 8);
        assert_eq!(e.key[..4], [0; 4]);
        e.set_max_frame(1000);
        assert_eq!(e.max_frame, 244);
    }

    /// An authenticated session on `c`.
    fn authenticated(e: &mut Nble, l: &mut Rec, c: &mut Card) {
        e.connected(l, c, 23, true);
        let ch = l.frames.remove(0);
        e.rx(l, c, &answer(&e.key.clone(), &ch));
        assert!(e.authenticated());
        l.frames.clear();
    }

    /// Requests of more than 32 frames (the sequence number wraps); every
    /// request starts with sequence 0, also after a complete one and on a new
    /// connection.
    #[test]
    fn request_framing() {
        crate::platform::testing::init();
        let mut e = Nble::new();
        let (mut l, mut c) = (Rec::default(), card9("9eSIM1A2B3C", "C3B2A1"));
        authenticated(&mut e, &mut l, &mut c);
        // a 264-byte request in frames of 7 bytes: 38 frames
        let apdu = [&hex::decode("81E29100FF").unwrap()[..], &[0x5A; 255], &[0x00]].concat();
        let frames = encode(1, &apdu, 8);
        assert_eq!(frames.len(), 38);
        for f in &frames {
            e.rx(&mut l, &mut c, f);
        }
        let out: Vec<Vec<u8>> = l.frames.drain(..).collect();
        assert_eq!(decode(&out), (1, [&apdu[5..], &[0x90, 0x00]].concat()), "the fake card echoes the data");
        assert_eq!(c.apdus.last().unwrap(), &apdu);
        // a complete request, then one without its frame 0
        xmit(&mut e, &mut l, &mut c, 2, &hex::decode("80CA000001").unwrap());
        let n = c.apdus.len();
        let mut f = encode(3, &hex::decode("80CA000001").unwrap(), 101).remove(0);
        f[0] = LAST_FRAME | 1;
        e.rx(&mut l, &mut c, &f);
        assert!(l.frames.is_empty() && c.apdus.len() == n, "not a request");
        // an oversized request cut by the end of the connection
        let big = encode(4, &[0u8; 300], 101);
        e.rx(&mut l, &mut c, &big[0]);
        e.rx(&mut l, &mut c, &big[1]);
        e.rx(&mut l, &mut c, &big[2]);
        e.disconnected();
        authenticated(&mut e, &mut l, &mut c);
        e.rx(&mut l, &mut c, &[LAST_FRAME | 1, 0, 0]);
        assert!(l.frames.is_empty(), "no answer for the earlier connection's request");
        assert_eq!(xmit(&mut e, &mut l, &mut c, 5, &hex::decode("80CA000001").unwrap()), [0x00, 0x90, 0x00]);
    }

    /// review: an oversized request of more than 32 frames is swallowed to its
    /// last frame and answered 6700, also when its sequence number wraps after
    /// the overflow (before, the frames after the wrap started a request of
    /// their own: here a SELECT MF that reached the card)
    #[test]
    fn oversized_request_across_the_wrap() {
        crate::platform::testing::init();
        let mut e = Nble::new();
        let (mut l, mut c) = (Rec::default(), card9("9eSIM1A2B3C", "C3B2A1"));
        authenticated(&mut e, &mut l, &mut c);
        // 305 bytes in frames of 9 (mtu 20): 35 frames, sequence 0..=31 then 0..=2.
        // Bytes 288.. (frames 32..34) read as a request of counter 0x77 for a
        // SELECT MF, with the whole request's checksum: the bytes before them sum
        // to 0 (mod 2^16)
        let tail = [0x77, 0x00, 0xA4, 0x00, 0x0C, 0x02, 0x3F, 0x00];
        let mut apdu = [&[0xFFu8; 257][..], &[0x00; 30], &tail].concat();
        apdu.resize(305, 0x00);
        let frames = encode(1, &apdu, 10);
        assert_eq!((frames.len(), frames[32][0], frames[34][0]), (35, 0x00, LAST_FRAME | 2));
        assert_eq!(sum16(&[&[1u8][..], &apdu[..287]].concat()), 0);
        let n = c.apdus.len();
        for f in &frames {
            e.rx(&mut l, &mut c, f);
        }
        let out: Vec<Vec<u8>> = l.frames.drain(..).collect();
        assert_eq!(decode(&out), (1, Sw::WRONG_LENGTH.to_bytes().to_vec()));
        assert_eq!(c.apdus.len(), n, "nothing reached the card");
        // and the next request is one
        assert_eq!(xmit(&mut e, &mut l, &mut c, 2, &hex::decode("80CA000001").unwrap()), [0x00, 0x90, 0x00]);
    }

    /// Without random numbers there is no challenge, and no authentication.
    #[test]
    fn no_random_no_challenge() {
        crate::platform::testing::init();
        let mut e = Nble::new();
        let (mut l, mut c) = (Rec::default(), card9("9eSIM1A2B3C", "C3B2A1"));
        e.rng_fails = true;
        e.connected(&mut l, &mut c, 23, true);
        assert!(l.frames.is_empty());
        e.rx(&mut l, &mut c, &[HANDSHAKE; 1 + CHALLENGE_LEN]);
        assert!(l.frames.is_empty() && !e.authenticated());
        // a wrong proof: 6A86, and no new challenge
        e.rng_fails = false;
        e.connected(&mut l, &mut c, 23, true);
        let ch = l.frames.remove(0);
        e.rng_fails = true;
        e.rx(&mut l, &mut c, &answer(&[0; 16], &ch));
        assert_eq!(l.frames, [vec![0xE0, 0x6A, 0x86]]);
        l.frames.clear();
        e.rx(&mut l, &mut c, &answer(&e.key.clone(), &ch));
        assert!(l.frames.is_empty() && !e.authenticated());
    }

    /// A rename that cannot be stored: 6581, the name stays (no re-advertising).
    #[test]
    fn rename_not_stored() {
        crate::platform::testing::init();
        let mut e = Nble::new();
        let (mut l, mut c) = (Rec::default(), card9("9eSIM1A2B3C", "C3B2A1"));
        authenticated(&mut e, &mut l, &mut c);
        c.storage_fails = true;
        let r = xmit(&mut e, &mut l, &mut c, 0, &hex::decode("3027000009111111ABCDEF123456").unwrap());
        assert_eq!(r, [0x65, 0x81]);
        assert!(c.set9.is_empty() && l.names.is_empty());
        assert_eq!(Nble::name(&mut c), "9eSIM1A2B3C");
    }

    /// Differential vectors from the C library (testdata/ble/nble.txt, made by
    /// testdata/ble/gen.py): the C engine's notifications with the same
    /// random bytes, settings and fake card.
    #[test]
    fn differential_c() {
        crate::platform::testing::init();
        let text = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/ble/nble.txt"));
        let mut e = Nble::new();
        let (mut l, mut c) = (Rec::default(), card());
        let mut n = 0;
        let check = |l: &mut Rec, f: &[&str], line: &str| {
            let got: Vec<String> = l.frames.drain(..).map(hex::encode).collect();
            let want: Vec<String> = f.iter().map(|s| s.to_lowercase()).collect();
            assert_eq!(got, want, "{line}");
        };
        for line in text.lines() {
            let f: Vec<&str> = line.split_whitespace().collect();
            match f.first().copied() {
                Some("cfg") => c.cfg9 = proto_settings(f[1], f.get(2).copied().unwrap_or("")),
                Some("rand") => e.rng.extend(hex::decode(f[1]).unwrap()),
                Some("connect") => {
                    e.clear_lock(); // the C engine has no lockout across connections
                    e.connected(&mut l, &mut c, f[1].parse().unwrap(), true);
                    check(&mut l, &f[2..], line);
                    n += 1;
                }
                Some("disconnect") => e.disconnected(),
                Some("mtu") => e.set_max_frame(f[1].parse().unwrap()),
                Some("w") => {
                    e.rx(&mut l, &mut c, &hex::decode(f[1]).unwrap());
                    assert_eq!(e.authenticated(), f[2] == "1", "{line}");
                    check(&mut l, &f[3..], line);
                    assert!(e.rng.is_empty(), "random bytes used as by C: {line}");
                    n += 1;
                }
                Some("renamed") => {
                    assert_eq!(l.names.drain(..).collect::<Vec<_>>(), [f[1]]);
                    assert_eq!(c.set9.pop(), Some((f[2].into(), f[3].into())));
                }
                _ => {}
            }
        }
        assert!(n > 20, "{n} vectors");
    }
}

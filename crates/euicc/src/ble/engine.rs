//! The family of BLE protocol engines: GATT writes in, notifications out
//! ([`BleProtocol`]); the GATT side ([`BleLink`]) and the card side
//! ([`BleCard`]) they talk to; and [`Engines`], which runs them one session at
//! a time, as the firmware's BLE worker and the host library do.

use alloc::vec::Vec;

use super::apdu::{BeeSim, Estk};
use super::linklan::Linklan;
use super::nble::Nble;
use super::{Proto, ProtoSettings, SettingsError};
use crate::transport::Interface;

/// The GATT side of a session, implemented by the BLE driver (the NimBLE GATT
/// server on the ESP32-S3, the host library's callbacks, a recorder in the
/// tests).
pub trait BleLink {
    /// Send one notification on the protocol's notify characteristic (at most
    /// the max frame size the engine was given).
    fn notify(&mut self, frame: &[u8]);
    /// The advertised name changed (9eSIM rename command): re-advertise.
    fn renamed(&mut self, _name: &str) {}
}

/// The card as the engines see it: its BLE host interface ([`Interface::Ble`], with
/// its own logical channels and T=0 reader semantics) and the BLE settings.
///
/// Implemented by the core ([`crate::Euicc`]) for engines running in the card's
/// task (the host library), and by the firmware for its BLE task: each call is
/// a request to the card task, which owns the core.
pub trait BleCard {
    /// One command APDU; the response (data and status word) of at most `max`
    /// bytes ('6F00' if it is longer), empty if the card could not take the
    /// command or `max` has no room for the status word.  61xx / 6Cxx go to the client, which sends GET RESPONSE /
    /// repeats the command, as through a PC/SC T=0 reader.
    fn transceive(&mut self, capdu: &[u8], max: usize) -> Vec<u8>;
    /// A new card session: [`BleCard::reset`], then the ATR (empty: no card).
    fn power_on(&mut self) -> Vec<u8>;
    /// The client's card session ends: the interface's logical channels are
    /// closed, its pending responses dropped.
    fn reset(&mut self);
    /// The settings of `proto` in effect (name, password).
    fn protocol_settings(&mut self, proto: Proto) -> ProtoSettings;
    /// The 9eSIM rename command: the 9eSIM name becomes "9eSIM" + `digits` (6
    /// hex digits), its password `password`; stored by the task that owns the
    /// settings, in effect from the next connection.  Err: not stored, the
    /// settings stay as they were.
    fn rename_nine_esim(&mut self, digits: &str, password: &str) -> Result<(), SettingsError>;
}

/// A BLE management protocol engine.  One session at a time: from
/// [`BleProtocol::connected`] (the client enabled the notifications) to
/// [`BleProtocol::disconnected`].
pub(crate) trait BleProtocol {
    /// A new session, on a card session just powered on; `max_frame` is the
    /// notification payload size (ATT MTU - 3), `card_present` whether the
    /// power on gave an ATR.  (9eSIM sends its challenge.)
    fn connected(&mut self, link: &mut dyn BleLink, card: &mut dyn BleCard, max_frame: usize, card_present: bool);
    /// The ATT MTU changed (`max_frame` = MTU - 3).
    fn set_max_frame(&mut self, max_frame: usize);
    /// Data the client wrote to the protocol's write characteristic.
    fn rx(&mut self, link: &mut dyn BleLink, card: &mut dyn BleCard, data: &[u8]);
    /// The session ended.
    fn disconnected(&mut self);
}

/// Wrong BLE passwords across connections (BLE-eSIM, 9eSIM): from the 3rd
/// failure in a row on, each further attempt waits 10 s, doubling up to 1 h,
/// whichever connection it comes on.  RAM only; a successful login clears it.
/// (The protocols' own limits per connection stay as they are.)
#[derive(Default, Clone, Copy, Debug)]
pub(crate) struct PasswordLock {
    failures: u32,
    /// the time of the last failure, and the wait from it (ms)
    at: u32,
    wait: u32,
}

impl PasswordLock {
    /// Failures in a row without a wait.
    const FREE: u32 = 2;
    /// The first wait, ms.
    const FIRST_WAIT: u32 = 10_000;
    /// The longest wait, ms.
    const MAX_WAIT: u32 = 3_600_000;
    /// Doublings of the wait before it reaches [`Self::MAX_WAIT`].
    const MAX_DOUBLINGS: u32 = 9;

    /// Must an attempt at `now` (the platform's milliseconds) wait?
    pub(crate) fn locked(&self, now: u32) -> bool {
        // elapsed time, unsigned: no wrap after 2^31 ms
        self.failures > Self::FREE && now.wrapping_sub(self.at) < self.wait
    }

    /// A wrong password at `now`.
    pub(crate) fn failed(&mut self, now: u32) {
        self.failures = self.failures.saturating_add(1);
        if self.failures > Self::FREE {
            let doublings = (self.failures - Self::FREE - 1).min(Self::MAX_DOUBLINGS);
            self.at = now;
            self.wait = (Self::FIRST_WAIT << doublings).min(Self::MAX_WAIT);
        }
    }

    /// A successful login.
    pub(crate) fn clear(&mut self) {
        self.failures = 0;
    }
}

/// The protocol engines behind the GATT server, one session at a time: the
/// session's protocol decides which engine the client's writes go to.  The
/// engines live as long as this (the password lockout spans connections).
pub struct Engines {
    nble: Nble,
    linklan: Linklan,
    estk: Estk,
    beesim: BeeSim,
    /// the protocol of the session; None: no session
    session: Option<Proto>,
}

impl Default for Engines {
    fn default() -> Self {
        Engines::new()
    }
}

impl Engines {
    /// No session.
    pub fn new() -> Self {
        Engines { nble: Nble::new(), linklan: Linklan::new(), estk: Estk::new(), beesim: BeeSim::new(), session: None }
    }

    fn engine(&mut self, proto: Proto) -> &mut dyn BleProtocol {
        match proto {
            Proto::NineEsim => &mut self.nble,
            Proto::Linklan => &mut self.linklan,
            Proto::Estk | Proto::EstkRed => &mut self.estk,
            Proto::BeeSim => &mut self.beesim,
        }
    }

    /// The protocol of the session, None if there is none.
    pub fn session(&self) -> Option<Proto> {
        self.session
    }

    /// A session of `proto` starts (the client enabled the notifications):
    /// the client gets a new card session (a reset BLE interface), then the
    /// protocol's engine starts.  `max_frame` = ATT MTU - 3.
    pub fn connect(&mut self, proto: Proto, link: &mut dyn BleLink, card: &mut dyn BleCard, max_frame: usize) {
        let card_present = !card.power_on().is_empty();
        self.session = Some(proto);
        self.engine(proto).connected(link, card, max_frame, card_present);
    }

    /// Data the client wrote (ignored without a session).
    pub fn rx(&mut self, link: &mut dyn BleLink, card: &mut dyn BleCard, data: &[u8]) {
        if let Some(p) = self.session {
            self.engine(p).rx(link, card, data);
        }
    }

    /// The ATT MTU of the session changed (`max_frame` = MTU - 3).
    pub fn set_max_frame(&mut self, max_frame: usize) {
        if let Some(p) = self.session {
            self.engine(p).set_max_frame(max_frame);
        }
    }

    /// The session ended (notifications off, or the link is gone): the
    /// client's card session ends with it, as on a new connection's power on.
    pub fn disconnect(&mut self, card: &mut dyn BleCard) {
        if self.session.take().is_some() {
            card.reset();
        }
        self.nble.disconnected();
        self.linklan.disconnected();
        self.estk.disconnected();
        self.beesim.disconnected();
    }
}



/// The engines in the card's task: the BLE host interface of the core.
impl BleCard for crate::Euicc {
    fn transceive(&mut self, capdu: &[u8], max: usize) -> Vec<u8> {
        self.host_transceive(Interface::Ble, capdu, max).unwrap_or_default()
    }

    fn power_on(&mut self) -> Vec<u8> {
        self.reset_host_interface(Interface::Ble);
        self.atr().to_vec()
    }

    fn reset(&mut self) {
        self.reset_host_interface(Interface::Ble);
    }

    fn protocol_settings(&mut self, proto: Proto) -> ProtoSettings {
        self.blecfg.settings().protocol(proto).clone()
    }

    fn rename_nine_esim(&mut self, digits: &str, password: &str) -> Result<(), SettingsError> {
        self.blecfg.rename_nine_esim(digits, password)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use alloc::vec;
    use alloc::string::String;

    /// Records the notifications.
    #[derive(Default)]
    pub(crate) struct Rec {
        pub(crate) frames: Vec<Vec<u8>>,
        pub(crate) names: Vec<String>,
    }

    impl BleLink for Rec {
        fn notify(&mut self, frame: &[u8]) {
            self.frames.push(frame.to_vec());
        }
        fn renamed(&mut self, name: &str) {
            self.names.push(name.into());
        }
    }

    impl Rec {
        /// The notifications so far, concatenated; cleared.
        pub(crate) fn take(&mut self) -> Vec<u8> {
            let v = self.frames.concat();
            self.frames.clear();
            v
        }
    }

    /// The deterministic card of testdata/ble/gen.py: the R-APDU is a function
    /// of the command.
    #[derive(Default)]
    pub(crate) struct Card {
        pub(crate) apdus: Vec<Vec<u8>>,
        pub(crate) resets: usize,
        pub(crate) atr_len: usize,
        /// the 9eSIM and BLE-eSIM settings
        pub(crate) cfg9: ProtoSettings,
        pub(crate) linklan: ProtoSettings,
        pub(crate) set9: Vec<(String, String)>,
        /// the response capacity of each command
        pub(crate) rmax: Vec<usize>,
        /// the settings cannot be stored
        pub(crate) storage_fails: bool,
    }

    pub(crate) const ATR: [u8; 18] = [
        0x3b, 0x9a, 0x96, 0x80, 0x3f, 0x02, 0x82, 0x80, 0x31, 0xe0, 0x73, 0xfe, 0x21, 0x1f, 0x82, 0x90, 0x00, 0xc3,
    ];

    /// The fake card's answer (testdata/ble/gen.py `card_answer`).
    pub(crate) fn card_answer(c: &[u8]) -> Vec<u8> {
        if c.len() == 5 && c[1] == 0x70 && c[2] == 0x00 {
            return vec![0x01, 0x90, 0x00]; // MANAGE CHANNEL open: channel 1
        }
        if c.len() >= 5 && c[1] == 0x70 && c[2] == 0x80 {
            return vec![0x90, 0x00];
        }
        if c.len() >= 5 && c[1] == 0xA4 {
            return if c.get(5) == Some(&0xA0) { vec![0x61, 0x22] } else { vec![0x6A, 0x82] };
        }
        if c[1] == 0xCA {
            // GET DATA: P3 bytes (256 for 0) of a pattern
            let n = if c.len() > 4 && c[4] != 0 { c[4] as usize } else { 256 };
            let mut v: Vec<u8> = (0..n).map(|i| (i as u8) ^ c[3]).collect();
            v.extend_from_slice(&[0x90, 0x00]);
            return v;
        }
        if c[1] == 0xEE {
            return vec![]; // the card could not take it
        }
        // echo of the data, then 9000
        let mut v = c.get(5..).unwrap_or(&[]).to_vec();
        v.extend_from_slice(&[0x90, 0x00]);
        v
    }

    impl BleCard for Card {
        fn transceive(&mut self, capdu: &[u8], max: usize) -> Vec<u8> {
            self.apdus.push(capdu.to_vec());
            self.rmax.push(max);
            let a = card_answer(capdu);
            if a.len() > max {
                return vec![0x6F, 0x00];
            }
            a
        }
        fn power_on(&mut self) -> Vec<u8> {
            self.reset();
            ATR[..self.atr_len].to_vec()
        }
        fn reset(&mut self) {
            self.resets += 1;
        }
        fn protocol_settings(&mut self, p: Proto) -> ProtoSettings {
            match p {
                Proto::NineEsim => self.cfg9.clone(),
                Proto::Linklan => self.linklan.clone(),
                _ => panic!("{p}: no settings asked for"),
            }
        }
        fn rename_nine_esim(&mut self, digits: &str, password: &str) -> Result<(), SettingsError> {
            if self.storage_fails {
                return Err(SettingsError::NotStored);
            }
            // the C settings of testdata/ble/gen.py: the name keeps its prefix
            self.set9.push((digits.into(), password.into()));
            let n = &self.cfg9.name;
            self.cfg9.name = String::from(&n[..n.len() - 6]) + digits;
            self.cfg9.password = password.into();
            Ok(())
        }
    }

    pub(crate) fn card() -> Card {
        Card { atr_len: ATR.len(), ..Default::default() }
    }

    /// One protocol's settings of the fake card.
    pub(crate) fn proto_settings(name: &str, password: &str) -> ProtoSettings {
        ProtoSettings { name: name.into(), password: password.into(), ..Default::default() }
    }

    #[test]
    fn password_lock_backoff() {
        let mut l = PasswordLock::default();
        l.failed(1000);
        l.failed(1000);
        assert!(!l.locked(1000)); // two wrong passwords: no wait
        l.failed(1000);
        assert!(l.locked(1000) && l.locked(10_999) && !l.locked(11_000)); // 10 s
        l.failed(11_000);
        assert!(l.locked(30_999) && !l.locked(31_000)); // then 20 s
        for _ in 0..20 {
            l.failed(31_000);
        }
        assert!(l.locked(31_000 + 3_599_999) && !l.locked(31_000 + 3_600_000)); // at most 1 h
        l.clear();
        assert!(!l.locked(31_000));
        let mut w = PasswordLock::default(); // the clock wraps
        for _ in 0..3 {
            w.failed(u32::MAX - 5);
        }
        assert!(w.locked(3) && !w.locked(10_000));
        let mut v = PasswordLock::default(); // the lock does not come back 2^31 ms later
        for _ in 0..3 {
            v.failed(1000);
        }
        assert!(!v.locked(11_000 + 0x8000_0005) && !v.locked(1000u32.wrapping_add(0xFFFF_FFF0)));
    }

    /// The session's protocol picks the engine; a session ends with a reset of
    /// the card's interface.
    #[test]
    fn engines_sessions() {
        crate::platform::testing::init();
        let mut e = Engines::new();
        let (mut l, mut c) = (Rec::default(), card());
        c.cfg9 = proto_settings("9eSIM1A2B3C", "C3B2A1");
        e.rx(&mut l, &mut c, &[0x02, 0, 0]);
        e.disconnect(&mut c);
        assert!(l.frames.is_empty() && c.resets == 0 && e.session().is_none());
        e.connect(Proto::Estk, &mut l, &mut c, 182);
        assert_eq!((e.session(), c.resets), (Some(Proto::Estk), 1));
        e.rx(&mut l, &mut c, &[0x02, 0, 0]);
        assert_eq!(l.take(), [0x02, 0, 0]);
        e.connect(Proto::BeeSim, &mut l, &mut c, 23);
        e.rx(&mut l, &mut c, &[1, 1, 0xA0, 0x3E, 0, 0, 0]);
        assert_eq!(l.take(), [1, 1, 0x90, 0x00]);
        e.disconnect(&mut c);
        assert_eq!((e.session(), c.resets), (None, 3));
        e.rx(&mut l, &mut c, &[1, 1, 0xA0, 0x3E, 0, 0, 0]);
        assert!(l.frames.is_empty());
        e.connect(Proto::NineEsim, &mut l, &mut c, 23);
        assert_eq!(l.frames.len(), 1, "the 9eSIM challenge");
        assert_eq!(l.frames[0][0], 0xE0);
        e.set_max_frame(100);
        e.disconnect(&mut c);
        assert_eq!(c.resets, 5);
        assert!(c.apdus.is_empty());
    }
}

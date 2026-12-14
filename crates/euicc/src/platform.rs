//! Platform services of the core: persistent key/value storage, random numbers,
//! time, the chip identity and logging.
//!
//! The firmware and the host library register one [`Platform`] at start-up
//! ([`set_platform`]); every module reaches it through [`plat`], and logs
//! with the [`loge!`](crate::loge) / [`logw!`](crate::logw) /
//! [`logi!`](crate::logi) / [`logd!`](crate::logd) macros.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use core::sync::atomic::{AtomicPtr, Ordering};

/// The severity of a log message, most severe first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum Level {
    Error = 0,
    Warn = 1,
    Info = 2,
    Debug = 3,
}

/// A number that is not a [`Level`] (they are 0 to 3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidLevel;

impl TryFrom<u8> for Level {
    type Error = InvalidLevel;

    /// The level of its number (0 errors .. 3 debug).
    fn try_from(v: u8) -> Result<Level, InvalidLevel> {
        [Level::Error, Level::Warn, Level::Info, Level::Debug].get(usize::from(v)).copied().ok_or(InvalidLevel)
    }
}

/// The storage could not write or erase a value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StorageError;

impl fmt::Display for StorageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("storage failure")
    }
}

/// The platform has no random numbers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RandomError;

impl fmt::Display for RandomError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("no random numbers")
    }
}

/// The length of a chip's unique ID.
pub const UNIQUE_ID_LEN: usize = 16;

/// The identity of the chip the card runs on.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DeviceId {
    /// The base MAC address.
    pub mac: [u8; 6],
    /// A per-chip unique ID that is never transmitted, if the chip has one.
    pub unique_id: Option<[u8; UNIQUE_ID_LEN]>,
}

/// The platform's APDU trace (the firmware's: docs/trace.md), as the SIM Toolkit
/// menu's "Debug" shows it ([`StkMenu::DEBUG`](crate::StkMenu::DEBUG)).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TraceState {
    /// The trace on the console (USB).
    pub usb: bool,
    /// The pcap stream to a TCP client (over Wi-Fi).
    pub tcp: bool,
    /// Where the GSMTAP datagrams go ("<ip>:<port>", over Wi-Fi); None: nowhere.
    pub udp: Option<String>,
    /// The TCP clients allowed ("<address>[/<prefix>],..."); None: any.
    pub allow: Option<String>,
    /// The records made since start-up.
    pub records: u32,
    /// ... of them dropped.
    pub dropped: u32,
}

/// A change of the APDU trace that the SIM Toolkit menu asks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TraceChange<'a> {
    /// The trace on the console (USB) on or off.
    Usb(bool),
    /// The pcap stream to a TCP client on or off.
    Tcp(bool),
    /// GSMTAP datagrams to this address ("<ip>[:<port>]"), or none.
    Udp(Option<&'a str>),
    /// Only these TCP clients ("<address>[/<prefix>]", separated by commas), or any.
    Allow(Option<&'a str>),
    /// Every sink off.
    Off,
}

/// The platform's Wi-Fi (the trace's network), as the SIM Toolkit menu shows it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WifiState {
    /// Wi-Fi is on: it joins the network, if one is set.
    pub on: bool,
    /// The network's name; None: none is set.
    pub network: Option<String>,
    /// The link as it is shown: the board's address, or why it has none.
    pub link: String,
    /// The board's own Wi-Fi (station) MAC address.
    pub mac: Option<[u8; 6]>,
    /// The access point joined: its MAC address (BSSID) and the signal strength (dBm).
    pub ap: Option<([u8; 6], i8)>,
}

/// A change of the Wi-Fi that the SIM Toolkit menu asks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WifiChange<'a> {
    /// Wi-Fi on or off.
    On(bool),
    /// The network to join (name, password; an empty password: an open network),
    /// which turns Wi-Fi on; or none.
    Network(Option<(&'a str, &'a str)>),
}

/// A network a Wi-Fi scan found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WifiNetwork {
    /// Its name.
    pub ssid: String,
    /// Its signal strength (dBm).
    pub rssi: i8,
    /// It needs no password.
    pub open: bool,
}

/// The platform's relay (the firmware's: docs/trace.md), as the SIM Toolkit
/// menu shows it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RelayState {
    /// The relay is on: the terminal's next sessions are another SIM's, while the
    /// relay is connected.
    pub on: bool,
    /// The computer that has the SIM; None: none is set.
    pub address: Option<String>,
    /// The connection as it is shown.
    pub link: String,
    /// This card is lent to these boards (the other end of their relay: addresses,
    /// networks); None: to none.
    pub lent_to: Option<String>,
}

/// A change of the relay that the SIM Toolkit menu asks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RelayChange<'a> {
    /// The relay on or off.
    On(bool),
    /// The computer that has the SIM ("<ip>[:<port>]"), which turns the relay on;
    /// or none, which turns it off.
    Address(Option<&'a str>),
    /// Lend this card to these boards ("<address>[/<prefix>],..."), or to none.
    LendTo(Option<&'a str>),
}

/// The speed of the SIM contacts' session, as the SIM Toolkit menu shows it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ContactsSpeed {
    /// The terminal's clock (Hz).
    pub clk_hz: u32,
    /// The clock rate conversion integer F and the baud rate adjustment integer D of
    /// the session (ISO/IEC 7816-3 7.1: F = 372, D = 1 unless a PPS changed them).
    pub f: u16,
    pub d: u8,
    /// The session runs T=1 (a PPS chose it), not T=0.
    pub t1: bool,
}

impl ContactsSpeed {
    /// The bit rate: the clock * D / F.
    pub fn bits_per_second(&self) -> u32 {
        (u64::from(self.clk_hz) * u64::from(self.d) / u64::from(self.f.max(1))) as u32
    }
}

/// The services the core needs from the platform it runs on.
///
/// The core is single-threaded: the firmware serialises every call into it
/// (the card task), so the methods take `&self`.
pub trait Platform: Sync {
    /// Fill `buf` with cryptographically secure random bytes.
    fn random(&self, buf: &mut [u8]) -> Result<(), RandomError>;
    /// Read the value stored under `key` into `buf`: the stored length (it
    /// may be larger than `buf`, then only `buf.len()` bytes are copied; an
    /// empty `buf` asks for the length), None if the key does not exist.
    /// Keys are ASCII, at most 15 characters (NVS).
    ///
    /// The caller provides the buffer, so that a large value (a file system
    /// chunk) goes into memory it reserved fallibly: a full heap fails the
    /// read instead of aborting.
    fn storage_read(&self, key: &str, buf: &mut [u8]) -> Option<usize>;
    /// Store `data` under `key`, durably.
    fn storage_write(&self, key: &str, data: &[u8]) -> Result<(), StorageError>;
    /// Erase `key` (an absent key is erased already).
    fn storage_erase(&self, key: &str) -> Result<(), StorageError>;
    /// Monotonic milliseconds.
    fn millis(&self) -> u32;
    /// The identity of the chip.
    fn device_id(&self) -> DeviceId;
    /// Write a log message.
    fn log(&self, level: Level, args: fmt::Arguments<'_>);
    /// Let other tasks run during long computations.
    fn yield_now(&self) {}
    /// The APDU trace's state; None (the default): the platform has no trace.
    fn trace_state(&self) -> Option<TraceState> {
        None
    }
    /// Change the APDU trace; Err: why it did not change (shown to the user).
    fn trace_change(&self, change: TraceChange<'_>) -> Result<(), String> {
        let _ = change;
        Err(String::from("no trace on this platform"))
    }
    /// The Wi-Fi's state; None (the default): the platform has no Wi-Fi.
    fn wifi_state(&self) -> Option<WifiState> {
        None
    }
    /// Change the Wi-Fi; Err: why it did not change (shown to the user).
    fn wifi_change(&self, change: WifiChange<'_>) -> Result<(), String> {
        let _ = change;
        Err(String::from("no Wi-Fi on this platform"))
    }
    /// Scan for Wi-Fi networks (it may take a few seconds): the strongest first,
    /// one entry per name.
    fn wifi_scan(&self) -> Result<Vec<WifiNetwork>, String> {
        Err(String::from("no Wi-Fi on this platform"))
    }
    /// The speed of the session on the SIM contacts; None (the default): the platform
    /// does not know it.
    fn contacts_speed(&self) -> Option<ContactsSpeed> {
        None
    }
    /// The relay's state; None (the default): the platform has no relay.
    fn relay_state(&self) -> Option<RelayState> {
        None
    }
    /// Change the relay; Err: why it did not change (shown to the user).
    fn relay_change(&self, change: RelayChange<'_>) -> Result<(), String> {
        let _ = change;
        Err(String::from("no relay on this platform"))
    }
}

/// The registered platform: a leaked box holding the reference (a thin
/// pointer, so it fits an atomic), null until [`set_platform`].
static PLATFORM: AtomicPtr<&'static dyn Platform> = AtomicPtr::new(core::ptr::null_mut());

/// Register the platform.  Call once at start-up, before using the core.
pub fn set_platform(p: &'static dyn Platform) {
    PLATFORM.store(Box::into_raw(Box::new(p)), Ordering::Release);
}

fn registered() -> Option<&'static dyn Platform> {
    let p = PLATFORM.load(Ordering::Acquire);
    // SAFETY: a non-null pointer comes from `Box::into_raw` in `set_platform`
    // and is never freed.
    unsafe { p.as_ref() }.copied()
}

/// The platform.  Panics if [`set_platform`] was not called (a start-up bug).
pub(crate) fn plat() -> &'static dyn Platform {
    registered().expect("euicc: set_platform() not called")
}

/// Log through the platform (nothing before it is registered).
pub(crate) fn log(level: Level, args: fmt::Arguments<'_>) {
    if let Some(p) = registered() {
        p.log(level, args)
    }
}

/// The whole value stored under `key`.
pub(crate) fn storage_get(key: &str) -> Option<Vec<u8>> {
    let p = plat();
    let mut small = [0u8; 64];
    let n = p.storage_read(key, &mut small)?;
    if n <= small.len() {
        return Some(small[..n].to_vec());
    }
    let mut v = alloc::vec![0u8; n];
    let m = p.storage_read(key, &mut v)?;
    v.truncate(m.min(n));
    Some(v)
}

/// A value is stored under `key`.
#[cfg(test)]
pub(crate) fn storage_exists(key: &str) -> bool {
    plat().storage_read(key, &mut []).is_some()
}

/// Log an error through the platform (`format!` arguments).
macro_rules! loge { ($($t:tt)*) => { $crate::platform::log($crate::platform::Level::Error, format_args!($($t)*)) } }
/// Log a warning through the platform (`format!` arguments).
macro_rules! logw { ($($t:tt)*) => { $crate::platform::log($crate::platform::Level::Warn, format_args!($($t)*)) } }
/// Log information through the platform (`format!` arguments).
macro_rules! logi { ($($t:tt)*) => { $crate::platform::log($crate::platform::Level::Info, format_args!($($t)*)) } }
/// Log a debug message through the platform (`format!` arguments).
macro_rules! logd { ($($t:tt)*) => { $crate::platform::log($crate::platform::Level::Debug, format_args!($($t)*)) } }
// crate-local, used as `crate::loge!` (re-exported in lib.rs)
pub(crate) use logd;
pub(crate) use loge;
pub(crate) use logi;
pub(crate) use logw;

/// Bytes as upper-case hex digits (logs, console replies).
pub struct Hex<'a>(pub &'a [u8]);

impl fmt::Display for Hex<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for b in self.0 {
            write!(f, "{b:02X}")?;
        }
        Ok(())
    }
}

#[cfg(test)]
pub(crate) mod testing {
    //! An in-memory platform for unit tests.
    use super::*;
    use alloc::collections::BTreeMap;
    use alloc::format;
    use alloc::string::ToString;
    use core::sync::atomic::AtomicU32;
    use std::sync::Mutex;

    struct MemPlatform {
        store: Mutex<BTreeMap<String, Vec<u8>>>,
        seed: Mutex<u64>,
    }

    std::thread_local! {
        /// The random numbers of this thread's test fail (see [`fail_random`]).
        static RANDOM_FAILS: core::cell::Cell<bool> = const { core::cell::Cell::new(false) };
        /// The storage writes and erases of this thread's test fail (see [`fail_storage`]).
        static STORAGE_FAILS: core::cell::Cell<bool> = const { core::cell::Cell::new(false) };
        /// The writes and erases of this key fail (see [`fail_storage_key`]).
        static FAILING_KEY: core::cell::RefCell<Option<String>> = const { core::cell::RefCell::new(None) };
        /// The APDU trace of this thread's test (see [`with_trace`]); None: the platform has none.
        static TRACE: core::cell::RefCell<Option<TraceState>> = const { core::cell::RefCell::new(None) };
        /// The Wi-Fi of this thread's test and what its scans find (see [`with_wifi`]).
        static WIFI: core::cell::RefCell<Option<(WifiState, Vec<WifiNetwork>)>> = const { core::cell::RefCell::new(None) };
        /// The SIM contacts' speed of this thread's test.
        static SPEED: core::cell::Cell<Option<ContactsSpeed>> = const { core::cell::Cell::new(None) };
        /// The relay of this thread's test (see [`with_relay`]).
        static RELAY: core::cell::RefCell<Option<RelayState>> = const { core::cell::RefCell::new(None) };
    }

    /// The test platform has an APDU trace (starting as `state`) for this thread while it lives.
    pub(crate) struct WithTrace;

    impl Drop for WithTrace {
        fn drop(&mut self) {
            TRACE.with(|t| t.borrow_mut().take());
        }
    }

    pub(crate) fn with_trace(state: TraceState) -> WithTrace {
        TRACE.with(|t| *t.borrow_mut() = Some(state));
        WithTrace
    }

    /// The test platform's APDU trace now.
    pub(crate) fn trace() -> Option<TraceState> {
        TRACE.with(|t| t.borrow().clone())
    }

    /// The test platform has Wi-Fi (starting as `state`; its scans find `found`) for this
    /// thread while it lives.
    pub(crate) struct WithWifi;

    impl Drop for WithWifi {
        fn drop(&mut self) {
            WIFI.with(|w| w.borrow_mut().take());
        }
    }

    pub(crate) fn with_wifi(state: WifiState, found: Vec<WifiNetwork>) -> WithWifi {
        WIFI.with(|w| *w.borrow_mut() = Some((state, found)));
        WithWifi
    }

    /// The test platform's Wi-Fi now.
    pub(crate) fn wifi() -> Option<WifiState> {
        WIFI.with(|w| w.borrow().as_ref().map(|(s, _)| s.clone()))
    }

    /// The test platform's SIM contacts run at `speed` for this thread (None: unknown).
    pub(crate) fn set_speed(speed: Option<ContactsSpeed>) {
        SPEED.with(|s| s.set(speed));
    }

    /// The test platform has a relay (starting as `state`) for this thread while it lives.
    pub(crate) struct WithRelay;

    impl Drop for WithRelay {
        fn drop(&mut self) {
            RELAY.with(|r| r.borrow_mut().take());
        }
    }

    pub(crate) fn with_relay(state: RelayState) -> WithRelay {
        RELAY.with(|r| *r.borrow_mut() = Some(state));
        WithRelay
    }

    /// The test platform's relay now.
    pub(crate) fn relay() -> Option<RelayState> {
        RELAY.with(|r| r.borrow().clone())
    }

    /// A key whose storage writes and erases fail for this thread while it lives.
    pub(crate) struct FailingKey;

    impl Drop for FailingKey {
        fn drop(&mut self) {
            FAILING_KEY.with(|k| k.borrow_mut().take());
        }
    }

    /// [`Platform::storage_write`] and [`Platform::storage_erase`] of `key` fail.
    pub(crate) fn fail_storage_key(key: &str) -> FailingKey {
        FAILING_KEY.with(|k| *k.borrow_mut() = Some(key.to_string()));
        FailingKey
    }

    /// The storage of `key` fails in this thread now.
    fn storage_fails(key: &str) -> bool {
        STORAGE_FAILS.with(|f| f.get()) || FAILING_KEY.with(|k| k.borrow().as_deref() == Some(key))
    }

    /// A failure of the test platform for this thread while the guard lives
    /// (tests run in parallel: thread local).
    pub(crate) struct Failing {
        flag: &'static std::thread::LocalKey<core::cell::Cell<bool>>,
        before: bool,
    }

    impl Drop for Failing {
        fn drop(&mut self) {
            let before = self.before;
            self.flag.with(|f| f.set(before));
        }
    }

    fn failing(flag: &'static std::thread::LocalKey<core::cell::Cell<bool>>) -> Failing {
        Failing { flag, before: flag.with(|f| f.replace(true)) }
    }

    /// [`Platform::random`] fails.
    pub(crate) fn fail_random() -> Failing {
        failing(&RANDOM_FAILS)
    }

    /// [`Platform::storage_write`] and [`Platform::storage_erase`] fail.
    pub(crate) fn fail_storage() -> Failing {
        failing(&STORAGE_FAILS)
    }

    impl Platform for MemPlatform {
        fn random(&self, buf: &mut [u8]) -> Result<(), RandomError> {
            if RANDOM_FAILS.with(|f| f.get()) {
                return Err(RandomError);
            }
            let mut s = self.seed.lock().unwrap();
            for b in buf {
                *s = s.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                *b = (*s >> 33) as u8;
            }
            Ok(())
        }
        fn storage_read(&self, key: &str, buf: &mut [u8]) -> Option<usize> {
            let store = self.store.lock().unwrap();
            let v = store.get(key)?;
            let n = v.len().min(buf.len());
            buf[..n].copy_from_slice(&v[..n]);
            Some(v.len())
        }
        fn storage_write(&self, key: &str, data: &[u8]) -> Result<(), StorageError> {
            if storage_fails(key) {
                return Err(StorageError);
            }
            self.store.lock().unwrap().insert(key.to_string(), data.to_vec());
            Ok(())
        }
        fn storage_erase(&self, key: &str) -> Result<(), StorageError> {
            if storage_fails(key) {
                return Err(StorageError);
            }
            self.store.lock().unwrap().remove(key);
            Ok(())
        }
        fn millis(&self) -> u32 {
            NOW.load(Ordering::Relaxed)
        }
        fn device_id(&self) -> DeviceId {
            DeviceId { mac: [0x28, 0x84, 0x85, 0x86, 0x85, 0x58], unique_id: None }
        }
        fn log(&self, _level: Level, _args: fmt::Arguments<'_>) {}
        fn trace_state(&self) -> Option<TraceState> {
            trace()
        }
        fn trace_change(&self, change: TraceChange<'_>) -> Result<(), String> {
            TRACE.with(|t| {
                let mut t = t.borrow_mut();
                let s = t.as_mut().ok_or_else(|| String::from("no trace"))?;
                match change {
                    TraceChange::Usb(on) => s.usb = on,
                    TraceChange::Tcp(on) => s.tcp = on,
                    TraceChange::Udp(None) => s.udp = None,
                    TraceChange::Udp(Some(a)) if a.contains('.') => s.udp = Some(a.to_string()),
                    TraceChange::Udp(Some(a)) => return Err(format!("'{a}': not <ip>[:<port>]")),
                    TraceChange::Allow(None) => s.allow = None,
                    TraceChange::Allow(Some(a)) if a.contains('.') => s.allow = Some(a.to_string()),
                    TraceChange::Allow(Some(a)) => return Err(format!("'{a}': not <address>[/<prefix>]")),
                    TraceChange::Off => {
                        s.usb = false;
                        s.tcp = false;
                        s.udp = None;
                    }
                }
                Ok(())
            })
        }
        fn wifi_state(&self) -> Option<WifiState> {
            wifi()
        }
        fn wifi_change(&self, change: WifiChange<'_>) -> Result<(), String> {
            WIFI.with(|w| {
                let mut w = w.borrow_mut();
                let (s, _) = w.as_mut().ok_or_else(|| String::from("no Wi-Fi"))?;
                match change {
                    WifiChange::On(on) => s.on = on,
                    WifiChange::Network(None) => s.network = None,
                    WifiChange::Network(Some((ssid, _))) => {
                        s.network = Some(ssid.to_string());
                        s.on = true;
                    }
                }
                Ok(())
            })
        }
        fn wifi_scan(&self) -> Result<Vec<WifiNetwork>, String> {
            WIFI.with(|w| w.borrow().as_ref().map(|(_, found)| found.clone()).ok_or_else(|| String::from("no Wi-Fi")))
        }
        fn relay_state(&self) -> Option<RelayState> {
            relay()
        }
        fn contacts_speed(&self) -> Option<ContactsSpeed> {
            SPEED.with(|s| s.get())
        }
        fn relay_change(&self, change: RelayChange<'_>) -> Result<(), String> {
            RELAY.with(|r| {
                let mut r = r.borrow_mut();
                let s = r.as_mut().ok_or_else(|| String::from("no relay"))?;
                match change {
                    RelayChange::On(true) if s.address.is_none() => return Err("no address set".into()),
                    RelayChange::On(on) => s.on = on,
                    RelayChange::Address(a) => {
                        s.address = a.map(str::to_string);
                        s.on = a.is_some();
                    }
                    RelayChange::LendTo(Some(a)) if !a.contains('.') => return Err(format!("'{a}': not an address")),
                    RelayChange::LendTo(a) => s.lent_to = a.map(str::to_string),
                }
                Ok(())
            })
        }
    }

    /// The test clock (milliseconds); tests run in parallel, so only move it forward.
    pub(crate) static NOW: AtomicU32 = AtomicU32::new(0);

    pub(crate) fn advance(ms: u32) {
        NOW.fetch_add(ms, Ordering::Relaxed);
    }

    /// Register the in-memory platform (tests share the process: storage is shared).
    pub(crate) fn init() {
        static ONCE: std::sync::Once = std::sync::Once::new();
        ONCE.call_once(|| {
            let p = MemPlatform { store: Mutex::new(BTreeMap::new()), seed: Mutex::new(1) };
            set_platform(Box::leak(Box::new(p)))
        });
    }
}

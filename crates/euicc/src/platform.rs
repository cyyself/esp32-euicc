//! The platform as the board's crate sees it: the card's
//! ([`freeeuicc::platform`]: randomness, storage, time, the log) and the
//! board's own services ([`Board`]: the chip's identity; the APDU trace, the
//! Wi-Fi and the relay the SIM Toolkit menu's "Debug" shows and changes, the
//! speed of the SIM contacts).

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicPtr, Ordering};

pub use freeeuicc::platform::{plat, storage_get, Hex, Level, Platform, RandomError, StorageError};

/// The length of [`DeviceId::unique_id`].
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

/// The board's services beside the card's [`Platform`].
pub trait Board: Sync {
    /// The identity of the chip.
    fn device_id(&self) -> DeviceId;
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

/// The registered board services (as [`freeeuicc::platform`] keeps the platform).
static BOARD: AtomicPtr<&'static dyn Board> = AtomicPtr::new(core::ptr::null_mut());

/// Register the platform: the card's services and the board's.  Call once at
/// start-up, before using the card.
pub fn set_platform<P: Platform + Board>(p: &'static P) {
    freeeuicc::platform::set_platform(p);
    set_board(p);
}

/// Register the board's services only (the card's are registered already).
pub fn set_board(p: &'static dyn Board) {
    BOARD.store(Box::into_raw(Box::new(p)), Ordering::Release);
}

/// The board's services.  Panics if [`set_platform`] was not called (a start-up bug).
pub fn board() -> &'static dyn Board {
    let p = BOARD.load(Ordering::Acquire);
    // SAFETY: a non-null pointer comes from `Box::into_raw` in `set_board` and is
    // never freed.
    unsafe { p.as_ref() }.copied().expect("euicc: set_platform() not called")
}

/// Log through the platform (`format!` arguments).
#[allow(unused_macros)]
macro_rules! loge { ($($t:tt)*) => { freeeuicc::platform::log(freeeuicc::platform::Level::Error, format_args!($($t)*)) } }
macro_rules! logw { ($($t:tt)*) => { freeeuicc::platform::log(freeeuicc::platform::Level::Warn, format_args!($($t)*)) } }
macro_rules! logi { ($($t:tt)*) => { freeeuicc::platform::log(freeeuicc::platform::Level::Info, format_args!($($t)*)) } }
macro_rules! logd { ($($t:tt)*) => { freeeuicc::platform::log(freeeuicc::platform::Level::Debug, format_args!($($t)*)) } }
pub(crate) use logd;
#[allow(unused_imports)]
pub(crate) use loge;
pub(crate) use logi;
pub(crate) use logw;

#[cfg(test)]
pub(crate) mod testing {
    //! The test platform: freeEUICC's in-memory one, and board services of
    //! the thread's test (tests run in parallel).
    use super::*;
    use alloc::format;
    use alloc::string::ToString;
    pub(crate) use freeeuicc::platform::testing::*;

    std::thread_local! {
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

    struct TestBoard;

    impl Board for TestBoard {
        fn device_id(&self) -> DeviceId {
            DeviceId { mac: [0x28, 0x84, 0x85, 0x86, 0x85, 0x58], unique_id: None }
        }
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

    /// Register the test platform and board.
    pub(crate) fn init() {
        freeeuicc::platform::testing::init();
        set_board(&TestBoard);
    }
}

//! Host build of the eUICC core for the Python tests (`host/pyeuicc.py`): a C
//! ABI the tests drive through ctypes
//! (`EUICC_HOST_LIB=target/release/libshim_host.so`).
//!
//!  - the platform calls Python callbacks registered with [`euicc_host_set_port`];
//!  - every allocation of the library is counted ([`euicc_host_heap`]) and can
//!    be limited ([`euicc_host_heap_limit`]), so the tests see what a board
//!    without PSRAM would need.
//!
//! The exported functions are `unsafe extern "C"`: their pointer arguments must
//! be valid as the `# Safety` section of each function says.

use std::alloc::{GlobalAlloc, Layout, System};
use std::ffi::{c_char, c_int, c_void, CStr};
use std::fmt::Write as _;
use std::sync::atomic::{AtomicUsize, Ordering};

pub use shim;
use shim::platform::{Board, DeviceId, Level, Platform, RandomError, StorageError, UNIQUE_ID_LEN};

// ------------------------------------------------------------------ heap

/// The heap budget of the library: the bytes in use, their peak and the
/// largest block, and the limits (0: none) beyond which allocations fail.  A
/// growing realloc is counted as moving (old and new block alive together): the
/// worst case of a real heap.
struct HeapBudget {
    in_use: AtomicUsize,
    peak: AtomicUsize,
    largest_block: AtomicUsize,
    limit: AtomicUsize,
    block_limit: AtomicUsize,
    failures: AtomicUsize,
}

impl HeapBudget {
    const fn new() -> Self {
        HeapBudget {
            in_use: AtomicUsize::new(0),
            peak: AtomicUsize::new(0),
            largest_block: AtomicUsize::new(0),
            limit: AtomicUsize::new(0),
            block_limit: AtomicUsize::new(0),
            failures: AtomicUsize::new(0),
        }
    }

    /// Take `n` more bytes in use if the budget allows a block of `n` bytes:
    /// one atomic update, so two allocations cannot both take the same headroom.
    fn reserve(&self, n: usize) -> bool {
        let limit = self.limit.load(Ordering::Relaxed);
        let block_limit = self.block_limit.load(Ordering::Relaxed);
        let reserved = (block_limit == 0 || n <= block_limit)
            .then(|| {
                self.in_use.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |in_use| {
                    in_use.checked_add(n).filter(|&total| limit == 0 || total <= limit)
                })
            })
            .and_then(Result::ok);
        let Some(before) = reserved else {
            self.failures.fetch_add(1, Ordering::Relaxed);
            return false;
        };
        self.peak.fetch_max(before + n, Ordering::Relaxed);
        self.largest_block.fetch_max(n, Ordering::Relaxed);
        true
    }

    fn release(&self, n: usize) {
        self.in_use.fetch_sub(n, Ordering::Relaxed);
    }

    /// A new block of `n` bytes from `allocate` (null: refused or failed).
    fn allocate(&self, n: usize, allocate: impl FnOnce() -> *mut u8) -> *mut u8 {
        if !self.reserve(n) {
            return std::ptr::null_mut();
        }
        let p = allocate();
        if p.is_null() {
            self.release(n);
        }
        p
    }

    /// A block of `old` bytes resized to `new` bytes by `resize` (null: refused
    /// or failed, the old block stays).  A growing block moves: the new one is
    /// taken while the old one, already in use, is alive.
    fn resize(&self, old: usize, new: usize, resize: impl FnOnce() -> *mut u8) -> *mut u8 {
        if new > old && !self.reserve(new) {
            return std::ptr::null_mut();
        }
        let q = resize();
        match (q.is_null(), new > old) {
            (true, true) => self.release(new),
            (true, false) => {}
            (false, true) => self.release(old),
            (false, false) => self.release(old - new),
        }
        q
    }
}

static HEAP: HeapBudget = HeapBudget::new();

/// The global allocator: [`System`] within the budget of [`HEAP`].
struct CountingAlloc;

unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        // SAFETY: forwarded with the same layout.
        HEAP.allocate(l.size(), || unsafe { System.alloc(l) })
    }

    unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 {
        // SAFETY: forwarded with the same layout.
        HEAP.allocate(l.size(), || unsafe { System.alloc_zeroed(l) })
    }

    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        HEAP.release(l.size());
        // SAFETY: p was allocated by System with this layout.
        unsafe { System.dealloc(p, l) }
    }

    unsafe fn realloc(&self, p: *mut u8, l: Layout, new_size: usize) -> *mut u8 {
        // SAFETY: forwarded; p was allocated by System with layout l.
        HEAP.resize(l.size(), new_size, || unsafe { System.realloc(p, l, new_size) })
    }
}

#[global_allocator]
static ALLOC: CountingAlloc = CountingAlloc;

/// in use, peak, largest block, failed allocations
///
/// # Safety
/// `out` points to 4 writable `size_t`.
#[no_mangle]
pub unsafe extern "C" fn euicc_host_heap(out: *mut usize) {
    let v = [
        HEAP.in_use.load(Ordering::Relaxed),
        HEAP.peak.load(Ordering::Relaxed),
        HEAP.largest_block.load(Ordering::Relaxed),
        HEAP.failures.load(Ordering::Relaxed),
    ];
    // SAFETY: the caller provides 4 elements.
    unsafe { std::ptr::copy_nonoverlapping(v.as_ptr(), out, 4) }
}

/// 1 if the core was built with the Java Card runtime (applets), else 0
#[no_mangle]
pub extern "C" fn euicc_has_javacard() -> c_int {
    shim::HAS_JAVACARD as c_int
}

/// restart the peak / largest block / failure counts; limit / block_limit 0 = none
#[no_mangle]
pub extern "C" fn euicc_host_heap_limit(limit: usize, block_limit: usize) {
    HEAP.peak.store(HEAP.in_use.load(Ordering::Relaxed), Ordering::Relaxed);
    HEAP.largest_block.store(0, Ordering::Relaxed);
    HEAP.failures.store(0, Ordering::Relaxed);
    HEAP.limit.store(limit, Ordering::Relaxed);
    HEAP.block_limit.store(block_limit, Ordering::Relaxed);
}

// ------------------------------------------------------------------ port

/// The platform callbacks that host/pyeuicc.py registers (its `_Port` structure).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct HostPort {
    pub random: Option<unsafe extern "C" fn(*mut u8, usize) -> c_int>,
    pub storage_read: Option<unsafe extern "C" fn(*const c_char, *mut u8, usize) -> c_int>,
    pub storage_write: Option<unsafe extern "C" fn(*const c_char, *const u8, usize) -> c_int>,
    pub storage_erase: Option<unsafe extern "C" fn(*const c_char) -> c_int>,
    pub millis: Option<unsafe extern "C" fn() -> u32>,
    pub log: Option<unsafe extern "C" fn(c_int, *const c_char)>,
    pub device_id: Option<unsafe extern "C" fn(*mut u8, *mut u8)>,
}

struct HostPlatform {
    port: std::sync::RwLock<Option<HostPort>>,
}

static HOST: HostPlatform = HostPlatform { port: std::sync::RwLock::new(None) };

fn key_c(key: &str) -> Option<std::ffi::CString> {
    std::ffi::CString::new(key).ok()
}

impl HostPlatform {
    fn port(&self) -> Option<HostPort> {
        *self.port.read().unwrap()
    }
}

impl Platform for HostPlatform {
    fn random(&self, buf: &mut [u8]) -> Result<(), RandomError> {
        let f = self.port().and_then(|p| p.random).ok_or(RandomError)?;
        // SAFETY: the callback writes buf.len() bytes.
        match unsafe { f(buf.as_mut_ptr(), buf.len()) } {
            0 => Ok(()),
            _ => Err(RandomError),
        }
    }

    fn storage_read(&self, key: &str, buf: &mut [u8]) -> Option<usize> {
        let f = self.port()?.storage_read?;
        let k = key_c(key)?;
        let ptr = if buf.is_empty() { std::ptr::null_mut() } else { buf.as_mut_ptr() };
        // SAFETY: the callback writes at most buf.len() bytes.
        let r = unsafe { f(k.as_ptr(), ptr, buf.len()) };
        (r >= 0).then_some(r as usize)
    }

    fn storage_write(&self, key: &str, data: &[u8]) -> Result<(), StorageError> {
        let (Some(f), Some(k)) = (self.port().and_then(|p| p.storage_write), key_c(key)) else {
            return Err(StorageError);
        };
        // SAFETY: valid key and data.
        match unsafe { f(k.as_ptr(), data.as_ptr(), data.len()) } {
            0 => Ok(()),
            _ => Err(StorageError),
        }
    }

    fn storage_erase(&self, key: &str) -> Result<(), StorageError> {
        let f = self.port().and_then(|p| p.storage_erase).ok_or(StorageError)?;
        // a key that is no C string was never written: it is erased already
        let Some(k) = key_c(key) else { return Ok(()) };
        // SAFETY: valid key.
        match unsafe { f(k.as_ptr()) } {
            0 => Ok(()),
            _ => Err(StorageError),
        }
    }

    fn millis(&self) -> u32 {
        match self.port().and_then(|p| p.millis) {
            // SAFETY: no arguments.
            Some(f) => unsafe { f() },
            None => 0,
        }
    }

    fn log(&self, level: Level, args: std::fmt::Arguments<'_>) {
        let Some(f) = self.port().and_then(|p| p.log) else { return };
        let mut s = String::new();
        let _ = s.write_fmt(args);
        clip(&mut s, LOG_MESSAGE_MAX);
        s.retain(|c| c != '\0');
        if let Ok(c) = std::ffi::CString::new(s) {
            // SAFETY: a NUL-terminated message.
            unsafe { f(level as c_int, c.as_ptr()) };
        }
    }
}

impl Board for HostPlatform {
    fn device_id(&self) -> DeviceId {
        let mut mac = [0u8; 6];
        let mut uid = [0u8; UNIQUE_ID_LEN];
        if let Some(f) = self.port().and_then(|p| p.device_id) {
            // SAFETY: buffers of 6 and 16 bytes.
            unsafe { f(mac.as_mut_ptr(), uid.as_mut_ptr()) };
        }
        // an all-zero ID: the chip has none
        DeviceId { mac, unique_id: (uid != [0; UNIQUE_ID_LEN]).then_some(uid) }
    }
}

/// The longest log message the port takes: 511 bytes and its NUL.
const LOG_MESSAGE_MAX: usize = 511;

/// Shorten `s` to at most `max` bytes, at a character boundary.
fn clip(s: &mut String, max: usize) {
    let mut n = max.min(s.len());
    while !s.is_char_boundary(n) {
        n -= 1;
    }
    s.truncate(n);
}

/// Register the Python callbacks.
///
/// # Safety
/// `p` points to a valid `HostPort` whose callbacks stay valid.
#[no_mangle]
pub unsafe extern "C" fn euicc_host_set_port(p: *const HostPort) {
    // SAFETY: the caller passes a valid struct.
    let port = unsafe { *p };
    *HOST.port.write().unwrap() = Some(port);
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| shim::platform::set_platform(&HOST));
}

/// A copy of a C string argument (NULL or not UTF-8: empty).
///
/// # Safety
/// `s` is NULL or a NUL-terminated string.
unsafe fn c_string(s: *const c_char) -> String {
    if s.is_null() {
        return String::new();
    }
    // SAFETY: see above.
    unsafe { CStr::from_ptr(s) }.to_str().unwrap_or("").to_owned()
}

// ------------------------------------------------------------------ the card

use shim::ble::Proto;
use shim::transport::ccid::{self, Ccid, Level as CcidLevel};
use shim::transport::Interface;
use shim::{BoardCard, Config, Euicc, StkMenu};
use std::sync::Mutex;

/// The card, owned by the library (one per process).
struct CardCell(Option<Box<Euicc>>);
// SAFETY: the card is only reached through the CARD mutex; Python calls the
// library from one thread at a time.
unsafe impl Send for CardCell {}

static CARD: Mutex<CardCell> = Mutex::new(CardCell(None));

/// The USB CCID reader: its exchange level ([`ccid_init`]) and its state for
/// the current card (created on first use).
struct Reader {
    level: CcidLevel,
    ccid: Option<Ccid>,
}

impl Reader {
    fn ccid(&mut self) -> &mut Ccid {
        let level = self.level;
        self.ccid.get_or_insert_with(|| Ccid::new(level))
    }
}

static READER: Mutex<Reader> = Mutex::new(Reader { level: CcidLevel::ShortApdu, ccid: None });

/// Run `f` on the card (initialised by [`euicc_init`]); `d` if there is none.
fn with_card<R>(d: R, f: impl FnOnce(&mut Euicc) -> R) -> R {
    let mut g = CARD.lock().unwrap_or_else(|p| p.into_inner());
    match g.0.as_mut() {
        Some(e) => f(e),
        None => d,
    }
}

/// The configuration as pyeuicc fills it in (`euicc_config_t` in `LAYOUT`).
#[repr(C)]
pub struct CConfig {
    pub ta1: u8,
    pub class_ind: u8,
    pub uicc_char: u8,
    pub root_ds_address: *const c_char,
    pub default_dp_address: *const c_char,
    pub aram_hashes: *const c_char,
    pub ble_hw_suffix: *const c_char,
    pub ble_default_proto: c_int,
    pub stk_menu: u32,
    pub dummy_profile: c_int,
    pub ble_tx_dbm: *const i8,
    pub ble_tx_dbm_n: c_int,
    pub ble_tx_dbm_default: c_int,
    /// Config::pin_counter_first (0 / 1)
    pub pin_counter_first: c_int,
}

static DEFAULT_ROOT_DS: &CStr = c"lpa.ds.gsma.com";
static DEFAULT_ARAM: &CStr = c"*,community";

/// The ESP32-S3 controller's BLE transmit power levels (dBm), as the
/// firmware gives them (firmware/esp32/src/ble.rs).
static ESP32S3_TX_DBM: [i8; 16] = [-24, -21, -18, -15, -12, -9, -6, -3, 0, 3, 6, 9, 12, 15, 18, 20];

/// The card of the ESP32 firmware: its names (firmware/esp32/src/main.rs,
/// card_config) and the ESP32-S3's transmit power levels.
fn esp32_config() -> Config {
    let d = Config::default();
    Config {
        card: shim::CardConfig { sas_accreditation_number: "ESP32-EUICC-TEST".into(), ..d.card.clone() },
        menu_title: "freeEUICC-HW".into(),
        ble_name_tag: "freeEUICC".into(),
        ble_tx_dbm: ESP32S3_TX_DBM.to_vec(),
        ..d
    }
}

/// # Safety
/// `cfg` points to a writable `euicc_config_t`.
#[no_mangle]
pub unsafe extern "C" fn euicc_default_config(cfg: *mut CConfig) {
    let d = esp32_config();
    // SAFETY: the caller's struct; the strings are static.
    unsafe {
        cfg.write(CConfig {
            ta1: d.ta1,
            class_ind: d.class_indicator,
            uicc_char: d.card.uicc_char,
            root_ds_address: DEFAULT_ROOT_DS.as_ptr(),
            default_dp_address: c"".as_ptr(),
            aram_hashes: DEFAULT_ARAM.as_ptr(),
            ble_hw_suffix: std::ptr::null(),
            ble_default_proto: d.ble_default_protocol as c_int,
            stk_menu: d.stk_menu.bits().into(),
            dummy_profile: d.dummy_profile as c_int,
            ble_tx_dbm: ESP32S3_TX_DBM.as_ptr(),
            ble_tx_dbm_n: ESP32S3_TX_DBM.len() as c_int,
            ble_tx_dbm_default: d.ble_tx_dbm_default.into(),
            pin_counter_first: d.card.pin_counter_first as c_int,
        })
    }
}

/// # Safety
/// `cfg` is NULL or a valid `euicc_config_t` whose strings are valid.
#[no_mangle]
pub unsafe extern "C" fn euicc_init(cfg: *const CConfig) -> c_int {
    let mut c = esp32_config();
    if !cfg.is_null() {
        // SAFETY: see above.
        let s = unsafe { &*cfg };
        c.ta1 = s.ta1;
        c.class_indicator = s.class_ind;
        c.card.uicc_char = s.uicc_char;
        // SAFETY: NULL or NUL-terminated strings.
        unsafe {
            c.card.root_ds_address = c_string(s.root_ds_address);
            c.card.default_dp_address = c_string(s.default_dp_address);
            c.aram_hashes = c_string(s.aram_hashes);
            c.ble_address_suffix = c_string(s.ble_hw_suffix);
        }
        // an unknown protocol: BLE-eSIM / Linklan
        c.ble_default_protocol =
            u8::try_from(s.ble_default_proto).ok().and_then(|p| Proto::try_from(p).ok()).unwrap_or(Proto::Linklan);
        c.stk_menu = StkMenu::from_bits(s.stk_menu as u8);
        c.dummy_profile = s.dummy_profile != 0;
        c.ble_tx_dbm = if s.ble_tx_dbm.is_null() || s.ble_tx_dbm_n <= 0 {
            Vec::new()
        } else {
            // SAFETY: ble_tx_dbm_n levels.
            unsafe { std::slice::from_raw_parts(s.ble_tx_dbm, s.ble_tx_dbm_n as usize) }.to_vec()
        };
        c.ble_tx_dbm_default = s.ble_tx_dbm_default.clamp(i8::MIN.into(), i8::MAX.into()) as i8;
        c.card.pin_counter_first = s.pin_counter_first != 0;
    }
    let e = shim::new(c);
    CARD.lock().unwrap_or_else(|p| p.into_inner()).0 = Some(e);
    // a new card: the BLE session and the reader's slot state of the old one
    // end with it (the reader keeps its exchange level)
    *BLE.lock().unwrap_or_else(|p| p.into_inner()) = None;
    READER.lock().unwrap_or_else(|p| p.into_inner()).ccid = None;
    0
}

#[no_mangle]
pub extern "C" fn euicc_card_reset() {
    with_card((), |e| e.card_reset())
}

/// The ATR into `buf`: its length, 0 if it does not fit.
///
/// # Safety
/// `buf` has `max` writable bytes.
#[no_mangle]
pub unsafe extern "C" fn euicc_build_atr(buf: *mut u8, max: usize) -> usize {
    let atr = with_card(None, |e| Some(e.host_atr()));
    // SAFETY: the caller's buffer.
    atr.map_or(0, |atr| unsafe { put(&atr, buf, max) })
}

/// Copy `data` to the caller's buffer `out` of `max` bytes: its length, 0 if
/// it does not fit.
///
/// # Safety
/// `out` has `max` writable bytes.
unsafe fn put(data: &[u8], out: *mut u8, max: usize) -> usize {
    if data.is_empty() || data.len() > max {
        return 0;
    }
    // SAFETY: data.len() <= max bytes.
    unsafe { std::ptr::copy_nonoverlapping(data.as_ptr(), out, data.len()) };
    data.len()
}

/// A command of the caller.
///
/// # Safety
/// `c` has `cl` readable bytes.
unsafe fn input<'a>(c: *const u8, cl: usize) -> &'a [u8] {
    // SAFETY: see above.
    if cl == 0 {
        &[]
    } else {
        unsafe { std::slice::from_raw_parts(c, cl) }
    }
}

/// # Safety
/// `c`: `cl` bytes, `r`: `rm` writable bytes.
#[no_mangle]
pub unsafe extern "C" fn euicc_process_apdu(c: *const u8, cl: usize, r: *mut u8, rm: usize) -> usize {
    if rm < 2 {
        return 0; // not even room for the status word
    }
    // SAFETY: see above.
    let c = unsafe { input(c, cl) };
    let answer = with_card(None, |e| Some(e.process_command(c, rm).to_bytes()));
    // SAFETY: the answer is at most rm bytes; the command is no longer used.
    answer.map_or(0, |answer| unsafe { put(&answer, r, rm) })
}

/// T=0 reader semantics on the terminal interface (61xx / 6Cxx visible)
///
/// # Safety
/// `c`: `cl` bytes, `r`: `rm` writable bytes.
#[no_mangle]
pub unsafe extern "C" fn t0_transceive(c: *const u8, cl: usize, r: *mut u8, rm: usize) -> usize {
    // SAFETY: see above.
    let c = unsafe { input(c, cl) };
    let response = with_card(None, |e| e.transceive(Interface::Terminal, c, rm));
    // SAFETY: the response is at most rm bytes.
    response.map_or(0, |response| unsafe { put(&response, r, rm) })
}

/// The host interface of its number (`EUICC_IF_USB`, `EUICC_IF_BLE`); not the
/// terminal's (0), whose answers and session are the terminal's.
fn interface(iface: c_int) -> Option<Interface> {
    usize::try_from(iface).ok().and_then(Interface::from_index).filter(|&i| i != Interface::Terminal)
}

/// # Safety
/// `c`: `cl` bytes, `r`: `rm` writable bytes.
#[no_mangle]
pub unsafe extern "C" fn euicc_iface_transceive(iface: c_int, c: *const u8, cl: usize, r: *mut u8, rm: usize) -> usize {
    // SAFETY: see above.
    let c = unsafe { input(c, cl) };
    let Some(iface) = interface(iface) else { return 0 };
    let response = with_card(None, |e| e.transceive(iface, c, rm));
    // SAFETY: the response is at most rm bytes.
    response.map_or(0, |response| unsafe { put(&response, r, rm) })
}

#[no_mangle]
pub extern "C" fn euicc_iface_reset(iface: c_int) {
    if let Some(iface) = interface(iface) {
        with_card((), |e| e.reset_interface(iface))
    }
}

#[no_mangle]
pub extern "C" fn euicc_tick() {
    with_card((), |e| e.tick())
}

#[no_mangle]
pub extern "C" fn euicc_flush() {
    with_card((), |e| e.flush())
}

#[no_mangle]
pub extern "C" fn euicc_dump_status() {
    with_card((), |e| e.log_status())
}

#[no_mangle]
pub extern "C" fn euicc_set_terminal_active(active: bool) {
    with_card((), |e| e.set_terminal_active(active))
}

#[no_mangle]
pub extern "C" fn euicc_factory_reset() {
    with_card((), |e| e.factory_reset())
}

/// # Safety
/// `list` is NULL or a NUL-terminated string.
#[no_mangle]
pub unsafe extern "C" fn euicc_set_aram_hashes(list: *const c_char) -> c_int {
    // SAFETY: see above.
    let l = unsafe { c_string(list) };
    with_card(-1, |e| if e.set_aram_hashes(&l).is_ok() { 0 } else { -1 })
}

/// # Safety
/// `eid` has 16 writable bytes.
#[no_mangle]
pub unsafe extern "C" fn euicc_get_eid(eid: *mut u8) {
    let v = with_card([0u8; 16], |e| e.eid());
    // SAFETY: 16 bytes.
    unsafe { std::ptr::copy_nonoverlapping(v.as_ptr(), eid, 16) }
}

// ------------------------------------------------------------------ CCID

#[no_mangle]
pub extern "C" fn ccid_init(level: c_int) {
    let level = if level == CcidLevel::Tpdu as c_int { CcidLevel::Tpdu } else { CcidLevel::ShortApdu };
    *READER.lock().unwrap() = Reader { level, ccid: Some(Ccid::new(level)) };
}

/// # Safety
/// `m`: `ml` bytes, `r`: `rm` writable bytes.
#[no_mangle]
pub unsafe extern "C" fn ccid_process(m: *const u8, ml: usize, r: *mut u8, rm: usize) -> usize {
    // SAFETY: see above.
    let m = unsafe { input(m, ml) };
    let mut reader = READER.lock().unwrap();
    let ccid = reader.ccid();
    let answer = with_card(None, |e| ccid.process(e, m, rm));
    // SAFETY: the answer is at most rm bytes.
    answer.map_or(0, |answer| unsafe { put(&answer, r, rm) })
}

/// The class descriptor: its length, 0 if `max` is too short.
///
/// # Safety
/// `out` has `max` writable bytes.
#[no_mangle]
pub unsafe extern "C" fn ccid_class_descriptor(out: *mut u8, max: usize) -> usize {
    let descriptor = READER.lock().unwrap().ccid().class_descriptor();
    // SAFETY: see above.
    unsafe { put(&descriptor, out, max) }
}

// ------------------------------------------------------------------ BLE

/// The GATT side of a BLE session (`euicc_ble_link_t`), the Python callbacks
/// of host/nble_shell.py.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct BleLinkC {
    /// A notification: `ctx`, the frame, its length.
    pub notify: Option<unsafe extern "C" fn(*mut c_void, *const u8, usize)>,
    /// The 9eSIM rename command renamed the card: `ctx`, the new name.
    pub renamed: Option<unsafe extern "C" fn(*mut c_void, *const c_char)>,
    pub ctx: *mut c_void,
}

impl BleLinkC {
    /// Deliver what the engines sent during one call to the callbacks.
    ///
    /// # Safety
    /// The callbacks and `ctx` are valid, as [`euicc_ble_connect`] requires.
    unsafe fn deliver(&self, events: LinkEvents) {
        for event in events.0 {
            match event {
                LinkEvent::Notify(frame) => {
                    if let Some(f) = self.notify {
                        // SAFETY: the callback reads frame.len() bytes.
                        unsafe { f(self.ctx, frame.as_ptr(), frame.len()) }
                    }
                }
                LinkEvent::Renamed(name) => {
                    if let (Some(f), Ok(n)) = (self.renamed, std::ffi::CString::new(name)) {
                        // SAFETY: a NUL-terminated name.
                        unsafe { f(self.ctx, n.as_ptr()) }
                    }
                }
            }
        }
    }
}

/// One thing an engine sent to the link.
enum LinkEvent {
    Notify(Vec<u8>),
    Renamed(String),
}

/// The link the engines see: it collects what they send, in order, and the
/// library delivers it to the Python callbacks once it holds no lock, so that a
/// callback can call the library again.
#[derive(Default)]
struct LinkEvents(Vec<LinkEvent>);

impl shim::ble::BleLink for LinkEvents {
    fn notify(&mut self, frame: &[u8]) {
        self.0.push(LinkEvent::Notify(frame.to_vec()));
    }

    fn renamed(&mut self, name: &str) {
        self.0.push(LinkEvent::Renamed(name.into()));
    }
}

/// The BLE protocol engines as the firmware's BLE worker runs them, and the
/// link of the session.
struct BleCell {
    engines: shim::ble::Engines,
    link: Option<BleLinkC>,
}
// SAFETY: the link's context pointer belongs to the Python caller, which calls
// the library from one thread at a time.
unsafe impl Send for BleCell {}

static BLE: Mutex<Option<BleCell>> = Mutex::new(None);

/// Run `f` on the engines and the card; `d` if there is no card.
fn with_ble<R>(d: R, f: impl FnOnce(&mut BleCell, &mut Euicc) -> R) -> R {
    let mut g = BLE.lock().unwrap_or_else(|p| p.into_inner());
    let ble = g.get_or_insert_with(|| BleCell { engines: shim::ble::Engines::new(), link: None });
    with_card(d, |e| f(ble, e))
}

/// A client connected to the advertising set of protocol `proto` (the
/// `shim::ble::Proto` value) and enabled the notifications: a session starts
/// (a new card session on the BLE interface; 9eSIM notifies its challenge).
/// `max_frame` = ATT MTU - 3.  0, or -1 if `proto` is not a protocol.
///
/// # Safety
/// `link` points to a valid `BleLinkC` whose callbacks stay valid for the session.
#[no_mangle]
pub unsafe extern "C" fn euicc_ble_connect(proto: c_int, max_frame: usize, link: *const BleLinkC) -> c_int {
    let Some(p) = u8::try_from(proto).ok().and_then(|p| shim::ble::Proto::try_from(p).ok()) else { return -1 };
    // SAFETY: see above.
    let link = unsafe { *link };
    let mut events = LinkEvents::default();
    let r = with_ble(-1, |b, e| {
        b.link = Some(link);
        b.engines.connect(p, &mut events, e, max_frame);
        0
    });
    // SAFETY: the caller's link.
    unsafe { link.deliver(events) };
    r
}

/// Data the client wrote to the session's write characteristic.
///
/// # Safety
/// `data` has `len` readable bytes (or is NULL with `len` 0).
#[no_mangle]
pub unsafe extern "C" fn euicc_ble_rx(data: *const u8, len: usize) {
    // SAFETY: see above.
    let d = if data.is_null() || len == 0 { &[][..] } else { unsafe { std::slice::from_raw_parts(data, len) } };
    let mut events = LinkEvents::default();
    let link = with_ble(None, |b, e| {
        let link = b.link?;
        b.engines.rx(&mut events, e, d);
        Some(link)
    });
    if let Some(link) = link {
        // SAFETY: the link of the session, valid as euicc_ble_connect requires.
        unsafe { link.deliver(events) };
    }
}

/// The session ended (the client disconnected): the client's card session
/// ends with it.
#[no_mangle]
pub extern "C" fn euicc_ble_disconnect() {
    with_ble((), |b, e| {
        b.engines.disconnect(e);
        b.link = None;
    })
}

/// The advertised protocols (`shim::ble::Proto` values), the primary one
/// first: their number; at most `max` go to `out` (NULL with `max` 0: only
/// the number).
///
/// # Safety
/// `out` has `max` writable bytes.
#[no_mangle]
pub unsafe extern "C" fn euicc_ble_protocols(out: *mut u8, max: usize) -> usize {
    let protocols: Vec<u8> =
        with_card(Vec::new(), |e| e.board().blecfg.settings().protocols().iter().map(|&p| p as u8).collect());
    let n = protocols.len().min(max);
    if n > 0 {
        // SAFETY: n <= max bytes.
        unsafe { std::ptr::copy_nonoverlapping(protocols.as_ptr(), out, n) };
    }
    protocols.len()
}

/// The advertised name of protocol `proto` as a C string in `out` (`max`
/// bytes); its length (0 if `proto` is not a protocol).
///
/// # Safety
/// `out` has `max` writable bytes.
#[no_mangle]
pub unsafe extern "C" fn euicc_ble_name(proto: c_int, out: *mut c_char, max: usize) -> usize {
    let Some(p) = u8::try_from(proto).ok().and_then(|p| shim::ble::Proto::try_from(p).ok()) else { return 0 };
    if max == 0 {
        return 0;
    }
    let name = with_card(String::new(), |e| e.board().blecfg.settings().protocol(p).name().into());
    let n = name.len().min(max - 1);
    // SAFETY: n + 1 <= max bytes.
    unsafe {
        std::ptr::copy_nonoverlapping(name.as_ptr(), out.cast(), n);
        *out.add(n) = 0;
    }
    n
}

// ------------------------------------------------------------------ layout and constants

#[repr(C)]
pub struct Field {
    name: *const c_char,
    off: u32,
    size: u32,
}

struct Table<T>(T);
// SAFETY: static tables of pointers to static strings.
unsafe impl<T> Sync for Table<T> {}

macro_rules! field {
    ($t:ty, $f:ident, $name:expr) => {
        Field {
            name: concat!($name, "\0").as_ptr().cast(),
            off: std::mem::offset_of!($t, $f) as u32,
            size: {
                const fn size_of_field<T>(_: *const T) -> usize {
                    std::mem::size_of::<T>()
                }
                let u = std::mem::MaybeUninit::<$t>::uninit();
                // SAFETY: only the field's address is taken, never read.
                size_of_field(unsafe { std::ptr::addr_of!((*u.as_ptr()).$f) }) as u32
            },
        }
    };
}

static LAYOUT: Table<[Field; 16]> = Table([
    Field { name: c"euicc_config_t".as_ptr(), off: 0, size: std::mem::size_of::<CConfig>() as u32 },
    field!(CConfig, ta1, "euicc_config_t.ta1"),
    field!(CConfig, class_ind, "euicc_config_t.class_ind"),
    field!(CConfig, uicc_char, "euicc_config_t.uicc_char"),
    field!(CConfig, root_ds_address, "euicc_config_t.root_ds_address"),
    field!(CConfig, default_dp_address, "euicc_config_t.default_dp_address"),
    field!(CConfig, aram_hashes, "euicc_config_t.aram_hashes"),
    field!(CConfig, ble_hw_suffix, "euicc_config_t.ble_hw_suffix"),
    field!(CConfig, ble_default_proto, "euicc_config_t.ble_default_proto"),
    field!(CConfig, stk_menu, "euicc_config_t.stk_menu"),
    field!(CConfig, dummy_profile, "euicc_config_t.dummy_profile"),
    field!(CConfig, ble_tx_dbm, "euicc_config_t.ble_tx_dbm"),
    field!(CConfig, ble_tx_dbm_n, "euicc_config_t.ble_tx_dbm_n"),
    field!(CConfig, ble_tx_dbm_default, "euicc_config_t.ble_tx_dbm_default"),
    field!(CConfig, pin_counter_first, "euicc_config_t.pin_counter_first"),
    Field { name: std::ptr::null(), off: 0, size: 0 },
]);

/// The struct layout table pyeuicc reads (only the types this library exposes).
#[no_mangle]
pub extern "C" fn euicc_host_layout() -> *const Field {
    LAYOUT.0.as_ptr()
}

#[repr(C)]
pub struct Const {
    name: *const c_char,
    value: std::ffi::c_long,
}

macro_rules! cst {
    ($name:expr, $v:expr) => {
        Const { name: concat!($name, "\0").as_ptr().cast(), value: $v as std::ffi::c_long }
    };
}

static CONSTS: Table<[Const; 12]> = Table([
    cst!("T0_ERR_RESET", -1),
    cst!("CCID_LEVEL_TPDU", CcidLevel::Tpdu as u8),
    cst!("CCID_LEVEL_SHORT_APDU", CcidLevel::ShortApdu as u8),
    cst!("CCID_HDR_LEN", ccid::HEADER_LEN),
    cst!("CCID_MAX_MSG", ccid::MAX_MESSAGE_LEN),
    cst!("EUICC_IF_USB", shim::transport::USB as u8),
    cst!("EUICC_IF_BLE", shim::transport::BLE as u8),
    cst!("EUICC_MAX_PROFILES", shim::EUICC_MAX_PROFILES),
    cst!("CURVE_NIST_P256", 0),
    cst!("CURVE_BRP_P256", 1),
    cst!("EUICC_BLE_NPROTO", shim::ble::Proto::COUNT),
    Const { name: std::ptr::null(), value: 0 },
]);

#[no_mangle]
pub extern "C" fn euicc_host_consts() -> *const Const {
    CONSTS.0.as_ptr()
}

// ------------------------------------------------------------------ console, self test

/// The serial-console commands of the core: the reply (ending with "OK" or
/// "ERR <reason>") as a C string, its length; 0 if `line` is not one of them.
///
/// # Safety
/// `line` is a NUL-terminated string, `out` has `max` writable bytes.
#[no_mangle]
pub unsafe extern "C" fn euicc_console(line: *const c_char, out: *mut c_char, max: usize) -> usize {
    if max == 0 {
        return 0;
    }
    // SAFETY: see above.
    let l = unsafe { c_string(line) };
    let r = with_card(None, |e| e.console_command(&l, max)).unwrap_or_default();
    let n = r.len().min(max - 1);
    // SAFETY: n + 1 <= max bytes.
    unsafe {
        std::ptr::copy_nonoverlapping(r.as_ptr(), out.cast(), n);
        *out.add(n) = 0;
    }
    n
}

/// The number of failed checks of the self test (0: passed), -1 without a card.
#[no_mangle]
pub extern "C" fn euicc_selftest() -> c_int {
    with_card(-1, |e| match e.selftest() {
        Ok(()) => 0,
        Err(shim::card::SelftestFailed(n)) => c_int::try_from(n).unwrap_or(c_int::MAX),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A block address for the budget tests: never dereferenced.
    fn block() -> *mut u8 {
        std::ptr::NonNull::dangling().as_ptr()
    }

    fn budget(limit: usize, block_limit: usize) -> HeapBudget {
        let b = HeapBudget::new();
        b.limit.store(limit, Ordering::Relaxed);
        b.block_limit.store(block_limit, Ordering::Relaxed);
        b
    }

    #[test]
    fn growing_block_counts_old_and_new_once() {
        // 100 bytes in use, all in the block that grows to 200: old and new
        // alive together are 300 bytes, which a 300-byte budget allows
        let b = budget(300, 0);
        assert!(!b.allocate(100, block).is_null());
        assert!(!b.resize(100, 200, block).is_null());
        assert_eq!(b.in_use.load(Ordering::Relaxed), 200);
        assert_eq!(b.peak.load(Ordering::Relaxed), 300);
        assert_eq!(b.failures.load(Ordering::Relaxed), 0);
        // one byte more is refused, the old block stays counted
        assert!(b.resize(200, 301, block).is_null());
        assert_eq!(b.in_use.load(Ordering::Relaxed), 200);
        assert_eq!(b.failures.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn budget_limits_and_failed_allocations() {
        let b = budget(1000, 64);
        assert!(b.allocate(65, block).is_null()); // above the block limit
        assert!(b.allocate(64, std::ptr::null_mut).is_null()); // the system failed: nothing kept
        assert_eq!(b.in_use.load(Ordering::Relaxed), 0);
        assert!(!b.allocate(64, block).is_null());
        assert!(!b.resize(64, 16, block).is_null()); // shrinking needs no room
        assert_eq!(b.in_use.load(Ordering::Relaxed), 16);
        assert!(b.resize(16, 32, std::ptr::null_mut).is_null()); // a failed move keeps the old block
        assert_eq!(b.in_use.load(Ordering::Relaxed), 16);
        assert_eq!(b.failures.load(Ordering::Relaxed), 1);
        assert_eq!(b.largest_block.load(Ordering::Relaxed), 64);
    }

    #[test]
    fn concurrent_allocations_stay_within_the_budget() {
        // eight threads race for room for four blocks
        let b = budget(400, 0);
        let taken: usize = std::thread::scope(|s| {
            let threads: Vec<_> =
                (0..8).map(|_| s.spawn(|| (0..1000).filter(|_| !b.allocate(100, block).is_null()).count())).collect();
            threads.into_iter().map(|t| t.join().unwrap()).sum()
        });
        assert_eq!(taken, 4);
        assert_eq!(b.peak.load(Ordering::Relaxed), 400);
    }

    #[test]
    fn long_log_message_cut_at_a_character_boundary() {
        let mut s = "a".repeat(LOG_MESSAGE_MAX - 1) + "é";
        clip(&mut s, LOG_MESSAGE_MAX);
        assert_eq!(s.len(), LOG_MESSAGE_MAX - 1);
        let mut s = "a".repeat(600);
        clip(&mut s, LOG_MESSAGE_MAX);
        assert_eq!(s.len(), LOG_MESSAGE_MAX);
    }

    unsafe extern "C" fn record_frame(ctx: *mut c_void, frame: *const u8, len: usize) {
        // SAFETY: ctx is the test's Vec, frame has len bytes.
        unsafe { (*ctx.cast::<Vec<Vec<u8>>>()).push(std::slice::from_raw_parts(frame, len).to_vec()) }
    }

    #[test]
    fn link_events_delivered_in_order() {
        use shim::ble::BleLink as _;
        let mut frames: Vec<Vec<u8>> = Vec::new();
        let link =
            BleLinkC { notify: Some(record_frame), renamed: None, ctx: (&mut frames as *mut Vec<Vec<u8>>).cast() };
        let mut events = LinkEvents::default();
        events.notify(&[1, 2]);
        events.renamed("9eSIM123456");
        events.notify(&[3]);
        // SAFETY: the callback and its context are valid here.
        unsafe { link.deliver(events) };
        assert_eq!(frames, [vec![1, 2], vec![3]]);
    }

    unsafe extern "C" fn counting_random(buf: *mut u8, n: usize) -> c_int {
        static NEXT: AtomicUsize = AtomicUsize::new(1);
        for i in 0..n {
            // SAFETY: the buffer has n bytes.
            unsafe { *buf.add(i) = NEXT.fetch_add(1, Ordering::Relaxed) as u8 };
        }
        0
    }

    unsafe extern "C" fn absent(_key: *const c_char, _buf: *mut u8, _n: usize) -> c_int {
        -1
    }

    unsafe extern "C" fn stored(_key: *const c_char, _data: *const u8, _n: usize) -> c_int {
        0
    }

    unsafe extern "C" fn erased(_key: *const c_char) -> c_int {
        0
    }

    /// A notification callback that calls the library again (the EID), as a
    /// Python client may.
    unsafe extern "C" fn reenter(ctx: *mut c_void, frame: *const u8, len: usize) {
        let mut eid = [0u8; 16];
        // SAFETY: 16 writable bytes.
        unsafe { euicc_get_eid(eid.as_mut_ptr()) };
        // SAFETY: as record_frame.
        unsafe { record_frame(ctx, frame, len) };
        assert_ne!(eid, [0; 16]);
    }

    #[test]
    fn ble_callbacks_reenter_and_a_new_card_ends_the_sessions() {
        let port = HostPort {
            random: Some(counting_random),
            storage_read: Some(absent),
            storage_write: Some(stored),
            storage_erase: Some(erased),
            millis: None,
            log: None,
            device_id: None,
        };
        let mut frames: Vec<Vec<u8>> = Vec::new();
        let link = BleLinkC { notify: Some(reenter), renamed: None, ctx: (&mut frames as *mut Vec<Vec<u8>>).cast() };
        // SAFETY: valid port and link; the card is this test's only user.
        unsafe {
            euicc_host_set_port(&port);
            assert_eq!(euicc_init(std::ptr::null()), 0);
            // 9eSIM notifies its challenge when the session starts
            assert_eq!(euicc_ble_connect(shim::ble::Proto::NineEsim as c_int, 20, &link), 0);
        }
        assert!(!frames.is_empty());
        // a new card ends the BLE session and the reader's slot state of the old one
        ccid_init(CcidLevel::Tpdu as c_int);
        // SAFETY: as above.
        assert_eq!(unsafe { euicc_init(std::ptr::null()) }, 0);
        assert!(BLE.lock().unwrap().is_none());
        let reader = READER.lock().unwrap();
        assert!(reader.ccid.is_none() && reader.level == CcidLevel::Tpdu);
    }

    /// review: the protocols' number is asked for with no buffer (NULL, 0):
    /// nothing is copied (current Rust defines a 0-byte copy to NULL; the
    /// guard does not rely on it)
    #[test]
    fn ble_protocols_without_a_buffer() {
        let mut buf = [0u8; 8];
        // SAFETY: NULL with 0 bytes; then a buffer of 8.
        let (n, m) =
            unsafe { (euicc_ble_protocols(std::ptr::null_mut(), 0), euicc_ble_protocols(buf.as_mut_ptr(), buf.len())) };
        assert_eq!(n, m);
    }

    #[test]
    fn erase_without_an_erase_callback_fails() {
        let port = HostPort {
            random: None,
            storage_read: Some(absent),
            storage_write: Some(stored),
            storage_erase: None,
            millis: None,
            log: None,
            device_id: None,
        };
        let platform = HostPlatform { port: std::sync::RwLock::new(Some(port)) };
        assert_eq!(platform.storage_erase("nt"), Err(StorageError));
        let port = HostPort { storage_erase: Some(erased), ..port };
        let platform = HostPlatform { port: std::sync::RwLock::new(Some(port)) };
        assert_eq!(platform.storage_erase("nt"), Ok(()));
        // a key no C string can name was never written
        assert_eq!(platform.storage_erase("n\0t"), Ok(()));
    }
}

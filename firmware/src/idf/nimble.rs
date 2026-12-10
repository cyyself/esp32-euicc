//! NimBLE (the Bluetooth LE host of ESP-IDF) and the ESP controller, as the
//! BLE management uses them: the port and its host task, GATT services with a
//! write and a notify characteristic each, notifications, extended
//! advertising sets, GAP events, the links and the transmit power.
//!
//! The callbacks come in through [`Host`]; they run in the NimBLE host task.
//! [`start`] sets everything up, once.  NimBLE keeps pointers to the service
//! tables, the UUIDs and the host event: the tables and UUIDs are leaked by
//! [`start`], the event is a static.  Names and advertising data are copied by NimBLE; the
//! buffers (mbufs) handed to it are consumed by the call they are passed to.

use core::cell::UnsafeCell;
use core::ffi::{c_int, c_void};
use core::fmt;
use core::marker::PhantomData;
use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::ffi::CString;

use esp_idf_svc::sys::{self, esp, EspError};
// NimBLE's mbuf functions.  With Espressif's NimBLE-based controller (ESP32-C6) they
// are the controller's, named r_os_*: os_mbuf.h renames them with macros, which
// bindgen does not follow.
#[cfg(not(all(esp_idf_soc_esp_nimble_controller, esp_idf_bt_controller_enabled)))]
use esp_idf_svc::sys::{os_mbuf_free_chain, os_mbuf_len, os_msys_get_pkthdr};
#[cfg(all(esp_idf_soc_esp_nimble_controller, esp_idf_bt_controller_enabled))]
use esp_idf_svc::sys::{
    r_os_mbuf_free_chain as os_mbuf_free_chain, r_os_mbuf_len as os_mbuf_len,
    r_os_msys_get_pkthdr as os_msys_get_pkthdr,
};

/// The connection handle of no connection.
pub(crate) const CONN_NONE: u16 = sys::BLE_HS_CONN_HANDLE_NONE as u16;
/// The ATT MTU every link starts with (Core spec Vol 3 Part F 3.2.8).
pub(crate) const DEFAULT_MTU: u16 = sys::BLE_ATT_MTU_DFLT as u16;
/// The build has extended advertising, with this many sets.
pub(crate) const EXT_ADV: bool = sys::CONFIG_BT_NIMBLE_EXT_ADV != 0;
pub(crate) const EXT_ADV_SETS: usize = sys::CONFIG_BT_NIMBLE_MAX_EXT_ADV_INSTANCES as usize;

/// `ble_hs_util_ensure_addr`: prefer the public address; `ble_hs_id_infer_auto`: no privacy.
const PREFER_PUBLIC: c_int = 0;
const NO_PRIVACY: c_int = 0;
/// An advertising set's transmit power: 127 = no preference (HCI LE Set
/// Extended Advertising Parameters); the level is set by [`set_tx_power`]
/// (not on the ESP32-C6: [`adv_configure`]).
#[cfg(not(all(esp_idf_soc_esp_nimble_controller, esp_idf_bt_controller_enabled)))]
const ADV_TX_POWER_NO_PREFERENCE: i8 = 127;
/// `ble_gap_ext_adv_start`: advertise until stopped, without an event limit.
const ADV_FOREVER: c_int = 0;
const ADV_NO_EVENT_LIMIT: c_int = 0;

/// A NimBLE error code (`BLE_HS_E*`, an ATT or HCI error).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct NimbleError(pub(crate) c_int);

impl NimbleError {
    pub(crate) const NO_MEMORY: NimbleError = NimbleError(sys::BLE_HS_ENOMEM as c_int);
    pub(crate) const ALREADY: NimbleError = NimbleError(sys::BLE_HS_EALREADY as c_int);
}

impl fmt::Display for NimbleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "NimBLE error {}", self.0)
    }
}

/// The result of a NimBLE call.
fn check(rc: c_int) -> Result<(), NimbleError> {
    if rc == 0 {
        Ok(())
    } else {
        Err(NimbleError(rc))
    }
}

/// The ATT error a write is answered with (Core spec Vol 3 Part F 3.4.1.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AttError {
    Unlikely,
    InvalidValueLength,
    WriteNotPermitted,
    InsufficientResources,
}

impl AttError {
    fn code(self) -> c_int {
        (match self {
            AttError::Unlikely => sys::BLE_ATT_ERR_UNLIKELY,
            AttError::InvalidValueLength => sys::BLE_ATT_ERR_INVALID_ATTR_VALUE_LEN,
            AttError::WriteNotPermitted => sys::BLE_ATT_ERR_WRITE_NOT_PERMITTED,
            AttError::InsufficientResources => sys::BLE_ATT_ERR_INSUFFICIENT_RES,
        }) as c_int
    }
}

// ------------------------------------------------------------------ callbacks

/// A GAP event of an advertising set or its link.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum GapEvent {
    /// A link came up (`status`: of the feature exchange, see ble.rs).
    Connect {
        status: i32,
        conn: u16,
    },
    Disconnect {
        conn: u16,
        reason: i32,
    },
    /// The client changed the notification setting of attribute `attr`
    /// (`notify` now, `was_notifying` before).
    Subscribe {
        conn: u16,
        attr: u16,
        notify: bool,
        was_notifying: bool,
    },
    Mtu {
        conn: u16,
        mtu: u16,
    },
    /// An advertising set ended (`reason` 0: in a connection).
    AdvComplete {
        reason: i32,
    },
    Other,
}

/// The host's callbacks, run in the NimBLE host task.
pub(crate) trait Host: 'static {
    /// The host and the controller are in sync: advertising can start.
    fn on_sync();
    /// The host reset: the controller dropped every link.
    fn on_reset(reason: i32);
    /// A GAP event of an advertising set configured with `arg` (or its link).
    fn on_gap_event(event: GapEvent, arg: usize);
    /// The client on `conn` wrote `value` to the write characteristic of the
    /// service registered with `arg`.
    fn on_write(conn: u16, arg: usize, value: Mbuf<'_>) -> Result<(), AttError>;
    /// The event [`post_host_event`] posted.
    fn on_host_event();
}

/// A written value, in NimBLE's buffer for the duration of the callback.
pub(crate) struct Mbuf<'a> {
    om: *mut sys::os_mbuf,
    _call: PhantomData<&'a ()>,
}

impl Mbuf<'_> {
    pub(crate) fn len(&self) -> usize {
        // SAFETY: the mbuf chain NimBLE passed for the call.
        usize::from(unsafe { os_mbuf_len(self.om) })
    }

    /// Copy the value into `buf`: its length, None if it does not fit or
    /// cannot be read.
    pub(crate) fn copy_to(&self, buf: &mut [u8]) -> Option<usize> {
        let max = u16::try_from(buf.len()).unwrap_or(u16::MAX);
        let mut n: u16 = 0;
        // SAFETY: the mbuf chain NimBLE passed for the call; buf has room for max bytes.
        let rc = unsafe { sys::ble_hs_mbuf_to_flat(self.om, buf.as_mut_ptr().cast(), max, &mut n) };
        (rc == 0).then_some(usize::from(n))
    }
}

unsafe extern "C" fn write_access<H: Host>(
    conn: u16,
    _attr: u16,
    ctxt: *mut sys::ble_gatt_access_ctxt,
    arg: *mut c_void,
) -> c_int {
    // SAFETY: NimBLE passes a valid access context for the duration of the call.
    let ctxt = unsafe { &*ctxt };
    if u32::from(ctxt.op) != sys::BLE_GATT_ACCESS_OP_WRITE_CHR || ctxt.om.is_null() {
        return AttError::Unlikely.code();
    }
    match H::on_write(conn, arg as usize, Mbuf { om: ctxt.om, _call: PhantomData }) {
        Ok(()) => 0,
        Err(e) => e.code(),
    }
}

/// The notify characteristics cannot be read.
unsafe extern "C" fn read_refused(
    _conn: u16,
    _attr: u16,
    _ctxt: *mut sys::ble_gatt_access_ctxt,
    _arg: *mut c_void,
) -> c_int {
    sys::BLE_ATT_ERR_READ_NOT_PERMITTED as c_int
}

unsafe extern "C" fn gap_event<H: Host>(event: *mut sys::ble_gap_event, arg: *mut c_void) -> c_int {
    // SAFETY: NimBLE passes a valid event; the union member read is the one of its type.
    let event = unsafe {
        let event = &*event;
        match u32::from(event.type_) {
            sys::BLE_GAP_EVENT_CONNECT => {
                let c = event.__bindgen_anon_1.connect;
                GapEvent::Connect { status: c.status, conn: c.conn_handle }
            }
            sys::BLE_GAP_EVENT_DISCONNECT => {
                let d = event.__bindgen_anon_1.disconnect;
                GapEvent::Disconnect { conn: d.conn.conn_handle, reason: d.reason }
            }
            sys::BLE_GAP_EVENT_SUBSCRIBE => {
                let s = event.__bindgen_anon_1.subscribe;
                GapEvent::Subscribe {
                    conn: s.conn_handle,
                    attr: s.attr_handle,
                    notify: s.cur_notify() != 0,
                    was_notifying: s.prev_notify() != 0,
                }
            }
            sys::BLE_GAP_EVENT_MTU => {
                let m = event.__bindgen_anon_1.mtu;
                GapEvent::Mtu { conn: m.conn_handle, mtu: m.value }
            }
            sys::BLE_GAP_EVENT_ADV_COMPLETE => {
                GapEvent::AdvComplete { reason: event.__bindgen_anon_1.adv_complete.reason }
            }
            _ => GapEvent::Other,
        }
    };
    H::on_gap_event(event, arg as usize);
    0
}

unsafe extern "C" fn on_sync<H: Host>() {
    H::on_sync();
}

unsafe extern "C" fn on_reset<H: Host>(reason: c_int) {
    H::on_reset(reason);
}

// ------------------------------------------------------------------ the port

/// [`start`] ran (it runs once).
static STARTED: AtomicBool = AtomicBool::new(false);

/// Start NimBLE, once: the port (and the controller), `H`'s callbacks and
/// host event, the GAP and GATT services and `services`, the ATT MTU asked of
/// every client, then `spawn` (the tasks that use the host) and the host
/// task.  On an error the port is shut down again and nothing runs.
pub(crate) fn start<H: Host>(
    services: &[ServiceDef],
    preferred_mtu: u16,
    spawn: impl FnOnce() -> Result<(), EspError>,
) -> Result<(), EspError> {
    if STARTED.swap(true, Ordering::SeqCst) {
        return Err(EspError::from_infallible::<{ sys::ESP_ERR_INVALID_STATE }>());
    }
    // SAFETY: once, from a task.
    esp!(unsafe { sys::nimble_port_init() })?;
    if !init_host_event::<H>() {
        log::error!(target: "ble", "no NimBLE event port: settings changes are not advertised");
    }
    // SAFETY: the host configuration is written before the host task runs; the
    // callbacks live forever.
    unsafe {
        let hs = ptr::addr_of_mut!(sys::ble_hs_cfg);
        (*hs).sync_cb = Some(on_sync::<H>);
        (*hs).reset_cb = Some(on_reset::<H>);
        sys::ble_svc_gap_init();
        sys::ble_svc_gatt_init();
    }
    let ready =
        register_services::<H>(services).map_err(|_| EspError::from_infallible::<{ sys::ESP_FAIL }>()).and_then(|()| {
            // SAFETY: a plain NimBLE call.
            unsafe { sys::ble_att_set_preferred_mtu(preferred_mtu) };
            spawn()
        });
    if let Err(e) = ready {
        HOST_EVENT_READY.store(false, Ordering::SeqCst); // nothing may post it from now on

        // SAFETY: the port was initialised above; the host task does not run.
        unsafe { sys::nimble_port_deinit() };
        return Err(e);
    }
    // SAFETY: the port is initialised; the task function lives forever.
    unsafe { sys::nimble_port_freertos_init(Some(host_task)) };
    Ok(())
}

unsafe extern "C" fn host_task(_param: *mut c_void) {
    // SAFETY: the NimBLE host task created by nimble_port_freertos_init.
    unsafe {
        sys::nimble_port_run();
        sys::nimble_port_freertos_deinit();
    }
}

/// The event [`post_host_event`] posts to the host task.
struct HostEvent(UnsafeCell<sys::ble_npl_event>);
// SAFETY: initialised by init_host_event before HOST_EVENT_READY is set, then
// only handed to NimBLE's event queue.
unsafe impl Sync for HostEvent {}

static HOST_EVENT: HostEvent = HostEvent(UnsafeCell::new(sys::ble_npl_event { event: ptr::null_mut() }));
static HOST_EVENT_READY: AtomicBool = AtomicBool::new(false);

unsafe extern "C" fn host_event<H: Host>(_ev: *mut sys::ble_npl_event) {
    H::on_host_event();
}

/// Prepare the host event that runs `H::on_host_event` (in [`start`], after
/// the port's initialisation): false if the port has no events.
fn init_host_event<H: Host>() -> bool {
    // SAFETY: npl_funcs is set by nimble_port_init; the event is initialised
    // once, before HOST_EVENT_READY, and lives forever.
    unsafe {
        // ble_npl_event_init (an inline function of the NimBLE port)
        let npl = sys::npl_funcs;
        let Some(init) = npl.as_ref().and_then(|f| f.p_ble_npl_event_init) else { return false };
        init(HOST_EVENT.0.get(), Some(host_event::<H>), ptr::null_mut());
    }
    HOST_EVENT_READY.store(true, Ordering::SeqCst);
    true
}

/// Run `H::on_host_event` in the host task (from any task; nothing before
/// [`start`], or after a start that failed).
pub(crate) fn post_host_event() {
    if !HOST_EVENT_READY.load(Ordering::SeqCst) {
        return;
    }
    // SAFETY: npl_funcs is set by nimble_port_init (before HOST_EVENT_READY);
    // the event was initialised with it and lives forever.
    unsafe {
        // ble_npl_eventq_put (an inline function of the NimBLE port)
        let npl = sys::npl_funcs;
        if let Some(put) = npl.as_ref().and_then(|f| f.p_ble_npl_eventq_put) {
            put(sys::nimble_port_get_dflt_eventq(), HOST_EVENT.0.get());
        }
    }
}

// ------------------------------------------------------------------ GATT

/// A 16- or 128-bit UUID (the 128-bit one little endian, as on the air).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Uuid {
    U16(u16),
    U128([u8; 16]),
}

impl Uuid {
    /// The UUID in NimBLE's form, for the rest of the program.
    fn leak(self) -> &'static sys::ble_uuid_t {
        match self {
            Uuid::U16(value) => &Box::leak(Box::new(uuid16(value))).u,
            Uuid::U128(value) => &Box::leak(Box::new(uuid128(value))).u,
        }
    }
}

/// BLE_UUID16_INIT
fn uuid16(value: u16) -> sys::ble_uuid16_t {
    sys::ble_uuid16_t { u: sys::ble_uuid_t { type_: sys::BLE_UUID_TYPE_16 as u8 }, value }
}

/// BLE_UUID128_INIT
fn uuid128(value: [u8; 16]) -> sys::ble_uuid128_t {
    sys::ble_uuid128_t { u: sys::ble_uuid_t { type_: sys::BLE_UUID_TYPE_128 as u8 }, value }
}

/// A primary service with a write characteristic (writes go to
/// [`Host::on_write`] with `arg`) and a notify characteristic, whose value
/// handle NimBLE stores in `notify_handle` when the host starts.
pub(crate) struct ServiceDef {
    pub(crate) uuid: Uuid,
    pub(crate) write: Uuid,
    pub(crate) notify: Uuid,
    pub(crate) notify_handle: &'static AtomicU16,
    pub(crate) arg: usize,
}

/// Register `services` (in [`start`], once: the tables are leaked, NimBLE
/// keeps pointers into them).
fn register_services<H: Host>(services: &[ServiceDef]) -> Result<(), NimbleError> {
    const WRITE_FLAGS: sys::ble_gatt_chr_flags = (sys::BLE_GATT_CHR_F_WRITE | sys::BLE_GATT_CHR_F_WRITE_NO_RSP) as _;
    let mut table: Vec<sys::ble_gatt_svc_def> = services
        .iter()
        .map(|s| {
            let chrs: &'static [sys::ble_gatt_chr_def; 3] = Box::leak(Box::new([
                sys::ble_gatt_chr_def {
                    uuid: s.write.leak(),
                    access_cb: Some(write_access::<H>),
                    arg: s.arg as *mut c_void,
                    flags: WRITE_FLAGS,
                    ..Default::default()
                },
                sys::ble_gatt_chr_def {
                    uuid: s.notify.leak(),
                    access_cb: Some(read_refused),
                    val_handle: s.notify_handle.as_ptr(),
                    flags: sys::BLE_GATT_CHR_F_NOTIFY as _,
                    ..Default::default()
                },
                sys::ble_gatt_chr_def::default(), // end
            ]));
            sys::ble_gatt_svc_def {
                type_: sys::BLE_GATT_SVC_TYPE_PRIMARY as u8,
                uuid: s.uuid.leak(),
                characteristics: chrs.as_ptr(),
                ..Default::default()
            }
        })
        .collect();
    table.push(sys::ble_gatt_svc_def::default()); // end
    let table: &'static [sys::ble_gatt_svc_def] = table.leak();
    // SAFETY: a terminated table that lives forever, registered once.
    unsafe {
        check(sys::ble_gatts_count_cfg(table.as_ptr()))?;
        check(sys::ble_gatts_add_svcs(table.as_ptr()))
    }
}

/// Why a notification did not go out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum NotifyError {
    /// NimBLE is out of buffers: try again.
    OutOfBuffers,
    /// Refused (the link is gone, ...).
    Failed(NimbleError),
}

/// Notify `frame` as the value of attribute `handle` to the client on `conn`.
pub(crate) fn notify(conn: u16, handle: u16, frame: &[u8]) -> Result<(), NotifyError> {
    let len = u16::try_from(frame.len()).unwrap_or(u16::MAX);
    // SAFETY: frame is valid for len bytes (copied into the mbuf), which the
    // notify consumes.
    let rc = unsafe {
        let om = sys::ble_hs_mbuf_from_flat(frame.as_ptr().cast(), len);
        if om.is_null() {
            return Err(NotifyError::OutOfBuffers);
        }
        sys::ble_gatts_notify_custom(conn, handle, om)
    };
    match check(rc) {
        Ok(()) => Ok(()),
        Err(NimbleError::NO_MEMORY) => Err(NotifyError::OutOfBuffers),
        Err(e) => Err(NotifyError::Failed(e)),
    }
}

// ------------------------------------------------------------------ links

/// The ATT MTU of the link `conn` (0 if it is gone).
pub(crate) fn att_mtu(conn: u16) -> u16 {
    // SAFETY: a plain NimBLE query (takes the host lock).
    unsafe { sys::ble_att_mtu(conn) }
}

/// The link `conn` exists.
pub(crate) fn link_exists(conn: u16) -> bool {
    let mut desc = sys::ble_gap_conn_desc::default();
    // SAFETY: a valid out pointer.
    unsafe { sys::ble_gap_conn_find(conn, &mut desc) == 0 }
}

/// Why a link is dropped (Core spec Vol 1 Part F).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Termination {
    /// "Remote user terminated connection" (0x13).
    User,
    /// "Connection limit exceeded" (0x09).
    ConnectionLimit,
}

/// Drop the link `conn`.
pub(crate) fn terminate(conn: u16, why: Termination) {
    let reason = match why {
        Termination::User => sys::ble_error_codes_BLE_ERR_REM_USER_CONN_TERM,
        Termination::ConnectionLimit => sys::ble_error_codes_BLE_ERR_CONN_LIMIT,
    };
    // SAFETY: a plain NimBLE call.
    unsafe { sys::ble_gap_terminate(conn, reason as u8) };
}

/// The host and the controller are in sync.
pub(crate) fn synced() -> bool {
    // SAFETY: a plain NimBLE query.
    unsafe { sys::ble_hs_synced() != 0 }
}

/// The GAP device name (copied by NimBLE).
pub(crate) fn set_device_name(name: &str) {
    if let Ok(name) = CString::new(name) {
        // SAFETY: a NUL-terminated string, copied by NimBLE.
        unsafe { sys::ble_svc_gap_device_name_set(name.as_ptr()) };
    }
}

/// The public address, None if the controller has none.
pub(crate) fn public_address() -> Option<[u8; 6]> {
    let mut addr = [0u8; 6];
    // SAFETY: a 6-byte buffer; NULL: no NRPA flag wanted.
    let rc = unsafe { sys::ble_hs_id_copy_addr(sys::BLE_ADDR_PUBLIC as u8, addr.as_mut_ptr(), ptr::null_mut()) };
    (rc == 0).then_some(addr)
}

/// Make sure the host has an address (the public one preferred) and return
/// the own address type to advertise with (no privacy).
pub(crate) fn own_address_type() -> u8 {
    let mut addr_type: u8 = 0;
    // SAFETY: plain NimBLE calls with a valid out pointer.
    unsafe {
        sys::ble_hs_util_ensure_addr(PREFER_PUBLIC);
        sys::ble_hs_id_infer_auto(NO_PRIVACY, &mut addr_type);
    }
    addr_type
}

/// The own address type of a set with an address of its own.
pub(crate) const OWN_ADDRESS_RANDOM: u8 = sys::BLE_OWN_ADDR_RANDOM as u8;

// ------------------------------------------------------------------ advertising

/// Configure advertising set `inst`: connectable and scannable legacy PDUs on
/// the 1M PHY, `own_address_type`, the events to `H::on_gap_event` with `arg`.
/// `tx_dbm`: the set's transmit power, a controller level (then also set with
/// [`set_tx_power`]).
pub(crate) fn adv_configure<H: Host>(
    inst: u8,
    own_address_type: u8,
    tx_dbm: i8,
    arg: usize,
) -> Result<(), NimbleError> {
    // the ESP32-S3's controller takes the level from set_tx_power; Espressif's
    // NimBLE-based one (ESP32-C6) gets it in the HCI parameters too, in case its
    // per-set power call does not override them (its controller is a binary)
    #[cfg(all(esp_idf_soc_esp_nimble_controller, esp_idf_bt_controller_enabled))]
    let tx_power = tx_dbm;
    #[cfg(not(all(esp_idf_soc_esp_nimble_controller, esp_idf_bt_controller_enabled)))]
    let tx_power = {
        let _ = tx_dbm;
        ADV_TX_POWER_NO_PREFERENCE
    };
    let mut params = sys::ble_gap_ext_adv_params {
        own_addr_type: own_address_type,
        primary_phy: sys::BLE_HCI_LE_PHY_1M as u8,
        secondary_phy: sys::BLE_HCI_LE_PHY_1M as u8,
        tx_power,
        sid: inst,
        ..Default::default()
    };
    params.set_connectable(1);
    params.set_scannable(1);
    params.set_legacy_pdu(1);
    // SAFETY: valid parameters; the callback lives forever, its argument is a number.
    check(unsafe {
        sys::ble_gap_ext_adv_configure(inst, &params, ptr::null_mut(), Some(gap_event::<H>), arg as *mut c_void)
    })
}

/// The static random address of set `inst` (configured with [`OWN_ADDRESS_RANDOM`]).
pub(crate) fn adv_set_random_address(inst: u8, address: [u8; 6]) -> Result<(), NimbleError> {
    let addr = sys::ble_addr_t { type_: sys::BLE_ADDR_RANDOM as u8, val: address };
    // SAFETY: a valid address.
    check(unsafe { sys::ble_gap_ext_adv_set_addr(inst, &addr) })
}

/// Advertising data or a scan response.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct AdvData<'a> {
    /// The flags "LE General Discoverable" and "BR/EDR not supported".
    pub(crate) discoverable: bool,
    /// The complete local name.
    pub(crate) name: Option<&'a [u8]>,
    /// The complete list of service UUIDs: this one.
    pub(crate) service: Option<Uuid>,
}

/// Set the advertising data (`scan_response`: the scan response) of set `inst`.
pub(crate) fn adv_set_data(inst: u8, data: &AdvData<'_>, scan_response: bool) -> Result<(), NimbleError> {
    let mut fields = sys::ble_hs_adv_fields::default();
    if data.discoverable {
        fields.flags = (sys::BLE_HS_ADV_F_DISC_GEN | sys::BLE_HS_ADV_F_BREDR_UNSUP) as u8;
    }
    if let Some(name) = data.name {
        fields.name = name.as_ptr();
        fields.name_len = u8::try_from(name.len()).unwrap_or(u8::MAX);
        fields.set_name_is_complete(1);
    }
    // (the UUIDs only need to live for the call: the fields are copied into the mbuf)
    let (u16_uuid, u128_uuid);
    match data.service {
        Some(Uuid::U16(value)) => {
            u16_uuid = uuid16(value);
            fields.uuids16 = &u16_uuid;
            fields.num_uuids16 = 1;
            fields.set_uuids16_is_complete(1);
        }
        Some(Uuid::U128(value)) => {
            u128_uuid = uuid128(value);
            fields.uuids128 = &u128_uuid;
            fields.num_uuids128 = 1;
            fields.set_uuids128_is_complete(1);
        }
        None => {}
    }
    // SAFETY: the fields' pointers are valid for the calls (the data is copied
    // into the mbuf, which the set_data calls consume).
    unsafe {
        let m = os_msys_get_pkthdr(sys::BLE_HS_ADV_MAX_SZ as u16, 0);
        if m.is_null() {
            return Err(NimbleError::NO_MEMORY);
        }
        let rc = sys::ble_hs_adv_set_fields_mbuf(&fields, m);
        if rc != 0 {
            os_mbuf_free_chain(m);
            return Err(NimbleError(rc));
        }
        check(if scan_response {
            sys::ble_gap_ext_adv_rsp_set_data(inst, m)
        } else {
            sys::ble_gap_ext_adv_set_data(inst, m)
        })
    }
}

/// Start set `inst` (configured, with its data), until stopped.
pub(crate) fn adv_start(inst: u8) -> Result<(), NimbleError> {
    // SAFETY: a plain NimBLE call.
    check(unsafe { sys::ble_gap_ext_adv_start(inst, ADV_FOREVER, ADV_NO_EVENT_LIMIT) })
}

/// Set `inst` is advertising.
pub(crate) fn adv_active(inst: u8) -> bool {
    // SAFETY: a plain NimBLE query.
    unsafe { sys::ble_gap_ext_adv_active(inst) != 0 }
}

pub(crate) fn adv_stop(inst: u8) {
    // SAFETY: a plain NimBLE call.
    unsafe { sys::ble_gap_ext_adv_stop(inst) };
}

/// Remove set `inst` (no longer advertised).
pub(crate) fn adv_remove(inst: u8) {
    // SAFETY: a plain NimBLE call.
    unsafe { sys::ble_gap_ext_adv_remove(inst) };
}

// ------------------------------------------------------------------ transmit power

/// What a transmit power level applies to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PowerTarget {
    /// The default of what is not set otherwise.
    Default,
    /// Advertising set `inst`.
    Advertising(u8),
    /// The link `conn`.
    Link(u16),
}

/// Set the transmit power of `target` to the controller's level `level`
/// (`esp_power_level_t`, the lowest first: 0 on the ESP32-S3, 3 on the C6).
pub(crate) fn set_tx_power(target: PowerTarget, level: usize) -> Result<(), EspError> {
    let (kind, handle) = match target {
        PowerTarget::Default => (sys::esp_ble_enhanced_power_type_t_ESP_BLE_ENHANCED_PWR_TYPE_DEFAULT, 0),
        PowerTarget::Advertising(inst) => {
            (sys::esp_ble_enhanced_power_type_t_ESP_BLE_ENHANCED_PWR_TYPE_ADV, u16::from(inst))
        }
        PowerTarget::Link(conn) => (sys::esp_ble_enhanced_power_type_t_ESP_BLE_ENHANCED_PWR_TYPE_CONN, conn),
    };
    let level = sys::esp_power_level_t::try_from(level).unwrap_or(0);
    // SAFETY: a controller call with valid arguments (the controller runs once
    // init_port succeeded).
    esp!(unsafe { sys::esp_ble_tx_power_set_enhanced(kind, handle, level) })
}

//! BLE management: NimBLE GATT server for the BLE protocols of the BLE
//! settings ([`shim::ble`], console "ble ..."), whose engines
//! ([`shim::ble::Engines`]) run behind it:
//!
//! ```text
//!   9eSIM (euicc ble/nble.rs)                Nordic UART service
//!   BLE-eSIM / Linklan (ble/linklan.rs)      Nordic UART service
//!   ESTKme, ESTKme RED (ble/apdu.rs)         service 0x4553
//!   BeeSIM (ble/apdu.rs)                     service 0xAE30
//! ```
//!
//! Each advertised protocol has its own BLE 5 advertising set (legacy PDUs, so
//! every phone sees it), with its own name and address: the primary protocol
//! keeps the public address, the others a static random address derived from
//! it and the protocol.  A connection belongs to the protocol of the set the
//! phone connected through, and only that protocol's service works on it: one
//! protocol cannot be reached through another's advertisement.  One connection
//! at a time; while it lasts nothing is advertised.
//!
//! A phone may use the card through the SIM contacts at the same time
//! (separate BLE host interface).  Setting changes are advertised at once when
//! no client is connected, otherwise after the connection ends.
//!
//! Tasks:
//! * the NimBLE host task (`nimble_port_freertos_init`, core 0,
//!   `CONFIG_BT_NIMBLE_HOST_TASK_STACK_SIZE`): GATT access and GAP callbacks,
//!   sync / reset, and [`adv_reconcile`].  They never wait for the card task;
//!   they only queue events.  Advertising is only changed here (GAP events,
//!   and settings changes posted to it), so starting the sets cannot
//!   interleave with a connection.
//! * the worker thread "nble" (core 1, priority 5): runs the protocol engines
//!   and hands APDUs to the card task ([`card::request`]); sends the
//!   notifications.
//! * the card task: owns the settings.  Its change callback ([`on_cfg_change`])
//!   only queues; the worker then fetches a copy of the settings ([`SETTINGS`],
//!   what the host task advertises from) and posts [`adv_reconcile`] to the
//!   host task.
//!
//! The NimBLE calls are the wrapper's ([`crate::idf::nimble`]); its callbacks
//! come in through [`Host`].

use core::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, AtomicU8, Ordering::SeqCst};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::Duration;

use esp_idf_svc::hal::delay::BLOCK;
use esp_idf_svc::hal::task::queue::Queue;
use esp_idf_svc::sys::{self, EspError};
use shim::ble::{BleCard, BleLink, Engines, Proto, ProtoSettings, Settings, SettingsError, MAX_ADVERTISED};
use shim::BoardCard;

use crate::card::{self, Op};
use crate::idf::chip;
use crate::idf::nimble::{
    self, AdvData, AttError, GapEvent, Mbuf, NimbleError, NotifyError, PowerTarget, ServiceDef, Termination, Uuid,
    CONN_NONE, DEFAULT_MTU,
};
use crate::idf::rtos::{self, TaskSpec};

const TAG: &str = "ble";

const _: () = assert!(
    nimble::EXT_ADV && nimble::EXT_ADV_SETS >= MAX_ADVERTISED,
    "BLE management needs CONFIG_BT_NIMBLE_EXT_ADV with 4 advertising instances (sdkconfig.defaults)"
);

/// The worker: the engines and RustCrypto need the stack; pinned to core 1 on
/// a dual-core chip (the radio and the NimBLE host run on core 0).
pub(crate) const WORKER_TASK: TaskSpec =
    TaskSpec { name: c"nble", stack: 8192, priority: Some(5), core: rtos::SECOND_CORE };

/// The ATT MTU asked for (as `CONFIG_BT_NIMBLE_ATT_PREFERRED_MTU`).
const PREFERRED_MTU: u16 = 247;
/// The header of a notification: opcode and handle (Core spec Vol 3 Part F 3.4.7.1).
const NOTIFY_HEADER: u16 = 3;
/// The largest write / notification (ATT MTU 247 - 3).
const FRAME_MAX: usize = (PREFERRED_MTU - NOTIFY_HEADER) as usize;
/// Deep enough for a whole short APDU in 20-byte write-without-response frames (261 / 20).
const QUEUE_LEN: usize = 24;
/// A notification out of buffers is retried this often, this far apart.
const NOTIFY_ATTEMPTS: usize = 100;
const NOTIFY_RETRY: Duration = Duration::from_millis(10);
/// How long the GAP callbacks wait for room in the queue: 0 for writes (the
/// client retries), a little for the events that must not be lost.
const POST_NO_WAIT_MS: u32 = 0;
const POST_WAIT_MS: u32 = 50;
/// The base of the other protocols' addresses without a public address.
const FALLBACK_ADDR: [u8; 6] = [0x5A; 6];
/// The first byte of a protocol's address is the public one XOR this times
/// (the protocol + 1).
const ADDR_PROTO_STEP: u8 = 0x11;
/// A static random address has its two top bits set (Core spec Vol 6 Part B 1.3.2.1).
const STATIC_RANDOM_BITS: u8 = 0xC0;

const ERR_INVALID_STATE: EspError = EspError::from_infallible::<{ sys::ESP_ERR_INVALID_STATE }>();
const ERR_NO_MEM: EspError = EspError::from_infallible::<{ sys::ESP_ERR_NO_MEM }>();

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

// ------------------------------------------------------------------ UUIDs

/// 6E400001-B5A3-F393-E0A9-E50E24DCCA9E and its characteristics, little endian
const fn nus_uuid(b12: u8) -> Uuid {
    Uuid::U128([0x9E, 0xCA, 0xDC, 0x24, 0x0E, 0xE5, 0xA9, 0xE0, 0x93, 0xF3, 0xA3, 0xB5, b12, 0x00, 0x40, 0x6E])
}

const NUS_UUID: Uuid = nus_uuid(0x01);
const NUS_RX_UUID: Uuid = nus_uuid(0x02);
const NUS_TX_UUID: Uuid = nus_uuid(0x03);
const ESTK_UUID: Uuid = Uuid::U16(0x4553); // "ES"
const ESTK_RX_UUID: Uuid = Uuid::U16(0x6D65); // "me": app -> card
const ESTK_TX_UUID: Uuid = Uuid::U16(0x544B); // "TK": card -> app
const BEE_UUID: Uuid = Uuid::U16(0xAE30);
const BEE_RX_UUID: Uuid = Uuid::U16(0xAE01);
const BEE_TX_UUID: Uuid = Uuid::U16(0xAE02);

/// The GATT services, each with a write and a notify characteristic.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
enum Service {
    /// The Nordic UART service: 9eSIM, BLE-eSIM.
    Nus = 0,
    /// ESTKme, ESTKme RED.
    Estk = 1,
    /// BeeSIM.
    Bee = 2,
}

impl Service {
    const COUNT: usize = 3;
    const ALL: [Service; Service::COUNT] = [Service::Nus, Service::Estk, Service::Bee];

    /// The service a protocol works on.
    fn of(p: Proto) -> Service {
        match p {
            Proto::Estk | Proto::EstkRed => Service::Estk,
            Proto::BeeSim => Service::Bee,
            Proto::NineEsim | Proto::Linklan => Service::Nus,
        }
    }

    fn index(self) -> usize {
        usize::from(self as u8)
    }

    /// The service of a characteristic's callback argument (its index).
    fn from_arg(arg: usize) -> Option<Service> {
        Service::ALL.get(arg).copied()
    }

    /// The service's UUIDs: its own, its write and its notify characteristic's.
    fn uuids(self) -> [Uuid; 3] {
        match self {
            Service::Nus => [NUS_UUID, NUS_RX_UUID, NUS_TX_UUID],
            Service::Estk => [ESTK_UUID, ESTK_RX_UUID, ESTK_TX_UUID],
            Service::Bee => [BEE_UUID, BEE_RX_UUID, BEE_TX_UUID],
        }
    }

    /// The service's notify characteristic's value handle.
    fn tx_handle(self) -> u16 {
        TX_HANDLE[self.index()].load(SeqCst)
    }
}

/// The notify characteristics' value handles, written by NimBLE when it registers the services.
static TX_HANDLE: [AtomicU16; Service::COUNT] = [AtomicU16::new(0), AtomicU16::new(0), AtomicU16::new(0)];

// ------------------------------------------------------------------ state

/// What an event tells the worker.
#[derive(Clone, Copy, PartialEq, Eq)]
enum EventKind {
    /// The client wrote to a service's write characteristic (the data is the frame).
    Rx(Service),
    /// The client enabled a service's notifications: a session starts.
    Subscribed(Service),
    /// The client disabled them: the session ends.
    Unsubscribed(Service),
    /// The link is gone.
    Disconnected,
    /// The ATT MTU changed: the new largest frame.
    Mtu(u8),
    /// The settings changed (a wake-up: [`RECONFIG`] tells).
    Reconfig,
}

/// What the host task (and the settings callback) queue for the worker:
/// copied into the queue by FreeRTOS.
#[derive(Clone, Copy)]
struct Event {
    kind: EventKind,
    /// the connection generation the event belongs to
    gen: u32,
    /// Rx: the written bytes
    len: u8,
    data: [u8; FRAME_MAX],
}

impl Event {
    const fn new(kind: EventKind, gen: u32) -> Event {
        Event { kind, gen, len: 0, data: [0; FRAME_MAX] }
    }

    fn frame(&self) -> &[u8] {
        &self.data[..usize::from(self.len).min(FRAME_MAX)]
    }
}

/// The queue is full.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct QueueFull;

/// The protocol of the advertising set the link came through.
struct LinkProto(AtomicU8);

impl LinkProto {
    /// (stored for no link: not a protocol)
    const NONE: u8 = u8::MAX;

    fn get(&self) -> Option<Proto> {
        Proto::try_from(self.0.load(SeqCst)).ok()
    }

    fn set(&self, p: Option<Proto>) {
        self.0.store(p.map_or(LinkProto::NONE, |p| p as u8), SeqCst)
    }
}

static QUEUE: OnceLock<Queue<Event>> = OnceLock::new();
static STARTED: AtomicBool = AtomicBool::new(false);
/// The link's connection handle ([`CONN_NONE`]: no link).
static CONN: AtomicU16 = AtomicU16::new(CONN_NONE);
static CONN_PROTO: LinkProto = LinkProto(AtomicU8::new(LinkProto::NONE));
static OWN_ADDR_TYPE: AtomicU8 = AtomicU8::new(0);
/// bumped on every connect / disconnect: work and replies of an old connection
/// are dropped instead of reaching a new client
static GEN: AtomicU32 = AtomicU32::new(0);
/// held by the worker from the generation check through sending a notification,
/// and by the host task while it changes the connection (CONN, CONN_PROTO, GEN): a
/// reply can never go out on a link that replaced the one that asked.  GAP
/// callbacks run without the NimBLE host lock, so this cannot deadlock with the notify.
static LINK_LOCK: Mutex<()> = Mutex::new(());
/// the card task's BLE settings as last fetched by the worker (they belong to
/// the card task)
static SETTINGS: Mutex<Option<Arc<Settings>>> = Mutex::new(None);
/// settings changed: level-triggered, a full queue cannot lose it
static RECONFIG: AtomicBool = AtomicBool::new(false);

fn settings() -> Arc<Settings> {
    lock(&SETTINGS).clone().unwrap_or_default()
}

/// The link's connection handle, if there is a link.
fn connection() -> Option<u16> {
    let conn = CONN.load(SeqCst);
    (conn != CONN_NONE).then_some(conn)
}

/// The link changed (connected through protocol `proto`, or gone): a new
/// generation, returned.
fn set_link(conn: u16, proto: Option<Proto>) -> u32 {
    let _link = lock(&LINK_LOCK);
    CONN.store(conn, SeqCst);
    CONN_PROTO.set(proto);
    GEN.fetch_add(1, SeqCst).wrapping_add(1)
}

/// The protocol an advertising set's callback argument stands for
fn arg_proto(arg: usize) -> Proto {
    // always one of ours
    u8::try_from(arg).ok().and_then(|p| Proto::try_from(p).ok()).unwrap_or(Proto::Linklan)
}

/// Queue an event for the worker, waiting at most `ms` for room (sent by
/// reference: a second copy would not fit on the host task's stack).
fn post(ev: &Event, ms: u32) -> Result<(), QueueFull> {
    let queue = QUEUE.get().ok_or(QueueFull)?;
    if rtos::send_to_back(queue, ev, rtos::ms_to_ticks(ms)) {
        Ok(())
    } else {
        Err(QueueFull)
    }
}

// ------------------------------------------------------------------ GATT

/// A write to a service's write characteristic (`arg`: the service).
fn on_write(conn: u16, arg: usize, value: Mbuf<'_>) -> Result<(), AttError> {
    let service = Service::from_arg(arg);
    let mut ev = Event::new(EventKind::Rx(service.unwrap_or(Service::Nus)), GEN.load(SeqCst));
    if value.len() > FRAME_MAX {
        return Err(AttError::InvalidValueLength);
    }
    let n = value.copy_to(&mut ev.data).ok_or(AttError::Unlikely)?;
    ev.len = u8::try_from(n).map_err(|_| AttError::InvalidValueLength)?;
    if conn != CONN.load(SeqCst) {
        return Err(AttError::Unlikely);
    }
    match (CONN_PROTO.get(), service) {
        (Some(p), Some(service)) if Service::of(p) == service => {}
        _ => return Err(AttError::WriteNotPermitted), // another protocol's service
    }
    // never block the NimBLE host task; tell the client to retry instead
    post(&ev, POST_NO_WAIT_MS).map_err(|QueueFull| AttError::InsufficientResources)
}

/// The services, each with a write and a notify characteristic.
fn service_defs() -> [ServiceDef; Service::COUNT] {
    Service::ALL.map(|service| {
        let [uuid, write, notify] = service.uuids();
        ServiceDef { uuid, write, notify, notify_handle: &TX_HANDLE[service.index()], arg: service.index() }
    })
}

// ------------------------------------------------------- protocol glue

/// The engines' notify side: the session they answer on (its connection
/// generation and service).
struct Link {
    gen: u32,
    service: Option<Service>,
}

impl Link {
    /// Notify `frame` on the link that asked (None: it is gone).
    fn try_notify(&self, frame: &[u8]) -> Option<Result<(), NotifyError>> {
        let _link = lock(&LINK_LOCK);
        let conn = CONN.load(SeqCst);
        let service = self.service.filter(|_| self.gen == GEN.load(SeqCst) && conn != CONN_NONE)?;
        Some(nimble::notify(conn, service.tx_handle(), frame))
    }
}

impl BleLink for Link {
    fn notify(&mut self, frame: &[u8]) {
        for _ in 0..NOTIFY_ATTEMPTS {
            match self.try_notify(frame) {
                Some(Ok(())) => return,
                None | Some(Err(NotifyError::Failed(_))) => break, // the link that asked is gone
                Some(Err(NotifyError::OutOfBuffers)) => std::thread::sleep(NOTIFY_RETRY), // wait for the stack to drain
            }
        }
        log::warn!(target: TAG, "notification dropped");
    }

    fn renamed(&mut self, _name: &str) {
        // the settings callback re-advertises
    }
}

/// The card as the engines see it: each call is a request to the card task.
struct CardProxy;

impl BleCard for CardProxy {
    fn transceive(&mut self, capdu: &[u8], max: usize) -> Vec<u8> {
        card::request(Op::Ble { capdu: capdu.to_vec(), max }).unwrap_or_default()
    }

    /// The BLE host interface's "power on" (a reset, then the ATR).
    fn power_on(&mut self) -> Vec<u8> {
        card::request(Op::BleReset { atr: true }).unwrap_or_default()
    }

    fn reset(&mut self) {
        let _ = card::request(Op::BleReset { atr: false });
    }

    fn protocol_settings(&mut self, p: Proto) -> ProtoSettings {
        card::call(move |e| e.board().blecfg.settings().protocol(p).clone()).unwrap_or_default()
    }

    /// the 9eSIM rename command: the settings belong to the card task (and
    /// saving them needs more stack than this task has)
    fn rename_nine_esim(&mut self, digits: &str, password: &str) -> Result<(), SettingsError> {
        let (d, pw) = (digits.to_owned(), password.to_owned());
        card::call(move |e| e.board().blecfg.rename_nine_esim(&d, &pw)).unwrap_or(Err(SettingsError::NotStored))
    }
}

/// BLE settings changed (console, rename command, factory reset): runs in the
/// card task, so only queue it.
fn on_cfg_change() {
    if QUEUE.get().is_none() {
        return;
    }
    RECONFIG.store(true, SeqCst);
    // a wake-up only: if the queue is full, the next event picks it up
    let _ = post(&Event::new(EventKind::Reconfig, 0), POST_NO_WAIT_MS);
}

/// Worker: fetch the changed settings from the card task, then let the host
/// task reconcile advertising with them.
fn reconfig() {
    if !RECONFIG.swap(false, SeqCst) {
        return;
    }
    if let Ok(s) = card::call(|e| Arc::new(e.board().blecfg.settings().clone())) {
        *lock(&SETTINGS) = Some(s);
    }
    nimble::post_host_event(); // Host::on_host_event: adv_reconcile
}

// ------------------------------------------------------------------ transmit power

/// The controller's transmit power levels in dBm, in `esp_power_level_t` order
/// from [`TX_LEVEL_FIRST`] to `ESP_PWR_LVL_P20`, for the BLE settings
/// ([`shim::Config::ble_tx_dbm`]).  ESP32-S3 (and C3): `ESP_PWR_LVL_N24` (0) ..
/// `ESP_PWR_LVL_P20`.
#[cfg(not(esp_idf_idf_target_esp32c6))]
pub(crate) const TX_DBM: [i8; 16] = [-24, -21, -18, -15, -12, -9, -6, -3, 0, 3, 6, 9, 12, 15, 18, 20];
/// ESP32-C6: `ESP_PWR_LVL_N15` (3) .. `ESP_PWR_LVL_P20`.
#[cfg(esp_idf_idf_target_esp32c6)]
pub(crate) const TX_DBM: [i8; 13] = [-15, -12, -9, -6, -3, 0, 3, 6, 9, 12, 15, 18, 20];

/// The `esp_power_level_t` of the lowest level, `TX_DBM[0]`.
#[cfg(not(esp_idf_idf_target_esp32c6))]
const TX_LEVEL_FIRST: usize = sys::esp_power_level_t_ESP_PWR_LVL_N24 as usize;
#[cfg(esp_idf_idf_target_esp32c6)]
const TX_LEVEL_FIRST: usize = sys::esp_power_level_t_ESP_PWR_LVL_N15 as usize;

// the table ends with the controller's highest level, one value per level
const _: () = assert!(TX_LEVEL_FIRST + TX_DBM.len() - 1 == sys::esp_power_level_t_ESP_PWR_LVL_P20 as usize);

/// The index in [`TX_DBM`] of `dbm`: the highest level at or below it (the
/// lowest if none is).
fn tx_level_index(dbm: i32) -> usize {
    TX_DBM.iter().rposition(|&d| i32::from(d) <= dbm).unwrap_or(0)
}

/// `dbm` rounded down to a controller level.
pub(crate) fn round_tx_dbm(dbm: i32) -> i8 {
    TX_DBM[tx_level_index(dbm)]
}

/// The setting's dBm as the controller's level (`esp_power_level_t`).
fn tx_level(dbm: i8) -> usize {
    TX_LEVEL_FIRST + tx_level_index(dbm.into())
}

/// The error code of a result (0: none).
fn error_code(r: Result<(), EspError>) -> sys::esp_err_t {
    r.err().map_or(sys::ESP_OK, |e| e.code())
}

/// The default and the connection's level; each advertising set gets it when started
fn apply_tx_power(conn: Option<u16>) {
    let dbm = settings().tx_power();
    let level = tx_level(dbm);
    let default = nimble::set_tx_power(PowerTarget::Default, level);
    let link = conn.map_or(Ok(()), |conn| nimble::set_tx_power(PowerTarget::Link(conn), level));
    if default.is_err() || link.is_err() {
        log::warn!(target: TAG, "transmit power {:+} dBm not fully applied ({}/{})", dbm, error_code(default), error_code(link));
    }
}

// ------------------------------------------------------------------ worker

struct Worker {
    /// the protocol engines; a session: notifications enabled and the protocol started
    engines: Engines,
    link: Link,
    card: CardProxy,
}

impl Worker {
    fn new() -> Worker {
        Worker { engines: Engines::new(), link: Link { gen: 0, service: None }, card: CardProxy }
    }

    fn session_start(&mut self, service: Service, proto: Proto) {
        // 0 if the link went away meanwhile
        let mtu = connection().map_or(DEFAULT_MTU, nimble::att_mtu).max(DEFAULT_MTU);
        self.link.service = Some(service);
        // a new card session, then the protocol (9eSIM sends its challenge)
        self.engines.connect(proto, &mut self.link, &mut self.card, usize::from(mtu - NOTIFY_HEADER));
        log::info!(target: TAG, "{} session started (MTU {})", proto, mtu);
    }

    fn session_end(&mut self) {
        // the client's card session is over: its channels, selections and RSP
        // session end with it, as on a new connection's power on
        self.engines.disconnect(&mut self.card);
        self.link.service = None;
    }

    fn handle(&mut self, ev: &Event) {
        match ev.kind {
            EventKind::Subscribed(service) => {
                let (gen, proto) = {
                    let _link = lock(&LINK_LOCK);
                    (GEN.load(SeqCst), CONN_PROTO.get())
                };
                match proto {
                    Some(p) if ev.gen == gen && Service::of(p) == service => {
                        self.link.gen = ev.gen;
                        self.session_start(service, p);
                    }
                    _ => {} // gone, or another protocol's service: ignored
                }
            }
            EventKind::Rx(service) => {
                if self.engines.session().is_some()
                    && ev.gen == self.link.gen
                    && ev.gen == GEN.load(SeqCst)
                    && self.link.service == Some(service)
                    && settings().enabled()
                {
                    self.engines.rx(&mut self.link, &mut self.card, ev.frame());
                }
            }
            EventKind::Unsubscribed(service) => {
                // notifications off ends the session, if it is this service's and connection's
                if self.link.service == Some(service) && ev.gen == self.link.gen {
                    self.session_end();
                }
            }
            EventKind::Disconnected => self.session_end(),
            EventKind::Mtu(max_frame) => {
                if ev.gen == GEN.load(SeqCst) {
                    self.engines.set_max_frame(usize::from(max_frame)); // in a session
                }
            }
            EventKind::Reconfig => {} // handled around every event
        }
    }
}

fn worker(mut w: Box<Worker>) {
    let Some(q) = QUEUE.get() else { return };
    loop {
        let Some((ev, _)) = q.recv_front(BLOCK) else { continue };
        reconfig(); // an Rx sees a "ble off" made before it was taken
        w.handle(&ev);
        reconfig(); // and a change the event made (9eSIM rename)
    }
}

// ------------------------------------------------------------- advertising

/// settings changed (in the host task)
fn adv_reconcile() {
    if !nimble::synced() {
        return; // on_sync advertises the settings in effect
    }
    let conn = connection();
    apply_tx_power(conn);
    let c = settings();
    if !c.enabled() {
        // turned off: stop advertising and drop the link
        stop_advertising();
        if let Some(conn) = conn {
            nimble::terminate(conn, Termination::User);
        }
        log::info!(target: TAG, "Bluetooth off");
        return;
    }
    if conn.is_none() {
        // else after the connection ends
        stop_advertising();
        advertise();
    }
    for &p in c.protocols() {
        log::info!(target: TAG, "settings: {} as {}", p, c.protocol(p).name());
    }
    log::info!(target: TAG, "settings: {:+} dBm", c.tx_power());
}

/// A link came up (`status`: of the feature exchange) through the advertising
/// set of the protocol `arg` stands for.
fn on_connect(status: i32, conn_handle: u16, arg: usize) {
    // As a peripheral, NimBLE reports CONNECT after the remote version /
    // feature exchange and passes that exchange's status, even when the
    // link stays up (seen with a Broadcom controller as central).  The
    // connection counts as established if it exists.
    if status != 0 && !nimble::link_exists(conn_handle) {
        advertise();
        return;
    }
    if connection().is_some_and(|cur| cur != conn_handle) {
        // a second link, accepted by another set before advertising stopped
        log::warn!(target: TAG, "second connection refused");
        nimble::terminate(conn_handle, Termination::ConnectionLimit);
        return;
    }
    if !settings().enabled() {
        // turned off while the link was being set up: adv_reconcile found no
        // link to drop, so it is dropped here (its DISCONNECT finds no link)
        log::info!(target: TAG, "connection refused: Bluetooth is off");
        nimble::terminate(conn_handle, Termination::User);
        return;
    }
    // the advertising set connected through (its callback argument) decides the protocol
    let p = arg_proto(arg);
    set_link(conn_handle, Some(p));
    stop_advertising(); // one connection at a time
    let s = settings();
    let q = s.protocol(p);
    nimble::set_device_name(q.name());
    apply_tx_power(Some(conn_handle));
    log::info!(
        target: TAG,
        "connected as {} ({}){}",
        q.name(),
        p,
        if status != 0 { ", feature exchange failed" } else { "" }
    );
}

fn on_disconnect(conn_handle: u16, reason: i32) {
    if connection().is_some_and(|cur| cur != conn_handle) {
        return; // a refused second link
    }
    log::info!(target: TAG, "disconnected (reason 0x{:x})", reason);
    let gen = set_link(CONN_NONE, None);
    let _ = post(&Event::new(EventKind::Disconnected, gen), POST_WAIT_MS);
    advertise();
}

/// The client changed the notification setting of `attr_handle` (`notify`,
/// before: `notified`).
fn on_subscribe(conn_handle: u16, attr_handle: u16, notify: bool, notified: bool) {
    for service in Service::ALL {
        if attr_handle != service.tx_handle() {
            continue;
        }
        if connection() != Some(conn_handle) {
            break; // CONNECT not seen (the protocol is unknown), or another link: nothing starts
        }
        let kind = match (notify, notified) {
            (true, false) => EventKind::Subscribed(service),
            (false, true) => EventKind::Unsubscribed(service), // the worker ends the session if it is this service's
            _ => continue,
        };
        let _ = post(&Event::new(kind, GEN.load(SeqCst)), POST_WAIT_MS);
    }
}

fn on_mtu(conn_handle: u16, mtu: u16) {
    log::info!(target: TAG, "MTU {}", mtu);
    if conn_handle == CONN.load(SeqCst) && mtu >= DEFAULT_MTU {
        let max_frame = usize::from(mtu - NOTIFY_HEADER).min(FRAME_MAX) as u8;
        let _ = post(&Event::new(EventKind::Mtu(max_frame), GEN.load(SeqCst)), POST_NO_WAIT_MS);
    }
}

/// An advertising set ended (`reason` 0: in a connection).
fn on_adv_complete(reason: i32) {
    if reason == 0 {
        // the set ended in a connection: NimBLE reports it (CONNECT) only after
        // the version / feature exchange, and nothing else is to be accepted
        // meanwhile.  CONNECT, or the link's failure, re-advertises.
        stop_advertising();
    } else if connection().is_none() {
        advertise();
    }
}

/// A static random address of its own for each protocol that is not the primary one.
fn proto_addr(p: Proto) -> [u8; 6] {
    let mut a = nimble::public_address().unwrap_or(FALLBACK_ADDR);
    a[0] ^= ADDR_PROTO_STEP.wrapping_mul(p as u8 + 1);
    a[5] |= STATIC_RANDOM_BITS;
    a
}

/// The advertising sets, by number.
fn advertising_sets() -> impl Iterator<Item = u8> {
    (0u8..).take(MAX_ADVERTISED)
}

fn stop_advertising() {
    for inst in advertising_sets() {
        if nimble::adv_active(inst) {
            nimble::adv_stop(inst);
        }
    }
}

/// Configure and start advertising set `inst` for protocol `p` (the first set
/// keeps the board's own address).
fn start_advertising_set(inst: u8, p: Proto, c: &Settings) -> Result<(), NimbleError> {
    let own_address_type = if inst == 0 { OWN_ADDR_TYPE.load(SeqCst) } else { nimble::OWN_ADDRESS_RANDOM };
    // the events of the set, and of the link through it, carry the protocol
    let tx_dbm = round_tx_dbm(c.tx_power().into());
    nimble::adv_configure::<Host>(inst, own_address_type, tx_dbm, usize::from(p as u8))?;
    if inst > 0 {
        nimble::adv_set_random_address(inst, proto_addr(p))?;
    }
    // advertising data: flags and the name (what NekokoLPA2 recognises a protocol by);
    // scan response: the service
    let [service_uuid, ..] = Service::of(p).uuids();
    let data = AdvData { discoverable: true, name: Some(c.protocol(p).name().as_bytes()), service: None };
    let scan_response = AdvData { discoverable: false, name: None, service: Some(service_uuid) };
    nimble::adv_set_data(inst, &data, false)?;
    nimble::adv_set_data(inst, &scan_response, true)?;
    if nimble::set_tx_power(PowerTarget::Advertising(inst), tx_level(c.tx_power())).is_err() {
        log::warn!(target: TAG, "{}: transmit power not applied", p);
    }
    nimble::adv_start(inst)
}

/// One advertising set per advertised protocol; those already running stay.
fn advertise() {
    let c = settings();
    if !c.enabled() || connection().is_some() {
        return; // turned off (console "ble off", SIM Toolkit menu), or connected
    }
    let n = c.protocols().len().min(MAX_ADVERTISED);
    for inst in advertising_sets().skip(n) {
        nimble::adv_remove(inst); // no longer advertised
    }
    for (inst, &p) in advertising_sets().zip(c.protocols()) {
        if connection().is_some() {
            break;
        }
        if nimble::adv_active(inst) {
            continue;
        }
        match start_advertising_set(inst, p, &c) {
            Ok(()) | Err(NimbleError::ALREADY) => {}
            Err(NimbleError(rc)) => log::error!(target: TAG, "advertising {}: {}", p, rc),
        }
    }
}

fn on_sync() {
    OWN_ADDR_TYPE.store(nimble::own_address_type(), SeqCst);
    let c = settings();
    nimble::set_device_name(c.primary_settings().name());
    apply_tx_power(None);
    advertise();
    if c.enabled() {
        for &p in c.protocols() {
            log::info!(target: TAG, "advertising {} as {}", p, c.protocol(p).name());
        }
        log::info!(target: TAG, "transmit power {:+} dBm", c.tx_power());
    } else {
        log::info!(target: TAG, "Bluetooth is off (\"ble on\" or the SIM Toolkit menu turns it on)");
    }
}

fn on_reset(reason: i32) {
    log::warn!(target: TAG, "host reset ({})", reason);
    // the controller dropped every link
    let gen = set_link(CONN_NONE, None);
    let _ = post(&Event::new(EventKind::Disconnected, gen), POST_NO_WAIT_MS);
}

/// The NimBLE host's callbacks.
struct Host;

impl nimble::Host for Host {
    fn on_sync() {
        on_sync();
    }

    fn on_reset(reason: i32) {
        on_reset(reason);
    }

    fn on_gap_event(event: GapEvent, arg: usize) {
        match event {
            GapEvent::Connect { status, conn } => on_connect(status, conn, arg),
            GapEvent::Disconnect { conn, reason } => on_disconnect(conn, reason),
            GapEvent::Subscribe { conn, attr, notify, was_notifying } => {
                on_subscribe(conn, attr, notify, was_notifying)
            }
            GapEvent::Mtu { conn, mtu } => on_mtu(conn, mtu),
            GapEvent::AdvComplete { reason } => on_adv_complete(reason),
            GapEvent::Other => {}
        }
    }

    fn on_write(conn: u16, arg: usize, value: Mbuf<'_>) -> Result<(), AttError> {
        on_write(conn, arg, value)
    }

    fn on_host_event() {
        adv_reconcile();
    }
}

/// Start the BLE management service.  Call once, from a
/// task other than the card task, after the card task serves
/// [`card::request`] (this registers the settings change callback and reads
/// the settings there: it waits for the card task) and after the core's BLE
/// settings were initialised (`SettingsStore::set_tx_levels` with
/// [`TX_DBM`], then `SettingsStore::init`).  Turns the SAR ADC entropy source off before the radio
/// starts (from then on the RNG is seeded by RF noise); it stays on if BLE
/// cannot start.
pub(crate) fn start() -> Result<(), EspError> {
    if STARTED.swap(true, SeqCst) {
        return Err(ERR_INVALID_STATE);
    }
    let q = Queue::<Event>::new(QUEUE_LEN);
    if q.as_raw().is_null() || QUEUE.set(q).is_err() {
        return Err(ERR_NO_MEM);
    }
    let c = card::call(|e| {
        e.board().blecfg.on_change(on_cfg_change);
        Arc::new(e.board().blecfg.settings().clone())
    })
    .map_err(|_| ERR_INVALID_STATE)?; // the card task does not run
    let w = Box::new(Worker::new());
    *lock(&SETTINGS) = Some(c);

    // the SAR ADC entropy source must be off before the radio is enabled;
    // from now on the RNG is seeded by RF noise
    chip::adc_entropy_source(false);
    let spawn_worker = move || rtos::spawn_task(&WORKER_TASK, move || worker(w));
    if let Err(e) = nimble::start::<Host>(&service_defs(), PREFERRED_MTU, spawn_worker) {
        chip::adc_entropy_source(true); // no radio: keep the ADC entropy source
        return Err(e);
    }
    Ok(())
}

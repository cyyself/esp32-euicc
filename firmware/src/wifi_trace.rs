//! The trace over Wi-Fi (`CONFIG_EUICC_WIFI_TRACE`): a TCP server streaming pcapng
//! (`nc <board> 4729 | wireshark -k -i -`) and/or GSMTAP datagrams to a UDP address
//! (Wireshark captures them on any interface: `udp port 4729`).
//!
//! Wi-Fi is turned on and off on its own ("wifi on|off", or the SIM Toolkit menu's
//! Debug -> Wi-Fi; kept across restarts), and joins the network set ("wifi <ssid>
//! [<password>]", or one chosen from a scan): the manager task joins it, joins again
//! when the link drops, stops Wi-Fi when it is turned off, and runs the scans.  The
//! TCP and UDP sinks send while Wi-Fi is up.  The records' times are the real time
//! once SNTP has it (else the time since boot).
//!
//! An allowlist ("trace allow <address>[/<prefix>],...") limits the TCP clients;
//! without one any may connect.  (IPv4 only: lwIP is built without IPv6.)
//!
//! The pcapng stream holds Wireshark's "exported PDUs": each exchange is two packets,
//! the command from the terminal (10.0.<source>.1) to the card (10.0.<source>.2) and the
//! answer back, decoded by Wireshark's GSM SIM dissector, with a comment (the record's
//! sequence number and source).  The UDP datagrams are the GSMTAP records, one per
//! exchange, as osmocom SIMtrace sends them (no direction).  TCP delivers every
//! record it is given; the board's queue can still drop some (the GSMTAP frame
//! numbers, the records' sequence numbers, then skip).

use std::io::{ErrorKind, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, MutexGuard, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use esp_idf_svc::eventloop::EspSystemEventLoop;
use esp_idf_svc::hal::peripherals::Peripherals;
use esp_idf_svc::nvs::EspDefaultNvsPartition;
use esp_idf_svc::sntp::EspSntp;
use esp_idf_svc::wifi::{AuthMethod, BlockingWifi, ClientConfiguration, Configuration, EspWifi};

use euicc::platform::{WifiChange, WifiNetwork, WifiState};

use crate::idf::rtos::{self, TaskSpec};
use crate::trace::{self, Packet, Record, Sink, Source};

/// GSMTAP's UDP port (IANA), also the TCP server's.
const PORT: u16 = 4729;
/// The manager task (joins the network, accepts TCP clients).
const TASK: TaskSpec = TaskSpec { name: c"wifi_trace", stack: 8192, priority: Some(3), core: None };
/// How long a TCP write may wait for the client: a stalled client is dropped.
const WRITE_TIMEOUT: Duration = Duration::from_millis(500);
/// How often the manager looks at the link and for a client.
const POLL: Duration = Duration::from_millis(200);
/// How long after a failed join it tries again.
const RETRY: Duration = Duration::from_secs(10);
/// How long a scan may take (the manager may be joining a network first).
const SCAN_WAIT: Duration = Duration::from_secs(15);

/// The TCP client the trace streams to (the last one connected).
static CLIENT: Mutex<Option<TcpStream>> = Mutex::new(None);
/// The UDP socket and the address the GSMTAP datagrams go to.
static UDP: Mutex<Option<(UdpSocket, SocketAddr)>> = Mutex::new(None);
/// The manager runs.
static STARTED: AtomicBool = AtomicBool::new(false);
/// The link's state for "wifi": the network and the board's address, or why not.
static STATE: Mutex<String> = Mutex::new(String::new());
/// SNTP, once Wi-Fi has been up (kept: dropping it stops it).
static SNTP: OnceLock<Mutex<EspSntp<'static>>> = OnceLock::new();
/// Wi-Fi is on (the setting "wifi").
static ON: AtomicBool = AtomicBool::new(false);
/// A scan asked of the manager, and its result (polled for: a std channel's receiver
/// can spin on one core, see card.rs).
static SCAN_ASKED: AtomicBool = AtomicBool::new(false);
static SCAN_RESULT: Mutex<Option<Result<Vec<WifiNetwork>, String>>> = Mutex::new(None);
/// The TCP clients allowed (the setting "allow"); None: any.
static ALLOW: Mutex<Option<Vec<Allowed>>> = Mutex::new(None);

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn set_state(s: String) {
    *lock(&STATE) = s;
}

/// Wi-Fi is on.
fn wanted() -> bool {
    ON.load(Ordering::Acquire)
}

// ------------------------------------------------------------------ records

/// The GSMTAP v2 record of `rec`: type SIM, the frame number its sequence number,
/// the antenna its source, sub-slot 1 if truncated.
fn gsmtap(rec: &Record) -> Vec<u8> {
    const GSMTAP_TYPE_SIM: u8 = 4;
    let mut out = Vec::with_capacity(16 + rec.data().len());
    out.extend_from_slice(&[2, 4, GSMTAP_TYPE_SIM, 0, 0, 0, 0, 0]);
    out.extend_from_slice(&rec.seq.to_be_bytes());
    out.extend_from_slice(&[rec.kind, rec.source as u8, u8::from(rec.truncated), 0]);
    out.extend_from_slice(rec.data());
    out
}

/// The padding of a pcapng field to 4 bytes.
fn pad4(n: usize) -> usize {
    (4 - n % 4) % 4
}

/// A pcapng block of type `kind`.
fn block(kind: u32, body: &[u8]) -> Vec<u8> {
    let total = (12 + body.len()) as u32;
    let mut b = Vec::with_capacity(12 + body.len());
    b.extend_from_slice(&kind.to_le_bytes());
    b.extend_from_slice(&total.to_le_bytes());
    b.extend_from_slice(body);
    b.extend_from_slice(&total.to_le_bytes());
    b
}

/// The address of a source's terminal and of the card (as it is seen from that source).
fn terminal_ip(source: Source) -> [u8; 4] {
    [10, 0, source as u8, 1]
}

fn card_ip(source: Source) -> [u8; 4] {
    [10, 0, source as u8, 2]
}

/// The start of a pcapng stream: a section header, one interface (Wireshark's exported
/// PDUs, microseconds), and the names of the addresses.
fn pcapng_header() -> Vec<u8> {
    const LINKTYPE_WIRESHARK_UPPER_PDU: u16 = 252;
    let mut shb = Vec::with_capacity(16);
    shb.extend_from_slice(&0x1A2B_3C4Du32.to_le_bytes()); // byte-order magic
    shb.extend_from_slice(&1u16.to_le_bytes()); // version 1.0
    shb.extend_from_slice(&0u16.to_le_bytes());
    shb.extend_from_slice(&(-1i64).to_le_bytes()); // section length unknown
    let mut idb = Vec::with_capacity(8);
    idb.extend_from_slice(&LINKTYPE_WIRESHARK_UPPER_PDU.to_le_bytes());
    idb.extend_from_slice(&0u16.to_le_bytes());
    idb.extend_from_slice(&0u32.to_le_bytes()); // no snap length
    let mut names = Vec::new();
    for source in [Source::Contacts, Source::Usb, Source::Ble, Source::Console] {
        let terminal = match source {
            Source::Contacts => "phone",
            Source::Usb => "usb-host",
            Source::Ble => "ble-app",
            Source::Console => "console",
        };
        for (ip, name) in [(terminal_ip(source), terminal), (card_ip(source), "card")] {
            let len = 4 + name.len() + 1;
            names.extend_from_slice(&1u16.to_le_bytes()); // nrb_record_ipv4
            names.extend_from_slice(&(len as u16).to_le_bytes());
            names.extend_from_slice(&ip);
            names.extend_from_slice(name.as_bytes());
            names.push(0);
            names.resize(names.len() + pad4(len), 0);
        }
    }
    names.extend_from_slice(&[0; 4]); // nrb_record_end
    let mut h = block(0x0A0D_0D0A, &shb);
    h.extend_from_slice(&block(1, &idb));
    h.extend_from_slice(&block(4, &names));
    h
}

/// A packet as Wireshark's exported PDU: the dissector to run, the addresses, the
/// Protocol and Info columns if given, then its bytes.
fn exported_pdu(p: &Packet, src: [u8; 4], dst: [u8; 4]) -> Vec<u8> {
    let mut v = Vec::with_capacity(48 + p.bytes.len());
    let mut tag = |t: u16, value: &[u8]| {
        v.extend_from_slice(&t.to_be_bytes());
        v.extend_from_slice(&(value.len() as u16).to_be_bytes());
        v.extend_from_slice(value);
    };
    tag(12, p.dissector.as_bytes()); // EXP_PDU_TAG_DISSECTOR_NAME
    tag(20, &src); // EXP_PDU_TAG_IPV4_SRC
    tag(21, &dst); // EXP_PDU_TAG_IPV4_DST
    if let Some((protocol, info)) = &p.columns {
        tag(33, protocol.as_bytes()); // EXP_PDU_TAG_COL_PROT_TEXT
        tag(36, info.as_bytes()); // EXP_PDU_TAG_COL_INFO_TEXT
    }
    tag(0, &[]); // EXP_PDU_TAG_END_OF_OPT
    v.extend_from_slice(&p.bytes);
    v
}

/// A pcapng enhanced packet block: `packet` at `t_us` (microseconds since 1970), with
/// `comment` (opt_comment).
fn pcapng_packet(t_us: u64, packet: &[u8], comment: &str) -> Vec<u8> {
    let c = &comment.as_bytes()[..comment.len().min(u16::MAX as usize)];
    let mut body = Vec::with_capacity(28 + packet.len() + c.len());
    body.extend_from_slice(&0u32.to_le_bytes()); // interface 0
    body.extend_from_slice(&((t_us >> 32) as u32).to_le_bytes());
    body.extend_from_slice(&(t_us as u32).to_le_bytes());
    body.extend_from_slice(&(packet.len() as u32).to_le_bytes());
    body.extend_from_slice(&(packet.len() as u32).to_le_bytes());
    body.extend_from_slice(packet);
    body.resize(body.len() + pad4(packet.len()), 0);
    body.extend_from_slice(&1u16.to_le_bytes()); // opt_comment
    body.extend_from_slice(&(c.len() as u16).to_le_bytes());
    body.extend_from_slice(c);
    body.resize(body.len() + pad4(c.len()), 0);
    body.extend_from_slice(&[0; 4]); // opt_endofopt
    block(6, &body)
}

/// When `rec` was made: the real time (or the time since boot, before SNTP), in
/// microseconds since 1970.
fn wall_us(rec: &Record) -> u64 {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_micros() as i64;
    (now - (rtos::now_us() - rec.time_us)).max(0) as u64
}

/// Send a record to the Wi-Fi sinks that are on (the trace task).
pub(crate) fn send(rec: &Record) {
    let tcp = trace::sink_on(Sink::Tcp);
    let udp = trace::sink_on(Sink::Udp);
    if !tcp && !udp {
        return;
    }
    if udp {
        if let Some((socket, addr)) = lock(&UDP).as_ref() {
            let _ = socket.send_to(&gsmtap(rec), addr);
        }
    }
    if tcp {
        let mut client = lock(&CLIENT);
        if let Some(stream) = client.as_mut() {
            let (packets, le_added) = rec.packets();
            let comment = rec.comment(le_added);
            let t = wall_us(rec);
            let mut out = Vec::new();
            for p in &packets {
                let (terminal, card) = (terminal_ip(rec.source), card_ip(rec.source));
                let (src, dst) = if p.from_card { (card, terminal) } else { (terminal, card) };
                out.extend_from_slice(&pcapng_packet(t, &exported_pdu(p, src, dst), &comment));
            }
            if stream.write_all(&out).is_err() {
                log::info!(target: "trace", "TCP client gone");
                *client = None;
            }
        }
    }
}

// ------------------------------------------------------------------ the manager

/// The network stored ("wifi <ssid> [<password>]").
fn network() -> Option<(String, String)> {
    let ns = trace::settings().ok()?;
    let ssid = trace::get_str(&ns, "ssid")?;
    Some((ssid, trace::get_str(&ns, "pass").unwrap_or_default()))
}

fn manager() {
    let Some(mut wifi) = new_wifi() else {
        set_state("Wi-Fi failed to start".into());
        STARTED.store(false, Ordering::Release);
        return;
    };
    let mut joined: Option<(String, String)> = None;
    let mut listener: Option<TcpListener> = None;
    let mut retry_at = std::time::Instant::now();
    loop {
        std::thread::sleep(POLL);
        if SCAN_ASKED.swap(false, Ordering::AcqRel) {
            let found = scan_now(&mut wifi);
            *lock(&SCAN_RESULT) = Some(found);
            if joined.is_none() {
                let _ = wifi.stop(); // started for the scan (a join, if wanted, starts it again)
            }
        }
        let want = if wanted() { network() } else { None };
        if want != joined || (joined.is_some() && !wifi.is_connected().unwrap_or(false)) {
            // leave the old network (or a dropped link), maybe join the wanted one
            *lock(&CLIENT) = None;
            listener = None;
            if joined.take().is_some() || wifi.is_started().unwrap_or(false) {
                let _ = wifi.disconnect();
                let _ = wifi.stop();
            }
            let Some((ssid, password)) = want.clone() else {
                set_state(if wanted() { "no network set".into() } else { "off".into() });
                continue;
            };
            if std::time::Instant::now() < retry_at {
                continue;
            }
            match join(&mut wifi, &ssid, &password) {
                Ok(ip) => {
                    log::info!(target: "trace", "Wi-Fi: joined '{ssid}', address {ip}");
                    set_state(format!("joined '{ssid}', address {ip} (TCP port {PORT})"));
                    joined = want;
                    start_sntp();
                }
                Err(e) => {
                    log::warn!(target: "trace", "Wi-Fi: '{ssid}': {e}");
                    set_state(format!("'{ssid}': {e}; trying again"));
                    retry_at = std::time::Instant::now() + RETRY;
                    let _ = wifi.stop();
                    continue;
                }
            }
        }
        if joined.is_none() {
            continue;
        }
        // the TCP server, while the TCP sink is on
        if trace::sink_on(Sink::Tcp) {
            if listener.is_none() {
                listener = TcpListener::bind(("0.0.0.0", PORT)).and_then(|l| l.set_nonblocking(true).map(|()| l)).ok();
            }
            if let Some(l) = listener.as_ref() {
                match l.accept() {
                    Ok((stream, peer)) if client_allowed(peer.ip()) => connect_client(stream, peer),
                    Ok((_, peer)) => {
                        log::warn!(target: "trace", "TCP client {peer} refused: not allowed ('trace allow')");
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {}
                    Err(_) => listener = None,
                }
            }
        } else if listener.take().is_some() {
            *lock(&CLIENT) = None;
        }
    }
}

/// Scan for networks (starting Wi-Fi for it if it is off): the strongest first, one
/// entry per name, hidden ones left out.
fn scan_now(wifi: &mut BlockingWifi<EspWifi<'static>>) -> Result<Vec<WifiNetwork>, String> {
    let e = |e: esp_idf_svc::sys::EspError| e.to_string();
    if !wifi.is_started().map_err(e)? {
        wifi.set_configuration(&Configuration::Client(ClientConfiguration::default())).map_err(e)?;
        wifi.start().map_err(e)?;
    }
    let mut found = wifi.scan().map_err(e)?;
    found.sort_by_key(|ap| core::cmp::Reverse(ap.signal_strength));
    let mut networks: Vec<WifiNetwork> = Vec::new();
    for ap in found {
        if ap.ssid.is_empty() || networks.iter().any(|n| n.ssid == ap.ssid.as_str()) {
            continue;
        }
        let open = matches!(ap.auth_method, None | Some(AuthMethod::None));
        networks.push(WifiNetwork { ssid: ap.ssid.to_string(), rssi: ap.signal_strength, open });
    }
    Ok(networks)
}

/// A new TCP client: it gets the pcapng header and the records from now on (it
/// replaces the one before).
fn connect_client(mut stream: TcpStream, peer: SocketAddr) {
    let ok = stream.set_nonblocking(false).is_ok()
        && stream.set_write_timeout(Some(WRITE_TIMEOUT)).is_ok()
        && stream.set_nodelay(true).is_ok()
        && stream.write_all(&pcapng_header()).is_ok();
    if ok {
        log::info!(target: "trace", "TCP client {peer}");
        *lock(&CLIENT) = Some(stream);
    }
}

/// The link as "wifi" shows it.
fn link() -> String {
    let state = lock(&STATE).clone();
    if state.is_empty() {
        "off".into()
    } else {
        state
    }
}

// ------------------------------------------------------------------ the allowlist

/// An allowed TCP client: an IPv4 address, or a network (address / prefix length).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Allowed {
    net: Ipv4Addr,
    prefix: u8,
}

impl Allowed {
    /// "<address>" or "<address>/<prefix length>".
    fn parse(s: &str) -> Option<Allowed> {
        let (address, prefix) = match s.split_once('/') {
            Some((a, p)) => (a, Some(p)),
            None => (s, None),
        };
        let net = address.parse::<Ipv4Addr>().ok()?;
        let prefix = match prefix {
            Some(p) => p.parse::<u8>().ok().filter(|&p| p <= 32)?,
            None => 32,
        };
        Some(Allowed { net, prefix })
    }

    fn contains(&self, ip: IpAddr) -> bool {
        let IpAddr::V4(ip) = ip else { return false };
        let mask = u32::MAX.checked_shl(32 - u32::from(self.prefix)).unwrap_or(0);
        u32::from(ip) & mask == u32::from(self.net) & mask
    }
}

impl core::fmt::Display for Allowed {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        if self.prefix == 32 {
            write!(f, "{}", self.net)
        } else {
            write!(f, "{}/{}", self.net, self.prefix)
        }
    }
}

/// A list of allowed clients (separated by commas or spaces).
fn parse_allowlist(list: &str) -> Result<Vec<Allowed>, String> {
    let items: Vec<&str> = list.split([',', ' ']).filter(|s| !s.is_empty()).collect();
    if items.is_empty() {
        return Err("no address".into());
    }
    items.iter().map(|s| Allowed::parse(s).ok_or_else(|| format!("'{s}': not <IPv4 address>[/<prefix>]"))).collect()
}

fn client_allowed(ip: IpAddr) -> bool {
    lock(&ALLOW).as_ref().is_none_or(|list| list.iter().any(|a| a.contains(ip)))
}

/// The allowlist as shown and stored ("10.0.0.0/24,2001:db8::1"); None: any client.
pub(crate) fn allowlist() -> Option<String> {
    lock(&ALLOW).as_ref().map(|list| list.iter().map(|a| a.to_string()).collect::<Vec<_>>().join(","))
}

/// Allow only these TCP clients (and keep it so), or any (None); a client that is not
/// allowed any more is dropped.
pub(crate) fn set_allowlist(list: Option<&str>) -> Result<(), String> {
    let parsed = list.map(parse_allowlist).transpose()?;
    let ns = trace::settings().map_err(|e| e.to_string())?;
    *lock(&ALLOW) = parsed;
    trace::set_str(&ns, "allow", allowlist().as_deref()).map_err(|e| e.to_string())?;
    let mut client = lock(&CLIENT);
    if let Some(peer) = client.as_ref().and_then(|s| s.peer_addr().ok()) {
        if !client_allowed(peer.ip()) {
            log::info!(target: "trace", "TCP client {peer} dropped: not allowed");
            *client = None;
        }
    }
    Ok(())
}

fn new_wifi() -> Option<BlockingWifi<EspWifi<'static>>> {
    let peripherals = Peripherals::take().ok()?;
    let sysloop = EspSystemEventLoop::take().ok()?;
    let nvs = EspDefaultNvsPartition::take().ok()?;
    let wifi = EspWifi::new(peripherals.modem, sysloop.clone(), Some(nvs)).ok()?;
    BlockingWifi::wrap(wifi, sysloop).ok()
}

/// Join `ssid`: the board's address.
fn join(wifi: &mut BlockingWifi<EspWifi<'static>>, ssid: &str, password: &str) -> Result<String, String> {
    let config = ClientConfiguration {
        ssid: ssid.try_into().map_err(|_| "SSID too long".to_owned())?,
        password: password.try_into().map_err(|_| "password too long".to_owned())?,
        auth_method: if password.is_empty() { AuthMethod::None } else { AuthMethod::WPA2Personal },
        ..Default::default()
    };
    let e = |e: esp_idf_svc::sys::EspError| e.to_string();
    wifi.set_configuration(&Configuration::Client(config)).map_err(e)?;
    wifi.start().map_err(e)?;
    wifi.connect().map_err(e)?;
    wifi.wait_netif_up().map_err(e)?;
    let ip = wifi.wifi().sta_netif().get_ip_info().map_err(e)?.ip;
    Ok(ip.to_string())
}

fn start_sntp() {
    if SNTP.get().is_none() {
        if let Ok(sntp) = EspSntp::new_default() {
            let _ = SNTP.set(Mutex::new(sntp));
        }
    }
}

/// The manager task, once (it stays: it turns Wi-Fi on and off as needed).
fn ensure_manager() -> Result<(), String> {
    if STARTED.swap(true, Ordering::AcqRel) {
        return Ok(());
    }
    rtos::spawn_task(&TASK, manager).map_err(|e| {
        STARTED.store(false, Ordering::Release);
        e.to_string()
    })
}

// ------------------------------------------------------------------ settings

/// Turn the TCP sink on or off (it streams while Wi-Fi is up).
pub(crate) fn set_tcp(on: bool) -> Result<(), String> {
    trace::set_sink(Sink::Tcp, on).map_err(|e| e.to_string())
}

/// Send GSMTAP datagrams to `addr` ("<ip>[:<port>]"), or stop (None).
pub(crate) fn set_udp(addr: Option<&str>) -> Result<(), String> {
    let ns = trace::settings().map_err(|e| e.to_string())?;
    match addr {
        None => {
            trace::set_sink(Sink::Udp, false).map_err(|e| e.to_string())?;
            *lock(&UDP) = None;
            trace::set_str(&ns, "udp", None).map_err(|e| e.to_string())
        }
        Some(a) => {
            let addr = parse_addr(a).ok_or_else(|| format!("'{a}': not <ip>[:<port>]"))?;
            open_udp(addr)?;
            trace::set_str(&ns, "udp", Some(&addr.to_string())).map_err(|e| e.to_string())?;
            trace::set_sink(Sink::Udp, true).map_err(|e| e.to_string())
        }
    }
}

fn parse_addr(a: &str) -> Option<SocketAddr> {
    a.parse::<SocketAddr>().ok().or_else(|| a.parse::<std::net::IpAddr>().ok().map(|ip| SocketAddr::new(ip, PORT)))
}

fn open_udp(addr: SocketAddr) -> Result<(), String> {
    let socket = UdpSocket::bind(("0.0.0.0", 0)).map_err(|e| e.to_string())?;
    *lock(&UDP) = Some((socket, addr));
    Ok(())
}

/// At boot, after the trace's sinks: the UDP address, and the manager if Wi-Fi is on.
pub(crate) fn start() {
    // no setting yet (a board set up by older firmware, where Wi-Fi ran while a Wi-Fi
    // sink was on): on if a network and a Wi-Fi sink are
    let on = match trace::settings().ok().and_then(|ns| trace::get_str(&ns, "wifi")) {
        Some(v) => v == "on",
        None => network().is_some() && (trace::sink_on(Sink::Tcp) || trace::sink_on(Sink::Udp)),
    };
    ON.store(on, Ordering::Release);
    let allow = trace::settings().ok().and_then(|ns| trace::get_str(&ns, "allow"));
    *lock(&ALLOW) = allow.and_then(|list| parse_allowlist(&list).ok());
    if trace::sink_on(Sink::Udp) {
        let addr = trace::settings().ok().and_then(|ns| trace::get_str(&ns, "udp")).and_then(|a| parse_addr(&a));
        if let Some(addr) = addr {
            let _ = open_udp(addr);
        }
    }
    if wanted() {
        if let Err(e) = ensure_manager() {
            log::warn!(target: "trace", "Wi-Fi: {e}");
        }
    }
}

/// The UDP sink's address.
pub(crate) fn udp_address() -> Option<String> {
    lock(&UDP).as_ref().map(|(_, a)| a.to_string())
}

/// Turn Wi-Fi on or off (and keep it so).
pub(crate) fn set_on(on: bool) -> Result<(), String> {
    let ns = trace::settings().map_err(|e| e.to_string())?;
    trace::set_str(&ns, "wifi", Some(if on { "on" } else { "off" })).map_err(|e| e.to_string())?;
    ON.store(on, Ordering::Release);
    if on {
        ensure_manager()?;
    }
    Ok(())
}

/// The network to join (SSID, password: empty for an open network), which turns
/// Wi-Fi on; or none.
pub(crate) fn set_network(network: Option<(&str, &str)>) -> Result<(), String> {
    let ns = trace::settings().map_err(|e| e.to_string())?;
    let Some((ssid, password)) = network else {
        trace::set_str(&ns, "ssid", None).map_err(|e| e.to_string())?;
        return trace::set_str(&ns, "pass", None).map_err(|e| e.to_string());
    };
    if ssid.is_empty() || ssid.len() > 32 || password.len() > 63 {
        return Err("SSID 1 to 32 bytes, password at most 63".into());
    }
    trace::set_str(&ns, "ssid", Some(ssid)).map_err(|e| e.to_string())?;
    trace::set_str(&ns, "pass", Some(password)).map_err(|e| e.to_string())?;
    set_on(true)
}

/// Scan for networks (the manager does it; this waits for it): the strongest first.
pub(crate) fn scan() -> Result<Vec<WifiNetwork>, String> {
    ensure_manager()?;
    lock(&SCAN_RESULT).take();
    SCAN_ASKED.store(true, Ordering::Release);
    let end = std::time::Instant::now() + SCAN_WAIT;
    while std::time::Instant::now() < end {
        if let Some(found) = lock(&SCAN_RESULT).take() {
            return found;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    Err("Wi-Fi did not answer".into())
}

/// The Wi-Fi's state (the SIM Toolkit menu).
pub(crate) fn state() -> WifiState {
    WifiState { on: wanted(), network: network().map(|(ssid, _)| ssid), link: link() }
}

/// A change of the SIM Toolkit menu's.
pub(crate) fn change(change: WifiChange<'_>) -> Result<(), String> {
    match change {
        WifiChange::On(on) => set_on(on),
        WifiChange::Network(network) => set_network(network),
    }
}

/// The console's "trace": the Wi-Fi lines.
pub(crate) fn status() {
    let udp = lock(&UDP).as_ref().map(|(_, a)| a.to_string()).unwrap_or_else(|| "-".into());
    let client = lock(&CLIENT).as_ref().and_then(|s| s.peer_addr().ok()).map(|a| a.to_string());
    println!(
        "wifi: {}; UDP to {udp}; TCP client {} (allowed: {})",
        link(),
        client.as_deref().unwrap_or("-"),
        allowlist().as_deref().unwrap_or("any")
    );
}

/// The console's "wifi" (the state), "wifi on|off", "wifi scan", "wifi forget",
/// "wifi <ssid> [<password>]" (the network; Wi-Fi on).
pub(crate) fn console(args: &str) {
    let args = args.trim();
    let result = match args {
        "" => Ok(()),
        "on" | "off" => set_on(args == "on"),
        "forget" => set_network(None),
        "scan" => scan().map(|found| {
            for n in found {
                println!("{:4} dBm  {}{}", n.rssi, n.ssid, if n.open { "  (open)" } else { "" });
            }
        }),
        _ => set_network(Some(args.split_once(' ').unwrap_or((args, "")))),
    };
    let ssid = network().map(|(s, _)| s);
    println!(
        "wifi {}, network: {}",
        if wanted() { "on" } else { "off" },
        ssid.as_deref().map_or("(none)".to_owned(), |s| format!("'{s}'"))
    );
    status();
    match result {
        Ok(()) => println!("OK"),
        Err(e) => println!("ERR {e}"),
    }
}

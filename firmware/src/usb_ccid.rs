//! USB CCID smart card reader on the native USB port: a TinyUSB class driver
//! for the CCID interface, so a PC sees a PC/SC reader with the eUICC inserted
//! (libccid, VID/PID in config.rs).
//!
//! The class driver callbacks ([`CcidClass`], in the TinyUSB task) reassemble
//! bulk-OUT packets into CCID messages.  A worker thread hands each complete
//! message to the card task (the CCID engine `euicc::transport::ccid` runs
//! there, next to the core) and sends the answer on bulk IN.  One command is in
//! flight at a time: bulk OUT is re-armed only after the answer.  The USB
//! transfers and their buffers are the TinyUSB wrapper's
//! ([`crate::idf::tinyusb`]).

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU8, Ordering};
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};

use esp_idf_svc::sys::EspError;
use euicc::transport::ccid::{self, MessageLength, CLASS_DESCRIPTOR_LEN, HEADER_LEN, MAX_MESSAGE_LEN};

use crate::card::{self, Job, Op};
use crate::config;
use crate::idf::chip;
use crate::idf::rtos::{self, TaskSpec};
use crate::idf::tinyusb::{
    self, Caller, Control, UsbTask, CLASS_SMART_CARD, DESC_CONFIGURATION, DESC_ENDPOINT, DESC_INTERFACE, EP_IN, EP_INT,
    EP_OUT, PACKET_SIZE, XFER_BULK, XFER_INTERRUPT,
};

/// The worker that hands the CCID messages to the card task.
pub(crate) const WORKER_TASK: TaskSpec = TaskSpec { name: c"usb_ccid", stack: 4096, priority: None, core: None };
/// The TinyUSB device task (esp_tinyusb): its stack, priority and core.
const TINYUSB_TASK: tinyusb::TaskConfig = tinyusb::TaskConfig { stack: 4096, priority: 5, core: 1 };

/// The room for a CCID answer: the size of the bulk-IN buffer (a message, and
/// to spare).
pub(crate) const ANSWER_MAX: usize = tinyusb::IN_MAX;

// ------------------------------------------------------------------ descriptors

/// The interrupt endpoint's packet size and polling interval (frames).
const INT_EP_SIZE: u8 = 8;
const INT_EP_INTERVAL: u8 = 16;
/// The control endpoint's packet size.
const EP0_SIZE: u8 = 64;

/// The CCID class request ABORT (CCID 5.3.1): to the device, without data.
const REQUEST_ABORT: u8 = 0x01;

/// Descriptor lengths (USB 2.0 Tables 9-10, 9-12, 9-13).
const CONFIG_DESC_LEN: usize = 9;
const INTERFACE_DESC_LEN: usize = 9;
const ENDPOINT_DESC_LEN: usize = 7;
/// The configuration descriptor: the CCID interface, its class descriptor and
/// three endpoints.
const CONFIG_TOTAL_LEN: usize = CONFIG_DESC_LEN + INTERFACE_DESC_LEN + CLASS_DESCRIPTOR_LEN + 3 * ENDPOINT_DESC_LEN;
/// bmAttributes of the configuration: bus powered (D7 is reserved, one).
const CONFIG_BUS_POWERED: u8 = 0x80;
/// bMaxPower in 2 mA units: 100 mA.
const CONFIG_MAX_POWER: u8 = 50;
/// bcdUSB: USB 2.0; bcdDevice: release 1.00.
const BCD_USB: u16 = 0x0200;
const BCD_DEVICE: u16 = 0x0100;

/// The string descriptors, by index (0 is the language).
const STRING_MANUFACTURER: u8 = 1;
const STRING_PRODUCT: u8 = 2;
const STRING_SERIAL: u8 = 3;
const STRING_INTERFACE: u8 = 4;

/// RDR_to_PC_NotifySlotChange (CCID 6.3.1) of slot 0: a card present (bit 0),
/// changed (bit 1).
const NOTIFY_SLOT_CHANGE: [u8; 2] = [0x50, 0x03];

// ------------------------------------------------------------------ shared state

/// The bus session, bumped on bus reset / configuration.
static GEN: AtomicU32 = AtomicU32::new(0);
/// A bus reset the card task has not acted on yet (a queued [`Job::UsbReset`]
/// only wakes it: the queue may be full, and a CCID message may be queued after it).
static BUS_RESET: AtomicBool = AtomicBool::new(false);
/// The answer being sent ends with a zero-length packet (its length is a
/// multiple of the packet size).
static ZLP: AtomicBool = AtomicBool::new(false);
static RHPORT: AtomicU8 = AtomicU8::new(0);
/// The CCID message being reassembled (in the TinyUSB task), then read by the worker.
static REASSEMBLY: Mutex<Reassembly> = Mutex::new(Reassembly::new());

/// The worker's wake-up: a complete message is in [`REASSEMBLY`].
static PENDING: Mutex<bool> = Mutex::new(false);
static PENDING_CV: Condvar = Condvar::new();

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A USB bus session: from a bus reset or configuration to the next.  A CCID
/// message of an older session is void.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct BusSession(u32);

impl BusSession {
    fn current() -> BusSession {
        BusSession(GEN.load(Ordering::Relaxed))
    }

    /// No bus reset since this session started.
    pub(crate) fn is_current(self) -> bool {
        self == BusSession::current()
    }
}

/// A new bus session starts: messages of the old one are void.
fn new_bus_session() {
    GEN.fetch_add(1, Ordering::Relaxed);
}

/// A bus reset happened since the last call: the host's card session is over.
pub(crate) fn take_bus_reset() -> bool {
    BUS_RESET.swap(false, Ordering::AcqRel)
}

fn notify_worker() {
    // called from the TinyUSB task: never blocks for long
    let mut pending = lock(&PENDING);
    *pending = true;
    PENDING_CV.notify_one();
}

fn wait_for_message() {
    let mut pending = lock(&PENDING);
    while !*pending {
        pending = PENDING_CV.wait(pending).unwrap_or_else(PoisonError::into_inner);
    }
    *pending = false;
}

// ------------------------------------------------------------------ reassembly

/// What a bulk-OUT packet completed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Received {
    /// More packets of the message follow.
    More,
    /// A complete message is reassembled.
    Message,
    /// An oversized message ended, or a short packet ended a message before
    /// its data: it is answered with a length error.
    BadLength,
}

/// A CCID message being reassembled from bulk-OUT packets.
struct Reassembly {
    msg: [u8; MAX_MESSAGE_LEN + PACKET_SIZE],
    /// its length so far
    len: usize,
    /// bytes of an oversized message still to discard
    skip: usize,
    /// the header of the message dropped last (oversized or cut short)
    bad_header: [u8; HEADER_LEN],
}

impl Reassembly {
    const fn new() -> Reassembly {
        Reassembly { msg: [0; MAX_MESSAGE_LEN + PACKET_SIZE], len: 0, skip: 0, bad_header: [0; HEADER_LEN] }
    }

    /// Start over: a new bus session, or a failed transfer.
    fn clear(&mut self) {
        self.len = 0;
        self.skip = 0;
    }

    /// The complete message.
    fn message(&self) -> &[u8] {
        &self.msg[..self.len.min(self.msg.len())]
    }

    /// Add a bulk-OUT packet.
    fn push(&mut self, packet: &[u8]) -> Received {
        let n = packet.len();
        if self.skip > 0 {
            // the rest of an oversized message
            self.skip = self.skip.saturating_sub(n);
            return if self.skip == 0 || n < PACKET_SIZE { Received::BadLength } else { Received::More };
        }
        if self.len + n > self.msg.len() {
            self.len = 0; // cannot happen: oversized messages are skipped
        }
        self.msg[self.len..self.len + n].copy_from_slice(packet);
        self.len += n;
        if let Some(&header) = self.msg[..self.len].first_chunk::<HEADER_LEN>() {
            match ccid::message_length(&header) {
                MessageLength::Oversized(payload) => {
                    self.bad_header = header;
                    self.skip = payload.saturating_sub(self.len - HEADER_LEN);
                    self.len = 0;
                    return if self.skip == 0 || n < PACKET_SIZE { Received::BadLength } else { Received::More };
                }
                MessageLength::Fits(total) if self.len >= total => return Received::Message,
                MessageLength::Fits(_) if n < PACKET_SIZE => {
                    // a short packet ends the transfer before the data the header
                    // announces: answered (bad length) with the header's bSeq
                    self.bad_header = header;
                    self.len = 0;
                    return Received::BadLength;
                }
                MessageLength::Fits(_) => {}
            }
        }
        if n < PACKET_SIZE {
            self.len = 0; // a short packet ends the transfer: no header, dropped
        }
        Received::More
    }

    /// The message dropped last becomes its header alone: the core answers the
    /// data missing with a length error (and its own bSeq).
    fn replace_with_bad_header(&mut self) {
        self.msg[..HEADER_LEN].copy_from_slice(&self.bad_header);
        self.len = HEADER_LEN;
        self.skip = 0;
    }
}

// ------------------------------------------------------------------ class driver

/// The CCID interface's class driver.
struct CcidClass;

impl tinyusb::ClassDriver for CcidClass {
    const CLASS: u8 = CLASS_SMART_CARD;

    fn reset() {
        new_bus_session();
        lock(&REASSEMBLY).clear(); // a new bus session reassembles from scratch

        // the host's card session is over: slot off, channels and RSP session ended
        // (the card task acts on the flag before any further request; the post wakes
        // it, without waiting: this runs in the TinyUSB task)
        BUS_RESET.store(true, Ordering::Release);
        card::post(Job::UsbReset);
    }

    fn opened(usb: &UsbTask, rhport: u8) {
        RHPORT.store(rhport, Ordering::Relaxed);
        new_bus_session();
        lock(&REASSEMBLY).len = 0;
        tinyusb::receive(rhport, Caller::UsbTask(usb));
        // tell the host a card is present
        tinyusb::notify(rhport, &NOTIFY_SLOT_CHANGE, Caller::UsbTask(usb));
        log::info!(target: "usb_ccid", "CCID interface opened");
    }

    fn control(request: u8, to_host: bool) -> Control {
        match ccid::control_request(request) {
            // GET_CLOCK_FREQUENCIES, GET_DATA_RATES: their data to the host
            Some(data) if to_host => Control::Data(data),
            // ABORT: only the status stage
            None if request == REQUEST_ABORT && !to_host => Control::Status,
            // not a request of the CCID, or the wrong direction
            _ => Control::Stall,
        }
    }

    fn received(usb: &UsbTask, rhport: u8, packet: Option<&[u8]>) {
        let received = {
            let mut reassembly = lock(&REASSEMBLY);
            match packet {
                None => {
                    reassembly.clear();
                    None
                }
                Some(packet) => {
                    let received = reassembly.push(packet);
                    if received == Received::BadLength {
                        reassembly.replace_with_bad_header();
                    }
                    Some(received)
                }
            }
        };
        match received {
            None | Some(Received::More) => {
                tinyusb::receive(rhport, Caller::UsbTask(usb));
            }
            // OUT is re-armed after the answer
            Some(Received::Message | Received::BadLength) => notify_worker(),
        }
    }

    fn sent(usb: &UsbTask, rhport: u8, ok: bool) {
        // a failed transfer ends the answer: no zero-length packet after it
        if ZLP.swap(false, Ordering::Relaxed) && ok {
            tinyusb::send_zlp(rhport, Caller::UsbTask(usb));
        } else {
            // the answer is sent: accept the next command
            lock(&REASSEMBLY).len = 0;
            tinyusb::receive(rhport, Caller::UsbTask(usb));
        }
    }
}

// ------------------------------------------------------------------ worker

/// Start sending `answer` on bulk IN: true if a transfer is in flight now.
fn start_answer(answer: &[u8]) -> bool {
    let answer = &answer[..answer.len().min(ANSWER_MAX)];
    if answer.is_empty() {
        return false;
    }
    ZLP.store(answer.len() % PACKET_SIZE == 0, Ordering::Relaxed);
    tinyusb::send(RHPORT.load(Ordering::Relaxed), answer, Caller::OtherTask)
}

fn worker() {
    loop {
        wait_for_message();
        let session = BusSession::current();
        // OUT stays unarmed until the answer: the message is stable (a bus reset
        // may clear it meanwhile, which the session tells)
        let message = lock(&REASSEMBLY).message().to_vec();
        if !session.is_current() {
            continue; // bus reset during the copy: this command is void
        }
        let answer = card::request(Op::Ccid { session, message }).unwrap_or_default();
        if !session.is_current() {
            continue; // bus reset meanwhile: the host does not expect this answer
        }
        if !start_answer(&answer) {
            // nothing in flight: take the next command right away
            ZLP.store(false, Ordering::Relaxed);
            lock(&REASSEMBLY).len = 0;
            tinyusb::receive(RHPORT.load(Ordering::Relaxed), Caller::OtherTask);
        }
    }
}

// ------------------------------------------------------------------ start

/// The configuration descriptor (USB 2.0 9.6.3, 9.6.5, 9.6.6; CCID 5).
fn config_descriptor() -> Vec<u8> {
    let [total_lo, total_hi] = (CONFIG_TOTAL_LEN as u16).to_le_bytes();
    let [ep_lo, ep_hi] = (PACKET_SIZE as u16).to_le_bytes();
    let mut d = Vec::with_capacity(CONFIG_TOTAL_LEN);
    // bLength, bDescriptorType, wTotalLength, bNumInterfaces, bConfigurationValue,
    // iConfiguration, bmAttributes, bMaxPower
    d.extend_from_slice(&[
        CONFIG_DESC_LEN as u8,
        DESC_CONFIGURATION,
        total_lo,
        total_hi,
        1,
        1,
        0,
        CONFIG_BUS_POWERED,
        CONFIG_MAX_POWER,
    ]);
    // the smart card interface: bLength, bDescriptorType, bInterfaceNumber,
    // bAlternateSetting, bNumEndpoints, class, subclass, protocol, iInterface
    d.extend_from_slice(&[INTERFACE_DESC_LEN as u8, DESC_INTERFACE, 0, 0, 3, CLASS_SMART_CARD, 0, 0, STRING_INTERFACE]);
    d.extend_from_slice(&ccid::Ccid::new(ccid::Level::ShortApdu).class_descriptor());
    // the endpoints: bLength, bDescriptorType, bEndpointAddress, bmAttributes,
    // wMaxPacketSize, bInterval
    d.extend_from_slice(&[ENDPOINT_DESC_LEN as u8, DESC_ENDPOINT, EP_OUT, XFER_BULK, ep_lo, ep_hi, 0]);
    d.extend_from_slice(&[ENDPOINT_DESC_LEN as u8, DESC_ENDPOINT, EP_IN, XFER_BULK, ep_lo, ep_hi, 0]);
    d.extend_from_slice(&[
        ENDPOINT_DESC_LEN as u8,
        DESC_ENDPOINT,
        EP_INT,
        XFER_INTERRUPT,
        INT_EP_SIZE,
        0,
        INT_EP_INTERVAL,
    ]);
    assert_eq!(d.len(), CONFIG_TOTAL_LEN, "the descriptor lengths above");
    d
}

/// The serial number: the base MAC address (eFuse), so two boards never share one.
fn serial_number() -> String {
    chip::base_mac().unwrap_or_default().iter().map(|b| format!("{b:02X}")).collect()
}

/// Start the reader.  `provisioned`: the card has its own identity (the product
/// name tells when it still has the built-in SGP.26 test one).
pub(crate) fn start(provisioned: bool) -> Result<(), EspError> {
    let product = if provisioned { "ESP32 eUICC" } else { "ESP32 eUICC (SGP.26 test)" };
    let serial = serial_number();
    rtos::spawn_task(&WORKER_TASK, worker)?;
    let device = tinyusb::Device {
        bcd_usb: BCD_USB,
        vendor: config::USB_VID,
        product: config::USB_PID,
        bcd_device: BCD_DEVICE,
        ep0_size: EP0_SIZE,
        strings: [STRING_MANUFACTURER, STRING_PRODUCT, STRING_SERIAL],
    };
    // string descriptors 1.. (STRING_MANUFACTURER, STRING_PRODUCT, STRING_SERIAL, STRING_INTERFACE)
    let strings = ["esp32-euicc", product, &serial, "CCID"];
    tinyusb::install::<CcidClass>(&device, &strings, &config_descriptor(), &TINYUSB_TASK)?;
    log::info!(target: "usb_ccid", "USB CCID reader started (VID {:04X} PID {:04X})", config::USB_VID, config::USB_PID);
    Ok(())
}

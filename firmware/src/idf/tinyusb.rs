//! TinyUSB (esp_tinyusb) as the CCID reader uses it: the device with its
//! descriptors, one class driver for an interface with a bulk-OUT, a bulk-IN
//! and an interrupt-IN endpoint, and the transfer buffers of those endpoints.
//!
//! The class driver's callbacks come in through [`ClassDriver`]; they run in
//! the TinyUSB task, and only they get the [`UsbTask`] token that lets a
//! transfer start without claiming the endpoint.  A transfer buffer belongs
//! to TinyUSB from the start of its transfer until the transfer ends (the
//! completion callback, a bus reset or a new configuration): its state keeps
//! a second transfer from starting on it meanwhile, and a received packet is
//! copied out before the driver sees it.

use core::cell::UnsafeCell;
use core::ffi::{c_char, CStr};
use core::ptr;
use core::sync::atomic::{AtomicU8, Ordering};
use std::ffi::CString;
use std::sync::OnceLock;

use esp_idf_svc::sys::tinyusb as tu;
use esp_idf_svc::sys::{esp, EspError};
use euicc::transport::ccid::MAX_MESSAGE_LEN;

/// The endpoint addresses (USB 2.0 9.6.6, bit 7: IN): bulk OUT, bulk IN,
/// interrupt IN.
pub(crate) const EP_OUT: u8 = 0x01;
pub(crate) const EP_IN: u8 = 0x81;
pub(crate) const EP_INT: u8 = 0x82;
/// The bulk endpoints' packet size: the largest at full speed (USB 2.0 5.8.3).
pub(crate) const PACKET_SIZE: usize = 64;
/// The most bytes of one bulk-IN transfer: a CCID answer, and to spare.
pub(crate) const IN_MAX: usize = MAX_MESSAGE_LEN + 300;
/// The most bytes of one interrupt-IN transfer.
pub(crate) const INT_MAX: usize = 8;

/// Descriptor types, class and transfer types (USB 2.0 Tables 9-5, 9-13).
pub(crate) const DESC_DEVICE: u8 = tu::tusb_desc_type_t_TUSB_DESC_DEVICE as u8;
pub(crate) const DESC_CONFIGURATION: u8 = tu::tusb_desc_type_t_TUSB_DESC_CONFIGURATION as u8;
pub(crate) const DESC_INTERFACE: u8 = tu::tusb_desc_type_t_TUSB_DESC_INTERFACE as u8;
pub(crate) const DESC_ENDPOINT: u8 = tu::tusb_desc_type_t_TUSB_DESC_ENDPOINT as u8;
pub(crate) const CLASS_SMART_CARD: u8 = tu::tusb_class_code_t_TUSB_CLASS_SMART_CARD as u8;
pub(crate) const XFER_BULK: u8 = tu::tusb_xfer_type_t_TUSB_XFER_BULK as u8;
pub(crate) const XFER_INTERRUPT: u8 = tu::tusb_xfer_type_t_TUSB_XFER_INTERRUPT as u8;

/// The request type of bmRequestType's bits 6..5 (USB 2.0 9.3.1): class requests.
const REQUEST_TYPE_CLASS: u8 = tu::tusb_request_type_t_TUSB_REQ_TYPE_CLASS as u8;
/// bmRequestType bit 7: the request's data goes to the host (USB 2.0 9.3.1).
const REQUEST_DIRECTION_IN: u8 = tu::TUSB_DIR_IN_MASK as u8;
/// String descriptor 0: the language, English (US), LANGID 0x0409.
const LANGID_ENGLISH_US: &CStr = c"\x09\x04";
/// The device descriptor's length (USB 2.0 Table 9-8).
const DEVICE_DESC_LEN: u8 = 18;

/// The alignment TinyUSB requires of transfer buffers (`CFG_TUSB_MEM_ALIGN`):
/// the DWC2 controller moves whole 32-bit words, so an OUT packet received
/// into a misaligned buffer lands shifted (its first bytes lost).
const TRANSFER_ALIGN: usize = 4;

// ------------------------------------------------------------------ buffers

/// A transfer buffer of an endpoint and the state of its transfer.
#[repr(C, align(4))]
struct TransferBuffer<const N: usize> {
    bytes: UnsafeCell<[u8; N]>,
    state: AtomicU8,
}
const _: () = assert!(core::mem::align_of::<TransferBuffer<1>>() >= TRANSFER_ALIGN);

/// No transfer: the buffer is free.
const IDLE: u8 = 0;
/// A task fills the buffer and starts the transfer.
const STARTING: u8 = 1;
/// The transfer runs: the buffer is TinyUSB's.
const IN_FLIGHT: u8 = 2;

// SAFETY: the bytes are only accessed by the task that moved the state from
// IDLE to STARTING (to fill them before the transfer), by TinyUSB during the
// transfer, and by the completion callback (after it, before the state goes
// back to IDLE).
unsafe impl<const N: usize> Sync for TransferBuffer<N> {}

impl<const N: usize> TransferBuffer<N> {
    const fn new() -> Self {
        TransferBuffer { bytes: UnsafeCell::new([0; N]), state: AtomicU8::new(IDLE) }
    }

    /// Start a transfer of `len` bytes (`fill`: copied in first; else
    /// received into the buffer) on endpoint `ep`.  False if one runs or it
    /// could not start.
    fn start(&'static self, rhport: u8, ep: u8, len: usize, fill: Option<&[u8]>, from: Caller<'_>) -> bool {
        if len > N || self.state.compare_exchange(IDLE, STARTING, Ordering::AcqRel, Ordering::Acquire).is_err() {
            return false;
        }
        let mut buf = self.bytes.get().cast::<u8>();
        if let Some(data) = fill {
            // SAFETY: the state went IDLE -> STARTING here: no transfer uses the buffer.
            unsafe { ptr::copy_nonoverlapping(data.as_ptr(), buf, len.min(data.len())) };
        }
        if len == 0 {
            buf = ptr::null_mut(); // a zero-length packet
        }
        let len = u16::try_from(len).unwrap_or(u16::MAX);
        // SAFETY: TinyUSB endpoint calls (claimed from a task other than
        // TinyUSB's); the buffer belongs to the transfer until it ends.
        let started = unsafe {
            match from {
                Caller::UsbTask(_) => tu::usbd_edpt_xfer(rhport, ep, buf, len, false),
                Caller::OtherTask => {
                    tu::usbd_edpt_claim(rhport, ep) && {
                        let started = tu::usbd_edpt_xfer(rhport, ep, buf, len, false);
                        tu::usbd_edpt_release(rhport, ep);
                        started
                    }
                }
            }
        };
        // Only from STARTING: the transfer may have ended already (IDLE), and a
        // bus reset meanwhile leaves STARTING alone, so a transfer started on
        // the closed endpoint keeps the buffer until it ends or the next reset.
        let next = if started { IN_FLIGHT } else { IDLE };
        let _ = self.state.compare_exchange(STARTING, next, Ordering::AcqRel, Ordering::Acquire);
        started
    }

    /// The receive ended: the buffer, copied out (then the buffer is free).
    fn take_received(&'static self) -> [u8; N] {
        // SAFETY: the transfer ended and the state is not IDLE yet: the buffer is ours.
        let bytes = unsafe { *self.bytes.get() };
        self.ended();
        bytes
    }

    /// The transfer ended (its completion callback).
    fn ended(&'static self) {
        self.state.store(IDLE, Ordering::Release);
    }

    /// A bus reset or a new configuration dropped the running transfer (not
    /// one being started: see [`start`](Self::start)).
    fn dropped(&'static self) {
        let _ = self.state.compare_exchange(IN_FLIGHT, IDLE, Ordering::AcqRel, Ordering::Acquire);
    }
}

static OUT: TransferBuffer<PACKET_SIZE> = TransferBuffer::new();
static IN: TransferBuffer<IN_MAX> = TransferBuffer::new();
static INT: TransferBuffer<INT_MAX> = TransferBuffer::new();
/// The data stage of a class request (TinyUSB serialises control transfers).
static CONTROL: TransferBuffer<8> = TransferBuffer::new();

/// The proof that the code runs in a class driver callback, in the TinyUSB
/// task: only this module makes one, and passes it to the callbacks.
pub(crate) struct UsbTask(());

/// Which task starts a transfer: endpoint calls from other tasks than
/// TinyUSB's claim the endpoint first.
#[derive(Clone, Copy)]
pub(crate) enum Caller<'a> {
    /// A class driver callback (the token is the proof, never read).
    UsbTask(#[allow(dead_code)] &'a UsbTask),
    OtherTask,
}

/// Receive the next bulk-OUT packet: false if a receive is pending already
/// (or it could not start).
pub(crate) fn receive(rhport: u8, from: Caller<'_>) -> bool {
    OUT.start(rhport, EP_OUT, PACKET_SIZE, None, from)
}

/// Send `data` (at most [`IN_MAX`] bytes) on bulk IN: false if a send runs (or
/// it could not start).
pub(crate) fn send(rhport: u8, data: &[u8], from: Caller<'_>) -> bool {
    !data.is_empty() && data.len() <= IN_MAX && IN.start(rhport, EP_IN, data.len(), Some(data), from)
}

/// Send a zero-length packet on bulk IN (the end of a transfer whose length is
/// a multiple of the packet size).
pub(crate) fn send_zlp(rhport: u8, from: Caller<'_>) -> bool {
    IN.start(rhport, EP_IN, 0, Some(&[]), from)
}

/// Send `data` (at most [`INT_MAX`] bytes) on interrupt IN.
pub(crate) fn notify(rhport: u8, data: &[u8], from: Caller<'_>) -> bool {
    data.len() <= INT_MAX && INT.start(rhport, EP_INT, data.len(), Some(data), from)
}

// ------------------------------------------------------------------ class driver

/// The answer to a class request's SETUP stage.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Control {
    /// Its data stage, to the host.
    Data([u8; 4]),
    /// Only its status stage.
    Status,
    /// STALL (USB 2.0 9.2.7).
    Stall,
}

/// The class driver's callbacks (run in the TinyUSB task).
pub(crate) trait ClassDriver: 'static {
    /// The interface class the driver opens.
    const CLASS: u8;
    /// A bus reset: transfers in flight were dropped.
    fn reset();
    /// The interface and its endpoints opened (a new configuration).
    fn opened(usb: &UsbTask, rhport: u8);
    /// A class request `request` (`to_host`: its data stage goes to the host).
    fn control(request: u8, to_host: bool) -> Control;
    /// A bulk-OUT packet arrived (`None`: the transfer failed).
    fn received(usb: &UsbTask, rhport: u8, packet: Option<&[u8]>);
    /// The bulk-IN transfer ended (`ok`: it completed).
    fn sent(usb: &UsbTask, rhport: u8, ok: bool);
}

unsafe extern "C" fn drv_init() {}

unsafe extern "C" fn drv_deinit() -> bool {
    true
}

fn abandon_transfers() {
    OUT.dropped();
    IN.dropped();
    INT.dropped();
}

unsafe extern "C" fn drv_reset<D: ClassDriver>(_rhport: u8) {
    abandon_transfers();
    D::reset();
}

unsafe extern "C" fn drv_open<D: ClassDriver>(rhport: u8, itf: *const tu::tusb_desc_interface_t, max_len: u16) -> u16 {
    // SAFETY: TinyUSB passes the interface descriptor followed by its endpoints:
    // max_len bytes of the configuration descriptor.
    let desc = unsafe { core::slice::from_raw_parts(itf.cast::<u8>(), usize::from(max_len)) };
    // bLength, bDescriptorType, bInterfaceNumber, bAlternateSetting, bNumEndpoints, bInterfaceClass
    let (Some(&itf_len), Some(&endpoints), Some(&class)) = (desc.first(), desc.get(4), desc.get(5)) else {
        return 0;
    };
    if class != D::CLASS {
        return 0;
    }
    let mut len = usize::from(itf_len);
    let mut opened = 0;
    while len < desc.len() && opened < endpoints {
        let (Some(&d_len), Some(&d_type)) = (desc.get(len), desc.get(len + 1)) else { break };
        if d_len == 0 {
            break;
        }
        if d_type == DESC_ENDPOINT {
            // SAFETY: an endpoint descriptor inside the configuration descriptor.
            if !unsafe { tu::usbd_edpt_open(rhport, desc[len..].as_ptr().cast()) } {
                return 0;
            }
            opened += 1;
        } else if d_type == DESC_INTERFACE {
            break;
        }
        len += usize::from(d_len);
    }
    abandon_transfers(); // the endpoints are new
    D::opened(&UsbTask(()), rhport);
    u16::try_from(len).unwrap_or(0)
}

unsafe extern "C" fn drv_control<D: ClassDriver>(
    rhport: u8,
    stage: u8,
    request: *const tu::tusb_control_request_t,
) -> bool {
    // SAFETY: TinyUSB passes a valid request for the call; bmRequestType is a
    // byte of the union.
    let (bm_request_type, b_request) = unsafe { ((*request).__bindgen_anon_1.bmRequestType, (*request).bRequest) };
    if (bm_request_type >> 5) & 0x03 != REQUEST_TYPE_CLASS {
        return false;
    }
    if stage != tu::CONTROL_STAGE_SETUP as u8 {
        return true;
    }
    match D::control(b_request, bm_request_type & REQUEST_DIRECTION_IN != 0) {
        Control::Data(data) => {
            let buf = CONTROL.bytes.get().cast::<u8>();
            // SAFETY: TinyUSB serialises control transfers: the previous data
            // stage is over; the request is the one TinyUSB passed, the buffer
            // lives forever.
            unsafe {
                ptr::copy_nonoverlapping(data.as_ptr(), buf, data.len());
                tu::tud_control_xfer(rhport, request, buf.cast(), u16::try_from(data.len()).unwrap_or(0))
            }
        }
        // SAFETY: the request TinyUSB passed.
        Control::Status => unsafe { tu::tud_control_status(rhport, request) },
        Control::Stall => false,
    }
}

unsafe extern "C" fn drv_xfer<D: ClassDriver>(rhport: u8, ep: u8, result: tu::xfer_result_t, n: u32) -> bool {
    let ok = result == tu::xfer_result_t_XFER_RESULT_SUCCESS;
    match ep {
        EP_OUT => {
            let n = usize::try_from(n).unwrap_or(usize::MAX);
            let packet = OUT.take_received();
            D::received(&UsbTask(()), rhport, packet.get(..n).filter(|_| ok));
        }
        EP_IN => {
            IN.ended();
            D::sent(&UsbTask(()), rhport, ok);
        }
        EP_INT => INT.ended(),
        _ => {}
    }
    true
}

/// The class driver table.
struct DriverTable(tu::usbd_class_driver_t);
// SAFETY: a constant table of function pointers and a static name.
unsafe impl Sync for DriverTable {}
// SAFETY: as above.
unsafe impl Send for DriverTable {}

static DRIVER: OnceLock<DriverTable> = OnceLock::new();

/// TinyUSB asks the application for its class drivers (this overrides its
/// weak default): the one [`install`] set up.
#[no_mangle]
pub unsafe extern "C" fn usbd_app_driver_get_cb(count: *mut u8) -> *const tu::usbd_class_driver_t {
    let driver = DRIVER.get();
    // SAFETY: TinyUSB passes a valid pointer.
    unsafe { *count = u8::from(driver.is_some()) };
    driver.map_or(ptr::null(), |d| &d.0)
}

// ------------------------------------------------------------------ install

/// The device descriptor's fields that are not fixed (USB 2.0 9.6.1).
pub(crate) struct Device {
    pub(crate) bcd_usb: u16,
    pub(crate) vendor: u16,
    pub(crate) product: u16,
    pub(crate) bcd_device: u16,
    pub(crate) ep0_size: u8,
    /// The indexes of the manufacturer, product and serial number strings.
    pub(crate) strings: [u8; 3],
}

/// The TinyUSB task's stack, priority and core.
pub(crate) struct TaskConfig {
    pub(crate) stack: usize,
    pub(crate) priority: u8,
    pub(crate) core: i32,
}

/// A copy of `bytes` aligned for transfers, for the rest of the program.
fn leak_aligned(bytes: &[u8]) -> &'static [u8] {
    let words: &'static mut [u32] = Box::leak(vec![0u32; bytes.len().div_ceil(4)].into_boxed_slice());
    // SAFETY: the words hold at least bytes.len() bytes; u8 has no alignment needs.
    let aligned = unsafe { core::slice::from_raw_parts_mut(words.as_mut_ptr().cast::<u8>(), bytes.len()) };
    aligned.copy_from_slice(bytes);
    aligned
}

/// Start the device: `D` as its class driver, `device`, the strings
/// (`strings[i]` is string descriptor i + 1) and the full-speed configuration
/// descriptor.  Call once.
pub(crate) fn install<D: ClassDriver>(
    device: &Device,
    strings: &[&str],
    configuration: &[u8],
    task: &TaskConfig,
) -> Result<(), EspError> {
    let _ = DRIVER.set(DriverTable(tu::usbd_class_driver_t {
        name: c"CCID".as_ptr(),
        init: Some(drv_init),
        deinit: Some(drv_deinit),
        reset: Some(drv_reset::<D>),
        open: Some(drv_open::<D>),
        control_xfer_cb: Some(drv_control::<D>),
        xfer_cb: Some(drv_xfer::<D>),
        xfer_isr: None,
        sof: None,
    }));
    // the strings and descriptors live for the lifetime of the stack
    let mut table: Vec<*const c_char> = vec![LANGID_ENGLISH_US.as_ptr()];
    table.extend(strings.iter().map(|s| CString::new(*s).unwrap_or_default().into_raw().cast_const()));
    let string_count = i32::try_from(table.len()).unwrap_or(0);
    let table: &'static mut [*const c_char] = table.leak();
    let [manufacturer, product, serial] = device.strings;
    let descriptor: &'static tu::tusb_desc_device_t = Box::leak(Box::new(tu::tusb_desc_device_t {
        bLength: DEVICE_DESC_LEN,
        bDescriptorType: DESC_DEVICE,
        bcdUSB: device.bcd_usb,
        bDeviceClass: 0, // defined by the interface
        bDeviceSubClass: 0,
        bDeviceProtocol: 0,
        bMaxPacketSize0: device.ep0_size,
        idVendor: device.vendor,
        idProduct: device.product,
        bcdDevice: device.bcd_device,
        iManufacturer: manufacturer,
        iProduct: product,
        iSerialNumber: serial,
        bNumConfigurations: 1,
    }));
    let configuration = leak_aligned(configuration);
    // TINYUSB_CONFIG_FULL_SPEED(NULL, NULL) with these descriptors
    let cfg = tu::tinyusb_config_t {
        port: tu::tinyusb_port_t_TINYUSB_PORT_FULL_SPEED_0,
        phy: tu::tinyusb_phy_config_t {
            skip_setup: false,
            self_powered: false,
            vbus_monitor_io: -1, // no VBUS monitoring
        },
        task: tu::tinyusb_task_config_t { size: task.stack, priority: task.priority, xCoreID: task.core },
        descriptor: tu::tinyusb_desc_config_t {
            device: descriptor,
            string: table.as_mut_ptr(),
            string_count,
            full_speed_config: configuration.as_ptr(),
            ..Default::default()
        },
        ..Default::default()
    };
    // SAFETY: a fully initialised configuration whose pointers live forever.
    esp!(unsafe { tu::tinyusb_driver_install(&cfg) })
}

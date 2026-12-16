//! A build without the USB CCID reader (`CONFIG_EUICC_USB_CCID` off; always on
//! a chip without USB OTG, such as the ESP32-C6): what the card task knows of
//! the reader ([`crate::card`]), with no bus and so no messages.  The reader
//! itself is usb_ccid.rs (main.rs picks the module).

use esp_idf_svc::sys::EspError;

use crate::idf::rtos::TaskSpec;

/// The reader's worker task, never started here (the card's `status` lists the
/// tasks that run).
pub(crate) const WORKER_TASK: TaskSpec = TaskSpec { name: c"usb_ccid", stack: 4096, priority: None, core: None };

/// The room for a CCID answer (no reader: no CCID message reaches the card).
pub(crate) const ANSWER_MAX: usize = 0;

/// A USB bus session: there is no bus, so no message has one that is current.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BusSession {}

impl BusSession {
    pub(crate) fn is_current(self) -> bool {
        match self {}
    }
}

/// No bus, no bus reset.
pub(crate) fn take_bus_reset() -> bool {
    false
}

/// Never called: `config::USB_CCID` is false in a build without the reader.
pub(crate) fn start(_provisioned: bool) -> Result<(), EspError> {
    Ok(())
}

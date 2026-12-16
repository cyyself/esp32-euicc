//! The firmware's only `unsafe` code: safe wrappers over the C APIs the
//! drivers use (FreeRTOS, ESP-IDF drivers and eFuses, NVS, NimBLE, TinyUSB,
//! the USB Serial/JTAG console).
//! The rest of the firmware is safe Rust (`#![deny(unsafe_code)]` in
//! main.rs); where esp-idf-svc / esp-idf-hal have a driver that fits, the
//! drivers use it directly (the NULL-byte timer, the CLK pulse counter, the
//! log levels, the BLE event queue).
//!
//! Each wrapper keeps the conditions of the calls it makes: a handle type is
//! only made by the call that creates the object (and closes it on drop, if it
//! can be closed), and buffers handed to the hardware are owned by the
//! wrapper until the transfer ends.

use core::fmt;

use esp_idf_svc::sys::{esp, EspError};

pub(crate) mod chip;
pub(crate) mod gpio;
pub(crate) mod nimble;
pub(crate) mod nvs;
#[cfg(esp_idf_soc_pcnt_supported)]
pub(crate) mod pcnt;
pub(crate) mod rtos;
#[cfg(esp_idf_euicc_usb_ccid)]
pub(crate) mod tinyusb;
pub(crate) mod uart;
#[cfg(esp_idf_esp_console_usb_serial_jtag)]
pub(crate) mod usb_serial_jtag;
#[cfg(esp_idf_euicc_wifi_trace)]
pub(crate) mod wifi;

/// A set-up call that failed: its name and the error.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct StepError {
    pub(crate) step: &'static str,
    pub(crate) error: EspError,
}

impl fmt::Display for StepError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} failed ({})", self.step, self.error.code())
    }
}

/// The result of the set-up call `step`.
fn step(step: &'static str, code: esp_idf_svc::sys::esp_err_t) -> Result<(), StepError> {
    esp!(code).map_err(|error| StepError { step, error })
}

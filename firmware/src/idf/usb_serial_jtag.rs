//! The console on the chip's USB Serial/JTAG port (`CONFIG_ESP_CONSOLE_USB_SERIAL_JTAG`:
//! the ESP32-C6 build).

use esp_idf_svc::sys::{self, esp, EspError};

/// Buffered, blocking console input on the USB Serial/JTAG port (long lines arrive
/// at once): its driver with buffers of `rx_buffer` and `tx_buffer` bytes, used by
/// the standard input and output from now on.  Without a host reading the port,
/// output is dropped rather than waited for (ESP-IDF's VFS: one wait of at most
/// 50 ms, then nothing until the host reads again).
pub(crate) fn install_console(rx_buffer: usize, tx_buffer: usize) -> Result<(), EspError> {
    let mut config = sys::usb_serial_jtag_driver_config_t {
        tx_buffer_size: u32::try_from(tx_buffer).unwrap_or(u32::MAX),
        rx_buffer_size: u32::try_from(rx_buffer).unwrap_or(u32::MAX),
    };
    // SAFETY: the driver is installed once (the console's start-up) with a
    // configuration it copies; the VFS then reads and writes through it.
    unsafe {
        esp!(sys::usb_serial_jtag_driver_install(&mut config))?;
        sys::usb_serial_jtag_vfs_use_driver();
    }
    Ok(())
}

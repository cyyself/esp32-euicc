//! UART drivers: the ISO 7816 I/O line (TX and RX on one open-drain pin) and
//! the console (unless it is on the USB Serial/JTAG port: usb_serial_jtag.rs).

use core::ptr;

use esp_idf_svc::sys;
#[cfg(not(esp_idf_esp_console_usb_serial_jtag))]
use esp_idf_svc::sys::{esp, EspError};

use super::gpio::{self, Mode, Pin, Pull};
use super::{step, StepError};

/// An installed UART driver (only [`Uart::install_one_wire`] makes one), usable
/// from any task.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Uart(sys::uart_port_t);

/// The character frame of the I/O line: 8 data bits, even parity, and one stop
/// bit for the receiver.  The transmitter adds a second (see
/// [`transmit_two_stop_bits`]): the card's characters are 12 etu apart, as T=0
/// needs, while a T=1 terminal's may follow each other after 11 etu (an iPhone
/// XR with an Intel modem: a receiver that wants two stop bits takes the next
/// character's start bit for a framing error, and its first data bit falling
/// for a start bit).
const DATA_BITS: sys::uart_word_length_t = sys::uart_word_length_t_UART_DATA_8_BITS;
const PARITY: sys::uart_parity_t = sys::uart_parity_t_UART_PARITY_EVEN;
const STOP_BITS: sys::uart_stop_bits_t = sys::uart_stop_bits_t_UART_STOP_BITS_1;

/// The UART's registers: RS485_CONF (the same offset on the ESP32-S3, C3 and C6),
/// its DL1_EN bit ("delay the stop bit by 1 bit", the transmitter's: ESP-IDF makes
/// the ESP32's two stop bits with it), and the ESP32-C6's REG_UPDATE register,
/// which hands a configuration to the UART's clock domain.
const RS485_CONF: usize = 0x4c;
const DL1_EN: u32 = 1 << 2;
#[cfg(esp_idf_idf_target_esp32c6)]
const REG_UPDATE: usize = 0x98;

/// The address of UART `port`'s registers (ESP-IDF soc.h, `REG_UART_BASE`).
fn registers(port: sys::uart_port_t) -> usize {
    let base = sys::DR_REG_UART_BASE as usize;
    let port = port as usize;
    if cfg!(esp_idf_idf_target_esp32c6) {
        base + port * 0x1000
    } else if cfg!(esp_idf_idf_target_esp32s3) {
        base + port * 0x10000 + if port > 1 { 0xe000 } else { 0 }
    } else {
        base + port * 0x10000 // ESP32-C3
    }
}

/// The transmitter of UART `port` sends a second stop bit (DL1_EN), the
/// receiver still checks one.
fn transmit_two_stop_bits(port: sys::uart_port_t) {
    let rs485_conf = (registers(port) + RS485_CONF) as *mut u32;
    // SAFETY: the UART's own register, of a driver installed and configured
    // (uart_param_config, which also writes it, has run); no other code writes it.
    unsafe { rs485_conf.write_volatile(rs485_conf.read_volatile() | DL1_EN) };
    #[cfg(esp_idf_idf_target_esp32c6)]
    {
        let update = (registers(port) + REG_UPDATE) as *mut u32;
        // SAFETY: as above; the bit clears once the UART has taken the configuration.
        unsafe {
            update.write_volatile(1);
            while update.read_volatile() & 1 != 0 {}
        }
    }
}

impl Uart {
    /// Install UART `port` on `pin` for TX *and* RX (half duplex, the frames
    /// above): the pin is released (high) and open drain with pull-up before
    /// the UART is routed to it, and stays open drain after.  `rx_buffer`: the
    /// driver's receive buffer (no transmit buffer: a write returns once the
    /// bytes are in the FIFO); received bytes reach it after
    /// `rx_timeout_characters` idle character times.
    pub(crate) fn install_one_wire(
        port: sys::uart_port_t,
        pin: Pin,
        baud: u32,
        rx_buffer: usize,
        rx_timeout_characters: u8,
    ) -> Result<Uart, StepError> {
        gpio::set_high(pin, true);
        gpio::configure(pin, Mode::InputOutputOpenDrain, Pull::Up, false)
            .map_err(|e| StepError { step: "IO gpio_config", ..e })?;
        let mut config = sys::uart_config_t {
            baud_rate: i32::try_from(baud).unwrap_or(i32::MAX),
            data_bits: DATA_BITS,
            parity: PARITY,
            stop_bits: STOP_BITS,
            flow_ctrl: sys::uart_hw_flowcontrol_t_UART_HW_FLOWCTRL_DISABLE,
            ..Default::default()
        };
        // the chip's default UART clock: APB on the ESP32-S3 and C3, the 80 MHz PLL
        // on the ESP32-C6 (where APB is no UART clock)
        config.__bindgen_anon_1.source_clk = sys::soc_periph_uart_clk_src_legacy_t_UART_SCLK_DEFAULT;
        let rx_buffer = i32::try_from(rx_buffer).unwrap_or(i32::MAX);
        const NO_PIN: i32 = sys::UART_PIN_NO_CHANGE;
        // SAFETY: driver calls with valid, fully initialised arguments, made
        // once for the port; no event queue.
        unsafe {
            step("uart_driver_install", sys::uart_driver_install(port, rx_buffer, 0, 0, ptr::null_mut(), 0))?;
            step("uart_param_config", sys::uart_param_config(port, &config))?;
            // the same pin for TX and RX, through the GPIO matrix (since ESP-IDF
            // 6.0 `uart_set_pin` is a macro over `_uart_set_pin6`)
            #[cfg(esp_idf_version_at_least_6_0_0)]
            let set_pin = sys::_uart_set_pin6(port, pin, pin, NO_PIN, NO_PIN, NO_PIN, NO_PIN);
            #[cfg(not(esp_idf_version_at_least_6_0_0))]
            let set_pin = sys::uart_set_pin(port, pin, pin, NO_PIN, NO_PIN);
            step("uart_set_pin", set_pin)?;
        }
        transmit_two_stop_bits(port);
        gpio::keep_open_drain(pin); // the terminal owns the pull-up

        // SAFETY: the driver installed above.
        unsafe { sys::uart_set_rx_timeout(port, rx_timeout_characters) };
        Ok(Uart(port))
    }

    /// Read up to `buf.len()` bytes, waiting at most `ticks`: the number read.
    pub(crate) fn read(self, buf: &mut [u8], ticks: sys::TickType_t) -> usize {
        let len = u32::try_from(buf.len()).unwrap_or(u32::MAX);
        // SAFETY: an installed driver; buf is valid for len bytes.
        let n = unsafe { sys::uart_read_bytes(self.0, buf.as_mut_ptr().cast(), len, ticks) };
        usize::try_from(n).unwrap_or(0)
    }

    /// Queue `bytes` for transmission (blocks until they are in the FIFO).
    pub(crate) fn write(self, bytes: &[u8]) {
        // SAFETY: an installed driver; bytes is valid for its length.
        unsafe { sys::uart_write_bytes(self.0, bytes.as_ptr().cast(), bytes.len()) };
    }

    /// Wait at most `ticks` for the transmission to finish.
    pub(crate) fn wait_tx_done(self, ticks: sys::TickType_t) {
        // SAFETY: an installed driver.
        unsafe { sys::uart_wait_tx_done(self.0, ticks) };
    }

    /// The bytes received and not read yet.
    pub(crate) fn buffered(self) -> usize {
        let mut buffered = 0;
        // SAFETY: an installed driver; a valid out pointer.
        unsafe { sys::uart_get_buffered_data_len(self.0, &mut buffered) };
        buffered
    }

    pub(crate) fn set_baudrate(self, baud: u32) {
        // SAFETY: an installed driver.
        unsafe { sys::uart_set_baudrate(self.0, baud) };
    }

    /// Drop the bytes received and not read yet.
    pub(crate) fn flush_input(self) {
        // SAFETY: an installed driver.
        unsafe { sys::uart_flush_input(self.0) };
    }
}

/// Buffered, blocking input on the console UART `port` (long lines arrive at
/// once): its driver with a receive buffer of `rx_buffer` bytes, used by the
/// standard input and output from now on.
#[cfg(not(esp_idf_esp_console_usb_serial_jtag))]
pub(crate) fn install_console(port: sys::uart_port_t, rx_buffer: usize) -> Result<(), EspError> {
    let rx_buffer = i32::try_from(rx_buffer).unwrap_or(i32::MAX);
    // SAFETY: the console UART's driver (no transmit buffer, no event queue),
    // installed once; the VFS then reads and writes through it.
    unsafe {
        esp!(sys::uart_driver_install(port, rx_buffer, 0, 0, ptr::null_mut(), 0))?;
        sys::uart_vfs_dev_use_driver(port as i32);
    }
    Ok(())
}

//! ESP32 eUICC firmware (ESP32-S3, ESP32-C6): an SGP.22 test eUICC with the
//! GSMA SGP.26 test credentials.  The sources are shared by the chip
//! folders (firmware/<chip>: their Cargo.toml, sdkconfig and Rust target).
//!
//! Wire the ESP32 to the SIM contacts of a phone / card reader via a SIM
//! adapter: C7 I/O, C3 CLK, C2 RST, C5 GND (pins in config.rs).  Power the
//! ESP32 from USB, not from the SIM VCC.  See docs/hardware.md.
//!
//! All `unsafe` code is in [`idf`], the wrappers over the C APIs.

#![deny(unsafe_code)]

/// `println!` for the console, which never panics: the console's output is best
/// effort.  (On the ESP32-C6's USB Serial/JTAG port a write fails with EIO while no
/// USB host is there, a power bank say, and `println!` would panic: an abort.)
macro_rules! outln {
    ($($arg:tt)*) => {{
        use std::io::Write as _;
        let _ = writeln!(std::io::stdout(), $($arg)*);
    }};
}

mod ble;
mod card;
mod config;
mod console;
#[allow(unsafe_code)]
mod idf;
mod iso7816;
#[cfg(esp_idf_euicc_iso7816_relay)]
mod iso7816_relay;
mod platform;
#[cfg(esp_idf_euicc_iso7816_relay)]
mod relay_server;
mod trace;
// the CCID reader needs USB OTG (ESP32-S3): without it, only what the card task
// knows of the reader
#[cfg_attr(not(esp_idf_euicc_usb_ccid), path = "usb_ccid_none.rs")]
mod usb_ccid;
#[cfg(esp_idf_euicc_wifi_trace)]
mod wifi_trace;

use std::time::Duration;

use esp_idf_svc::sys::{self, EspError};
use euicc::StkMenu;

use crate::idf::{chip, rtos};
use crate::platform::EspPlatform;

/// How often a board whose storage cannot be opened repeats the error.
const STORAGE_FAILED_REPEAT: Duration = Duration::from_secs(10);

/// The internal RAM after a start-up step (what a board without PSRAM has left).
fn log_ram(step: &str) {
    let ram = rtos::internal_ram();
    log::info!(target: "main", "internal RAM after {step}: {} free, {} largest block", ram.free, ram.largest_block);
}

/// The eUICC partition cannot be opened (no free pages, written by a newer NVS
/// version, flash error).  It holds the identity and the profiles, so it is not
/// erased: report and wait, without a reboot loop.  To start over on purpose:
/// `esptool.py erase_region 0x200000 0x100000` (partitions.csv "euicc").
fn storage_failed(e: EspError) -> ! {
    loop {
        log::error!(
            "eUICC storage partition \"euicc\" cannot be opened (error {:#x}); it was NOT erased. \
            Flash a firmware that can read it, or erase 0x200000+0x100000 to start over.",
            e.code()
        );
        std::thread::sleep(STORAGE_FAILED_REPEAT);
    }
}

/// The 6 hex digits of the BT address that end the default BLE names.
fn ble_address_suffix() -> String {
    let [.., b3, b4, b5] = chip::bt_mac();
    format!("{b3:02X}{b4:02X}{b5:02X}")
}

/// The core's configuration from the build options.
fn card_config() -> euicc::Config {
    let mut stk_menu = match (config::STK_MENU, config::BLE) {
        (false, _) => StkMenu::NONE,
        (true, false) => StkMenu::PROFILES,
        (true, true) => StkMenu::PROFILES | StkMenu::BLE,
    };
    if config::STK_DEBUG_MENU {
        stk_menu = stk_menu | StkMenu::DEBUG; // (the option needs the menu)
    }
    let mut cfg = euicc::Config {
        ta1: config::TA1,
        class_indicator: config::CLASS_INDICATOR,
        uicc_char: config::UICC_CHAR,
        default_dp_address: config::DEFAULT_SMDP.into(),
        root_ds_address: config::ROOT_SMDS.into(),
        aram_hashes: config::ARAM_HASHES.into(),
        ble_default_protocol: config::BLE_DEFAULT_PROTOCOL,
        dummy_profile: config::DUMMY_PROFILE,
        pin_counter_first: config::PIN_COUNTER_FIRST,
        stk_menu,
        ble_address_suffix: ble_address_suffix(),
        ..euicc::Config::default()
    };
    if config::BLE {
        // transmit power: the controller's levels; the default rounded down to a level
        cfg.ble_tx_dbm = ble::TX_DBM.to_vec();
        cfg.ble_tx_dbm_default = ble::round_tx_dbm(config::BLE_TX_POWER);
    } else {
        cfg.ble_tx_dbm = Vec::new();
    }
    cfg
}

fn main() {
    sys::link_patches();
    let logger = esp_idf_svc::log::init_from_esp_idf();
    log_ram("boot");
    let platform: &'static EspPlatform = match EspPlatform::init(logger) {
        Ok(p) => Box::leak(Box::new(p)),
        Err(e) => storage_failed(e),
    };
    euicc::platform::set_platform(platform);
    log_ram("storage");

    // the system NVS: the RF calibration data, Wi-Fi's and the trace's settings
    if let Err(e) = idf::nvs::init_system() {
        log::warn!(target: "main", "system NVS: {e}");
    }
    card::start(card_config(), platform); // the core is created and initialised in the card task
    if let Err(e) = trace::start() {
        log::warn!(target: "main", "trace: {e}");
    }
    #[cfg(esp_idf_euicc_iso7816_relay)]
    {
        iso7816_relay::start(); // (before the Wi-Fi manager, which connects it)
        relay_server::start();
    }
    #[cfg(esp_idf_euicc_wifi_trace)]
    wifi_trace::start();
    if let Err(e) = console::start() {
        log::error!(target: "main", "console failed to start ({})", e.code());
    }
    log_ram("card and console tasks");
    if config::USB_CCID {
        let provisioned = card::call(|e| e.is_provisioned()).unwrap_or(false);
        if let Err(e) = usb_ccid::start(provisioned) {
            log::error!(target: "main", "USB CCID reader failed to start ({})", e.code());
        }
        log_ram("USB");
    }
    if config::BLE {
        if let Err(e) = ble::start() {
            log::error!(target: "main", "BLE failed to start ({})", e.code());
        }
        log_ram("BLE");
    }
    if config::SELFTEST_AT_BOOT {
        // the core's self test (there is no loopback test of the ISO 7816 pins)
        card::post(card::Job::Selftest);
    }
}

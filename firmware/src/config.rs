//! Build options of the firmware: the "ESP32 eUICC" menu of
//! `components/euicc_config/Kconfig.projbuild`, set in `sdkconfig.defaults`
//! (`CONFIG_EUICC_...`) or with menuconfig.  esp-idf-sys hands them over as
//! constants (values) and cfgs (booleans).

use esp_idf_svc::sys;
use euicc::ble::Proto;

/// A Kconfig string (bindgen: its bytes with the terminating NUL).
const fn kconfig_str(bytes: &'static [u8]) -> &'static str {
    let text = match bytes.split_last() {
        Some((&0, text)) => text,
        _ => bytes,
    };
    match core::str::from_utf8(text) {
        Ok(s) => s,
        Err(_) => panic!("a Kconfig string that is not UTF-8"),
    }
}

/// The SIM contacts' GPIOs: C7 I/O, C3 CLK, C2 RST (docs/hardware.md).
pub(crate) const IO_GPIO: i32 = sys::CONFIG_EUICC_IO_GPIO as i32;
pub(crate) const CLK_GPIO: i32 = sys::CONFIG_EUICC_CLK_GPIO as i32;
pub(crate) const RST_GPIO: i32 = sys::CONFIG_EUICC_RST_GPIO as i32;
/// The UART of the ISO 7816 I/O line.
pub(crate) const UART_NUM: sys::uart_port_t = sys::CONFIG_EUICC_UART_NUM as sys::uart_port_t;

/// ATR TA1: the Fi / Di offered (0x96 = F 512, D 32).
pub(crate) const TA1: u8 = sys::CONFIG_EUICC_TA1 as u8;
/// The ATR of the SIM contacts offers T=1 as well as T=0.
pub(crate) const T1: bool = cfg!(esp_idf_euicc_t1);
/// ATR TA of T=15: the class indicator (0x02 = class B).
pub(crate) const CLASS_INDICATOR: u8 = sys::CONFIG_EUICC_CLASS_IND as u8;
/// The UICC characteristics byte of the MF FCP.
pub(crate) const UICC_CHAR: u8 = sys::CONFIG_EUICC_UICC_CHAR as u8;
/// The CLK frequency of the build; None (Kconfig 0): measure it.
pub(crate) const FIXED_CLK_HZ: Option<u32> = match sys::CONFIG_EUICC_FIXED_CLK_HZ {
    0 => None,
    hz => Some(hz),
};

/// The initial default SM-DP+ address.
pub(crate) const DEFAULT_SMDP: &str = kconfig_str(sys::CONFIG_EUICC_DEFAULT_SMDP);
/// The root SM-DS address.
pub(crate) const ROOT_SMDS: &str = kconfig_str(sys::CONFIG_EUICC_ROOT_SMDS);
/// ARA-M rules: certificate hashes of the phone apps allowed to use the card.
pub(crate) const ARAM_HASHES: &str = kconfig_str(sys::CONFIG_EUICC_ARAM_HASHES);

/// USB CCID reader on the native USB port (never in QEMU builds: no USB OTG there).
pub(crate) const USB_CCID: bool = cfg!(esp_idf_euicc_usb_ccid) && !cfg!(feature = "qemu");
#[cfg_attr(not(esp_idf_euicc_usb_ccid), allow(dead_code))]
pub(crate) const USB_VID: u16 = sys::CONFIG_EUICC_USB_VID as u16;
#[cfg_attr(not(esp_idf_euicc_usb_ccid), allow(dead_code))]
pub(crate) const USB_PID: u16 = sys::CONFIG_EUICC_USB_PID as u16;

/// BLE management (never in QEMU builds, `--features qemu`: no Bluetooth there).
pub(crate) const BLE: bool = cfg!(esp_idf_euicc_ble) && !cfg!(feature = "qemu");
/// The protocol advertised until one is chosen (BLE-eSIM / Linklan unless the build picks another).
pub(crate) const BLE_DEFAULT_PROTOCOL: Proto = if cfg!(esp_idf_euicc_ble_proto_9esim) {
    Proto::NineEsim
} else if cfg!(esp_idf_euicc_ble_proto_estk) {
    Proto::Estk
} else if cfg!(esp_idf_euicc_ble_proto_estk_red) {
    Proto::EstkRed
} else if cfg!(esp_idf_euicc_ble_proto_beesim) {
    Proto::BeeSim
} else {
    Proto::Linklan
};
/// The default transmit power (dBm), rounded down to a controller level.
#[allow(clippy::unnecessary_cast)] // bindgen types it by its value: u32 when it is not negative
pub(crate) const BLE_TX_POWER: i32 = sys::CONFIG_EUICC_BLE_TX_POWER as i32;

/// The SIM Toolkit menu (switch profile, Bluetooth).
pub(crate) const STK_MENU: bool = cfg!(esp_idf_euicc_stk_menu);
/// ... with "Debug" (the APDU trace's and the Wi-Fi's settings).
pub(crate) const STK_DEBUG_MENU: bool = cfg!(esp_idf_euicc_stk_debug_menu);
/// The dummy profile shown while no profile is enabled.
pub(crate) const DUMMY_PROFILE: bool = cfg!(esp_idf_euicc_dummy_profile);
/// The core's self test at boot.
pub(crate) const SELFTEST_AT_BOOT: bool = cfg!(esp_idf_euicc_selftest_at_boot);

/// PIN / PUK retry counters stored before the comparison (one flash write per VERIFY).
pub(crate) const PIN_COUNTER_FIRST: bool = cfg!(esp_idf_euicc_pin_counter_first);

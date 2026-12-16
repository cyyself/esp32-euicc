//! Hands ESP-IDF's build results (linker arguments, the cfgs of the sdkconfig)
//! from esp-idf-sys to the firmware's build, and declares the cfgs the
//! firmware reads.  Shared by the chip folders (firmware/esp32/<chip>/Cargo.toml).

/// The cfgs esp-idf-sys sets that the firmware reads: the "ESP32 eUICC"
/// Kconfig booleans (firmware/esp32/src/config.rs), the ESP-IDF version, and the
/// chip's capabilities.
const CFGS: &[&str] = &[
    "esp_idf_euicc_t1",
    "esp_idf_euicc_usb_ccid",
    "esp_idf_euicc_ble",
    "esp_idf_euicc_ble_proto_9esim",
    "esp_idf_euicc_ble_proto_estk",
    "esp_idf_euicc_ble_proto_estk_red",
    "esp_idf_euicc_ble_proto_beesim",
    "esp_idf_euicc_stk_menu",
    "esp_idf_euicc_stk_debug_menu",
    "esp_idf_euicc_dummy_profile",
    "esp_idf_euicc_selftest_at_boot",
    "esp_idf_euicc_pin_counter_first",
    "esp_idf_euicc_wifi_trace",
    "esp_idf_euicc_vpcd_client",
    // ESP-IDF 6.0 and newer
    "esp_idf_version_at_least_6_0_0",
    // the chip: a pulse counter for CLK (not on the ESP32-C3), its BLE power levels
    "esp_idf_soc_pcnt_supported",
    "esp_idf_idf_target_esp32c6",
    // the UART's registers (src/idf/uart.rs)
    "esp_idf_idf_target_esp32s3",
    // its architecture (src/idf/rtos.rs, a yield from an interrupt)
    "esp_idf_idf_target_arch_xtensa",
    "esp_idf_idf_target_arch_riscv",
    // Espressif's NimBLE-based BLE controller (ESP32-C6: src/idf/nimble.rs, mbufs)
    "esp_idf_soc_esp_nimble_controller",
    "esp_idf_bt_controller_enabled",
    // the console on the USB Serial/JTAG port (the ESP32-C6 build: src/console.rs)
    "esp_idf_esp_console_usb_serial_jtag",
    // the chip by name (esp-idf-sys): the dual-core ones (src/idf/rtos.rs, SECOND_CORE)
    "esp32",
    "esp32s3",
    "esp32p4",
    "esp32s31",
    "esp32h4",
];

fn main() {
    embuild::espidf::sysenv::output();
    for cfg in CFGS {
        println!("cargo::rustc-check-cfg=cfg({cfg})");
    }
}

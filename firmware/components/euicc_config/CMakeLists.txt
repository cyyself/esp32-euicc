# Configuration only: the "ESP32 eUICC" menu of Kconfig.projbuild. The values reach
# the Rust firmware through esp-idf-sys (CONFIG_EUICC_* constants, esp_idf_euicc_* cfgs),
# read by firmware/src/config.rs.
idf_component_register()

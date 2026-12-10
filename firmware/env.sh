# Build environment for the Rust firmware, for every chip folder (esp32s3,
# esp32c6, esp32c3): ESP-IDF 6.1.1 (its GCC for the C side and linking) + the
# espup Rust toolchain (rustc for Xtensa and RISC-V, libclang for bindgen).
# EUICC_IDF_PATH: another ESP-IDF checkout (default ~/esp-idf-v6.1).
. "${EUICC_IDF_PATH:-$HOME/esp-idf-v6.1}/export.sh" > /dev/null
export LIBCLANG_PATH="$(ls -d ~/.rustup/toolchains/esp/xtensa-esp32-elf-clang/esp-*/esp-clang/lib | tail -1)"
# the board's partition table (factory app 0x1F0000, the "euicc" NVS): ESP-IDF needs
# its absolute path, so a generated sdkconfig fragment names it (target/sdkconfig.partitions,
# read by every chip folder: <chip>/Cargo.toml, esp_idf_sdkconfig_defaults)
_fw="$(cd "$(dirname "${BASH_SOURCE[0]:-${(%):-%x}}")" && pwd)"
mkdir -p "$_fw/target"
printf 'CONFIG_PARTITION_TABLE_CUSTOM=y\nCONFIG_PARTITION_TABLE_CUSTOM_FILENAME="%s/../partitions.csv"\nCONFIG_PARTITION_TABLE_FILENAME="%s/../partitions.csv"\n' "$_fw" "$_fw" > "$_fw/target/sdkconfig.partitions"
# the chip folders name their sdkconfig files (an older env.sh set this for the ESP32-S3)
unset ESP_IDF_SDKCONFIG_DEFAULTS
unset _fw

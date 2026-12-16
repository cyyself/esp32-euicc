#!/bin/sh
# Flash images of the Rust firmware of a chip folder (after `cargo build --release`
# there, in the env.sh environment):
#   firmware/esp32/mkimage.sh <chip>     chip: esp32s3, esp32c6, esp32c3 (QEMU); in a chip folder: ../mkimage.sh
# in <chip>/target/<rust target>/release:
#   esp32-euicc-fw.bin   the app (for 0x10000: esptool write_flash 0x10000, or tools/flash_euicc.py)
#   flash.bin            a 4 MB image for QEMU: bootloader, the board's partition table, app
#   partitions.bin       the partition table of the build's layout (CONFIG_EUICC_LAYOUT_*):
#                        partitions.csv, or partitions-large-app.csv
set -e
FW="$(cd "$(dirname "$0")" && pwd)"
CHIP="${1:-$(basename "$PWD")}"
CHIP="${CHIP%/}"   # esp32c6/ (completed by the shell)
if [ ! -f "$FW/$CHIP/.cargo/config.toml" ]; then
    echo "usage: $0 <chip folder: esp32s3, esp32c6 or esp32c3>" >&2
    exit 2
fi
TRIPLE=$(sed -n 's/^target = "\(.*\)"/\1/p' "$FW/$CHIP/.cargo/config.toml")
T="${CARGO_TARGET_DIR:-$FW/$CHIP/target}/$TRIPLE/release"   # (a build in another target directory: CARGO_TARGET_DIR)
# the layout of the build: its resolved sdkconfig (the newest, should esp-idf-sys have left others;
# build/esp-idf-sys-<hash>, or build/esp-idf-sys/<hash> with cargo's newer build-dir layout)
SDKCONFIG=$(ls -t "$T"/build/esp-idf-sys-*/out/sdkconfig "$T"/build/esp-idf-sys/*/out/sdkconfig 2>/dev/null | head -n 1)
if [ -z "$SDKCONFIG" ]; then
    echo "$T: no build (cargo build --release in $FW/$CHIP first)" >&2
    exit 2
fi
if grep -q '^CONFIG_EUICC_LAYOUT_LARGE_APP=y' "$SDKCONFIG"; then
    CSV="$FW/partitions-large-app.csv"
else
    CSV="$FW/partitions.csv"
fi
# esptool 5 (ESP-IDF 6) spells the options with dashes, esptool 4 (ESP-IDF 5) only with underscores
if python -c 'import esptool, sys; sys.exit(int(esptool.__version__.split(".")[0]) < 5)'; then
    MODE=--flash-mode SIZE=--flash-size MERGE=merge-bin PAD=--pad-to-size
else
    MODE=--flash_mode SIZE=--flash_size MERGE=merge_bin PAD=--fill-flash-size
fi
python -m esptool --chip "$CHIP" elf2image $MODE dio $SIZE 4MB -o "$T/esp32-euicc-fw.bin" "$T/esp32-euicc-fw" > /dev/null
python "$IDF_PATH/components/partition_table/gen_esp32part.py" "$CSV" "$T/partitions.bin" > /dev/null
# the app must fit its slot (the card data follows it)
SLOT=$(awk -F, '$1 ~ /^factory/ {gsub(/ /, "", $5); print $5}' "$CSV")
SIZE=$(wc -c < "$T/esp32-euicc-fw.bin")
if [ "$SIZE" -gt $((SLOT)) ]; then
    echo "esp32-euicc-fw.bin is $SIZE bytes, the app slot of $(basename "$CSV") $((SLOT)): choose the large-app layout (CONFIG_EUICC_LAYOUT_LARGE_APP)" >&2
    exit 1
fi
echo "layout: $(basename "$CSV"), app $SIZE of $((SLOT)) bytes"
python -m esptool --chip "$CHIP" $MERGE $PAD 4MB -o "$T/flash.bin" \
    0x0 "$T/bootloader.bin" 0x8000 "$T/partitions.bin" 0x10000 "$T/esp32-euicc-fw.bin" > /dev/null
ls -la "$T/esp32-euicc-fw.bin" "$T/flash.bin"

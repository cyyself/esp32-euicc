#!/bin/sh
# Flash images of the Rust firmware of a chip folder (after `cargo build --release`
# there, in the env.sh environment):
#   firmware/mkimage.sh <chip>     chip: esp32s3, esp32c6, esp32c3 (QEMU); in a chip folder: ../mkimage.sh
# in <chip>/target/<rust target>/release:
#   esp32-euicc-fw.bin   the app (for 0x10000: esptool write_flash 0x10000, or tools/flash_euicc.py)
#   flash.bin            a 4 MB image for QEMU: bootloader, the board's partition table, app
set -e
FW="$(cd "$(dirname "$0")" && pwd)"
CHIP="${1:-$(basename "$PWD")}"
CHIP="${CHIP%/}"   # esp32c6/ (completed by the shell)
if [ ! -f "$FW/$CHIP/.cargo/config.toml" ]; then
    echo "usage: $0 <chip folder: esp32s3, esp32c6 or esp32c3>" >&2
    exit 2
fi
TRIPLE=$(sed -n 's/^target = "\(.*\)"/\1/p' "$FW/$CHIP/.cargo/config.toml")
T="$FW/$CHIP/target/$TRIPLE/release"
# esptool 5 (ESP-IDF 6) spells the options with dashes, esptool 4 (ESP-IDF 5) only with underscores
if python -c 'import esptool, sys; sys.exit(int(esptool.__version__.split(".")[0]) < 5)'; then
    MODE=--flash-mode SIZE=--flash-size MERGE=merge-bin PAD=--pad-to-size
else
    MODE=--flash_mode SIZE=--flash_size MERGE=merge_bin PAD=--fill-flash-size
fi
python -m esptool --chip "$CHIP" elf2image $MODE dio $SIZE 4MB -o "$T/esp32-euicc-fw.bin" "$T/esp32-euicc-fw" > /dev/null
python "$IDF_PATH/components/partition_table/gen_esp32part.py" "$FW/../partitions.csv" "$T/partitions.bin" > /dev/null
python -m esptool --chip "$CHIP" $MERGE $PAD 4MB -o "$T/flash.bin" \
    0x0 "$T/bootloader.bin" 0x8000 "$T/partitions.bin" 0x10000 "$T/esp32-euicc-fw.bin" > /dev/null
ls -la "$T/esp32-euicc-fw.bin" "$T/flash.bin"

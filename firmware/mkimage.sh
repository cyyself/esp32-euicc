#!/bin/sh
# Flash images of the Rust firmware (after `cargo build --release`, in the env.sh environment):
#   target/.../esp32-euicc-fw.bin   the app (for 0x10000: esptool write_flash 0x10000, or tools/flash_euicc.py)
#   target/.../flash.bin            a 4 MB image for QEMU: bootloader, the board's partition table, app
set -e
cd "$(dirname "$0")"
T=target/xtensa-esp32s3-espidf/release
# esptool 5 (ESP-IDF 6) spells the options with dashes, esptool 4 (ESP-IDF 5) only with underscores
if python -c 'import esptool, sys; sys.exit(int(esptool.__version__.split(".")[0]) < 5)'; then
    MODE=--flash-mode SIZE=--flash-size MERGE=merge-bin PAD=--pad-to-size
else
    MODE=--flash_mode SIZE=--flash_size MERGE=merge_bin PAD=--fill-flash-size
fi
python -m esptool --chip esp32s3 elf2image $MODE dio $SIZE 4MB -o $T/esp32-euicc-fw.bin $T/esp32-euicc-fw > /dev/null
python $IDF_PATH/components/partition_table/gen_esp32part.py ../partitions.csv $T/partitions.bin > /dev/null
python -m esptool --chip esp32s3 $MERGE $PAD 4MB -o $T/flash.bin \
    0x0 $T/bootloader.bin 0x8000 $T/partitions.bin 0x10000 $T/esp32-euicc-fw.bin > /dev/null
ls -la $T/esp32-euicc-fw.bin $T/flash.bin

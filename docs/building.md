# Building and flashing

## Requirements and build

ESP-IDF **v6.1** (tested with v6.1.1 in `~/esp-idf-v6.1`; `EUICC_IDF_PATH` names another
checkout, and v5.5 still builds), the Rust toolchain from
[espup](https://github.com/esp-rs/espup) (its `esp` toolchain builds both Xtensa and
RISC-V) and one of:

* an **ESP32-S3**, PSRAM optional (tested on an N16R8 module: 16 MB flash, 8 MB octal
  PSRAM): SIM contacts, USB CCID reader, BLE;
* an **ESP32-C6** (4 MB flash or more): SIM contacts and BLE. It has no USB OTG, so
  no CCID reader, and no PSRAM ([below](#the-esp32-c6)).

The card is freeEUICC, a git submodule (with its own submodule rjcvm, the Java Card
runtime): clone with `git clone --recursive`, or after a clone or a pull run
`git submodule update --init --recursive`. Without rjcvm the card builds without
applets.

The sources are shared (`firmware/esp32/src`, `firmware/esp32/build.rs`, the Kconfig component in
`firmware/esp32/components`); each chip has a folder with its Cargo project:

| Folder | Chip | Rust target | |
|---|---|---|---|
| `firmware/esp32/esp32s3` | ESP32-S3 | `xtensa-esp32s3-espidf` | USB CCID (TinyUSB), PSRAM |
| `firmware/esp32/esp32c6` | ESP32-C6 | `riscv32imac-esp-espidf` | |
| `firmware/esp32/esp32c3` | ESP32-C3 | `riscv32imc-esp-espidf` | QEMU only ([testing.md](testing.md#the-firmware-in-qemu)) |

```sh
cd firmware/esp32/esp32s3   # or firmware/esp32/esp32c6
. ../env.sh              # ESP-IDF's GCC first in PATH, LIBCLANG_PATH, the partition table
cargo build --release    # options: CONFIG_EUICC_... in the sdkconfig.defaults files (see below)
../mkimage.sh            # target/<Rust target>/release: esp32-euicc-fw.bin (+ flash.bin for QEMU)
```

* **env.sh** sources ESP-IDF's `export.sh` and sets `LIBCLANG_PATH` (bindgen) to
  espup's clang. ESP-IDF checks for its own GCC (esp-15.2.0 for 6.1.1), so espup's
  GCC must not come first in `PATH`. After switching ESP-IDF versions, run
  `cargo clean --release -p esp-idf-sys` once (CMake keeps the old compiler's path).
  esp-idf-sys builds ESP-IDF itself; on the ESP32-S3 `esp_tinyusb` is an extra
  component (bindings: `sys::tinyusb`).
* **sdkconfig:** `firmware/esp32/sdkconfig.defaults` has the options of every chip,
  `firmware/esp32/<chip>/sdkconfig.defaults` the chip's own (CPU, PSRAM, BLE controller),
  read after it (`esp_idf_sdkconfig_defaults` in the chip's `Cargo.toml`).
* **C library:** `sdkconfig.defaults` keeps newlib (`CONFIG_LIBC_NEWLIB`): ESP-IDF 6
  defaults to picolibc, whose constants the `libc` crate in the Rust toolchain's std
  does not have.
* **Partition table:** two layouts of 4 MB, the same on every chip, chosen by
  `CONFIG_EUICC_LAYOUT_*`: `partitions-large-app.csv`, the default (factory app
  3008 KB at 0x10000, the "euicc" NVS partition 1 MB at 0x300000; the Wi-Fi trace
  needs it), and the standard `partitions.csv` (app 1984 KB, "euicc" at 0x200000) of
  the boards flashed before. The firmware finds its partitions by name, so only the
  table differs: `firmware/esp32/mkimage.sh` writes the build's (and refuses an app larger
  than its slot), and `tools/flash_euicc.py --keep-data` moves the card data of a
  board that changes layout (and erases its old place; without `--keep-data` the old
  place is erased too). ESP-IDF's own table build uses `partitions.csv` (env.sh
  writes its absolute path into `firmware/esp32/target/sdkconfig.partitions`); the board
  never gets that one.

## Build options

The build options are the Kconfig menu "ESP32 eUICC"
(`firmware/esp32/components/euicc_config/Kconfig.projbuild`): SIM pins and UART, ATR TA1,
T=1 and voltage class, USB CCID and its IDs, BLE and its default protocol and power,
the SIM Toolkit menu (and its "Debug"), the dummy profile, the default SM-DP+ and root SM-DS addresses, ARA-M hashes, the self test at boot,
the flash layout and the APDU trace over Wi-Fi ([trace.md](trace.md)), and
`CONFIG_EUICC_PIN_COUNTER_FIRST` (off by default: when on, a PIN / PUK attempt is
written to flash before the value is compared and restored when it matches, so a
power cut can never give a wrong attempt back; one flash write per VERIFY).  Set them in
`firmware/esp32/sdkconfig.defaults` (every chip) or `firmware/esp32/<chip>/sdkconfig.defaults`,
e.g. `CONFIG_EUICC_CLASS_IND=0x06`, and rebuild; defaults that differ by chip (the
pins, BLE power) are marked in the Kconfig file.

Or use ESP-IDF's menuconfig (a text UI like the Linux kernel's), after a build of
the chip folder:

```sh
cd firmware/esp32/esp32c6 && . ../env.sh
cargo build --release
../menuconfig.sh                 # the menu "ESP32 eUICC" (top level); every ESP-IDF option too
cargo build --release && ../mkimage.sh
```

esp-idf-sys makes its `sdkconfig` afresh from the `sdkconfig.defaults` files each
time it configures ESP-IDF, so `menuconfig.sh` writes the options you change into
`firmware/esp32/<chip>/sdkconfig.defaults` (where you can see and commit them), also an
option that only became visible during the session (the Wi-Fi trace, after choosing
the large-app layout).  `firmware/esp32/src/config.rs` reads
them (esp-idf-sys passes values as `CONFIG_EUICC_*` constants, booleans as
`esp_idf_euicc_*` cfgs, declared in `firmware/esp32/build.rs`).  The `qemu` Cargo feature
switches USB and BLE off for QEMU.

## Flashing a board

**One command per board** (after the build; needs `pip install esptool pyserial
cryptography`): give the board's console port (its USB-UART port; the ESP32-C6's
own USB port) and every board gets its own identity.

```sh
tools/flash_euicc.py -p /dev/ttyUSB0           # an ESP32-S3; an ESP32-C6: --chip esp32c6
#   EID           89049032…  (random, of this board)
#   BLE           BLE-eSIM-ESP32-86855A (BLE-eSIM)
#   BLE password  85363647
```

It erases the eUICC state and the system NVS (`--keep-data` skips that, and then
also keeps the board's identity and BLE passwords) and flashes bootloader,
partition table and app of the release build. It then issues a **random EID** (`89049032…`): the key
is generated on the card, and the eUICC certificate is signed by the **GSMA SGP.26
test EUM**, whose key SGP.26 publishes (`certs/sgp26-v3.0`). The board so chains to
the SGP.26 test CI, which every SGP.26 test SM-DP+ trusts, with an EID and a key of
its own. Last, it sets a **random BLE password**. The values are printed and saved
in `~/.esp32-euicc/boards/<EID>.json`.
* **Options:** `--eid-from-mac` (EID = `89049032` + MAC), `--eid E` (starting
  with `89049032`), `--password P`, `--sgp26` (the built-in SGP.26 test identity:
  the same EID and key on every board), `--pki DIR` (the EUM of a PKI of your own,
  `tools/euicc_prov.py pki-init`), `--build DIR` (the images from another build
  directory), `-b 115200` (a USB-UART that drops data at the default 460800).
* **Updating** a board's firmware: flash only the app, `esptool.py write_flash 0x10000
  firmware/esp32/esp32s3/target/xtensa-esp32s3-espidf/release/esp32-euicc-fw.bin` (ESP32-C6:
  `firmware/esp32/esp32c6/target/riscv32imac-esp-espidf/release/esp32-euicc-fw.bin`; nothing erased).
  A board flashed with the standard layout keeps it: there an app of more than
  1984 KB (a Wi-Fi build) would overwrite the card data at 0x200000, so move the
  board to the large-app layout once with `tools/flash_euicc.py --keep-data`.
  The stored data keeps its format, also from the C firmware (branch `legacy-c`):
  the identity, profiles, applets, BLE and menu settings stay (the toolkit
  registry and applet access domains excepted, see [freeEUICC's features](../freeEUICC/docs/features.md#not-implemented)).
* **SM-DP+:** any SGP.26 test SM-DP+ (osmo-smdpp with its default certificates,
  freersp). A board flashed with `--pki DIR` needs one that trusts that PKI: for
  osmo-smdpp, copy `DIR/certs` to `pysim/smdpp-data/<name>` and start it with
  `-c <name>`.

## Memory: PSRAM is optional

On the ESP32-S3 **PSRAM is optional** (the ESP32-C6 has none). Tested on the N16R8 board with the Rust firmware built
without PSRAM (`CONFIG_SPIRAM=n`, ESP-IDF 6.1.1), BLE advertising and the USB
reader running: a TS.48 profile downloaded through the router's modem, enabled,
switched back from and deleted over USB, and lpac over BLE, with at least 53 KB
of internal RAM left at the lowest point (during the download). Without PSRAM the
board has about 95 KB of internal RAM free at run time, in pieces of at most
40 KB. With PSRAM it has about 163 KB, because ESP-IDF's malloc puts blocks over
4 KB into PSRAM (`CONFIG_SPIRAM_MALLOC_ALWAYSINTERNAL`). Nothing on the way
needs one large block:
* **Install:** a profile is installed as its segments arrive. Each profile
  element is decrypted, turned into files and dropped, so the package is never
  held whole.
* **File systems in RAM:** the file entries are one array (about 11 KB for
  TS.48). The file contents are in pages of up to 4 KB, each a run of whole
  files, and a file larger than that gets a page of its own.
* **Storage:** a profile's file system is written in 4 KB chunks with a
  manifest written last (A/B generations), so an interrupted write leaves the
  previous version. Images stored as one blob by earlier firmware are converted
  at start-up.
* **Switching profiles:** the old file system is freed before the new one is
  read.
* **Buffers used only during a command** are allocated when needed: console
  replies, STORE DATA of several blocks, long answers waiting for GET RESPONSE.
* **BLE** is sized for one connection and up to four advertising sets, about
  20 KB less than the ESP-IDF defaults.
* **The card task stack** is 32 KB (about 18 KB used on the board, 21 KB at most
  in the QEMU end-to-end tests; the other tasks: [development.md](development.md#firmware-stacks)).

| internal RAM, no PSRAM, BLE + USB running | C firmware, before | C firmware (`legacy-c`) | Rust firmware |
|---|---|---|---|
| free at run time | 46.6 KB | 78.1 KB | 95 KB |
| lowest point of a TS.48 download | failed | 32 KB | 53 KB |
| largest block a TS.48 download needs | 36.5 KB (failed) | 13.2 KB | at most 16 KB (`lowmem` host test) |
| static RAM of the firmware | 251 KB | 199 KB (204 KB with PSRAM support) | |

The Rust firmware's internal RAM after each start-up step (console log, no PSRAM):
337 KB after boot, 307 KB after opening the storage, 174 KB after the card and
console tasks (the enabled profile's file system included), 162 KB after USB,
80 KB after BLE (NimBLE, its controller and their tasks take about 80 KB).

On a board, `status` shows the free internal RAM, the largest free block, the
lowest it has been, the heap regions, and the card task's unused stack. A profile
much larger than TS.48 may still need PSRAM. When memory runs out the download
fails cleanly with `installFailedDueToInsufficientMemoryForProfile`, and
nothing else is affected.

With PSRAM the defaults use **octal** PSRAM (N16R8, N8R8). For quad-PSRAM modules
(e.g. N8R2) set `CONFIG_SPIRAM_MODE_QUAD=y`. Boards without PSRAM boot without
any setting (`CONFIG_SPIRAM_IGNORE_NOTFOUND`).

## The console

The console (UART0 at 115200 baud; on the ESP32-C6 its USB port) echoes what is
typed (backspace and Ctrl-C work; `echo off` until the next restart), and `help`
lists the commands. It accepts:
* `status` (profiles, CLK and the speed F D, internal RAM and PSRAM), `eid`, `selftest`,
  `factory-reset`, `log <0-3>` and `aram [<sha1,...>|-]`;
* `id`, `prov ...` and `ble ...` (see [provisioning.md](provisioning.md));
* `apdu <hex>` / `cardreset` / `flush` for scripted APDU access while no
  terminal is connected;
* `trace ...` and `wifi ...`: the APDU trace for Wireshark ([trace.md](trace.md)).

The console is on UART0: use the board's USB-UART port for flashing and the
console (e.g. `python -m serial.tools.miniterm /dev/ttyUSB0 115200`). On the
ESP32-S3 the native USB port (GPIO19/20) is the CCID reader; to flash through it,
hold BOOT while resetting. On the ESP32-C6 the console and the logs are on its own
USB port (USB Serial/JTAG, GPIO12/13), which also flashes it: boards with only that
port (such as many ESP32-C6FH4 boards) need nothing else; on an ESP32-C6-DevKitC-1
use the connector labelled "USB", not "UART". Output nobody reads on that port is
dropped, not waited for, so a board without a computer runs as usual.

## First steps after flashing

Type `selftest` on the console. It runs the core self test
(certificate chains, ECDSA, ECDH/KDF/AES/CMAC/3DES, MILENAGE, a SAIP install,
APDUs, storage). There is no loopback test of the ISO 7816 pin driver, so check
the wiring with a phone or a reader ([hardware.md](hardware.md)).

Read [hardware.md](hardware.md) before connecting anything. The ESP32
is 3.3 V only: never connect it directly to a 5 V (class A) reader.

## The ESP32-C6

The ESP32-C6 build (`firmware/esp32/esp32c6`) runs the same card: SIM contacts, BLE
management, the console, Java Card applets. What differs from the ESP32-S3:

* **No USB CCID reader:** the C6's USB port is a fixed USB Serial/JTAG device
  without USB OTG, so `CONFIG_EUICC_USB_CCID` is not available. Manage the card
  over BLE, through a reader or phone on its SIM contacts, or with the console's
  `apdu` command.
* **Pins:** I/O GPIO18, CLK GPIO19, RST GPIO20 by default ([hardware.md](hardware.md)).
  The SIM I/O line uses UART1 (the C6 has no UART2), CLK is counted by its PCNT as
  on the S3.
* **BLE transmit power:** −15 to +20 dBm (the S3: −24 to +20); the default is the
  lowest, −15 dBm.
* **One core** at 160 MHz, 512 KB of RAM and no PSRAM: tasks the S3 pins to its
  second core run on the only one.
* **The console** is on the C6's USB port (USB Serial/JTAG), not UART0
  (`CONFIG_ESP_CONSOLE_USB_SERIAL_JTAG` in `firmware/esp32/esp32c6/sdkconfig.defaults`):
  the same port flashes the board.

It is built and run in QEMU only as its RISC-V twin, the ESP32-C3 build
(`firmware/esp32/esp32c3`): Espressif's QEMU has no ESP32-C6 machine. Check it on a
board before relying on it ([testing.md](testing.md#the-firmware-in-qemu)).

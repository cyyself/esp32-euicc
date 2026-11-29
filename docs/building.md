# Building and flashing

## Requirements and build

ESP-IDF **v6.1** (tested with v6.1.1 in `~/esp-idf-v6.1`; `EUICC_IDF_PATH` names another
checkout, and v5.5 still builds), the Rust Xtensa toolchain from
[espup](https://github.com/esp-rs/espup) and an ESP32-S3, PSRAM optional (tested on an
N16R8 module: 16 MB flash, 8 MB octal PSRAM):

```sh
cd firmware
. ./env.sh               # ESP-IDF's GCC first in PATH, LIBCLANG_PATH, the partition table
cargo build --release    # options: CONFIG_EUICC_... in sdkconfig.defaults (see below)
./mkimage.sh             # target/xtensa-esp32s3-espidf/release: esp32-euicc-fw.bin (+ flash.bin for QEMU)
```

* **env.sh** sources ESP-IDF's `export.sh` and sets `LIBCLANG_PATH` (bindgen) to
  espup's clang. ESP-IDF checks for its own GCC (esp-15.2.0 for 6.1.1), so espup's
  GCC must not come first in `PATH`. After switching ESP-IDF versions, run
  `cargo clean --release -p esp-idf-sys` once (CMake keeps the old compiler's path).
  esp-idf-sys builds ESP-IDF itself; `esp_tinyusb` is an extra component (bindings:
  `sys::tinyusb`).
* **C library:** `sdkconfig.defaults` keeps newlib (`CONFIG_LIBC_NEWLIB`): ESP-IDF 6
  defaults to picolibc, whose constants the `libc` crate in the Rust toolchain's std
  does not have.
* **Partition table:** the root `partitions.csv` (factory app 1984 KB at 0x10000,
  the "euicc" NVS partition 1 MB at 0x200000). ESP-IDF needs its absolute path,
  so env.sh writes it into an sdkconfig fragment (`target/sdkconfig.partitions`).

## Build options

The build options are the Kconfig menu "ESP32 eUICC"
(`firmware/components/euicc_config/Kconfig.projbuild`): SIM pins and UART, ATR TA1
and voltage class, USB CCID and its IDs, BLE and its default protocol and power,
the SIM Toolkit menu, the dummy profile, the default SM-DP+ and root SM-DS addresses, ARA-M hashes, the self test at boot, and
`CONFIG_EUICC_PIN_COUNTER_FIRST` (off by default: when on, a PIN / PUK attempt is
written to flash before the value is compared and restored when it matches, so a
power cut can never give a wrong attempt back; one flash write per VERIFY).  Set them in
`firmware/sdkconfig.defaults`, e.g. `CONFIG_EUICC_CLASS_IND=0x06`, and rebuild;
`firmware/src/config.rs` reads them (esp-idf-sys passes values as `CONFIG_EUICC_*`
constants, booleans as `esp_idf_euicc_*` cfgs, declared in `firmware/Cargo.toml`
`[lints.rust]`).  The `qemu` Cargo feature switches USB and BLE off for QEMU.

## Flashing a board

**One command per board** (after the build; needs `pip install esptool pyserial
cryptography`): give the board's USB-UART port and every board gets its own
identity.

```sh
tools/flash_euicc.py -p /dev/ttyUSB0
#   EID           89999000380603920938366864612670
#   BLE           BLE-eSIM-ESP32-86855A (BLE-eSIM)
#   BLE password  85363647
```

It erases the eUICC state and the system NVS (`--keep-data` skips that, and then
also keeps the board's identity and BLE passwords) and flashes bootloader,
partition table and app of the release build. It then issues a **random EID**: the key
is generated on the card, and the eUICC certificate is signed by a local test
PKI, created on first use in `~/.esp32-euicc/pki` and reused afterwards. Last,
it sets a **random BLE password**. The values are printed and saved in
`~/.esp32-euicc/pki/boards/<EID>.json`.
* **Options:** `--eid-from-mac` (EID = the EUM's EIN + MAC), `--eid E`,
  `--password P`, `--sgp26` (the SGP.26 test identity), `--build DIR` (the
  images from another build directory).
* **Updating** a board's firmware: flash only the app, `esptool.py write_flash 0x10000
  firmware/target/xtensa-esp32s3-espidf/release/esp32-euicc-fw.bin` (nothing erased).
  The stored data keeps its format, also from the C firmware (branch `legacy-c`):
  the identity, profiles, applets, BLE and menu settings stay (the toolkit
  registry and applet access domains excepted, see [features.md](features.md#not-implemented)).
* **SM-DP+:** a board with its own EID needs an SM-DP+ that trusts that PKI.
  For osmo-smdpp, copy `~/.esp32-euicc/pki/certs` to `pysim/smdpp-data/<name>`
  and start it with `-c <name>`.

## Memory: PSRAM is optional

**PSRAM is optional.** Tested on the N16R8 board with the Rust firmware built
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

The console (UART0, 115200 baud) accepts:
* `status` (profiles, CLK, internal RAM and PSRAM), `eid`, `selftest`,
  `factory-reset`, `log <0-3>` and `aram [<sha1,...>|-]`;
* `id`, `prov ...` and `ble ...` (see [provisioning.md](provisioning.md));
* `apdu <hex>` / `cardreset` / `flush` for scripted APDU access while no
  terminal is connected.

The native USB port (GPIO19/20) is used by the CCID reader, so the console is on
UART0: use the board's USB-UART port for flashing and the console (e.g.
`python -m serial.tools.miniterm /dev/ttyUSB0 115200`). To flash through the
native port, hold BOOT while resetting.

## First steps after flashing

Type `selftest` on the console. It runs the core self test
(certificate chains, ECDSA, ECDH/KDF/AES/CMAC/3DES, MILENAGE, a SAIP install,
APDUs, storage). There is no loopback test of the ISO 7816 pin driver, so check
the wiring with a phone or a reader ([hardware.md](hardware.md)).

Read [hardware.md](hardware.md) before connecting anything. The ESP32-S3
is 3.3 V only: never connect it directly to a 5 V (class A) reader.

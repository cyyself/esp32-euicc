# Development notes

## Code layout

The core and the firmware are Rust; the C implementation they were ported from
is on branch `legacy-c`.

```
freeEUICC/             git submodule: freeEUICC, the standard eUICC (no_std + alloc, no platform
                       code): the UICC, USIM / ISIM, RSP (ES10), OTA, the toolkit applets' side
                       of the SIM Toolkit, the APDU level (61xx / 6Cxx, GET RESPONSE), and its
                       extension points (extension.rs) the board uses; its rjcvm/ submodule
                       is the Java Card runtime (optional); its own docs and tests
crates/shim/           the board's card on freeEUICC (Rust, no_std + alloc)
  src/lib.rs           the re-exports of freeEUICC, version() (build.rs: the commits)
  src/board/           the board's freeEUICC extension (mod.rs: Board, Config, BoardCard): the
                       SIM Toolkit menu (menu.rs), ARA-M (aram.rs), the dummy profile
                       (dummy.rs; dummy_upp.rs generated)
  src/console/         the card's console commands (id, eid, prov, ble, stk, aram, version)
  src/transport/       T=0 byte level (t0.rs), T=1 (t1.rs), USB CCID (ccid.rs), the relay's
                       messages and command cases (relay.rs, relayed.rs: the item added to a
                       relayed SIM's menu); USB and BLE are the card's host interfaces
  src/ble/             BLE settings (mod.rs), the engines' common part (engine.rs) and the
                       protocols: BLE-eSIM / LinkLAN (linklan.rs), 9eSIM (nble.rs),
                       ESTKme / BeeSIM APDU over GATT (apdu.rs)
  src/platform.rs      freeEUICC's platform and the board's services (chip ID, trace, Wi-Fi,
                       relay, contacts speed); crypto.rs: what BLE and the console need
  testdata/            the board's vectors recorded from the C implementation (README.md)
crates/shim-host/      the board's card as libshim_host.so (C ABI) for the Python tests
firmware/esp32/        the ESP32 firmware (esp-idf-svc), sources shared by the chips (src/, build.rs):
                       ISO 7816 driver (iso7816.rs), the card task (card.rs), NVS platform,
                       console, TinyUSB CCID (usb_ccid.rs; usb_ccid_none.rs without USB OTG),
                       NimBLE GATT server (ble.rs), the APDU trace (trace.rs; wifi_trace.rs
                       with CONFIG_EUICC_WIFI_TRACE), the relay (vpcd_client.rs, and
                       vpcd_server.rs, which lends the board's card; with
                       CONFIG_EUICC_VPCD_CLIENT); src/idf/: the safe wrappers over the C
                       APIs (FreeRTOS, GPIO, UART, USB Serial/JTAG, NVS, eFuses, NimBLE,
                       TinyUSB), the only
                       `unsafe` code of the firmware (`#![deny(unsafe_code)]` elsewhere); the build options
                       (pins, ATR, USB IDs, BLE protocol, menu ...) are the Kconfig menu
                       "ESP32 eUICC" (components/euicc_config), set in sdkconfig.defaults
                       (every chip) and <chip>/sdkconfig.defaults
  esp32s3/ esp32c6/    a folder per chip: Cargo.toml (its ESP-IDF components), .cargo/config.toml
                       (Rust target, MCU), sdkconfig.defaults, Cargo.lock, target/
  esp32c3/             the RISC-V build for QEMU (Espressif's QEMU has no ESP32-C6)
  env.sh mkimage.sh    the build environment; the flash images of a chip folder;
  menuconfig.sh        ESP-IDF's menuconfig, the changes kept in <chip>/sdkconfig.defaults
  partitions-large-app.csv  the default partition table (CONFIG_EUICC_LAYOUT_LARGE_APP)
  partitions.csv       the standard (older) one; env.sh hands it to ESP-IDF
host/                  Python around the core: pyeuicc.py (ctypes binding, port layer),
                       euicc_shell.py, ccid_twin.py, nble_shell.py, tests/
certs/sgp26-v3.0/      GSMA SGP.26 v3.0 (Variant O) eUICC/EUM/CI test files
tools/                 generators, lpac bridge, provisioning (euicc_prov.py, flash_euicc.py),
                       BLE clients (linklan_client.py, nble_client.py, bleapdu_client.py),
                       vpcd_server.py (the relay's computer side, trace.md),
                       serial_pipe.py (a board's console on stdin/stdout, standard library
                       only), trace_pcap.py (the console's APDU trace as a pcapng stream)
docs/                  features, hardware (wiring, voltage levels), building, provisioning, usage,
                       testing, trace, javacard, development (this file); the card's own
                       (features, Java Card, conventions): freeEUICC/docs/
host/testdata/javacard Java Card test applets (sources, CAP, load files), the SAIP samples
third_party/           the license of the code ported from NekokoLPA2 (THIRD_PARTY.md)
```

## Code conventions

The code follows freeEUICC's conventions
([freeEUICC/docs/development.md](../freeEUICC/docs/development.md#code-conventions):
modules by function, types that own their behaviour, errors as types, small
visibility, newtypes, no magic numbers, no panics on input, compatible stored
data). Here also:

* **The card stays freeEUICC's**: what the board adds (its menu, ARA-M, the
  dummy profile, BLE, the console, the transports) is in `crates/shim`, on
  freeEUICC's extension points; a change of the card's standard behaviour goes
  to freeEUICC.
* **The shim has no hardware code**: `crates/shim` (`no_std` + `alloc`)
  reaches the board through traits (freeEUICC's `Platform`, the shim's
  `Board`, `T0Io` for the SIM contacts, `BleLink`); what differs between
  boards (the SIM Toolkit menu's title, the board's word in the BLE names, the
  radio's transmit power levels, the SAS accreditation number) is in its
  `Config`, which the firmware fills. It builds for a microcontroller without
  an OS: `cargo +stable build -p shim --target thumbv7em-none-eabihf`.
* **`unsafe`** in the firmware only in `src/idf/` (`#![deny(unsafe_code)]`
  elsewhere), whose wrappers keep the conditions of the C calls (handles made
  by the call that creates the object, buffers owned by a transfer until it
  ends).
* **Stored data stays compatible**: the board's own NVS keys and layouts
  (`ble` with its `BLC2` record, `stk`, `aram`, the trace's and Wi-Fi's
  settings, ...) are those the C firmware (branch `legacy-c`) wrote, as the
  card's are; newer ones (`aram_on`, `stk_profile`, `relay*`) sit beside them.
* **Memory**: no stack arrays above 2 KB (the card task stack is 32 KB); the
  ESP32-C6 has no PSRAM ([building.md](building.md#memory-psram-is-optional)).
* **Recorded vectors**: the board's vectors recorded from the C implementation
  ([crates/shim/testdata](../crates/shim/testdata/README.md)) replay on
  freeEUICC's runner (`freeeuicc::vectors`, under `CCompat::on()`).
* **Tests**: `cargo +stable test -p shim` (and freeEUICC's `cargo test` in
  `freeEUICC/`); the Python suites (`host/tests/*.py`) run against
  `crates/shim-host` ([testing.md](testing.md)).
* **Generated tables**: `crates/shim/src/board/dummy_upp.rs` (the card's:
  freeEUICC's) are not edited by hand
  ([testing.md](testing.md#regenerating-generated-sources)).
* **Formatting**: rustfmt with the repository's `rustfmt.toml` (120 columns,
  `use_small_heuristics = "Max"`, stable options only). `cargo +stable fmt` at the
  root formats the crates, `cargo fmt` in a chip folder (`firmware/esp32/esp32s3`) the
  shared firmware sources; `--check` before a commit.

## Firmware stacks

`status` on the console logs the bytes of each task's stack that were never
used. Measured on the board after USB and BLE sessions (2026-11-26):

| Task | Stack | Never used |
|---|---|---|
| card | 32 KB | 16.2 KB (QEMU end-to-end tests: 12.1 KB) |
| NimBLE host (the GAP / GATT callbacks of `ble.rs`) | 8 KB | 4.0 KB (the 4 KB default kept only 24 bytes) |
| BLE worker | 8 KB | 3.9 KB |
| console | 6 KB | 4.4 KB |
| USB worker | 4 KB | 2.5 KB |
| TinyUSB | | 2.6 KB |

Booting on the board's data takes about 16.5 KB of the card task's stack: its
own frame is 6.4 KB, loading the Java Card state 7.3 KB (struct resets are
built on the stack, then copied), ECDSA verify and SUCI about 3.8 KB each. The
frame size of a function is the `entry a1, N` at its start in
`xtensa-esp32s3-elf-objdump -d` of the ELF. Tasks get their FreeRTOS names
through `spawn_task` (`firmware/esp32/src/idf/rtos.rs`).

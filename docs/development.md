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
crates/euicc/          the board's card on freeEUICC (Rust, no_std + alloc)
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
crates/euicc-host/     the board's card as libeuicc_host.so (C ABI) for the Python tests
firmware/              the firmware (esp-idf-svc), sources shared by the chips (src/, build.rs):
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
partitions.csv         the standard (older) one; firmware/env.sh hands it to ESP-IDF
host/                  Python around the core: pyeuicc.py (ctypes binding, port layer),
                       euicc_shell.py, ccid_twin.py, nble_shell.py, tests/
certs/sgp26-v3.0/      GSMA SGP.26 v3.0 (Variant O) eUICC/EUM/CI test files
tools/                 generators, lpac bridge, provisioning (euicc_prov.py, flash_euicc.py),
                       BLE clients (linklan_client.py, nble_client.py, bleapdu_client.py),
                       vpcd_server.py (the relay's computer side, trace.md),
                       serial_pipe.py (a board's console on stdin/stdout, standard library
                       only), trace_pcap.py (the console's APDU trace as a pcapng stream)
docs/                  features, hardware (wiring, voltage levels), building, provisioning, usage,
                       testing, trace, javacard, javacard-diff, development (this file)
host/testdata/javacard Java Card test applets (sources, CAP, load files), the SAIP samples
third_party/           the license of the code ported from NekokoLPA2 (THIRD_PARTY.md)
```

## Code conventions

* **Modules by function**, grouped in folders (`uicc/`, `es10/`, `rsp/`,
  `saip/`, `ble/`, `transport/`, `card/`, `javacard/`). Names say what a thing
  is; a rename does not change behaviour, stored formats or log messages.
* **Types own their behaviour**: a component is a type with methods (its state
  in fields, constructed with `Default` / `new`), composed by
  [`Euicc`](../freeEUICC/crates/freeeuicc/src/lib.rs); a family of interchangeable parts (BLE
  protocols, transports) is a trait. Pure helpers stay free functions. Borrow
  conflicts are resolved by structure (split borrows, small copies), not with
  `unsafe` aliasing.
* **Errors are types**: `Result<T, E>` with an error enum, `Option<T>` for
  "none"; no integer status codes, `-1` / `-2` results or index sentinels.
  Command handlers return a `CmdResult` (`Result<Response, Sw>`: the
  response data with a success or warning status word, or the error status
  word; `Sw` is a newtype with named constants); results are returned, not
  written to out-parameters.
* **Visibility as small as possible**: private by default, `pub(crate)` for
  what other modules use, `pub` only for the API that `firmware/` and
  `crates/euicc-host` call. Dead code is deleted, not silenced.
* **Identifiers are newtypes**: `NodeId`, `SlotId`, `AppletId`, `Interface`,
  `ChannelId` instead of bare integers.
* **No magic numbers**: instruction codes, P1/P2 values, tags, file types,
  events, opcodes and limits are named constants or enums. Literal bytes stay
  only in test vectors and generated tables.
* **Platform**: storage, random numbers, time, identity and logging through
  `crate::platform` (`plat()`, `storage_get`, `loge!`/`logw!`/`logi!`/`logd!`).
* **Buffers**: slices and `Vec<u8>` instead of pointer + length; `tlv::TlvBuilder`
  for DER output (its capacity keeps the response size limits).
* **No panics on input**: every index into data from outside (APDUs, profile
  packages, stored images, load files, bytecode) is checked (`get`, explicit
  bounds); arithmetic on such values uses checked / wrapping operations.
  `unsafe` only where an FFI or a measured performance need requires it, with
  a `SAFETY:` comment; in the firmware only in `src/idf/`, whose wrappers keep
  the conditions of the C calls (handles made by the call that creates the
  object, buffers owned by a transfer until it ends).
* **Stored data stays compatible**: the keys and layouts (`st`, `p<slot>...`,
  `nt`, `jcs`, `jtk`, `jac`, `crl*`, `BLC2`, identity, ...) are those the C
  firmware wrote (branch `legacy-c`), so a board keeps its profiles across
  firmware updates. Structs stored as raw bytes are encoded and decoded field
  by field in their C order (`layout::Reader` / `Writer`, padding included,
  little-endian); each such format has a unit test with a byte image.
* **Memory**: fixed capacity limits (`EUICC_*` sizes as `const`s); no stack
  arrays above 2 KB (the card task stack is 32 KB); large buffers are allocated
  when needed and freed after.
* **Recorded vectors**: tests replaying the vectors recorded from the C
  implementation ([crates/euicc/testdata](../crates/euicc/testdata/README.md))
  run under `let _c = crate::CCompat::on();`, so `crate::c_compat()` (false
  otherwise, and in every build) keeps the recorded behaviour where this core
  corrected it; each such place names the rule, and the corrected behaviour has
  its own unit test.
* **Tests**: `#[cfg(test)]` unit tests per module (vectors from the specs and
  the recorded ones), `cargo +stable test -p euicc`; the Python suites
  (`host/tests/*.py`) run against `crates/euicc-host`.
* **Generated tables** (`saip/templates.rs`, `rsp/dummy_profile.rs`,
  `rsp/sgp26_certs.rs`, rjcvm's `api_tables.rs`) are not edited by hand: their
  generators are in `tools/` ([testing.md](testing.md#regenerating-generated-sources)).
* **Formatting**: rustfmt with the repository's `rustfmt.toml` (120 columns,
  `use_small_heuristics = "Max"`, stable options only). `cargo +stable fmt` at the
  root formats the crates, `cargo fmt` in a chip folder (`firmware/esp32s3`) the
  shared firmware sources; `--check` before a commit. The generated tables and the
  rjcvm submodule's sources (included by `freeEUICC/crates/rjcvm`) carry `#[rustfmt::skip]`
  on their `mod` and stay as their generator or repository writes them.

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
through `spawn_task` (`firmware/src/idf/rtos.rs`).

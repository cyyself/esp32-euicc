# Testing

Everything except the ISO 7816 pin driver can be tested without hardware: the
core on the host (unit tests and the Python suites), and the firmware image in
QEMU.

## On the host

```sh
cargo +stable test -p euicc --release           # the core's unit and differential tests
cargo +stable build -p euicc-host --release     # target/release/libeuicc_host.so
export EUICC_HOST_LIB=$PWD/target/release/libeuicc_host.so
python3 host/tests/rsp_e2e.py host/euicc_shell.py host/testdata --curve NIST   # and BRP
python3 host/tests/stk_test.py host/euicc_shell.py host/testdata
python3 host/tests/provisioning_test.py host/euicc_shell.py host/testdata
python3 host/tests/lowmem_test.py host/euicc_shell.py host/testdata
python3 host/tests/fuzz_apdu.py host/euicc_shell.py host/testdata
python3 host/tests/vpcd_server_test.py            # tools/vpcd_server.py, with a fake card and the core
# with the Java Card runtime (freeEUICC/rjcvm/): its differential test against a commercial card's answers
tools/jc_diff.py run --sim -o sim.json && tools/jc_diff.py diff host/testdata/javacard/jcdiff_commercial.json sim.json
```

To test the core on the host with a phone, through a board:
[trace.md](trace.md#relay).

The core is built as a shared library with a C ABI (`crates/euicc-host`). The
host side is Python: the shells, the CCID twin and all tests. The BLE engine
suites run against `host/nble_shell.py`:

```sh
python3 host/tests/nble_test.py host/nble_shell.py      # and llble_test.py, bleapdu_test.py
python3 host/tests/fuzz_ble.py host/nble_shell.py --seed 1 --count 1500
```
* **`host/pyeuicc.py`** binds the library with ctypes and implements the port
  layer: storage in `EUICC_STATE_DIR`, RNG, clock, log (`EUICC_LOG`) and the
  hardware ID (`EUICC_MAC`/`EUICC_UID`).
* **Struct fields** are read through a layout table that the library exports, so
  the Python side never hard-codes a struct layout.
* **Which library:** `target/release/libeuicc_host.so`, or the one
  `EUICC_HOST_LIB=...` names (e.g. a build without the Java Card runtime).

* `nble` (`host/tests/nble_test.py`): the 9eSIM BLE protocol against
  `nble_shell.py`, with the client side ported from NekokoLPA2. It covers the
  handshake (wrong and default password), framed APDUs incl. multi-frame
  commands, and rename + new password (persisted).
* `llble` (`host/tests/llble_test.py`): the BLE-eSIM protocol with the client
  ported from NekokoLPA2 (`tools/linklan_client.py`). It covers:
  * the handshake, ES10 through the APDU bridge (GET RESPONSE, multi-block
    STORE DATA), at MTU 185 and 23;
  * a wrong password, and the lockout after 3 attempts per connection;
  * a replayed counter and a tampered ciphertext; a request in clear starting
    a new session; an oversized frame;
  * the default password from the chip ID, and `ble password`.
* `bleapdu` (`host/tests/bleapdu_test.py`): several protocols at once and the
  ESTKme, ESTKme RED and BeeSIM engines, with the clients ported from
  NekokoLPA2 (`tools/bleapdu_client.py`). It covers:
  * the protocol list (at most 4, each once), names and passwords per protocol,
    stored across a restart; a connection to a protocol that is not advertised
    is refused;
  * settings stored by the one-protocol firmware, migrated;
  * ESTKme claim, power on and APDUs at MTU 185 and 23, messages in pieces and
    two in one write, stray bytes;
  * ESTKme RED: CCID power on/off, slot status, parameters, sequence numbers,
    XfrBlock while off (ICC_MUTE);
  * BeeSIM frames at MTU 185 and 23, its reset, frames out of order;
  * connections of different protocols one after another.
* `lowmem` (`host/tests/lowmem_test.py`): profiles within the internal RAM of a
  board without PSRAM. The host library counts every allocation of the core (a
  growing realloc as a move, the worst case of a real heap). Each step may use
  48 KB beyond what is in use, in blocks of at most 16 KB. It covers:
  * two TS.48 profiles downloaded, enabled and switched, one while the other is
    enabled;
  * a download with too little memory: it fails as
    `installFailedDueToInsufficientMemoryForProfile`, leaves nothing allocated
    and the enabled profile working, and succeeds once memory is back;
  * file systems stored as one blob by earlier firmware, converted to chunks at
    start-up.

  `euicc_shell.py`'s `HEAP` command shows the counters.
* `provisioning` (`host/tests/provisioning_test.py`, also `--qemu`): a test PKI
  from `euicc_prov.py`, keys generated on the card, an EID from the MAC. It
  covers:
  * rejection of a wrong key, broken chains, bad check digits, sets with
    different EIDs, gaps and truncated DER;
  * downloads on both curves with the new identity;
  * that the SGP.26 CI is no longer offered;
  * persistence, and the way back to SGP.26;
  * a random EID signed by the SGP.26 test EUM (`flash_euicc.py`'s default),
    with downloads from the SGP.26 SM-DP+ on both curves.
* `stk` (`host/tests/stk_test.py`): the phone's side of the SIM Toolkit menu. It
  covers:
  * SET UP MENU after TERMINAL PROFILE, and no menu without SET UP MENU support;
  * the profile list (UCS-2 nicknames), a switch with REFRESH and notifications;
  * Bluetooth off/on, which persists across a restart;
  * passwords from GET INPUT (8-bit, 7-bit packed, UCS-2), refusals, cancel,
    random passwords for both protocols;
  * stale terminal responses;
  * the dummy profile: a USIM with the MAC-derived ICCID/IMSI and working AKA,
    not listed by ES10, back when all profiles are disabled, and removed or
    restored with `stk off/on` (REFRESH).
* `fuzz` (`host/tests/fuzz_apdu.py`): a TS.48 profile (with a toolkit applet
  when the Java Card runtime is built in), then structure-aware random commands —
  file system, PINs, AUTHENTICATE / GET IDENTITY, BER-TLV, toolkit sessions,
  ENVELOPEs, ES10, correctly secured OTA packets with random RFM/RAM scripts,
  channels, card resets — damaged profile packages through the SM-DP+
  (an installed one is enabled and used), USB CCID messages, and (with the
  Java Card runtime) applet load files with changed bytes. Longer runs:
  `--seed N --count 100000 --saip 500 --ccid 20000 --jcvm 200`.
  During development it ran 100 000 commands, 600 damaged packages, 20 000
  CCID messages and 800 damaged load files (163 of them installed and run)
  without a finding. One earlier finding, NULL command data at Lc 0, is fixed.
* `fuzz_ble` (`host/tests/fuzz_ble.py`): the BLE protocol engines, the side
  reachable over the air: random writes and odd frame sizes, right and wrong
  handshakes, then mutated 9eSIM command frames, encrypted BLE-eSIM requests
  with random protobuf payloads, and mutated ESTKme / ESTKme RED (CCID) / BeeSIM
  messages between connections and settings changes.
* `e2e_NIST` / `e2e_BRP` (`host/tests/rsp_e2e.py`, needs `pip install cryptography
  pycryptodomex`): an independent SM-DP+ and an LPA in Python drive the card
  through `euicc_shell` for the whole life cycle. That covers
  AuthenticateServer, PrepareDownload, a BPP with ReplaceSessionKeys, signed
  install and other notifications, two profiles (TS.48 test algorithm + a
  MILENAGE variant), enable and switch, USIM file access, AUTHENTICATE incl. SQN
  resync, persistence across restarts and disable/delete. Negative cases: bad
  server signature, stale challenge, corrupted segment, bad ISC signature and
  duplicate ICCID.
  * It also covers what phones do: ISIM on a logical channel, path/SFI/next
    record, STATUS, and the REFRESH proactive command.
  * Access control: the PIN status template, enabling PIN1 locks EF.IMSI until
    VERIFY, and EF.IMSI updates need ADM1.
  * RFM over SMS-PP with an independent SCP80 encoder: AES and 3DES, compact and
    expanded scripts, concatenated SMS (in and out of order), PoR
    checksum/ciphering, plus replay, bad checksum, unknown TAR and
    minimum-security-level rejections.
  * A DF link created by genericFileManagement shows the files of
    DF.TELECOM, by FID and by path.
  * GET IDENTITY: the null scheme as in the TS.48 profile, and ECIES profile A
    and B. The keys are written by RFM, and Python decrypts the SUCI; it was
    checked first against the TS 33.501 Annex C test vectors.
  * TUAK with the TS 35.233 test sets (3G, GSM, resync AUTS),
    authCounterMax, and GBA_U on the ISIM (Ks_ext_NAF checked against a
    Python KDF); an accepted SQN survives a power loss right after the
    AUTHENTICATE.
  * BER-TLV files on the TS.48 v4 BER-TLV profile, PPRs, and LoadCRL with CRLs
    signed by the SGP.26 test CI (`host/testdata/ci`).
  * SGP.22 v3.1 Device Change with a v3 SM-DP+ emulation:
    * invalidIccid, bad smdpSignature4/5 and noSession;
    * VerifySmdpResponse;
    * plain DeviceChangeData with hashCc;
    * encrypted DeviceChangeData with deletion of the enabled profile
      (profileNotInDisabledState, disable, retry), with the Delete
      Notification for Device Change last.
  * With the Java Card runtime: RAM, applets in profile packages, toolkit
    applets and events, FileView, the SUCI interface and USIM toolkit SMS-PP
    ([javacard.md](javacard.md)).

## Interoperability with osmo-smdpp and lpac

Interoperability with pySim's real SM-DP+ (`osmo-smdpp`): `host/tests/smdpp_interop.py`
acts as the LPA and talks ES9+ (JSON/HTTP) to an unmodified osmo-smdpp:

```sh
cd /path/to/pysim && ./osmo-smdpp.py -H 127.0.0.1 -p 8000 --nossl -m &
python3 host/tests/smdpp_interop.py host/euicc_shell.py --url http://127.0.0.1:8000 \
        --matching-id TS48v5_SAIP2.3_NoBERTLV
```

It downloads and installs osmo-smdpp's BPP, has osmo-smdpp verify the signed
install notification, then enables, disables and deletes the profile and sends
those notifications as well.

`host/euicc_shell.py` reads hex APDUs on stdin and answers like a T=0 PC/SC
reader would. `tools/lpac_bridge.py` lets a locally built lpac use it through
lpac's `stdio` APDU backend. With `--http-forward` it also serves lpac's `stdio`
HTTP backend and forwards ES9+ to a local osmo-smdpp, so no DNS or TLS setup is
needed:

```sh
# lpac: cmake -S lpac -B lpac-build -DBUILD_TESTING=OFF && cmake --build lpac-build
B="tools/lpac_bridge.py --shell host/euicc_shell.py --state /tmp/euicc --lpac lpac-build/src/lpac \
   --http-forward http://127.0.0.1:8000 --"
$B chip info
$B profile download -s testsmdpplus1.example.com -m TS48v5_SAIP2.3_NoBERTLV
$B notification process -a -r
$B profile enable 89000123456789012341
```

lpac through the **USB CCID engine** (`ccid_twin.py` speaks the CCID messages of
the firmware's USB reader over a pty, framed like a GemPC Twin serial reader;
`--ccid` makes the bridge act as the CCID host driver):

```sh
tools/lpac_bridge.py --ccid host/ccid_twin.py --state /tmp/euicc --lpac lpac-build/src/lpac \
   --http-forward http://127.0.0.1:8000 -- chip info
```

## Verified results

* **lpac + osmo-smdpp:** the complete lifecycle works end to end: `chip info`,
  download, `notification list/process`, enable, nickname, delete of an enabled
  profile (correctly refused), disable, delete, and the notification upload.
  osmo-smdpp logged no errors.
* **`smdpp_interop.py`:** passes for all 37 profiles osmo-smdpp ships, with NIST
  and with brainpool (`-b`) keys.
* **lpac over the CCID engine:** `chip info`, download, notifications, enable,
  list, disable, delete — all succeed.
* **QEMU firmware:** the full E2E suite (incl. Device Change, and the Java Card
  tests with the runtime) passes on both curves. The `qemu` cargo feature turns USB and BLE off,
  because QEMU emulates neither.
* **RISC-V (2026-12-04, ESP-IDF 6.1.1):** the same suite passes on both curves with the
  ESP32-C3 build (`firmware/esp32c3`, the RISC-V stand-in for the ESP32-C6), and again
  with the ESP32-S3 build from its own folder. The ESP32-C6 build compiles and links;
  it has not run on a board yet.

### On the real board

On the real board (ESP32-S3 N16R8, ESP-IDF 5.5.6, osmo-smdpp over HTTP through
`lpac_bridge.py --http-forward`):
* **USB CCID** with pcscd 2.5.2, libccid 1.8.4 and lpac 2.3.0 (`lpac_bridge.py
  --pcsc`):
  * the complete lifecycle: `chip info`, download (2.2 s for a TS.48 profile),
    notifications, enable, nickname, disable, delete;
  * a second profile downloaded while the first is enabled, then a switch
    between them.
* **BLE** with BlueZ 5.85, bleak and current lpac (`lpac_bridge.py --ble`): the
  same lifecycle over BLE-eSIM (download ~50 s, ~9 s per operation, mostly
  connection setup) and over 9eSIM (download ~32 s).
* **Provisioning** with `euicc_prov.py issue` over the UART console: the board's
  keys were generated on the card, and its EID was derived from the MAC.
  `lpac chip info` shows the new EID and CIs. lpac and osmo-smdpp, running on
  the matching test PKI (`-c`), then did two downloads, a switch, deletes and
  notifications.
* **As an iPhone's SIM, on Open5GS:** a MILENAGE profile made with
  `tools/make_profile.py` (IMSI on PLMN 001/01), downloaded over USB CCID and
  checked with `tools/check_usim.py`. With the card in the phone's tray via a SIM
  extender, wired directly to GPIO4/5/6 (no level translator, default class-B
  ATR), an iPhone 13 Pro (iOS 27.2.1) attached to the Open5GS core over LTE.
  At the same time, NekokoLPA2 on that iPhone managed the card over BLE-eSIM
  and showed the enabled profile.
* **In an LTE modem:** in the SIM slot of a Quectel RM521F-GL (an OpenWrt
  router), the card attaches to an Open5GS core over LTE, and the router's lpac
  manages it through the modem's AT commands (`AT+CCHO` / `AT+CGLA`).
* **ESP-IDF 6.1.1:** the firmware built with ESP-IDF 6.1.1 (flashed as the app
  only, the board keeping its 5.5.6 bootloader and stored data) passed the QEMU
  E2E suite on both curves and, on the board, `chip info` and `profile list` over
  USB CCID and BLE, an attach in the router's modem, and a download from an
  SGP.26-test SM-DP+ through the router's lpac (TS.48, about 5 s) with its
  install notification.
* **Without PSRAM:** the same firmware built with `CONFIG_SPIRAM=n`, BLE and USB
  running: an attach in the router's modem, a TS.48 download through the router's
  lpac, then over USB CCID enable,
  switch back and delete with their notifications, and lpac over BLE. At the
  lowest point 53 KB of internal RAM was left
  ([building.md](building.md#memory-psram-is-optional)).

The QEMU tests cover the board without PSRAM.

## Quirks of the tools

Two quirks in these tools:
* **osmo-smdpp:** it never checks the install notification (PIR). It stores
  transaction IDs upper case and looks them up lower case, so it answers 204
  without verifying. `smdpp_interop.py --pysim <pysim>` therefore repeats
  osmo-smdpp's PIR verification with pySim's own ASN.1 module (re-encoding
  matches byte for byte; the signature is valid).
* **lpac:** it shows `euiccCategory` as null, because it expects tag `AB` instead
  of `8B` (`[11] INTEGER`).

## The firmware in QEMU

The firmware image runs in Espressif's QEMU (`python ~/esp-idf-v6.1/tools/idf_tools.py
install qemu-xtensa qemu-riscv32`; Debian's qemu-system-xtensa / -riscv32 have no ESP32
machines). It emulates the ESP32-S3 and, of the RISC-V chips, only the ESP32-C3:
there is no ESP32-C6 machine. So the RISC-V firmware runs in QEMU as the ESP32-C3
build of `firmware/esp32c3` (the same sources as the C6, the ESP32-C3's ESP-IDF;
QEMU-only: it has no PCNT, and its build uses a fixed CLK frequency):

```sh
cd firmware/esp32s3 && . ../env.sh                       # RISC-V: firmware/esp32c3
cargo build --release --features qemu && ../mkimage.sh   # target/<Rust target>/release/flash.bin
cd ../..
python3 host/tests/rsp_e2e.py host/euicc_shell.py host/testdata --qemu firmware/esp32s3/target/xtensa-esp32s3-espidf/release/flash.bin
python3 host/tests/rsp_e2e.py host/euicc_shell.py host/testdata --qemu firmware/esp32c3/target/riscv32imc-esp-espidf/release/flash.bin
python3 host/tests/smdpp_interop.py - --url http://127.0.0.1:8000 --qemu <flash.bin>
```

The tests read the chip from the image (its bootloader's image header) and run
the matching QEMU: `$QEMU` (Xtensa) or `$QEMU_RISCV32` if set, else the newest one
ESP-IDF's tools installed in `~/.espressif/tools`.

(Run the tests outside the env.sh shell: it puts ESP-IDF's Python first.) The
end-to-end suite talks to the firmware through its console APDU interface
(`apdu <hex>`, `cardreset`, `flush`); "restart" in the suite is a real reboot on
the same flash image. It passes on both curves. The tests run on a copy of the
image. To run the firmware by hand, with the console on stdio:

```sh
cd firmware/esp32s3/target/xtensa-esp32s3-espidf/release
cp flash.bin run.bin && head -c 1024 /dev/zero > efuse.bin    # flash.bin stays pristine for the tests
QEMU=$(ls -d ~/.espressif/tools/qemu-xtensa/*/qemu/bin/qemu-system-xtensa | tail -1)
$QEMU -M esp32s3 -m 32M -drive file=run.bin,if=mtd,format=raw \
    -drive file=efuse.bin,if=none,format=raw,id=efuse -global driver=nvram.esp32s3.efuse,property=drive,value=efuse \
    -global driver=timer.esp32s3.timg,property=wdt_disable,value=true -nographic -serial stdio -monitor none
```

(The ESP32-C3 build: `~/.espressif/tools/qemu-riscv32/<version>/qemu/bin/qemu-system-riscv32
-M esp32c3` without `-m`, and `esp32c3` in the two `-global` options.)

QEMU does not model the LEDC/PCNT/pad level hardware, so the ISO 7816 pin driver
itself can only be checked on a board.

### The same suite on a board

`--board COMMAND` runs the end-to-end suite against a board instead, through its
console: COMMAND restarts the board and connects its console to standard input and
output. `tools/serial_pipe.py` does that with the standard library only, so it also
runs on the machine the board is plugged into:

```sh
# flash the pristine image first (the suite expects a blank card): esptool write-flash 0 flash.bin
python3 host/tests/rsp_e2e.py host/euicc_shell.py host/testdata --board 'tools/serial_pipe.py /dev/ttyACM0 --reset --reset-at-eof'
python3 host/tests/rsp_e2e.py host/euicc_shell.py host/testdata \
    --board 'ssh mac python3 serial_pipe.py /dev/cu.usbmodem1101 --reset --reset-at-eof'
```

A restart in the suite is a reset through RTS (as esptool's), and a power loss
(`--reset-at-eof`: the end of the pipe's input) resets the board at once. Against
QEMU or a board the suite ends with the APDU trace on the console ("trace usb on":
the `T:` lines of the console's own reset and APDUs, and, with `tshark` installed,
Wireshark's decoding of them through `tools/trace_pcap.py`). Use the console
port: the S3's USB-UART port, the C6's own USB port. The console log goes to
`$EUICC_QEMU_LOG` if set.

## Regenerating generated sources

```sh
python3 -I tools/gen_dummy_profile.py --pysim /path/to/pysim > crates/euicc/src/board/dummy_upp.rs
# freeEUICC's (in freeEUICC/): the SGP.26 certificates, the SAIP templates, rjcvm's API tables
python3 -I freeEUICC/tools/gen_certs.py                               # crates/freeeuicc/src/rsp/sgp26_certs.rs
python3 -I freeEUICC/tools/gen_saip_templates.py --pysim /path/to/pysim # crates/freeeuicc/src/saip/templates.rs
python3 -I freeEUICC/rjcvm/tools/gen_api_tables.py --etsi <ts_102241 attachment>/102241_Annex_B_Export_Files \
    --3gpp <ts_31130 attachment>/31130_Annex_B_Export_Files         # rjcvm/src/jc/api_tables.rs (the Java Card runtime)
```

`gen_api_tables.py` takes the Java Card part of the tables from rjcvm's `api/` (the API
surface written from the 3.0.5 javadoc, its tokens observed from converter output for
probe applets with `rjcvm/tools/api_probe.py`) and reads no export file of the Java Card
SDK; the UICC part comes from the ETSI / 3GPP export files (rjcvm/docs/development.md).

`gen_saip_templates.py` corrects four FIDs of pySim's `templates.py` from the SAIP
3.0 tables (EF.MMSSMODE 4F22, EF.EXT7 6FCC, EF.MUDMIDCONFIGDATA 6FFE in the USIM and
the ISIM) and stops on a template file it cannot map to its ASN.1 field.

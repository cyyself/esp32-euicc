# freeEUICC-HW

(This project was named esp32-euicc before.)

Firmware that turns an ESP32-S3 or ESP32-C6 into a **test eUICC** (GSMA SGP.22 v2.2.2).
Wire it to the SIM contacts of a phone, modem or card reader and it behaves like
an eSIM: an LPA ([lpac], a phone's LPA, [NekokoLPA2], …) downloads profiles from
an SM-DP+ and enables, disables and deletes them, and the enabled profile works
as a normal UICC with USIM and ISIM.

![An ESP32-S3 board wired to a SIM adapter, with NekokoLPA2 on a phone managing it over Bluetooth LE](docs/images/freeEUICC-HW-nekokolpa2.jpg)

It carries the public **GSMA SGP.26 test certificates** (NIST P-256 and
brainpoolP256r1), or an identity you provision.

> SGP.26 test keys are published. Only test infrastructure (osmo-smdpp, SGP.23
> test SM-DP+s, your own PKI) accepts this card; operators' production SM-DP+s
> refuse it, so it cannot install the regular profiles operators issue for eSIM
> phones.

## Features

* **SIM side:** ISO 7816-3 T=0 and T=1 on three GPIOs, UICC commands (ETSI TS 102 221),
  USIM / ISIM / CSIM, MILENAGE, TUAK and the TS.48 test algorithm, GBA_U, SUCI
  concealment, EF.ARR access control, BER-TLV files.
* **Remote SIM Provisioning:** the ISD-R with ES10a/b/c, profile download (BSP /
  SCP03t), notifications, CRLs, profile policy rules, and SGP.22 v3.1 Device
  Change. Up to four credential sets with different CIs, so one card serves the
  SGP.26 test SM-DP+s and your own.
* **Profile packages:** SAIP 2.x / 3.x, installed as they arrive (no PSRAM
  needed).
* **Over the air:** SMS-PP with SCP80, RFM and RAM (ETSI TS 102 225 / 226).
* **Managed from three sides at once:** the SIM contacts, **USB** (a CCID
  reader with the card inserted, for PC/SC and lpac; ESP32-S3 only, the
  ESP32-C6 has no USB OTG) and **Bluetooth LE** (BLE-eSIM, 9eSIM, ESTKme,
  ESTKme RED, BeeSIM: the protocols NekokoLPA2 speaks).
* **In a phone:** a SIM Toolkit menu to switch profiles and control Bluetooth,
  and ARA-M rules so Android LPA apps can reach the eUICC.
* **Java Card applets** from profile packages and RAM, with the UICC toolkit
  API: optional, through the [rjcvm](https://github.com/cyyself/rjcvm) runtime
  (freeEUICC's `rjcvm/` submodule: `git submodule update --init --recursive`).
* **A standard eUICC too:** the card itself is
  [freeEUICC](https://github.com/cyyself/freeEUICC) (the `freeEUICC/` submodule),
  a standard eUICC in software that this board adds its menu, ARA-M, the dummy
  profile, BLE and its transports to; `stk off` and `aram off` on the console
  leave the standard card.

The full list, security notes and the specifications used: the board's in
[docs/features.md](docs/features.md), the card's in
[freeEUICC's](freeEUICC/docs/features.md) (and what it does not implement).

## Quick start

You need an ESP32-S3 (PSRAM optional) or an ESP32-C6, ESP-IDF v6.1 in
`~/esp-idf-v6.1`, and the Rust toolchain from [espup](https://github.com/esp-rs/espup)
(Xtensa and RISC-V). Read [docs/hardware.md](docs/hardware.md) before wiring
anything: the ESP32 is 3.3 V only.

Each chip has its folder under `firmware/esp32/` (`esp32s3`, `esp32c6`), with the
shared sources in `firmware/esp32/src`:

```sh
cd firmware/esp32/esp32s3 && . ../env.sh       # or firmware/esp32/esp32c6
cargo build --release && ../mkimage.sh         # target/xtensa-esp32s3-espidf/release/freeEUICC-HW.bin
cd ../../.. && tools/flash_euicc.py -p /dev/ttyUSB0   # (--chip esp32c6) erases the card, flashes, gives the board its own EID (SGP.26 test EUM) and BLE password
```

The EID is random and the board's own, under the SGP.26 test CI, so SGP.26 test
SM-DP+s (osmo-smdpp, freersp) accept it; `flash_euicc.py --sgp26` keeps the shared
SGP.26 test identity instead. To update the
firmware later without touching the card's data, flash only the app at 0x10000
(a board flashed with the older standard layout: see
[building.md](docs/building.md#flashing-a-board) first).
On the serial console (UART0 at 115200 baud; on the ESP32-C6 its USB port), `selftest` checks the core and
`status` shows the profiles.

Then manage it with lpac, through a card reader or the board's own USB reader:

```sh
lpac chip info
lpac profile download -s testsmdpplus1.example.com -m TS48v5_SAIP2.3_NoBERTLV
lpac profile enable <ICCID>
```

For a test eSIM with your own subscriber data, the demo page of [freersp](https://github.com/cyyself/freersp),
<https://rsp.cyyself.name/demo>, makes one with the IMSI, Ki and OPc you enter.

On Linux, libccid needs the board's VID/PID once (ESP32-S3)
([docs/usage.md](docs/usage.md#over-usb-built-in-ccid-reader)). Over Bluetooth,
NekokoLPA2 finds the card as `BLE-eSIM-freeEUICC-…`; `ble` on the console shows the
password.

## Documentation

| | |
|---|---|
| [features.md](docs/features.md) | what the board adds to the card, security notes, specifications |
| [hardware.md](docs/hardware.md) | wiring, voltage levels, using it as a phone's SIM, troubleshooting |
| [building.md](docs/building.md) | build options, flashing, memory without PSRAM, the console |
| [provisioning.md](docs/provisioning.md) | the eUICC identity (your own PKI, several CIs), Bluetooth names and passwords |
| [usage.md](docs/usage.md) | card readers, USB, Bluetooth, a test SM-DP+, a profile for your own network, phones, the SIM Toolkit menu |
| [testing.md](docs/testing.md) | host tests, QEMU, interoperability with osmo-smdpp and lpac, verified results |
| [trace.md](docs/trace.md) | tracing the APDUs of a phone (or a reader, BLE, USB) with Wireshark, over USB or Wi-Fi |
| [javacard.md](docs/javacard.md) | the tools and tests here for the card's Java Card applets |
| [development.md](docs/development.md) | code layout and conventions |
| [freeEUICC's docs](freeEUICC/docs/) | the card itself: its [features](freeEUICC/docs/features.md), [Java Card runtime](freeEUICC/docs/javacard.md), [against a commercial card](freeEUICC/docs/javacard-diff.md), [conventions](freeEUICC/docs/development.md) |

## Repository layout

```
freeEUICC/           the standard eUICC (git submodule): UICC, USIM/ISIM, RSP, OTA, Java Card
crates/shim/         the board's card on it (Rust, no_std + alloc): the SIM Toolkit menu, ARA-M,
                     the dummy profile, BLE management, the console, T=0/T=1/CCID, the relay
crates/shim-host/    the board's card as a C library for the Python tests
firmware/esp32/      the ESP32 firmware (ESP-IDF): ISO 7816 driver, NVS storage, USB CCID, BLE,
                     console (src/); a folder per chip: esp32s3, esp32c6, esp32c3 (QEMU only)
host/                Python around the core: shells, the CCID twin, the test suites
tools/               provisioning, profile and certificate generators, lpac bridge, BLE clients
certs/sgp26-v3.0/    the GSMA SGP.26 test certificates
docs/                the documentation
```

The C implementation this was ported from is on branch `legacy-c`.

## Related Projects

- [Carrier Lab](https://3gpp.cyyself.name/): a guide to building your own
  cellular network, with an eSIM from freeEUICC-HW and freersp
- [Easy IMS](https://github.com/cyyself/easyims)
- [Easy ePDG DNS](https://github.com/cyyself/easyepdg-dns)
- [freersp](https://github.com/cyyself/freersp)
- [freeEUICC](https://github.com/cyyself/freeEUICC): the standard eUICC this board's card is built on
- [rjcvm](https://github.com/cyyself/rjcvm): the Java Card runtime

## License

MIT, see [LICENSE](LICENSE). The Java Card runtime, rjcvm, is MIT too. Code
ported from NekokoLPA2: [THIRD_PARTY.md](THIRD_PARTY.md).

[lpac]: https://github.com/estkme-group/lpac
[NekokoLPA2]: https://github.com/iebb/NekokoLPA2

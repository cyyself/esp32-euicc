# Hardware: connecting the ESP32 to a SIM interface

The ESP32-S3 or ESP32-C6 plays the role of the **card**. The phone, modem or USB card reader
is the **interface device (terminal)**. It supplies VCC, CLK and RST and owns the
pull-up on I/O.

## Wiring

| SIM contact (ISO 7816-2) | Signal | ESP32-S3 (default) | ESP32-C6 (default) | Notes |
|---|---|---|---|---|
| C1 | VCC | *not connected* (or to a sense divider) | *not connected* | Do **not** power the ESP32 from it |
| C2 | RST | GPIO6 (`CONFIG_EUICC_RST_GPIO`) | GPIO20 | input, internal pull-down |
| C3 | CLK | GPIO5 (`CONFIG_EUICC_CLK_GPIO`) | GPIO19 | input to PCNT, 1–20 MHz (ESP32-C6: up to about 10 MHz) |
| C5 | GND | GND | GND | common ground is mandatory |
| C7 | I/O | GPIO4 (`CONFIG_EUICC_IO_GPIO`) | GPIO18 | open-drain, TX and RX on the same pin |
| C4/C8 | (USB-IC / SWP) | n.c. | n.c. | |

Power the ESP32 board from its own USB port. A SIM socket can only deliver
a few tens of mA, and the ESP32 needs about 50–100 mA.

With a "SIM test board" or SIM extender (a flex PCB shaped like a SIM that plugs
into the phone's tray), solder or clip wires from its pads (or the breakout header)
to the GPIOs above. Keep the wires short (< 10–15 cm), especially CLK.

No pull-ups or pull-downs are needed. The terminal supplies the I/O pull-up and
the ESP32 only pulls I/O low (open drain). RST has an internal pull-down. With a
3 V terminal and short wires, direct connections work. Series resistors close to
the ESP32 pins are still recommended:

| Line | Series resistor | Why |
|---|---|---|
| CLK | 100–220 Ω (max ~330 Ω) | damps ringing at 3–5 MHz; larger values slow the edges too much |
| RST | ~1 kΩ | slow signal; limits current when only one side is powered |
| I/O | 0–100 Ω | forms a divider with the terminal's pull-up (a few kΩ in some phones) and raises the "0" level |
| GND | direct | connect first, disconnect last |

The resistors mostly matter for power sequencing. A terminal that drives CLK/RST
while the ESP32 is unpowered feeds current through the ESP32's pad protection
diodes into its 3.3 V rail. An ESP32 that is powered while the terminal is off feeds the
terminal's SIM rail through the I/O pull-up. Power the ESP32 first, then insert
the adapter or start the phone. Resistors do **not** make a 5 V or 1.8 V terminal
safe or working (see the next section).

Pins and the other build options are the Kconfig menu *ESP32 eUICC*: set them in
`firmware/esp32/<chip>/sdkconfig.defaults` (`CONFIG_EUICC_IO_GPIO=...`) and rebuild. On the
ESP32-S3, modules with octal PSRAM (N16R8, N8R8) use GPIO33–37 for it, so do not move
the SIM pins there. On the ESP32-C6 avoid the strapping pins (GPIO4, 5, 8, 9, 15),
its USB pins (GPIO12/13: the console), UART0 (GPIO16/17: the ROM's boot messages) and the module's flash pins
(GPIO24–30). The C6's PCNT samples CLK with its 40 MHz APB clock (the S3's: 80 MHz),
so the measured frequency is reliable up to about 10 MHz; readers and phones use
1–5 MHz.

## Voltage levels: read this first

ESP32-S3 and ESP32-C6 GPIOs are **3.3 V only and not 5 V tolerant**.

| Terminal class | VCC | Direct connection to ESP32 |
|---|---|---|
| A | 5 V | **No**: will damage the ESP32 (I/O pull-up goes to 5 V) |
| B | 3 V | Yes |
| C | 1.8 V | Unreliable: 1.8 V is below the ESP32's V_IH (0.75 × 3.3 V) |

The default ATR advertises **class B only** (`CONFIG_EUICC_CLASS_IND=0x02`). Phones
start the card at 1.8 V, read the ATR, and then re-activate it at 3 V. Many USB
readers do the same; some start at 5 V, so check yours with a multimeter or
scope first.

For robust operation with any terminal, use a level translator between SIM
contacts and the ESP32. Use an open-drain-friendly bidirectional one for I/O
(e.g. NXP NVT2003 / PCA9306, TI TXS0102). CLK and RST can use a simple
unidirectional buffer (e.g. 74LVC1T45 powered from SIM VCC on the A side). Then you may also
advertise class C (`CONFIG_EUICC_CLASS_IND=0x06`).

## Using it as a phone's SIM

The phone (or modem) is just another ISO 7816 terminal. Nothing in the phone
needs to change.

1. **Adapter.** Use a SIM extender / "SIM test board": a thin flex PCB whose
   tongue has nano-SIM (or micro/mini) contacts and goes into the tray, with the
   other end broken out to pads or a pin header outside the phone. Close the tray
   carefully so the flex is not cut. Wire RST/CLK/I/O/GND as in the table above;
   C1 (VCC) only goes to the level translator's reference, never to the ESP32's
   supply.
2. **Power.** Power the ESP32-S3 board from USB (a power bank works). The SIM
   slot delivers only a few mA, and the phone may switch VCC off when it thinks
   no card is present.
3. **Voltage.** Phones power the card at **1.8 V** first (class C) and fall back
   to 3 V only if the ATR does not list class C. With the default ATR (class B
   only) most phones re-power the card at 3 V, and a direct connection then works.
   Confirmed: an iPhone 13 Pro (iOS 27.2.1) works wired directly.
   Some phones only do 1.8 V. For those, use a level translator (below) and set
   `CONFIG_EUICC_CLASS_IND=0x06` (B+C).
4. **Timing.** Phones clock the SIM at 3.25–5 MHz, sometimes stop the clock
   (clock stop is not offered in the ATR), and use PPS. Keep the wires short; a
   100 Ω series resistor on CLK and I/O helps.
5. **What the phone does.** ATR → PPS → TERMINAL PROFILE → SELECT MF/EF.DIR →
   USIM (and ISIM on a logical channel) → PIN status → reading
   IMSI/AD/UST/… → AUTHENTICATE with the network → STATUS polling.
   Everything comes from the *enabled* profile. With no profile enabled, the card
   presents a built-in dummy profile: a USIM that no network knows. The phone shows
   "No Service" but offers the SIM Toolkit menu, so you can enable a profile or
   turn on Bluetooth from there. Its LPA can reach the ISD-R either way. Without
   the dummy (`stk off`, or `EUICC_DUMMY_PROFILE` off), the phone sees a card
   without a USIM ("No SIM" / "SIM not provisioned").
6. **Network.** The profile decides whether you get service. TS.48 test profiles
   (USIM test algorithm) attach only to network simulators and test networks.
   For your own test network (Open5GS/free5GC + srsRAN, Amarisoft, …) build a
   profile with your IMSI/Ki/OPc (`tools/make_profile.py`), check it with
   `tools/check_usim.py`, serve it from osmo-smdpp and
   download it with lpac (USB/BLE) or with the phone's LPA app. Commercial
   operators' SM-DP+ servers reject this card, because it carries SGP.26 *test*
   certificates.
7. **Managing it while it is in the phone.**
   * Over USB or BLE (NekokoLPA2), independent of the phone: separate logical
     channels. Profile switches are applied with REFRESH, so the phone re-reads
     the card.
   * From the phone's SIM Toolkit menu ("SIM Applications" on an iPhone):
     switch profiles, turn Bluetooth on/off, show or change its password.
   * Or with an LPA app on the phone itself (EasyEUICC/OpenEUICC, NekokoLPA2).
     Android checks the card's ARA-M rules. The default `*` (all apps) covers
     OMAPI. Carrier privileges need the app's exact certificate hash: `aram
     *,<sha1>` on the console, or `CONFIG_EUICC_ARAM_HASHES`.

## USB and Bluetooth

* ESP32-S3: the CCID reader uses the native USB port: GPIO19 (D−) and GPIO20
  (D+), the connector labelled "USB" on most DevKitC-1 boards. The console stays
  on UART0 ("UART" connector).
* ESP32-C6: no USB OTG, so no CCID reader. Its USB port (GPIO12 D−, GPIO13 D+:
  the connector labelled "USB" on the DevKitC-1) is the console and the
  flashing port (USB Serial/JTAG). The card also runs from a charger or power
  bank, without a USB host: the console's output is then dropped.
* BLE needs nothing external. The card advertises `BLE-eSIM-freeEUICC-xxxx` (or
  `9eSIMxxxxxx` with the 9eSIM protocol) while powered, whether or not a
  terminal is attached. `ble` on the console shows the name and password.
  `ble off` (or the phone's SIM Toolkit menu) stops advertising. The transmit
  power defaults to the lowest level, −24 dBm on the ESP32-S3 and −15 dBm on
  the ESP32-C6 (`ble txpower`, the menu, or `EUICC_BLE_TX_POWER`); raise it if
  the client is not next to the card.

## How the card side works

* **RST** low means the card is in reset. On every RST rising edge the firmware
  measures the CLK frequency with PCNT (1.5 ms window) and sets the UART to
  `f / 372` baud (F = 372, D = 1). It then sends the ATR, which ISO 7816-3 requires
  within 40,000 clock cycles.
* **I/O** uses UART1 at 8 data bits and even parity. The card sends 2 stop bits (12 etu
  per character, the character frame of T=0, and of T=1 as the ATR has no TC1) and
  receives with one: a T=1 terminal may send its characters 11 etu apart (an iPhone
  XR with an Intel modem does). The UART has one stop-bit setting for both directions, so it is set to 1,
  and its `DL1_EN` bit adds the second stop bit to what it sends. TX and RX are routed to the same GPIO
  through the GPIO matrix, and the pin is open-drain. Every byte the card sends
  also arrives on RX; the driver reads that echo back and discards it.
* **PPS**: the ATR offers TA1 = `0x96` (F = 512, D = 32), and T=1 after T=0. If the
  terminal sends PPS, the UART rate becomes `f·D/F` (up to f/16), and the session
  runs the protocol it chose; without a PPS it runs T=0.
* **Long operations** (ECDSA, flash writes) are covered by T=0 NULL procedure
  bytes (`0x60`), sent every WWT/4. In T=1 the card sends S(WTX request) blocks
  instead, every BWT/4, and reads the terminal's answers itself; while the card serves
  USB or BLE between commands, it does so once the terminal's next I-block has come.
* ISO 7816-3 error signalling (receiver pulls I/O low on a parity error) is not
  implemented. With clean wiring this does not matter.

## Bring-up checklist

1. Flash, open the console (UART0 at 115200 baud; the ESP32-C6: its USB port), and check the boot log shows
   `eUICC ready` with the card's EID, and the ATR.
2. Run `selftest`. Expect `selftest: core PASSED`.
   * There is no loopback test of the pin driver: check that the pins are free
     (no other circuit, no strapping/flash pins) and that the
     `CONFIG_EUICC_*_GPIO` options name them, then go on with a reader or phone.
3. Connect GND, then I/O, CLK and RST to the SIM test board, and insert it into
   a **3 V** reader or phone. The log shows the measured CLK, PPS and the
   commands (`log 3` for details).
4. `lpac chip info` via a PC/SC reader should print the EID.

## Troubleshooting

Use the serial console (UART0 at 115200 baud; the ESP32-C6: its USB port). `log 3` enables debug logs and
`status` shows the profiles and the last measured CLK.

| Symptom | Likely cause |
|---|---|
| `echo of N bytes late or missing` | I/O not connected to the configured GPIO, or the line is held low; once in a while, the echo held up (it is dropped when it comes: `N bytes of a late echo dropped`) |
| `ATR N µs after RST rose (the terminal waits M µs at most)` | the card answered a reset too late and the phone takes it for mute; right after the board starts it is expected (the phone raised RST before the board ran) |
| `CLK ... out of range` | CLK not connected, or a level problem (1.8 V CLK) |
| Phone says "no SIM", nothing is logged | RST not connected or inverted; check that RST goes high |
| ATR sent, then the terminal resets in a loop | baud mismatch: try `CONFIG_EUICC_TA1=0x11` (no PPS), check CLK wiring; a terminal that has trouble with T=1: `CONFIG_EUICC_T1=n` |
| Works in a reader but not in a phone | 1.8 V signalling: add a level shifter |

Configured ATR (default): `3B 9A 96 80 B1 FE 45 3F 02 82 80 31 E0 73 FE 21 1F 82 90 00 C9`
(T=0, T=1, T=15). With `CONFIG_EUICC_T1=n`, and on USB, Bluetooth and the console:
`3B 9A 96 80 3F 02 82 80 31 E0 73 FE 21 1F 82 90 00 C3`.

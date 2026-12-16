# Using the card

With a card reader, over USB or Bluetooth, with a test SM-DP+, with your own
network, and as a phone's SIM. Building and flashing:
[building.md](building.md); identity and Bluetooth settings:
[provisioning.md](provisioning.md).

## With a PC/SC card reader and lpac

Plug the SIM adapter into a USB smart-card reader and run [lpac] (default backend
is PC/SC):

```sh
lpac chip info                         # the EID, EUICCInfo2
lpac profile download -s testsmdpplus1.example.com -m TS48v5_SAIP2.3_NoBERTLV
lpac notification process -a -r        # send install notification to the SM-DP+
lpac profile list
lpac profile enable  <ICCID>
lpac profile disable <ICCID>
lpac profile delete  <ICCID>
```

## Over USB: built-in CCID reader

ESP32-S3 only: the ESP32-C6 has no USB OTG (manage it over Bluetooth, a reader
on its SIM contacts, or the console). Connect the ESP32-S3's native USB port to a PC. It shows up as a smart-card
reader with the eUICC inserted (`pcsc_scan`: "esp32-euicc ESP32 eUICC (SGP.26
test)" while it has the built-in SGP.26 identity, "ESP32 eUICC" once
provisioned; the USB serial number is the board's MAC address). lpac and every PC/SC tool work as with a
real reader, and NekokoLPA2's USB CCID reader support works too (Android OTG).
The SIM contacts stay usable at the same time: a phone can run on the enabled
profile while you manage the eUICC over USB.

The default VID/PID is `303A:8150` under Espressif's VID, a placeholder for
development. Set your own (`CONFIG_EUICC_USB_VID` / `CONFIG_EUICC_USB_PID`) before distributing anything.

**Linux (pcscd + libccid):** libccid only drives readers listed in its
`Info.plist`, so pcscd ignores this one ("No reader found") until its VID/PID is
added. Add one entry at the start of each of the three arrays, then restart pcscd:

```sh
P=/usr/lib/pcsc/drivers/ifd-ccid.bundle/Contents/Info.plist   # Debian/Ubuntu path
sudo cp $P $P.orig
#   <key>ifdVendorID</key>     <array> <string>0x303A</string> ...
#   <key>ifdProductID</key>    <array> <string>0x8150</string> ...
#   <key>ifdFriendlyName</key> <array> <string>ESP32 eUICC</string> ...
sudo systemctl restart pcscd
pcsc_scan -r      # 0: ESP32 eUICC [CCID] (288485868558) 00 00   (serial = the MAC)
```

A libccid upgrade overwrites the file. Also, Debian's pcscd only lets local,
active sessions use PC/SC (polkit): from an SSH session run lpac with `sudo`,
or add a polkit rule. With a second reader attached, pick the board with
`LPAC_APDU=pcsc LPAC_APDU_PCSC_DRV_IFID=<n>` (`lpac driver apdu list` shows the
numbers); Debian's lpac 2.3.0 crashes for any reader but the first, so use a
current lpac.

## Over Bluetooth (BLE-eSIM, 9eSIM, ESTKme, ESTKme RED, BeeSIM)

By default the card speaks **BLE-eSIM** and advertises `BLE-eSIM-freeEUICC-` + 4
hex digits of the BT MAC (a name has at most 23 characters, so the last 2 of the 6
are cut). NekokoLPA2 recognizes any name containing `BLE-eSIM`, so an unmodified
app lists the card. It asks for the password on the first connect;
`ble` on the console shows it. The app's hint says the default is the last six
digits of the EID, the convention of Linksfield cards. That does not hold here:
this card's default comes from the chip ID, because the SGP.26 EID is public.
Use `ble password` to pick your own. APDUs from BLE use their own logical channels,
like USB. The build default is the Kconfig choice `CONFIG_EUICC_BLE_PROTO_*`
(`_LINKLAN`, `_9ESIM`, `_ESTK`, `_ESTK_RED`, `_BEESIM`); at run time,
`ble protocol` sets the advertised protocols. With `ble protocol linklan,9esim`
the card shows up twice in a scan, once per protocol, and any app finds it in
the form it knows.

* **iOS:** NekokoLPA2 2.6.0 (build 607) on iOS 27.2.1 lists and connects to the
  card, on an iPhone that uses the same card as its SIM at the same time.
  (In source commit `7d4fc9f`, the iOS 18+ accessory picker did not declare
  `BLE-eSIM`; the released 2.6.0 app finds the card.)
* **9eSIM protocol** (`ble protocol 9esim`): the card is named `9eSIM` + 6 hex
  digits (`9eSIM1A2B3C`), the form NekokoLPA2 lists as a 9eSIM card, so an
  unmodified app finds it. `ble name 9esim` accepts only that form. A name of the
  earlier form (`ESP32-eUICC-` + 6 hex digits) stored on a board is advertised as
  `9eSIM` + its last 6 digits, with the same password.
* **ESTKme / ESTKme RED / BeeSIM** (`ble protocol estk`, `estkred`, `beesim`):
  NekokoLPA2 recognizes the default names (`ESTKme`, `ESTKme RED`, `BeeSIM` in
  the name) with no setup. There is no password to enter. On the board these
  have not been tried with the app yet; `tools/bleapdu_client.py --ble
  <address> --proto estkred` talks to the card the way the app does.

From a PC (Linux/BlueZ, `pip install bleak cryptography pycryptodomex`),
`tools/lpac_bridge.py --ble <address>` runs lpac over BLE-eSIM or 9eSIM. The
client sides are `tools/linklan_client.py` and `tools/nble_client.py`, ported
from NekokoLPA2. A name containing `BLE-eSIM` selects BLE-eSIM; otherwise use
`--ble-protocol`. `tools/bleapdu_client.py` (ESTKme, ESTKme RED, BeeSIM) shows the
ATR and the EID and sends APDUs; it does not bridge lpac.

```sh
tools/lpac_bridge.py --ble 28:84:85:86:85:5A --ble-password <password> --lpac lpac -- chip info
```

It needs a recent lpac: the stdio APDU backend of lpac 2.3.0 (Debian) gives up
right after `connect`. Some host controllers cannot make the connection
themselves; one Broadcom controller mislabels advertising reports during the
kernel's passive-scan connect, so BlueZ never connects. If so, create the link
first with `sudo hcitool lecc <address>`: the bridge then uses the existing
BlueZ connection.

## Test SM-DP+ (osmo-smdpp from pySim)

pySim ships `osmo-smdpp.py`, a test SM-DP+ that uses the same SGP.26 certificates
and serves the TS.48 test profiles in `smdpp-data/upp/` by matching ID (file name
without `.der`):

```sh
git clone https://gitea.osmocom.org/sim-card/pysim && cd pysim
pip install -r requirements.txt
./osmo-smdpp.py -H 0.0.0.0 -p 443          # TLS with the SGP.26 DP TLS cert
echo "127.0.0.1 testsmdpplus1.example.com" | sudo tee -a /etc/hosts
```

lpac does not verify the TLS certificate by default (`LPAC_HTTP_SSL_VERIFY`), so the
SGP.26 TLS certificate is accepted.

## A profile for your own network (Open5GS, free5GC, ...)

`tools/make_profile.py` (needs pySim) personalises a TS.48 profile with your
subscriber data:
* the ICCID and IMSI;
* MILENAGE with Ki/OPc, for both the USIM and the ISIM;
* EF.MSISDN;
* ISIM identities derived from the IMSI: IMPI `<imsi>@ims.mnc<mnc>.mcc<mcc>.3gppnetwork.org`,
  IMPU `sip:<imsi>@...` and `tel:<msisdn>`.

The TS.48 profiles use the test PLMN 001/01, so the network files fit IMSIs
`00101...` as they are. Serve the package from the SM-DP+ (osmo-smdpp: use
`smdpp-data/upp/<matchingId>.der`), then download and enable it with lpac. Before
moving the card to a phone, `tools/check_usim.py` reads the IMSI and runs a USIM
and an ISIM AUTHENTICATE with your Ki/OPc over the serial console:

```sh
tools/make_profile.py --pysim ~/pysim --csv 'msisdn,imsi,iccid,ki,opc' \
    --csv-line '1005,001010000000001,8900100000000000001,<ki>,<opc>' -o ~/pysim/smdpp-data/upp/MYNET-1005.der
lpac profile download -s testsmdpplus1.example.com -m MYNET-1005
lpac profile enable 8900100000000000001
tools/check_usim.py -p /dev/ttyUSB0 --ki <ki> --opc <opc> --imsi 001010000000001   # PROFILE OK
```

The package contains Ki and OPc, so keep it private. The check uses SQN index
31, so it does not consume the sequence numbers the network uses. A board
flashed with `flash_euicc.py` chains to the SGP.26 test CI, so osmo-smdpp's default
certificates work. A board with an identity from a PKI of your own
(`flash_euicc.py --pki`, `euicc_prov.py issue DIR`) needs an SM-DP+ that trusts that
PKI: copy `DIR/certs` to `pysim/smdpp-data/<name>` and start osmo-smdpp with
`-c <name>`.

On the network side (Open5GS), add the subscriber with the same IMSI, K and
OPc (type OPc, not OP), AMF 8000. Set the core and the RAN to PLMN 001/01, the
PLMN in the IMSI, so the phone sees its home network.

**SUCI concealment (5G SA).** The TS.48 profiles let the USIM calculate the
SUCI (services 124 and 125) with the null scheme, so the IMSI goes over the air
in the clear. To conceal it, give the profile the home network public keys
that your core uses. For Open5GS these are the `hnet` keys in `udm.yaml`, made
with `openssl genpkey -algorithm X25519` (profile A) or `openssl ecparam -name
prime256v1 -genkey -conv_form compressed` (profile B).

```sh
tools/make_profile.py ... --suci A:1:/etc/open5gs/hnet/curve25519-1.key \
    --suci B:2:/etc/open5gs/hnet/secp256r1-2.key [--routing-indicator 0] -o p.der
tools/check_usim.py -p /dev/ttyUSB0 --ki <ki> --opc <opc> --imsi <imsi> \
    --suci-key /etc/open5gs/hnet/curve25519-1.key
#   SUCI  suci-0-001-01-0-1-1-<ephemeral key, ciphertext, MAC>
#   ok    SUCI  profile A, key 1: decrypts to 001010000000001
```

The first `--suci` is the scheme the USIM uses. A key can also be given as the
public key in hex. `check_usim.py` decrypts the card's SUCI with the private
key, as the core's SIDF would, and compares it with the IMSI.

**OTA keys.** The TS.48 template's security domain has the published test key
sets for SMS-PP RFM and RAM (000102…0F), and `make_profile.py` keeps them unless
you give `--ota-key <32 hex digits>`: with the test keys, anyone who can send the
card an SMS-PP can read and write its files (and, with the Java Card runtime,
install applets: `tools/ota_ram.py` manages them from a PC with your key, as an
OTA server would: [javacard.md](javacard.md)).

## As the SIM of a phone (physical pins)

Yes, the ESP32 *is* the SIM: a phone talks to it over the SIM contacts exactly
as to a plastic card. You need three things. See
[hardware.md](hardware.md#using-it-as-a-phones-sim) for the details.

1. **A SIM-shaped adapter in the phone's tray.** A "SIM extender" / SIM test
   board is a flex PCB with nano-SIM contacts on one end and pads or a header on
   the other. Wire C2 RST, C3 CLK, C7 I/O and C5 GND to the ESP32 and leave C1
   VCC unconnected. Power the ESP32 from USB or a battery; the SIM slot cannot
   supply it.
2. **Level translation.** Phones start the SIM at 1.8 V and many stay there.
   With a bidirectional translator (e.g. TXS0102 / NVT2003 for I/O, a 74LVC1T45
   for CLK/RST, referenced to the SIM's VCC) you can advertise class B+C
   (`CONFIG_EUICC_CLASS_IND=0x06`). Without one, only 3 V phones work.
3. **A profile the network accepts.** The phone uses the *enabled* profile's
   USIM: IMSI, keys, MILENAGE or the TS.48 test algorithm. TS.48 profiles only
   attach to network simulators / test networks. For your own LTE/5G test network
   (e.g. Open5GS + srsRAN/Amarisoft), build a profile with your Ki/OPc
   (`tools/make_profile.py`, see [A profile for your own network](usage.md#a-profile-for-your-own-network-open5gs-free5gc-)),
   serve it from osmo-smdpp and download it. Commercial operator
   profiles cannot be downloaded: their SM-DP+ does not trust the SGP.26 test CI.

The phone then boots on the profile like on any SIM: ATR, PPS, TERMINAL
PROFILE, USIM selection, AUTHENTICATE, file updates. The ATR marks the card as an
eUICC (TB = `0x82`, logical channels), so the phone's LPA or an LPA app can
manage it in place:
* Android apps (EasyEUICC/OpenEUICC, NekokoLPA2) reach the ISD-R through OMAPI
  or carrier privileges, and Android checks the card's ARA-M rules. The default
  rules cover OMAPI for all apps (`*`) and give carrier privileges to the
  LPA apps of `community` (EasyEUICC, NekokoLPA / NekokoLPA2, ESTKme,
  eSIM.me: see ARA-M in [features.md](features.md)).
  Another app needs its exact signing-certificate hash: `aram *,community,<sha1>`
  on the console, or `CONFIG_EUICC_ARAM_HASHES`. NekokoLPA2 shows its hashes
  under "About ARA-M". `aram off` turns the ARA-M off (stored; `aram on`, or a
  factory reset, turns it on): a profile's own ARA-M applet, if it has one,
  then answers its AID.
* Or manage it over USB/BLE while it sits in the phone (above).

When a profile is enabled with `refreshFlag=true` (or from USB/BLE while a phone
is attached) and the terminal supports proactive commands, the eUICC issues
REFRESH (UICC reset) and the phone switches to the new profile. Otherwise it is
switched immediately.

## The SIM Toolkit menu

The card offers a SIM Toolkit menu to the phone it sits in. On an iPhone it is
under Settings → Mobile Service → (the line) → SIM Applications. On Android it
is the "SIM Toolkit" app.

```
freeEUICC-HW
  Switch profile       the installed profiles, "* " marks the enabled one;
                       choosing another enables it, then REFRESH resets the card
    No profile         disables the enabled profile; the dummy profile follows
  Bluetooth            title shows "Bluetooth: on" or "Bluetooth: off"
    Turn Bluetooth off / on
    Show name and password   of each advertised protocol
    Set password       GET INPUT: 4-32 characters (9eSIM: 6 hex digits), for the
                       first advertised protocol with a password
    New random password  8 digits (9eSIM: 6 hex digits), then shown
    Transmit power: -24 dBm   Default, or one of the radio's levels (S3: 16, C6: 13)
    Protocols: BLE-eSIM  the five protocols, "* " marks the advertised ones;
                       choosing one turns it on (at the end of the list, at
                       most 4) or off (at least one stays); a protocol without
                       a password is turned on with a warning
  Debug                only with CONFIG_EUICC_STK_DEBUG_MENU (trace.md)
    Version            the build: the commits of freeEUICC-HW, freeEUICC and rjcvm
                       ("-dirty": built with changes), as the console's `version`
    Card speed: 12.9 kbit/s, T=0  the SIM contacts' bit rate and protocol (T=0 or
                       T=1); chosen: F and D, the phone's clock, and the fastest the
                       card offers (TA1)
    Trace              the APDU trace
      Show trace status  the sinks and the counts
      Turn USB trace on / off
      Turn TCP trace on / off    (Wi-Fi builds, as the items below)
      TCP clients: any GET INPUT: the clients allowed, addresses or networks
                       ("192.168.1.0/24,10.0.0.5"); nothing: any
      UDP trace: off   GET INPUT: the PC's IPv4 address, "<ip>[:<port>]"; nothing: off
      Turn all traces off
      vpcd client: off  (builds with CONFIG_EUICC_VPCD_CLIENT) the phone uses the card
                       of a computer: a card in its reader, or the core
        Show vpcd client status  on/off, the computer's address, the connection
        Turn vpcd client on / off  without an address: GET INPUT of it
        Address: none  GET INPUT: the computer's IPv4 address, "<ip>[:<port>]", and
                       the relay on; nothing: none, and off
        Lend this card: off  GET INPUT: the boards that may use this card (addresses,
                       networks; "vpcd serve"); nothing: none
    Wi-Fi              (Wi-Fi builds) title "Wi-Fi: on" or "Wi-Fi: off"
      Show Wi-Fi status  on/off, the network, the board's address and MAC, the access
                       point's MAC (BSSID) and signal strength
      Turn Wi-Fi on / off
      Search networks  a scan (a few seconds), then the networks, the strongest
                       first; choosing one joins it (its password: GET INPUT;
                       without it, only an open one)
      Enter a network  GET INPUT: its name, then its password (nothing: open)
      Forget <network>
```

* **Profile switches** work like an LPA's enable (or disable) with refreshFlag:
  the enable/disable notifications are queued, and a profile whose policy
  forbids disabling it (PPR1) stays enabled. "No profile" is offered when the
  dummy profile is built in, because the dummy keeps the menu reachable. The labels are the nickname, else the
  profile name, else the ICCID.
* **Transmit power** defaults to the lowest level, −24 dBm (ESP32-C6: −15 dBm, its
  lowest; its levels are −15 to +20 dBm). A phone next to the
  card connects fine at that level, and the card is not seen far away. Choose a
  higher level if the phone or computer is further off. The build default is
  `CONFIG_EUICC_BLE_TX_POWER`. A change applies to advertising and to an
  open connection at once.
* **Debug** is off by default (`CONFIG_EUICC_STK_DEBUG_MENU`): whoever holds
  the phone could send the card's traffic, PINs and authentication data
  included, to a network of their choice, or have the phone use another SIM. It sets
  what the console's `trace`, `wifi` and `relay` set ([trace.md](trace.md)); the items that take text need a phone with
  GET INPUT. While the Wi-Fi scan runs the phone waits (the card sends NULL
  procedure bytes).
* **Bluetooth off** stops advertising and drops a connected client. It is stored,
  so it lasts across restarts. `ble on` on the console, or the menu, turns it on
  again.
* **When the menu is offered:** the card sets up the menu after the phone's
  TERMINAL PROFILE, if the phone supports SET UP MENU and SELECT ITEM. Most
  phones send that only after they find a USIM.
* **With no profile enabled**, the card presents a built-in **dummy profile** so
  that the phone still finds a USIM and offers the menu. You can then turn on
  Bluetooth, read its password, or enable an installed profile. The dummy is a
  USIM that no network knows:
  * the ICCID (`89999` + 13 digits + Luhn) and IMSI (test PLMN 001/01 + 10
    digits) are derived from the MAC with HMAC-SHA256, so they are fixed per
    board. 001/01 is used because iPhones treat MCC 999 as a non-public
    network. A test network on 001/01 (Open5GS, …) rejects the dummy as an
    unknown subscriber.
  * it uses MILENAGE with fixed keys, and the SPN is "No eSIM profile".

  The phone shows "No Service"; it may try a network and be rejected. The dummy
  lives in RAM only, LPAs do not list it, and enabling a real profile replaces
  it. `stk` on the console shows its ICCID and IMSI. It goes away with
  `stk off`, which sends a REFRESH if a phone uses the card. To leave it out of
  the build, use `EUICC_DUMMY_PROFILE`. The package is generated by
  `tools/gen_dummy_profile.py` from the TS.48 profile, keeping MF, TELECOM and
  USIM.
* **Turning it off:** `stk off` on the console (`euicc_prov.py -p <port> stk
  off`), and `stk on` turns it back on. The setting is stored, and
  `factory-reset` turns the menu on again. A phone that is showing the menu
  gets an update at its next poll: the menu of the enabled profile's toolkit
  applets, the card's standard one (with none, SET UP MENU with an empty item
  removes the menu, TS 102 223 6.6.7). With `stk off` and `aram off` the board is a
  standard eUICC: no menu, no dummy profile and no ARA-M of its own. To leave the menu out of the build, use
  `CONFIG_EUICC_STK_MENU`. Without BLE
  management, only "Switch profile" is offered.
* **Profiles with their own SIM Toolkit applets** (`uicc.toolkit`, with the Java
  Card runtime, see [Java Card applets](usage.md#java-card-applets)): their menu entries appear
  in a submenu named after the enabled profile, next to "Switch profile" and
  "Bluetooth":

  ```
  freeEUICC-HW
    Switch profile
    <profile name>       the toolkit applets' entries, in Menu Entries' list order
    Bluetooth
  ```

  Choosing an entry triggers its applet (EVENT_MENU_SELECTION, or the help
  request if the phone asks for help). The applet's proactive commands then go
  to the phone, and its responses go back to the applet. When applets change
  their entries, the card sends a new SET UP MENU after the session.
* **Security:** the menu shows and changes the Bluetooth password, so anyone who
  can use the phone can read it.

## Device Change (SGP.22 v3.1)

The eUICC side of the old device is implemented: AuthenticateServer with
`ctxParamsForDeviceChange`, PrepareDeviceChange, VerifyDeviceChange (incl.
encrypted DeviceChangeData and deletion of the old profile) and
VerifySmdpResponse. A v3 LPA and a v3 SM-DP+ with Device Change are needed to use
it. lpac and osmo-smdpp do not implement Device Change yet, so the feature is
tested against the SM-DP+ emulation in `host/tests/rsp_e2e.py`. Operator "eSIM
Quick Transfer" (Apple, Google) additionally uses operator entitlement servers
(GSMA TS.43) and the vendor's own cloud, which are outside the eUICC.

## Java Card applets

The Java Card runtime is [rjcvm](../freeEUICC/rjcvm/README.md): a
host-independent Java Card 3.0.x runtime (VM, API natives, GlobalPlatform card
content management, the ETSI / 3GPP UICC toolkit, file access and SUCI APIs),
kept in its own repository (<https://github.com/cyyself/rjcvm>) and mounted as
freeEUICC's git submodule `rjcvm/`. The builds use it when it is checked out (`git
submodule update --init --recursive`); without it, or with
`FREEEUICC_NO_JAVACARD=1` in the environment, the card has no applets. The card
implements the runtime's `Host` trait (`freeEUICC/crates/freeeuicc/src/javacard/mod.rs`, through the
`freeEUICC/crates/rjcvm` crate); the details, the applets in profiles and RAM over OTA
are in [freeEUICC's javacard.md](../freeEUICC/docs/javacard.md), this repository's
tools and tests for them in [javacard.md](javacard.md).

[lpac]: https://github.com/estkme-group/lpac
[NekokoLPA2]: https://github.com/iebb/NekokoLPA2

# Features

What the board adds to the card, what it does not, and the specifications it
follows. The card itself, the UICC, USIM / ISIM, SGP.22 RSP, profile packages,
OTA, Device Change and the Java Card applets, is freeEUICC's: [its
features](../freeEUICC/docs/features.md). How to use each part:
[usage.md](usage.md).

## Implemented

* **ISO 7816-3 card side** on GPIOs: RST interrupt, CLK measured with PCNT, UART on
  one open-drain I/O pin. ATR, PPS (up to F=512/D=32), T=0 procedure bytes,
  61xx/6Cxx/GET RESPONSE, NULL bytes during long operations.
* **T=1**, the block protocol, if the terminal selects it with a PPS (the ATR offers
  T=0 first, then T=1 with IFSC 254, BWI 4, CWI 5 and the LRC): chaining both ways,
  S(IFS), S(RESYNCH), S(ABORT), recovery with R-blocks, S(WTX) during long
  operations. The response data comes with the status word; data beyond Le waits
  for GET RESPONSE (`61xx`). Short APDUs only. Turning `CONFIG_EUICC_T1` off (it is
  on by default) takes T=1 out of the ATR.
* **The card**: freeEUICC (the `freeEUICC/` submodule), a test eUICC (GSMA
  SGP.22 with the SGP.26 test PKI): [its features](../freeEUICC/docs/features.md),
  [its Java Card runtime](../freeEUICC/docs/javacard.md). The board's build
  options set its default SM-DP+ and root SM-DS (`CONFIG_EUICC_DEFAULT_SMDP`,
  `CONFIG_EUICC_ROOT_SMDS`: freersp's `smdp-sgp26.rsp.cyyself.name` and
  `smds-sgp26.rsp.cyyself.name`, SGP.26 test CI).
* **SIM Toolkit menu** (ETSI TS 102 223) for the phone that uses the card: switch
  the enabled profile, turn Bluetooth on/off, show the Bluetooth name and
  password, set a password or make a random one. See
  [The SIM Toolkit menu](usage.md#the-sim-toolkit-menu).
  With the menu off (`stk off` on the console) the profile's toolkit applets
  keep their standard menu, and the card is a standard eUICC once ARA-M is off
  too (`aram off`).
* **Dummy profile** (`CONFIG_EUICC_DUMMY_PROFILE`, on by default): while no
  profile is enabled, the card presents a profile with the board's own ICCID
  and IMSI, so a phone shows the SIM Toolkit menu (it goes with the menu).
* **Persistence** in a dedicated NVS partition, the card's storage: profiles,
  file systems, counters, notifications and the board's settings.
* **Several terminals at once**: the SIM contacts (phone / reader) are the
  card's terminal, USB and BLE its two host interfaces, each with its own
  logical channels, STORE DATA and GET RESPONSE state, and PIN verification
  state. A profile switch requested over USB/BLE while a phone uses the card
  is applied with REFRESH.
* **USB CCID reader** (USB CCID 1.1, short-APDU level, on the native USB port
  through TinyUSB): PC/SC sees a reader with a card inserted, so lpac or
  NekokoLPA2's USB reader support work unchanged. On Linux, libccid has to be
  told about the reader's VID/PID once (see [Over USB](usage.md#over-usb-built-in-ccid-reader)).
* **BLE management**: a NimBLE GATT server with the protocols NekokoLPA2 speaks.
  Up to four of them are advertised at the same time, each as its own BLE
  device: its own advertising set (BLE 5, legacy PDUs so every phone sees it),
  name and address. The first protocol of the list (the primary) keeps the
  board's public address; the others get a static random address derived from
  it. A connection belongs to the protocol whose advertisement the phone
  connected to, and only that protocol's GATT service works on it. One
  connection at a time; nothing is advertised while it lasts.
  * **BLE-eSIM** (Linksfield/Linklan cards; the default), advertised as
    `BLE-eSIM-freeEUICC-xxxx`, Nordic UART service. It uses a password-authenticated
    handshake (HMAC-SHA256) and an AES-CCM session, with an APDU bridge (open
    channel, transmit, close). The default password is derived from the chip's
    eFuse unique ID.
  * **9eSIM**, advertised as `9eSIM` + 6 hex digits (`9eSIM1A2B3C`), Nordic UART
    service. It uses a 3DES challenge/response and framed APDUs with checksum.
    It supports the mode and ping vendor commands and rename/password change.
  * **ESTKme**, advertised as `ESTKme-freeEUICC-xxxxxx`, service `4553` (write
    `6D65`, notify `544B`): `cmd | length | data` messages for claim, power on
    (the ATR) and APDUs.
  * **ESTKme RED**, advertised as `ESTKme RED freeEUICC-xx`, the same service
    with USB CCID messages: IccPowerOn/Off, GetSlotStatus, XfrBlock,
    parameters.
  * **BeeSIM**, advertised as `BeeSIM-freeEUICC-xxxxxx`, service `AE30` (write
    `AE01`, notify `AE02`): APDUs in `total | index | data` frames, plus its
    power and reset commands. Its firmware-update check gets an error, so the
    app cannot try to update the card.

  ESTKme, ESTKme RED and BeeSIM have **no password and no encryption**: while
  one of them is advertised, anyone in range can manage the eUICC (download,
  enable, delete profiles). None of them is advertised unless you add it
  (`ble protocol`).
* **Provisioning** over the serial console (`tools/euicc_prov.py`):
  * the eUICC identity: one to four credential sets of CI, EUM and eUICC
    certificate plus the private key. The key can be generated on the card. The
    EID is the one in the eUICC certificate, for example derived from the
    board's MAC;
  * the BLE protocol, name and password.
* **ARA-M** (GlobalPlatform SE Access Control): access rules for Android apps,
  so phone-side LPA apps can open the ISD-R through OMAPI / carrier privileges
  when the card is in a phone's SIM slot. The rules are configurable
  (`CONFIG_EUICC_ARAM_HASHES`, or the console command `aram`): SHA-1/SHA-256
  certificate hashes, `*` on its own for all apps, and `community` for the
  community signing keys of the open LPA apps. Each hash gets two rules, because
  Android reads them twice: a carrier-privilege rule (no AID-REF-DO, with
  PERM-AR-DO; telephony) and an OMAPI rule for all applications on the card
  (`4F 00`; the SecureElement service files rules without AID-REF-DO as
  carrier-privilege rules and opens no channel with them). `*` is an OMAPI rule
  for all apps on the ISD-R only (Android carrier privileges need the exact hash).
  The default is `*,community`. `community` stands for the signing keys of the
  Android LPA apps that manage removable eUICCs (from the Osmocom eUICC
  manual's "Known LPAd" list and NekokoLPA2's `BRANDING.md`):

  | App | Certificate SHA-1 |
  |---|---|
  | EasyEUICC, JMP SIM Manager | `2A2FA878BC7C3354C2CF82935A5945A3EDAE4AFA` |
  | NekokoLPA, NekokoLPA2 Community (the published community key) | `C47350C7BA682B34A3E584A0D58463EA42B1AD73` |
  | NekokoLPA2 Standard (Google Play) | `D1C0F48B370E74D4EA4770ED4C3CD70A3198D31F` |
  | NekokoLPA M | `114514191909BEEF280CA91DE875403B03999682`, `65D0571854AFEC519A90F92D7C5D8CF8148DA373` |
  | ESTKme | `6666666666A2BD0BAF0A822766B4F6522500A655` |
  | eSIM.me | `8D48ECFAF44C5752145EE28B3EB7429CC6627E98` |

  OpenEUICC is a privileged system app and needs no rule. Other apps' keys
  are added by value, e.g. `aram *,community,<sha1>` (`apksigner verify
  --print-certs app.apk` prints an app's hash). The `C47350…` keystore is
  public, so any app signed with it gets the rules; set a list without
  `community` to leave it out.

## Not implemented

* What the card does not implement: [freeEUICC's list](../freeEUICC/docs/features.md#not-implemented).

## Security notes

* **Storage:** all card state is stored unencrypted in the NVS partitions, with
  no flash encryption or secure boot: profiles, keys and a provisioned eUICC
  private key. Anyone with the board can read it.
* **BLE-eSIM:**
  * the protocol encrypts each reply with the nonce of its request (AES-CCM).
    That is the vendor's design, kept for compatibility, and it reuses the
    keystream between the two;
  * the default password has 6 digits, and the card allows 3 attempts per
    connection; set a longer one with `ble password`.
* **9eSIM:** the 9eSIM protocol has no encryption, and its default password
  follows from the advertised name.
* **ESTKme, ESTKme RED, BeeSIM:** no authentication and no encryption at all
  (the protocols have none): advertise them only where nobody else is in
  range, and remove them afterwards (`ble protocol linklan`).
* **OTA keys:** a profile made from a TS.48 template keeps its published SMS-PP
  key sets (RFM and RAM) unless `make_profile.py --ota-key` replaces them
  ([freeEUICC](../freeEUICC/docs/features.md#security-notes)).

## Specifications used

* The card's: [freeEUICC](../freeEUICC/docs/features.md#specifications-used)
* ISO/IEC 7816-3 (the card side of the SIM contacts: ATR, PPS, T=0, T=1)
* GlobalPlatform Secure Element Access Control v1.1 (ARA-M)
* USB CCID 1.1; the BLE-eSIM (Linklan), 9eSIM, ESTKme, ESTKme RED and BeeSIM BLE
  protocols as implemented by NekokoLPA2

[lpac]: https://github.com/estkme-group/lpac
[NekokoLPA2]: https://github.com/iebb/NekokoLPA2

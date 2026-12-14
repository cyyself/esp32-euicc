# Features

What the card implements, what it does not, and the specifications it follows.
How to use each part: [usage.md](usage.md).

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
* **UICC (ETSI TS 102 221)**: 8 logical channels (MANAGE CHANNEL), SELECT by
  FID/path/AID (partial), READ/UPDATE BINARY (incl. SFI), READ/UPDATE/SEARCH
  RECORD, INCREASE, STATUS, ACTIVATE/DEACTIVATE, VERIFY/CHANGE/DISABLE/ENABLE/
  UNBLOCK PIN, TERMINAL PROFILE/CAPABILITY, ENVELOPE, FETCH/TERMINAL RESPONSE
  (REFRESH after a profile switch).
  * The record pointer behaves as on the commercial reference card: next /
    previous READ or UPDATE RECORD moves it; absolute mode leaves it; a
    successful SEARCH RECORD sets it to the first record found.
  * **BER-TLV files**: RETRIEVE DATA and SET DATA (11.3) with the tag list
    (`5C`), several blocks each way (`62F1`), replace, delete and `6A84` when
    full.
  * Answers as a commercial SGP.26 test eUICC gives them (compared with
    `tools/euicc_probe.py`). Examples:
    * commands of one class only: `6D00` for CLA `00` with TERMINAL PROFILE,
      ENVELOPE, FETCH, STATUS, GET IDENTITY etc., and for CLA `80` with the
      ISO commands;
    * VERIFY without data: the retry counter (`63Cx`) unless verified in this
      session;
    * the PIN status template lists application PINs before local PINs;
    * an ADF's FCP has its FID;
    * `6A81` when no logical channel is free.
* **SIM Toolkit menu** (ETSI TS 102 223) for the phone that uses the card: switch
  the enabled profile, turn Bluetooth on/off, show the Bluetooth name and
  password, set a password or make a random one. See
  [The SIM Toolkit menu](usage.md#the-sim-toolkit-menu).
* **Access control**: security attributes are enforced from EF.ARR (expanded
  format: always/never, PIN/ADM key references, OR/AND templates; command-header
  rules such as INCREASE). The PIN status template is built from the profile's
  PINs: global PINs, and local PINs per ADF (USIM and ISIM each have their own
  PIN2). PIN attributes from SAIP are honoured (enabled, change allowed,
  enable/disable allowed).
* **ISD-R (SGP.22 ES10a/b/c)** over STORE DATA: GetEuiccInfo1/2, GetEID,
  GetEuiccChallenge, AuthenticateServer, PrepareDownload, LoadBoundProfilePackage,
  CancelSession, GetProfilesInfo, Enable/Disable/DeleteProfile, SetNickname,
  eUICCMemoryReset, Get/SetDefaultDpAddress (EuiccConfiguredAddresses),
  ListNotification, RetrieveNotificationsList, RemoveNotificationFromList, GetRAT.
  LoadCRL is answered with an error.
  * eUICCMemoryReset generates the delete notifications of each deleted profile
    (SGP.22 5.7.19), keeps other profiles' pending notifications, and sends a
    REFRESH if the enabled profile was deleted.
  * A failed PrepareDownload verification ends the RSP session (SGP.22 5.7.5).
  * **LoadCRL** (SGP.22 v2 5.7.12, `crlSupport`). CRLs signed by the eUICC's
    CI are verified with the CI key named by their authority key identifier.
    * Full, partitioned (with `missingParts`) and delta CRLs (with
      `removeFromCRL`) are supported, and a fresher CRL is kept.
    * A newer partitioned CRL is staged: until all its parts are loaded, the
      previous one stays in force too.
    * A CRL with an unknown critical extension is refused
      (`invalidCRLFormat`).
    * AuthenticateServer and PrepareDownload refuse a revoked SM-DP+
      certificate (`invalidCertificate`).
  * **Profile Policy Rules:** EUICCInfo2 lists PPR1 in
    `forbiddenProfilePolicyRules` while an Operational Profile is installed.
    StoreMetadata refuses PPRs without a Profile Owner, and PPR1 next to an
    Operational Profile (`pprNotAllowed`).
  * Responses follow a commercial SGP.26 test eUICC where the specifications
    leave room (compared with `tools/euicc_probe.py`). Examples:
    * the ISD-R FCI carries the `E0` template (lowestSvn, euiccConfiguration);
    * the RAT has `consentRequired`;
    * unknown ES10 tags give `6A88`, an empty STORE DATA gives `6700`, and GET
      DATA on the ISD-R gives `6982`;
    * the GlobalPlatform issuer security domain (`A000000151000000`) is
      selectable;
    * the default SM-DP+ is `smdp-sgp26.rsp.cyyself.name` and the root SM-DS
      `smds-sgp26.rsp.cyyself.name` (freersp's, SGP.26 test CI; `CONFIG_EUICC_DEFAULT_SMDP`,
      `CONFIG_EUICC_ROOT_SMDS`).
* **RSP crypto**: SM-DP+ certificate chain checks against the SGP.26 CI, ECDSA
  (TR-03111 r‖s), ECKA-DH + X9.63 KDF, BSP/SCP03t (AES-CBC, CMAC chaining,
  ReplaceSessionKeys), signed ProfileInstallationResult and notifications.
* **Profile package interpreter (TCA/SIMalliance SAIP 2.x/3.x)**: header, MF, CD,
  TELECOM, USIM, OPT-USIM, ISIM, OPT-ISIM, **CSIM, OPT-CSIM**, PHONEBOOK,
  GSM-ACCESS, DF-5GS, DF-SAIP, … templates (generated from the SAIP section 9
  tables), GenericFileManagement, PIN/PUK and AKA parameters, security domain
  key sets and RFM instances. Linked EFs and **linked DFs** (`linkPath`;
  `dfLinkSupport` declared, as the commercial card): a DF link shows the files
  of its DF.
* **Authentication**: MILENAGE with configurable r/c constants, **TUAK** (3GPP
  TS 35.231), and the 3GPP TS 34.108 *USIM test algorithm* used by the GSMA
  TS.48 test profiles; 3G and GSM contexts.
  * **TUAK** supports 128- and 256-bit keys, RES of 32–256 bits, MAC of 64–256
    bits, 256-bit CK/IK, and several Keccak iterations (SAIP `algorithmOptions`,
    `numberOfKeccak`). It is checked against the TS 35.233 test sets.
  * SQN checking with AUTS resynchronisation and the SAIP `sqnOptions`: AK not
    used, wrap around, delta, age limit.
  * `authCounterMax`: AUTHENTICATE answers `6F00` once the profile's limit is
    reached.
  * **Durable AKA state**: the accepted SQNs and the authCounterMax count go to
    a small per-profile record before the answer leaves the card (a power
    loss cannot roll them back, so an AUTN cannot be replayed); the file
    system itself is written back after 3 s idle.
  * **GBA_U** (TS 31.102 / 31.103 7.1.2.4) for a USIM with service 68 or an
    ISIM with service 2:
    * bootstrapping returns RES and keeps Ks = CK‖IK in the card, with RAND
      in EF.GBABP;
    * NAF derivation returns Ks_ext_NAF (TS 33.220 Annex B KDF) and records
      the NAF_Id and B-TID in EF.GBANL;
    * without the service: `9864`, as the commercial card. MBMS and other
      contexts: `6A86`.
* **SUCI calculation by the USIM** (GET IDENTITY, 3GPP TS 31.102 7.5): with
  services 124 and 125, the USIM conceals the IMSI with ECIES profile A
  (X25519) or B (P-256) per TS 33.501 Annex C, or with the null scheme.
  * The parameters come from SAIP's EF.SUCI_Calc_Info_USIM (DF.SAIP) and
    EF.Routing_Indicator.
  * As SAIP 12.2 requires, the card uses the first supported scheme of the list,
    and the null scheme when no key is associated with it. A key list with
    broken framing, a compressed profile B key, or missing EF.AD /
    EF.Routing_Indicator are errors, not a fallback to the null scheme.
  * `make_profile.py --suci` sets it up for your core's keys, and
    `check_usim.py --suci-key` checks it, see
    [A profile for your own network](usage.md#a-profile-for-your-own-network-open5gs-free5gc-).
* **Remote File Management over SMS-PP** (ETSI TS 102 225/226, 3GPP TS
  31.115/31.116): ENVELOPE SMS-PP data download carrying SCP80 command packets,
  with 3DES and AES key sets from the profile's security domain.
  * Each packet's TAR is resolved to an RFM instance; the instance's minimum
    security level is enforced, as are the cryptographic checksum, ciphering and
    the counter (no replay, written to flash before the script runs).
    Redundancy check and digital signature (SPI b2b1 `01`/`11`) are refused,
    never treated as unprotected.
  * The command script (compact or expanded format) runs in the instance's
    default ADF with its access domain (TS 102 226 8.2.1.3.2.5): `00` full
    access except NEVER, `02` the key references of the ADD bitmap, `FF` no
    access. Other domains are refused at installation, independently of the
    terminal's PIN states. A file whose EF.ARR rule cannot be resolved is not
    accessible.
  * Script processing follows TS 102 226 4 / 5: an error halts the list,
    warnings and procedure bytes do not. In the compact format a case 4
    command answers `61xx` and a GET RESPONSE in the script returns its data
    (Le bytes of it, with `61xx` again for the rest); in the expanded format every C-APDU with Le gets its R-APDU. Data cut to
    fit the PoR is marked `62F1`. A script has its own PIN verification state,
    separate from the terminal's.
  * **Remote Application Management** (TS 102 226 6, GlobalPlatform 2.2
    chapter 11, TAR `000000`, card content management): part of the Java Card
    runtime (`freeEUICC/rjcvm/`). Without it, the commands of a RAM script answer
    `6D00`.
  * A secured PoR (CC, ciphered) is returned in the ENVELOPE response, or,
    when SPI2 asks for it, sent by SMS-SUBMIT: a SEND SHORT MESSAGE to the
    sender.
  * Concatenated SMS (up to 8, 8- or 16-bit reference, in any order) carry
    longer scripts. The intermediate ENVELOPEs are acknowledged, and the last
    one answers with the PoR.
  * A command packet for a toolkit applet's TAR goes to the applet (with the
    Java Card runtime).
* **Persistence** in a dedicated NVS partition: profiles, file systems (EF updates
  such as LOCI/SMS are written back after 3 s idle), PIN/OTA counters (a failed
  PIN attempt and an OTA counter are written at once, before the answer),
  notifications and settings.
* **Several terminals at once**: the SIM contacts (phone / reader), USB and BLE
  each get their own logical channels, STORE DATA and GET RESPONSE state, and
  PIN verification state. A profile switch requested over USB/BLE while a phone
  uses the card is applied with REFRESH.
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
    `BLE-eSIM-ESP32-xxxxxx`, Nordic UART service. It uses a password-authenticated
    handshake (HMAC-SHA256) and an AES-CCM session, with an APDU bridge (open
    channel, transmit, close). The default password is derived from the chip's
    eFuse unique ID.
  * **9eSIM**, advertised as `9eSIM` + 6 hex digits (`9eSIM1A2B3C`), Nordic UART
    service. It uses a 3DES challenge/response and framed APDUs with checksum.
    It supports the mode and ping vendor commands and rename/password change.
  * **ESTKme**, advertised as `ESTKme-ESP32-xxxxxx`, service `4553` (write
    `6D65`, notify `544B`): `cmd | length | data` messages for claim, power on
    (the ATR) and APDUs.
  * **ESTKme RED**, advertised as `ESTKme RED ESP32-xxxxxx`, the same service
    with USB CCID messages: IccPowerOn/Off, GetSlotStatus, XfrBlock,
    parameters.
  * **BeeSIM**, advertised as `BeeSIM-ESP32-xxxxxx`, service `AE30` (write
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
* **SGP.22 v3.1 Device Change** (section 3.11.1, the old-device side of "eSIM
  transfer"):
  * AuthenticateServer with `ctxParamsForDeviceChange` (ICCID check, invalidIccid).
  * ES10b.PrepareDeviceChange (`smdpSigned4` → `euiccSigned3`, hashCc,
    otPK.EUICC.KAeac), ES10b.VerifyDeviceChange (`smdpSigned5`, plain or
    **encrypted DeviceChangeData** via BSP, deleteOldProfile with
    profileNotInDisabledState retry, Delete Notification for Device Change
    created last) and ES10b.VerifySmdpResponse (delayed Device Change).
  * `deviceChangeConfiguration` (BF20) is kept in the profile metadata and returned
    by GetProfilesInfo. EUICCInfo2 sets deviceChangeSupport and
    encryptedDeviceChangeDataSupport.
* **Java Card runtime** (optional: rjcvm, freeEUICC's `rjcvm/` submodule, see
  [Java Card applets](usage.md#java-card-applets)): a Java Card 3.0.x classic VM with
  the UICC toolkit API (ETSI TS 102 241 `uicc.toolkit`, `uicc.access`,
  `uicc.system`), the USIM toolkit and SUCI interfaces (3GPP TS 31.130) and
  GlobalPlatform card content management, for the applets of SAIP
  `application` PEs (installed by the card, `freeEUICC/crates/freeeuicc/src/javacard/mod.rs`) and RAM
  over OTA. Built without it, the card has
  no applets: an optional `application` PE is skipped with a warning, a
  `mandated` one fails the installation, and RAM scripts answer `6D00`.

## Not implemented

* Java Card: see [rjcvm/docs/features.md](../freeEUICC/rjcvm/docs/features.md).
* SGP.22 v3 apart from Device Change: RPM, MEP, CRL stapling, signed SM-DS, …
  The card stays a v2.2.2 eUICC towards v2 tools: EUICCInfo1 has no v3 fields
  (v2 decoders such as osmo-smdpp reject them), and the Device Change bits are
  only in EUICCInfo2.
* CDMA authentication (CAVE: the CSIM files exist, but there is no RUN CAVE).
* MBMS and EAP authentication; a GBA-U applet API (Ks_int_NAF is derived but
  not offered to applets); Ks is lost on a restart (the terminal bootstraps
  again).
* The CRL store of earlier firmware layouts is migrated. The toolkit registry
  and the applet access domains of the C firmware's layouts are not: after
  such an upgrade, installed toolkit applets lose their menu entries, events
  and file access domains until their profile is downloaded again.
* The 5G NSWO SUCI context, and SUCI for non-IMSI SUPIs (NAI).
* SGP.32 (eIM).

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
  key sets (RFM and RAM) unless `make_profile.py --ota-key` replaces them.

## Specifications used

* GSMA SGP.22 v2.x – RSP Technical Specification (ES10 ASN.1 as in pySim `rsp.asn`)
* GSMA SGP.22 v3.1 – Device Change (3.11.1, 5.7.13, 5.7.26–5.7.28; ASN.1 as in NekokoLPA2)
* Java Card 3.0.5 Virtual Machine / API specifications (CAP and export file formats)
* GlobalPlatform Secure Element Access Control v1.1 (ARA-M)
* USB CCID 1.1; the BLE-eSIM (Linklan), 9eSIM, ESTKme, ESTKme RED and BeeSIM BLE
  protocols as implemented by NekokoLPA2
* GSMA SGP.26 v1.5 / v3.0.2 – RSP Test Certificates Definition (+ certificate package)
* TCA eUICC Profile Package: Interoperable Format (PE_Definitions 3.3.1, section 9 templates)
* GSMA TS.48 – Generic eUICC Test Profile
* ETSI TS 102 221, ISO/IEC 7816-3/-4, 3GPP TS 31.102, 33.102, 35.206/35.208, 34.108
* ETSI TS 102 223 (CAT), TS 102 241 (UICC API: toolkit, access), TS 102 225/226 (OTA, RFM,
  install parameters); 3GPP TS 31.115/31.116, TS 31.130 (USIM API: USAT)
* 3GPP TS 33.501 Annex C (SUCI, ECIES profiles A/B) and TS 31.102 7.5 (GET IDENTITY)
* 3GPP TS 35.231/35.232/35.233 (TUAK and its test data); RFC 5280 (CRLs)
* 3GPP TS 31.103 and TS 33.220 Annex B (GBA_U bootstrapping and NAF key derivation)
* GlobalPlatform Card Specification 2.2 chapter 11 and ETSI TS 102 226 6 (RAM: card
  content management over OTA)
* 3GPP TS 23.041 (cell broadcast pages) for the USIM toolkit's CB triggering

[lpac]: https://github.com/estkme-group/lpac
[NekokoLPA2]: https://github.com/iebb/NekokoLPA2

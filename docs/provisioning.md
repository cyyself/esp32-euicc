# Provisioning

The serial console is the provisioning interface. Whoever can reach the board's
UART can change its identity, so physical access is the authorization.
`tools/euicc_prov.py` (needs `cryptography` and `pyserial`) drives it.

## Identity

By default the card has the SGP.26 test identity. A provisioned identity
replaces it as a whole. It consists of one to four credential sets, each with a
CI, an EUM and an eUICC certificate plus the eUICC private key, all on one curve.
The EID is the eUICC certificates' subject `serialNumber`: SGP.22 binds the EID
to that certificate, so a new EID means a new eUICC certificate signed by an EUM
key you hold.

```sh
P=/dev/ttyUSB0
tools/euicc_prov.py -p $P id                 # current identity, MAC, EID
tools/euicc_prov.py -p $P issue              # key generated on the card, signed by the SGP.26 test EUM, EID = 89049032 + MAC
tools/euicc_prov.py -p $P issue --eid 89049032...   # or a given EID (within the EUM's EIN)
tools/euicc_prov.py pki-init mypki           # or your own test CI + EUM + SM-DP+ certificates
tools/euicc_prov.py -p $P issue mypki        # signed by mypki's EUM
tools/euicc_prov.py -p $P import --set ci.der,eum.der,euicc.der,sk.pem [--set ...]
tools/euicc_prov.py -p $P default            # back to the SGP.26 identity
```

* **Validation:** before storing, the card checks each set:
  * the chain: CI self-signed, EUM signed by the CI, eUICC signed by the EUM;
  * the certificate roles;
  * that the private key matches the eUICC certificate;
  * that the EID is 32 digits with valid check digits and the same in every set;
  * that the CIs are distinct.
* **Empty card required:** the identity only changes while the card holds no
  profiles and no pending notifications, because those belong to the credential
  set they were made with.
* **Several CIs:** the sets of one identity may come from different PKIs. The
  card lists every set's CI in EUICCInfo1/2 and uses the set of the CI the
  SM-DP+ picks. The SGP.26 test keys are public (`certs/sgp26-v3.0`), so one
  card can serve both SGP.26 test SM-DP+s and your own: keep the SGP.26 EID and
  add sets from a test PKI whose EUM may issue the SGP.26 EIN:

  ```sh
  tools/euicc_prov.py pki-init mypki --ein 89049032
  # eUICC certificates for the SGP.26 EID from mypki's EUM
  # (euicc_prov.make_euicc_cert), then:
  S=certs/sgp26-v3.0
  tools/euicc_prov.py -p $P import \
      --set $S/CERT_CI_ECDSA_NIST.der,$S/CERT_EUM_ECDSA_NIST.der,$S/CERT_EUICC_ECDSA_NIST.der,$S/SK_EUICC_ECDSA_NIST.pem \
      --set $S/CERT_CI_ECDSA_BRP.der,$S/CERT_EUM_ECDSA_BRP.der,$S/CERT_EUICC_ECDSA_BRP.der,$S/SK_EUICC_ECDSA_BRP.pem \
      --set mypki/eum/CERT_CI_ECDSA_NIST.der,mypki/eum/CERT_EUM_ECDSA_NIST.der,euicc_nist.der,sk_nist.pem \
      --set mypki/eum/CERT_CI_ECDSA_BRP.der,mypki/eum/CERT_EUM_ECDSA_BRP.der,euicc_brp.der,sk_brp.pem
  ```

  `host/tests/provisioning_test.py` checks such an identity against SM-DP+s of
  both PKIs.
* **The SGP.26 test EUM:** SGP.26 publishes the private key of its test EUM
  (EIN `89049032`) along with the certificates; `certs/sgp26-v3.0` has it. `issue`
  without a directory (and `flash_euicc.py`) signs with it, so a board gets an EID
  and a key of its own and still works with every SGP.26 test SM-DP+. The eUICC
  certificates it issues are written to `~/.esp32-euicc/boards`.
* **Your own test PKI:** `pki-init` writes the EUM with an EIN (EID prefix)
  constraint, as SGP.26 does; osmo-smdpp checks it. The default EIN is
  `89999000`: "country code" 999 is reserved in ITU-T E.164 and assigned to
  nobody, so these test EIDs cannot collide with GSMA's SGP.26 range (`89049032`)
  or with real ones. `--ein` picks another. It also writes SM-DP+
  certificates in osmo-smdpp's layout. Point osmo-smdpp at them with
  `cp -r mypki/certs pysim/smdpp-data/mypki` and `osmo-smdpp.py ... -c mypki`.
  Other test SM-DP+ servers trust only the GSMA test CI, so they only work with
  the SGP.26 identity.
* **The console commands underneath:** `prov begin`;
  `prov put <set> ci|eum|euicc|sk <hex>`; `prov keygen <set> nist|brp` (prints the
  public key); `prov commit`, `prov abort`, `prov default`.

## Bluetooth

`ble` shows the advertised protocols and each one's name and
password, and where each comes from. Without settings they come from the
hardware:
* the name is a protocol prefix plus 6 hex digits of the BT address;
* the BLE-eSIM password is 6 digits derived from the chip's eFuse unique ID,
  which is never transmitted. A password derived from the MAC would be public,
  because the BT address is broadcast;
* the 9eSIM default password is the name's last 6 characters reversed, as
  NekokoLPA2 derives it, also after a rename (that protocol's convention, not secret);
* ESTKme, ESTKme RED and BeeSIM have no password.

Protocols: `9esim`, `linklan`, `estk`, `estkred`, `beesim`. `name` and
`password` without a protocol apply to the primary one (the first of the list).

```sh
ble                                  # state, txpower, protocol list, the primary's name and
                                     # password, then "<protocol>.name" / ".password" of the others
ble on|off                           # off: no advertising, no connections (stored)
ble txpower <dBm>|-                  # -24 ... +18 in steps of 3, +20; default -24 (lowest)
ble protocol linklan,9esim,estkred|- # up to 4 at once, the primary first; "-" = the default
ble name [<protocol>] <name>|-       # 9eSIM: 9eSIM + 6 hex digits
ble password [<protocol>] <pw>|-     # BLE-eSIM: 4-32 characters; 9eSIM: 6 hex digits
stk                                  # SIM Toolkit menu: menu on|off, items, dummy profile ICCID/IMSI
stk on|off                           # stored; a phone showing the menu updates it at once
```

Changes are advertised at once when no client is connected, otherwise after the
connection ends. `factory-reset` restores the BLE defaults; the identity stays.

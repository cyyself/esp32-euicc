# Java Card: this card's runtime vs a commercial SGP.26 eUICC

`tools/jc_diff.py` runs the same applets (`host/testdata/javacard/src-jcshare`,
`src-jcdiff`, `src-jcpeer`, HelloToolkit) and APDUs on two cards and compares
the answers byte by byte.  The reference is a commercial SGP.26 test eUICC
(firmware 1.0.17, TS 102 241 9.2.0, GlobalPlatform 2.3) in a PC/SC reader; its
answers are in `host/testdata/javacard/jcdiff_commercial.json` (2026-11-26).

```sh
tools/jc_diff.py profile -o JCDIFF1.der              # the test profile (serve it from an SM-DP+)
tools/jc_diff.py run --pcsc Alcor -o card.json        # the profile enabled on the card in that reader
tools/jc_diff.py run --sim -o sim.json                # this card in the host simulator
tools/jc_diff.py run --sim --iface usb -o usb.json    # ... through its USB interface (as PC/SC on the board)
tools/jc_diff.py diff host/testdata/javacard/jcdiff_commercial.json sim.json
```

The load files declare the Java Card 2.2.2 API versions (framework 1.3, TS 102 241
Rel-9 uicc.toolkit 1.6); the applets use nothing newer.  On T=0 never let an applet
receive data on a command without Lc, and never throw ISOException(0x0000): the
commercial card (and its reader) hang.

## Results (95 steps)

What matches: short arithmetic incl. shifts and overflow, both switch forms,
virtual / interface / super calls, casts, array stores, exceptions (finally,
nested, the shared ISOException instance, reasons), Util semantics, transient
arrays across reselection and reset, OwnerPIN, SHA-256 / AES-128 known answers,
CBC chaining, APDU states and sending, uncaught exception status words, select
failure 6999, counters across instances.

The first runtime, in C, differed on 21 steps. Its behaviour, and this card's:

| # | Behaviour | Commercial card | C runtime | This card |
|---|-----------|-----------------|-----------|-----------|
| 1 | `JCSystem.getAppletShareableInterfaceObject`, interface calls between applets | works; the firewall throws SecurityException for the server's arrays (length, elements) and for the server writing the client's array; the APDU buffer is fine; `getPreviousContextAID` = the client | returns null | done (Rust VM) |
| 2 | Two instances of one (not MultiSelectable) package on two channels | second SELECT 6985 (JCRE 4.2) | allowed | done (Rust VM) |
| 3 | `Util.arrayCopyNonAtomic` / `arrayFillNonAtomic` in a transaction | rolled back by `abortTransaction` | not rolled back | done (Rust VM) |
| 4 | Object created in an aborted transaction, local reference kept | reference not null, use throws (ISOException 0x8010 on that card) | still usable | done: NullPointerException |
| 5 | Algorithms | SHA-1, MD5, SHA-256/384/512, DES/3DES and AES Cipher (NOPAD, ISO 9797 M2), RSA PKCS#1 / NOPAD, Signature DES-MAC, AES-MAC, RSA-SHA, ECDSA (SHA-1/256), HMAC-SHA256, keys DES 2/3-key, AES-128/192/256, RSA 1024/2048, EC P-256, HMAC; KeyAgreement ECDH; Checksum CRC16 | SHA-256, AES-128 ECB/CBC, RandomData; Signature etc. throw SystemException | done (Rust VM): all listed incl. RSA 512-2048 (own bignum), plus SHA-224, PKCS#5, AES-CMAC, CRC32, KeyPair |
| 6 | `Cipher.update` with a partial block | buffered | CryptoException ILLEGAL_USE | done (Rust VM) |
| 7 | Data sent, then ISOException | data kept with the error status word | data dropped | done (Rust VM) |
| 8 | `APDU.getIncomingLength` / `getOffsetCdata` | 0 / 0 (a bug of that card) | Lc / 5 | keep (the API spec) |
| 9 | `80 10`, `80 12` while an applet is selected | go to the applet | TERMINAL PROFILE / FETCH of the card | done (uicc.rs / t0.rs) |
| 10 | GET RESPONSE with nothing pending, applet selected | goes to the applet (6E00) | 6985 | done (uicc.rs / t0.rs) |
| 11 | Command after a failed SELECT on that channel | 6999 | 6D00 | done (uicc.rs / t0.rs) |
| 12 | T=0, Le shorter than the data | `61` + the data length | `61` + Le | done (uicc.rs / t0.rs) |
| 13 | Reset in a PC/SC reader (here: the USB interface's power on), then CLEAR_ON_RESET arrays | cleared | kept (only the SIM contacts' reset is a card reset) | done (jc/rt.rs `jc_host_reset`): cleared while no terminal session is active, unless another host interface has the package selected |

The other differing steps follow from these (counters after the refused selection
in 2, pings in 1).

With this core, the battery through the whole card (`EUICC_HOST_LIB=target/release/libeuicc_host.so
tools/jc_diff.py run --sim`) gives the commercial card's answer, and its T=0 status words, on
93 of the 95 steps; the two left are the decisions #4 (NullPointerException) and #8.  #9
applies to '80 10' without data only: a TERMINAL PROFILE with data stays the card's, as
does FETCH while a proactive command is pending.  #12 applies to answers of up to 256
bytes.  Key material over 32 bytes (EC, RSA, HMAC)
is stored in new optional records of "jcs" that the C firmware cannot read.

On the board (2026-11-26: JCDIFF1 freshly downloaded over USB CCID, the
battery through PC/SC) the result is the same: 93 of 95, the two decisions left.  Over
CCID the first status words are 9000 (the reader takes the 61xx / 6Cxx exchange), so the
T=0 notes of the diff do not apply there.  #13 appeared there first: the simulator's reset
is the SIM contacts', `--iface usb` covers the board's path.

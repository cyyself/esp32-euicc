# Java Card in freeEUICC-HW

The Java Card runtime, [rjcvm](../freeEUICC/rjcvm/README.md), is part of the
card, freeEUICC (its `rjcvm/` submodule: `git submodule update --init
--recursive`); how the card embeds it, applets in profiles and RAM over OTA:
[freeEUICC's javacard.md](../freeEUICC/docs/javacard.md), and the runtime
against a commercial SGP.26 test eUICC:
[javacard-diff.md](../freeEUICC/docs/javacard-diff.md). Without the submodule,
or with `FREEEUICC_NO_JAVACARD=1` in the environment, the card works the same,
without applets. Toolkit applets' menu entries are in the board's SIM Toolkit
menu ([usage.md](usage.md#the-sim-toolkit-menu)), and with the menu off in the
card's standard one.

## Tools

* `host/tests/rsp_e2e.py` puts an applet into a profile package (`with_applet()`,
  with `toolkit=` / `access=` for the UICC Toolkit and UICC Access Application
  specific parameters); `make_profile.py` keeps the TS.48 template's published
  OTA keys unless you give `--ota-key <32 hex digits>`.
* `tools/ota_ram.py` manages a profile's applets from a PC with RAM over OTA,
  as an OTA server would, over the board's USB reader (or `--shell` for the
  simulator): [freeEUICC's javacard.md](../freeEUICC/docs/javacard.md#applets-over-the-air).
* `tools/jc_diff.py` runs the differential battery against a commercial card
  ([javacard-diff.md](../freeEUICC/docs/javacard-diff.md)):

```sh
tools/jc_diff.py run --sim -o sim.json && tools/jc_diff.py diff host/testdata/javacard/jcdiff_commercial.json sim.json
```

## Tests

The card's own tests (`cargo test` in `freeEUICC/`) include the runtime's. The
host suites here ask the library (`euicc_has_javacard()`, the shell's
`JAVACARD`) and skip what needs applets; with the runtime built in:

* `fuzz` (`host/tests/fuzz_apdu.py`): the profile with a toolkit applet,
  toolkit sessions, and applet load files with changed bytes (installed when
  the load checks pass, then run: select, `process()` commands, toolkit
  events); longer: `--jcvm 200`;
* `e2e` (`host/tests/rsp_e2e.py`):
  * RAM: FileTest loaded over two secured packets, installed with access
    parameters (not selectable until [make selectable]; a second install
    refused) and used, locked and unlocked, listed (GET STATUS, a short GET
    RESPONSE, [next] without `6310` refused), GET DATA FF21, and DELETE
    (refused while selected or with an instance left, then with P2 `80`). A
    load whose Load File Data Block Hash does not match is refused; AvailTest
    is loaded with its SHA-1 hash.
  * Java Card applet in a profile package (PE-Application):
    * not selectable while the profile is disabled;
    * echo, persistent counter, SHA-256, exceptions, OwnerPIN, persistence
      across restart;
    * deleted with the profile; an invalid load file fails the installation;
    * the TCA SAIP sample toolkit applet (USIM toolkit) installs with its
      toolkit parameters.
  * UICC toolkit applet (HelloToolkit, built against the ETSI REL-18 API):
    * menu entries from the install parameters in the card's menu (positions,
      identifiers), EVENT_PROFILE_DOWNLOAD;
    * sessions with several `send()`: DISPLAY TEXT, SELECT ITEM, GET INPUT
      with a UCS-2 answer, help requests, the user ending a session, a reset
      in the middle;
    * disable/enable of menu entries change the submenu (the card's SET UP
      MENU only when its own items change);
    * SET UP MENU from an applet refused;
    * persistence across restart, deletion with the profile.
  * Toolkit events (EventToolkit):
    * SET UP EVENT LIST and POLL INTERVAL at the start of a CAT session and
      on changes;
    * event download, STATUS polling, TIMER MANAGEMENT / TIMER EXPIRATION,
      OPEN CHANNEL and channel events for the owner only;
    * call control and unrecognised envelopes with their responses, `9300`
      while busy, first command after ATR, terminal capability.
  * `uicc.access` FileView (FileTest): UICC and ADF views, access domains
    (a file system without parameters: no access, not even SELECT).
  * The SUCI interface (SuciTest): GET IDENTITY from the applet, the USIM's
    own calculation after deregistration.
  * USIM toolkit SMS-PP (UsatTest): a secured SMS to the applet's TAR (MSL, the
    PoR with the applet's response), and an unformatted SMS.

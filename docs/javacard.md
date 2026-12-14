# Java Card in esp32-euicc

The Java Card runtime is [rjcvm](../freeEUICC/rjcvm/README.md), a
host-independent Java Card 3.0.x runtime kept in its own repository and mounted
as freeEUICC's git submodule `rjcvm/` (<https://github.com/cyyself/rjcvm>). esp32-euicc
builds with it when the submodule is checked out (`git submodule update --init
--recursive`); without it the card works the same,
without applets.

## How the card embeds it

* `freeEUICC/crates/rjcvm` is the runtime as a crate of this workspace: its build
  script finds `rjcvm/src/jc/mod.rs` and compiles it (`cfg(javacard)`);
  without the submodule, or with `FREEEUICC_NO_JAVACARD=1` in the environment, the
  crate is empty. (A path dependency on the submodule's own `Cargo.toml` would
  not build without the submodule.)
* `freeEUICC/crates/freeeuicc/src/javacard/mod.rs` is the card's side:
  * the `jc_*` / `ram_*` hooks the rest of the core calls. With the runtime,
    a hook takes the runtime's state out of the card, runs it with the card
    as its host and puts it back, then acts on the toolkit's menu / event
    changes it reported. Without the runtime, and for a hook called from
    inside the runtime, the answers are those of a card without applets: no
    applet is found or selected, the toolkit has no menu entries, events,
    timers or TARs, SUCI is the USIM's own, an optional application PE of a
    profile is skipped (a `mandated` one fails the installation), and the
    commands of a RAM script answer `6D00`;
  * `impl rjcvm::Host for Euicc`: storage (NVS), randomness, the presented
    file system (FileView commands run on the RFM channel with the applet's
    access domain), the CAT session and the SIM Toolkit menu.
* The host tests ask the library (`euicc_has_javacard()`, the shell's
  `JAVACARD`) and skip what needs applets.

## Applets in profiles

A SAIP `application` PE carries the load file (CAP components in load order,
`rjcvm/tools/cap2ijc.py`) and the instances, as on a commercial eUICC. The card
installs them (`jc_install_profile_app` in `freeEUICC/crates/freeeuicc/src/javacard/mod.rs`) through the
runtime's card content management: the load file, then each instance with its
C9 and EA (UICC toolkit / access) parameters, as INSTALL [for install] does.
`host/tests/rsp_e2e.py` shows how to put one into a profile package
(`with_applet()`, with `toolkit=` / `access=` for the UICC Toolkit and UICC
Access Application specific parameters). Once the profile is enabled,
`SELECT` the instance AID (on any logical channel) and send it APDUs. Toolkit
applets' menu entries appear in the card's SIM Toolkit menu
([usage.md](usage.md#the-sim-toolkit-menu)).

## Applets over the air

The TS.48 template's security domain
has the published test key sets for SMS-PP RFM and RAM (000102…0F), and
`make_profile.py` keeps them unless you give `--ota-key <32 hex digits>`: with
the test keys, anyone who can send the card an SMS-PP can read and write its
files and install applets. With your key, `tools/ota_ram.py` manages the
profile's applets from a PC, as an OTA server would. It sends SMS-PP data
download ENVELOPEs over the board's USB reader (or `--shell` for the
simulator):

```sh
tools/ota_ram.py --pcsc --kic <key> --kid <key> load MyApplet.cap --pkg <package AID> \
    --instance <instance AID> [--toolkit <UICC toolkit parameters>] [--access <access domain>]
tools/ota_ram.py --pcsc --kic <key> --kid <key> list        # GET STATUS
tools/ota_ram.py --pcsc --kic <key> --kid <key> delete <package AID> --related
```

## Tests

With the runtime built in:

* the core's tests (`cargo +stable test -p euicc`) include the runtime's tests
  with this card as the host (`freeEUICC/crates/freeeuicc/src/javacard/tests`: the VM, the
  toolkit natives and scenarios, FileView, the `jc_diff` battery, the vectors
  of `freeEUICC/crates/freeeuicc/testdata/jc` and `jctk`) and the card-level vectors that need
  applets (`freeEUICC/crates/freeeuicc/testdata/uicc/applet.txt`, `ota/ram.txt`,
  `ota/toolkit.txt`);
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

`tools/jc_diff.py` compares the runtime with a commercial eUICC
(`docs/javacard-diff.md`):

```sh
tools/jc_diff.py run --sim -o sim.json && tools/jc_diff.py diff host/testdata/javacard/jcdiff_commercial.json sim.json
```

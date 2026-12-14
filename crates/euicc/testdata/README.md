# Test vectors of the board's card

Recorded answers that the unit tests of `crates/euicc` replay
(`cargo +stable test -p euicc`): the board's part of the card. The vectors of
the standard card (the UICC, RSP, OTA, the Java Card runtime) are freeEUICC's
(`freeEUICC/crates/freeeuicc/testdata`). They were recorded from the C
implementation this core was ported from: its host library ran the same
inputs, and the Rust tests check that the Rust code gives the same outputs and
stored bytes. The card-level ones (`stk/`) are replayed by freeEUICC's runner
(`freeeuicc::vectors`, the feature "testing") with the C behaviour on
(`freeeuicc::CCompat`), where the Rust card corrected one.

| Directory | What | Replayed by |
|---|---|---|
| `stk/` | the SIM Toolkit board menu, the BLE settings through it, the menu on and off, and the console | `board/menu.rs`, `console/` |
| `t0/`, `ccid/` | the T=0 and USB CCID engines | `transport/` |
| `ble/`, `blecfg/` | the BLE protocol engines (`nble.rs` is the 9eSIM one) and the BLE settings | `ble/` |

The generators drove the C host library through `host/pyeuicc.py`, so they
cannot run here any more; they are on branch `legacy-c` (`stk/gen_vectors.py`,
`t0/gen.py`, `ble/gen.py`, `blecfg/gen.py`).

The answers that the card on freeEUICC gives differently on purpose were changed
in the files, each with a comment where it is not plain:

* `stk/console.txt`: "aram" takes a hash list (and "on" / "off"), as the
  firmware's console did.
* `stk/stkonoff.txt`, `stk/ble.txt`: with the board's menu off the card's menu
  is the standard one (the profile's toolkit applets', with its title), and it
  is removed at the phone's next poll also without a terminal session; "stk
  off" during a dialog lets the dialog end first (the section of
  `stkonoff.txt` that shows it was written for that).
* `t0/vectors.txt`: freeEUICC keeps an answer for GET RESPONSE per logical
  channel (8 per interface; the C core had 4).
* `ccid/vectors.txt`: a command that is no short APDU (a byte after Le, Lc 0)
  is answered '6700' without reaching the card.

`FREEEUICC_UPDATE_VECTORS=1 cargo +stable test -p euicc -- vectors_` writes the
answers of the card-level vectors that differ into the files (review the diff).

# Test vectors of the core

Recorded answers that the unit tests of `crates/euicc` replay
(`cargo +stable test -p euicc`). Most of them were recorded from the C
implementation this core was ported from: its host library ran the same
inputs, and the Rust tests check that the Rust code gives the same outputs and
stored bytes. Where the Rust core corrected a C behaviour, the replaying test
runs under `crate::CCompat::on()`, and `crate::c_compat()` then gives the C
answer; the corrected behaviour has its own unit test.

| Directory | What | Replayed by |
|---|---|---|
| `milenage/`, `tuak/` | random inputs and the C results | `uicc/naa/` |
| `cert/`, `crl/`, `identity/` | certificates, CRLs, identity images (generated keys) and the C results | `rsp/cert.rs`, `rsp/crl.rs`, `rsp/identity.rs` |
| `fs/` | file systems built from profile packages, storage sequences, FCPs, a C storage image | `uicc/fs.rs`, `saip/` |
| `uicc/` | APDU-level sessions of the UICC side | `uicc/` |
| `rsp/` | ES10 sessions against the SM-DP+ of `host/tests/rsp_e2e.py`, NIST and BRP, with the stored data | `es10/`, `rsp/profiles.rs` |
| `ota/`, `stk/` | OTA (RFM, RAM), the SIM Toolkit menu and the console | `uicc/ota/`, `uicc/stk/`, `card/console/` |
| `t0/`, `ccid/` | the T=0 and USB CCID engines | `transport/` |
| `ble/`, `blecfg/` | the BLE protocol engines (`nble.rs` is the 9eSIM one) and the BLE settings | `ble/` |
| `jc/`, `jctk/` | the Java Card runtime and toolkit: load files, steps, stored records, fuzz results | `javacard/` |

The vector files are not edited by hand. Their generators drove the C host
library through `host/pyeuicc.py`, so they cannot run here any more; they are
on branch `legacy-c` (`gen_c_vectors.py`, `fs/make_vectors.py`,
`uicc/gen_vectors.py`, `rsp/make_vectors.py`, `ota/gen_vectors.py`,
`stk/gen_vectors.py`, `t0/gen.py`, `ble/gen.py`, `blecfg/gen.py`). The
generators of `jc/` and `jctk/` used the C Java Card runtime, which was removed
earlier: they are on branch `javacard-snapshot` (`jc/gen_jc_vectors.py`,
`jc/gen_jc_fuzz.py`, `jctk/gen_jctk_vectors.py`).

`jc/crypto_kat.txt` does not come from the C code: `jc/gen_crypto_kat.py` makes
it with Python's hashlib, hmac, zlib and the `cryptography` package.

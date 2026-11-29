//! The Java Card runtime (rjcvm) is an optional part of the core,
//! kept in the `rjcvm` submodule and built as the `rjcvm` crate
//! (crates/rjcvm, which makes the same decision).  With the submodule
//! checked out the core calls it (`cfg(javacard)`, src/javacard/mod.rs); without it, the
//! hooks of src/javacard/mod.rs answer as a card without applets.
use std::path::Path;

fn main() {
    println!("cargo::rustc-check-cfg=cfg(javacard)");
    let dir = std::env::var("CARGO_MANIFEST_DIR").unwrap();
    let jc = Path::new(&dir).join("../../rjcvm/src/jc");
    println!("cargo::rerun-if-changed={}", jc.display());
    println!("cargo::rerun-if-env-changed=EUICC_NO_JAVACARD");
    if jc.join("mod.rs").is_file() && std::env::var_os("EUICC_NO_JAVACARD").is_none() {
        println!("cargo::rustc-cfg=javacard");
    }
}

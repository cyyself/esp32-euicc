//! The Java Card runtime (rjcvm) is an optional part of the eUICC,
//! kept in the `rjcvm` submodule.  With the submodule checked out this
//! crate is that runtime (`cfg(javacard)`); without it, or with
//! EUICC_NO_JAVACARD set, it is empty and the core answers as a card without
//! applets.  crates/euicc/build.rs makes the same decision.
use std::path::Path;

fn main() {
    let dir = std::env::var("CARGO_MANIFEST_DIR").unwrap();
    let jc = Path::new(&dir).join("../../rjcvm/src/jc");
    println!("cargo::rerun-if-changed={}", jc.display());
    println!("cargo::rerun-if-env-changed=EUICC_NO_JAVACARD");
    if jc.join("mod.rs").is_file() && std::env::var_os("EUICC_NO_JAVACARD").is_none() {
        println!("cargo::rustc-cfg=javacard");
    }
}

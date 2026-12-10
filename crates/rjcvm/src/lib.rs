//! The Java Card runtime of the eUICC: the `rjcvm/` submodule
//! (rjcvm, a host-independent Java Card 3.0.x runtime) compiled as
//! this crate when it is checked out.  Its sources are included by path
//! rather than as a dependency, so that a checkout without the submodule
//! still builds: then this crate is empty ([`PRESENT`] false) and the core
//! uses its no-applet answers.  The core implements the runtime's `Host`.
#![no_std]
#![allow(clippy::too_many_arguments)]

#[cfg(javacard)]
extern crate alloc;
#[cfg(all(javacard, test))]
extern crate std;

// the submodule's sources are its own repository's: rustfmt leaves them alone
#[cfg(javacard)]
#[rustfmt::skip]
#[path = "../../../rjcvm/src/jc/mod.rs"]
mod jc;
#[cfg(javacard)]
pub use jc::*;

/// the runtime is built in (the submodule was there)
pub const PRESENT: bool = cfg!(javacard);

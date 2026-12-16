//! The version of the build: the commits of this repository, of freeEUICC (the
//! freeEUICC submodule) and of rjcvm (freeEUICC's rjcvm submodule, the Java Card
//! runtime), each "-dirty" if its tracked files differ from the commit (a
//! submodule's own changes count for the submodule; a submodule at another commit
//! than the one recorded counts for the repository that records it).  Unknown
//! without git.  `EUICC_VERSION_MAIN`, `EUICC_VERSION_FREEEUICC`,
//! `EUICC_VERSION_RJCVM` for src/lib.rs (`version`).
//!
//! It runs again when a commit, the index or a source file changes: a change to
//! another file (docs, tools) shows in the "-dirty" of the next build that runs it.
use std::path::{Path, PathBuf};
use std::process::Command;

fn git(repo: &Path, args: &[&str]) -> Option<String> {
    // (no optional locks: `git status` would refresh the index, a file this script
    // watches, and the next build would run it again)
    let out = Command::new("git").arg("--no-optional-locks").arg("-C").arg(repo).args(args).output().ok()?;
    out.status.success().then(|| String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// The repository is `repo` itself (a submodule not checked out, or sources
/// unpacked inside another repository, are not).
fn is_repository(repo: &Path) -> bool {
    let top = git(repo, &["rev-parse", "--show-toplevel"]).map(PathBuf::from);
    top.and_then(|t| t.canonicalize().ok()) == repo.canonicalize().ok()
}

/// "<12 hex digits>[-dirty]", or "unknown".  (Untracked files do not count.)
fn version(repo: &Path) -> String {
    if !is_repository(repo) {
        return "unknown".into();
    }
    let Some(commit) = git(repo, &["rev-parse", "--short=12", "HEAD"]) else { return "unknown".into() };
    let changes = git(repo, &["status", "--porcelain", "--untracked-files=no", "--ignore-submodules=dirty"]);
    let dirty = changes.is_none_or(|c| !c.is_empty());
    format!("{commit}{}", if dirty { "-dirty" } else { "" })
}

/// Run this script again when `path` changes (only one that exists: cargo takes
/// a missing one as changed, at every build).
fn watch_path(path: &Path) {
    if path.exists() {
        println!("cargo::rerun-if-changed={}", path.display());
    }
}

/// The files whose change runs this script again: the repository's HEAD and
/// index, its branches (in the common directory of a worktree), and `sources`.
fn watch(repo: &Path, sources: &[&str]) {
    if !is_repository(repo) {
        watch_path(repo); // (a submodule's folder: it runs again once it is checked out)
        return;
    }
    if let Some(dir) = git(repo, &["rev-parse", "--absolute-git-dir"]).map(PathBuf::from) {
        for f in ["HEAD", "index"] {
            watch_path(&dir.join(f));
        }
    }
    if let Some(common) = git(repo, &["rev-parse", "--git-common-dir"]).map(PathBuf::from) {
        let common = if common.is_absolute() { common } else { repo.join(common) };
        for f in ["packed-refs", "refs/heads"] {
            watch_path(&common.join(f));
        }
    }
    for s in sources {
        watch_path(&repo.join(s));
    }
}

fn main() {
    let root: PathBuf = Path::new(&std::env::var("CARGO_MANIFEST_DIR").unwrap()).join("../..");
    let free = root.join("freeEUICC");
    let rjcvm = free.join("rjcvm");
    // (the chip folders' files, not their target folders: the build writes there)
    let chips: Vec<String> = ["esp32s3", "esp32c6", "esp32c3"]
        .iter()
        .flat_map(|chip| {
            ["Cargo.toml", "Cargo.lock", "sdkconfig.defaults", "rust-toolchain.toml", ".cargo"]
                .map(|f| format!("firmware/esp32/{chip}/{f}"))
        })
        .collect();
    let mut sources = vec![
        "Cargo.toml",
        "crates",
        "tools",
        "firmware/esp32/src",
        "firmware/esp32/build.rs",
        "firmware/esp32/components",
        "firmware/esp32/sdkconfig.defaults",
        "firmware/esp32/partitions.csv",
        "firmware/esp32/partitions-large-app.csv",
    ];
    sources.extend(chips.iter().map(String::as_str));
    watch(&root, &sources);
    watch(&free, &["Cargo.toml", "crates"]);
    watch(&rjcvm, &["Cargo.toml", "src"]);
    println!("cargo::rustc-env=EUICC_VERSION_MAIN={}", version(&root));
    println!("cargo::rustc-env=EUICC_VERSION_FREEEUICC={}", version(&free));
    println!("cargo::rustc-env=EUICC_VERSION_RJCVM={}", version(&rjcvm));
}

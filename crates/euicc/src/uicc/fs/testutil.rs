//! Test helpers shared by the fs and saip tests: storage with fault
//! injection, the vectors made with the C core (testdata/fs, see
//! testdata/README.md).

use super::*;
use crate::platform::{DeviceId, Level, Platform, RandomError, StorageError};
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use std::sync::Mutex;

pub(crate) fn testdata(name: &str) -> String {
    format!("{}/testdata/fs/{}", env!("CARGO_MANIFEST_DIR"), name)
}

/// A profile package of host/testdata.
pub(crate) fn package(name: &str) -> Vec<u8> {
    if name == "dummy" {
        return crate::rsp::dummy_profile::DUMMY_UPP.to_vec();
    }
    let p = format!("{}/../../host/testdata/{}.der", env!("CARGO_MANIFEST_DIR"), name);
    std::fs::read(&p).unwrap_or_else(|e| panic!("{p}: {e}"))
}

pub(crate) fn sha_hex(d: &[u8]) -> String {
    hex::encode(crate::crypto::sha256(d))
}

/// The page layout "start:len,..."
pub(crate) fn layout(im: &Image) -> String {
    im.pages.iter().map(|p| format!("{}:{}", p.start, p.len())).collect::<std::vec::Vec<_>>().join(",")
}

pub(crate) const EID: [u8; 16] =
    [0x89, 0x04, 0x90, 0x32, 0x12, 0x34, 0x51, 0x23, 0x45, 0x12, 0x34, 0x56, 0x78, 0x90, 0x12, 0x35];

/// The images of the storage and FCP vectors (built by the Rust code; the
/// vectors check them against the C core's).
pub(crate) fn named_image(name: &str) -> Image {
    match name {
        "A" => crate::saip::build_fs(&package("TS48v5_SAIP2.3_NoBERTLV"), None).unwrap(),
        "B" => crate::saip::build_fs(&package("SAIP2.1_gfmsuci"), None).unwrap(),
        "C" => crate::saip::build_fs(&package("TS48v4_SAIP2.3_BERTLV"), None).unwrap(),
        "D" => crate::saip::build_fs(&package("dummy"), None).unwrap(),
        "E" => Image::empty(&EID).unwrap(),
        _ => panic!("image {name}"),
    }
}

#[derive(Default)]
pub(crate) struct Store {
    pub(crate) data: BTreeMap<String, Vec<u8>>,
    /// the n-th following write fails (0: none)
    pub(crate) fail_write: u32,
    /// mutations still allowed before the power goes (-1: no loss)
    pub(crate) crash: i64,
    /// the erase of this key fails
    pub(crate) fail_erase: Option<String>,
}

impl Store {
    fn mutation(&mut self) -> bool {
        if self.crash < 0 {
            return true;
        }
        if self.crash == 0 {
            return false;
        }
        self.crash -= 1;
        true
    }

    /// The storage as the vectors' "state" lines write it.
    pub(crate) fn state(&self) -> String {
        let lst: std::vec::Vec<String> =
            self.data.iter().map(|(k, v)| format!("{}={}/{}", k, v.len(), &sha_hex(v)[..16])).collect();
        format!("{} {}", self.data.len(), &sha_hex(lst.join(" ").as_bytes())[..24])
    }
}

/// Storage in memory, with failed writes and power losses on request.
pub(crate) struct TestPlat(pub(crate) Mutex<Store>);

impl TestPlat {
    pub(crate) fn new() -> Self {
        TestPlat(Mutex::new(Store { crash: -1, ..Store::default() }))
    }
    pub(crate) fn st(&self) -> std::sync::MutexGuard<'_, Store> {
        self.0.lock().unwrap()
    }
}

impl Platform for TestPlat {
    fn random(&self, buf: &mut [u8]) -> Result<(), RandomError> {
        buf.fill(0x5A);
        Ok(())
    }
    fn storage_read(&self, key: &str, buf: &mut [u8]) -> Option<usize> {
        let s = self.st();
        let v = s.data.get(key)?;
        let n = v.len().min(buf.len());
        buf[..n].copy_from_slice(&v[..n]);
        Some(v.len())
    }
    fn storage_write(&self, key: &str, data: &[u8]) -> Result<(), StorageError> {
        let mut s = self.st();
        if s.fail_write > 0 {
            s.fail_write -= 1;
            if s.fail_write == 0 {
                return Err(StorageError);
            }
        }
        if s.mutation() {
            s.data.insert(key.to_string(), data.to_vec());
        }
        Ok(())
    }
    fn storage_erase(&self, key: &str) -> Result<(), StorageError> {
        let mut s = self.st();
        if s.fail_erase.as_deref() == Some(key) {
            return Err(StorageError);
        }
        if s.mutation() {
            s.data.remove(key);
        }
        Ok(())
    }
    fn millis(&self) -> u32 {
        0
    }
    fn device_id(&self) -> DeviceId {
        DeviceId::default()
    }
    fn log(&self, _level: Level, _args: core::fmt::Arguments<'_>) {}
}

/// The vector lines: (line number, command words, expected result after " => ").
pub(crate) fn vector_lines(text: &str) -> impl Iterator<Item = (usize, std::vec::Vec<&str>, Option<&str>)> {
    text.lines().enumerate().filter(|(_, l)| !l.is_empty() && !l.starts_with('#')).map(|(i, l)| {
        let (cmd, res) = match l.split_once(" => ") {
            Some((c, r)) => (c, Some(r)),
            None => (l, None),
        };
        (i + 1, cmd.split(' ').collect(), res)
    })
}

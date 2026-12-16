//! An NVS namespace, opened read-write; the system partition's initialisation.
//!
//! (esp-idf-svc's `EspNvs` does not fit the card's storage: opening a custom
//! partition erases it when it has no free pages or a newer NVS version, which
//! would lose the identity and the profiles, and its blob write erases the key
//! before writing it, which loses the value on a power cut.  Here a partition
//! is never erased, and a write replaces the old value only once the new one
//! is stored: NVS's own guarantee.)

use core::ffi::{c_char, CStr};
use core::ptr;

use esp_idf_svc::sys::{self, esp, EspError};

/// Initialise the system NVS partition ("nvs": the RF calibration data, Wi-Fi's and
/// the trace's settings).  Unlike the card's partition it holds nothing that cannot
/// be made again, so one NVS cannot use (no free pages, a newer NVS version) is erased.
pub(crate) fn init_system() -> Result<(), EspError> {
    // SAFETY: no arguments; the default partition of the partition table.
    unsafe {
        let r = sys::nvs_flash_init();
        if r == sys::ESP_ERR_NVS_NO_FREE_PAGES as sys::esp_err_t
            || r == sys::ESP_ERR_NVS_NEW_VERSION_FOUND as sys::esp_err_t
        {
            esp!(sys::nvs_flash_erase())?;
            esp!(sys::nvs_flash_init())
        } else {
            esp!(r)
        }
    }
}

/// An NVS key: ASCII, at most 15 characters, NUL-terminated.
pub(crate) struct Key([u8; sys::NVS_KEY_NAME_MAX_SIZE as usize]);

impl Key {
    /// The key, None if NVS cannot store it (too long, not ASCII, or with a
    /// NUL, which would end it early: another key).
    pub(crate) fn new(key: &str) -> Option<Key> {
        let mut buf = [0u8; sys::NVS_KEY_NAME_MAX_SIZE as usize];
        if key.len() >= buf.len() || !key.is_ascii() || key.contains('\0') {
            return None;
        }
        buf[..key.len()].copy_from_slice(key.as_bytes());
        Some(Key(buf))
    }

    fn as_ptr(&self) -> *const c_char {
        self.0.as_ptr().cast()
    }
}

/// An open namespace (closed on drop); usable from any task (the NVS API
/// locks internally).
pub(crate) struct Namespace(sys::nvs_handle_t);

impl Namespace {
    /// Initialise partition `partition` and open its namespace `namespace`.
    /// An unusable partition (no free pages, a newer NVS version) is an error:
    /// it is never erased here.
    pub(crate) fn open(partition: &CStr, namespace: &CStr) -> Result<Namespace, EspError> {
        let mut handle: sys::nvs_handle_t = 0;
        // SAFETY: NUL-terminated names and a valid out pointer.
        unsafe {
            esp!(sys::nvs_flash_init_partition(partition.as_ptr()))?;
            esp!(sys::nvs_open_from_partition(
                partition.as_ptr(),
                namespace.as_ptr(),
                sys::nvs_open_mode_t_NVS_READWRITE,
                &mut handle
            ))?;
        }
        Ok(Namespace(handle))
    }

    /// The length of the blob stored under `key`.
    pub(crate) fn blob_len(&self, key: &Key) -> Result<usize, EspError> {
        let mut len = 0;
        // SAFETY: an open handle and a key; a NULL buffer asks for the length.
        esp!(unsafe { sys::nvs_get_blob(self.0, key.as_ptr(), ptr::null_mut(), &mut len) })?;
        Ok(len)
    }

    /// Read the blob under `key` into `buf`, which has its length.
    pub(crate) fn read_blob(&self, key: &Key, buf: &mut [u8]) -> Result<(), EspError> {
        let mut len = buf.len();
        // SAFETY: an open handle and a key; `buf` has room for `len` bytes.
        esp!(unsafe { sys::nvs_get_blob(self.0, key.as_ptr(), buf.as_mut_ptr().cast(), &mut len) })
    }

    /// Store `data` under `key` (not committed yet).
    pub(crate) fn set_blob(&self, key: &Key, data: &[u8]) -> Result<(), EspError> {
        // SAFETY: an open handle and a key; `data` is valid for its length.
        esp!(unsafe { sys::nvs_set_blob(self.0, key.as_ptr(), data.as_ptr().cast(), data.len()) })
    }

    /// Erase `key` (not committed yet).
    pub(crate) fn erase_key(&self, key: &Key) -> Result<(), EspError> {
        // SAFETY: an open handle and a key.
        esp!(unsafe { sys::nvs_erase_key(self.0, key.as_ptr()) })
    }

    /// Erase every key of the namespace (not committed yet).
    pub(crate) fn erase_all(&self) -> Result<(), EspError> {
        // SAFETY: an open handle.
        esp!(unsafe { sys::nvs_erase_all(self.0) })
    }

    pub(crate) fn commit(&self) -> Result<(), EspError> {
        // SAFETY: an open handle.
        esp!(unsafe { sys::nvs_commit(self.0) })
    }
}

impl Drop for Namespace {
    fn drop(&mut self) {
        // SAFETY: the handle opened in Namespace::open, closed once.
        unsafe { sys::nvs_close(self.0) };
    }
}

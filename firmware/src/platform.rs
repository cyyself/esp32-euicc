//! The ESP32 implementation of the core's platform services: the "euicc"
//! NVS partition, the TRNG, esp_timer, eFuse identity and ESP-IDF logging.

use core::ffi::CStr;
use core::fmt::{self, Write};
use core::sync::atomic::{AtomicU8, Ordering};

use esp_idf_svc::log::EspLogger;
use esp_idf_svc::sys::{self, EspError};
use euicc::platform::{Board, DeviceId, Level, Platform, RandomError, StorageError, TraceChange, TraceState};
#[cfg(esp_idf_euicc_wifi_trace)]
use euicc::platform::{WifiChange, WifiNetwork, WifiState};

use crate::idf::nvs::{Key, Namespace};
use crate::idf::{chip, rtos};

/// The NVS partition of the card's data (partitions.csv), also its namespace.
const PARTITION: &CStr = c"euicc";
/// The log tag of the core's messages.
const TAG: &str = "euicc";

/// The longest log line of the core: longer messages are cut (they are
/// formatted without a heap allocation).
const LOG_LINE_MAX: usize = 200;

/// The core's platform: the card's NVS namespace, the log level and the logger.
pub(crate) struct EspPlatform {
    nvs: Namespace,
    level: AtomicU8,
    logger: &'static EspLogger,
}

/// An ESP-IDF result as `esp_err_to_name` names it ("ESP_OK" for success).
struct ResultName(Result<(), EspError>);

impl fmt::Display for ResultName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            Ok(()) => f.write_str("ESP_OK"),
            Err(e) => write!(f, "{e}"),
        }
    }
}

impl EspPlatform {
    /// Open the card's NVS partition.  An unusable partition (no free pages,
    /// a newer NVS version) is never erased here: it holds the identity and the
    /// profiles.  The caller reports the error and stops (see main.rs).
    pub(crate) fn init(logger: &'static EspLogger) -> Result<EspPlatform, EspError> {
        // Without Wi-Fi/BT the TRNG needs an entropy source: the SAR ADC noise
        // (disabled again before BLE starts)
        chip::adc_entropy_source(true);
        let nvs = Namespace::open(PARTITION, PARTITION)?;
        Ok(EspPlatform { nvs, level: AtomicU8::new(Level::Info as u8), logger })
    }

    /// Log the core's messages up to `level` (console "log <0-3>").
    pub(crate) fn set_log_level(&self, level: Level) {
        self.level.store(level as u8, Ordering::Relaxed);
        let filter = match level {
            Level::Debug => log::LevelFilter::Debug,
            Level::Info => log::LevelFilter::Info,
            Level::Warn | Level::Error => log::LevelFilter::Warn,
        };
        let _ = self.logger.filter().set_target_level(TAG, filter);
    }

    fn write_blob(&self, key: &Key, data: &[u8]) -> Result<(), EspError> {
        self.nvs.set_blob(key, data)?;
        self.nvs.commit()
    }
}

impl Platform for EspPlatform {
    fn random(&self, buf: &mut [u8]) -> Result<(), RandomError> {
        chip::fill_random(buf);
        Ok(())
    }

    fn storage_read(&self, key: &str, buf: &mut [u8]) -> Option<usize> {
        let key = Key::new(key)?;
        let len = self.nvs.blob_len(&key).ok()?;
        if buf.is_empty() {
            return Some(len);
        }
        if len <= buf.len() {
            self.nvs.read_blob(&key, &mut buf[..len]).ok()?;
            return Some(len);
        }
        // a partial read: NVS only returns complete blobs
        let mut whole = Vec::new();
        whole.try_reserve_exact(len).ok()?;
        whole.resize(len, 0);
        self.nvs.read_blob(&key, &mut whole).ok()?;
        let n = buf.len();
        buf.copy_from_slice(&whole[..n]);
        Some(len)
    }

    fn storage_write(&self, key: &str, data: &[u8]) -> Result<(), StorageError> {
        let nvs_key = Key::new(key).ok_or(StorageError)?;
        self.write_blob(&nvs_key, data).map_err(|e| {
            log::error!(target: TAG, "storage write {} ({} bytes): {}", key, data.len(), e);
            StorageError
        })
    }

    fn storage_erase(&self, key: &str) -> Result<(), StorageError> {
        let nvs_key = Key::new(key).ok_or(StorageError)?;
        let erased = self.nvs.erase_key(&nvs_key);
        let committed = self.nvs.commit();
        // an absent key is erased already
        let absent = matches!(erased, Err(e) if e.code() == sys::ESP_ERR_NVS_NOT_FOUND);
        if (erased.is_ok() || absent) && committed.is_ok() {
            return Ok(());
        }
        log::error!(target: TAG, "storage erase {}: {} / commit {}", key, ResultName(erased), ResultName(committed));
        Err(StorageError)
    }

    fn millis(&self) -> u32 {
        (rtos::now_us() / 1000) as u32 // truncated: wraps after 49.7 days
    }

    fn log(&self, level: Level, args: fmt::Arguments<'_>) {
        if level as u8 > self.level.load(Ordering::Relaxed) {
            return;
        }
        let mut line = LogLine::new();
        let _ = line.write_fmt(args);
        let text = line.as_str();
        match level {
            Level::Error => log::error!(target: TAG, "{text}"),
            Level::Warn => log::warn!(target: TAG, "{text}"),
            Level::Info => log::info!(target: TAG, "{text}"),
            Level::Debug => log::debug!(target: TAG, "{text}"),
        }
    }

    fn yield_now(&self) {
        rtos::delay_ticks(1); // sleep one tick
    }
}

/// The board's services: the chip's identity, and what the SIM Toolkit menu's "Debug"
/// shows and changes (CONFIG_EUICC_STK_DEBUG_MENU).
impl Board for EspPlatform {
    fn device_id(&self) -> DeviceId {
        let mac = chip::base_mac().unwrap_or_default();
        // an all-zero ID: the chip has none (`ESP_EFUSE_OPTIONAL_UNIQUE_ID`)
        let unique_id = chip::optional_unique_id().filter(|uid| uid.iter().any(|&b| b != 0));
        DeviceId { mac, unique_id }
    }

    // the SIM Toolkit menu's "Debug" (CONFIG_EUICC_STK_DEBUG_MENU)
    fn trace_state(&self) -> Option<TraceState> {
        Some(crate::trace::state())
    }

    fn trace_change(&self, change: TraceChange<'_>) -> Result<(), String> {
        crate::trace::change(change)
    }

    fn contacts_speed(&self) -> Option<euicc::platform::ContactsSpeed> {
        let clk_hz = crate::iso7816::clk_hz();
        let (f, d) = crate::iso7816::rate();
        (clk_hz != 0).then_some(euicc::platform::ContactsSpeed { clk_hz, f, d, t1: crate::iso7816::t1() })
    }

    #[cfg(esp_idf_euicc_vpcd_client)]
    fn relay_state(&self) -> Option<euicc::platform::RelayState> {
        Some(crate::vpcd_client::state())
    }

    #[cfg(esp_idf_euicc_vpcd_client)]
    fn relay_change(&self, change: euicc::platform::RelayChange<'_>) -> Result<(), String> {
        crate::vpcd_client::change(change)
    }

    #[cfg(esp_idf_euicc_wifi_trace)]
    fn wifi_state(&self) -> Option<WifiState> {
        Some(crate::wifi_trace::state())
    }

    #[cfg(esp_idf_euicc_wifi_trace)]
    fn wifi_change(&self, change: WifiChange<'_>) -> Result<(), String> {
        crate::wifi_trace::change(change)
    }

    /// (The SIM Toolkit menu's search, in a terminal session: given up on a card reset,
    /// whose ATR cannot wait for the scan.)
    #[cfg(esp_idf_euicc_wifi_trace)]
    fn wifi_scan(&self) -> Result<Vec<WifiNetwork>, String> {
        let session = crate::iso7816::rst_high();
        crate::wifi_trace::scan(&|| session && crate::iso7816::reset_seen())
    }
}

/// A log line of at most [`LOG_LINE_MAX`] bytes, formatted on the stack; the
/// rest of a longer message is dropped.
struct LogLine {
    bytes: [u8; LOG_LINE_MAX],
    len: usize,
}

impl LogLine {
    fn new() -> LogLine {
        LogLine { bytes: [0; LOG_LINE_MAX], len: 0 }
    }

    /// The text, without a character cut at the end.
    fn as_str(&self) -> &str {
        let bytes = &self.bytes[..self.len];
        match core::str::from_utf8(bytes) {
            Ok(s) => s,
            Err(e) => core::str::from_utf8(&bytes[..e.valid_up_to()]).unwrap_or(""),
        }
    }
}

impl Write for LogLine {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let n = s.len().min(self.bytes.len() - self.len);
        self.bytes[self.len..self.len + n].copy_from_slice(&s.as_bytes()[..n]);
        self.len += n;
        Ok(())
    }
}

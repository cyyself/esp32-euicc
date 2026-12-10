//! The chip: its MAC addresses and unique ID (eFuses), the random number
//! generator and its entropy source before the radio runs.

use core::ptr;

use esp_idf_svc::sys::{self, esp};

/// The base MAC address (the factory MAC in eFuse), None if it cannot be read.
/// (Not `esp_efuse_mac_get_default`: on chips with IEEE 802.15.4, such as the
/// ESP32-C6, that writes the 8-byte EUI-64 form, ff:fe inserted in the middle.)
pub(crate) fn base_mac() -> Option<[u8; 6]> {
    let mut mac = [0u8; 6];
    // SAFETY: a 6-byte buffer, as the call writes for the factory MAC (its MAC
    // table's length for ESP_MAC_EFUSE_FACTORY, on every chip).
    esp!(unsafe { sys::esp_read_mac(mac.as_mut_ptr(), sys::esp_mac_type_t_ESP_MAC_EFUSE_FACTORY) }).ok()?;
    Some(mac)
}

/// The Bluetooth MAC address (derived from the base one).
pub(crate) fn bt_mac() -> [u8; 6] {
    let mut mac = [0u8; 6];
    // SAFETY: a 6-byte buffer, as the call writes for the BT address.
    unsafe { sys::esp_read_mac(mac.as_mut_ptr(), sys::esp_mac_type_t_ESP_MAC_BT) };
    mac
}

/// The eFuse field `OPTIONAL_UNIQUE_ID` (`N` bytes), None if it cannot be
/// read.  (All zero on a chip that has none.)
pub(crate) fn optional_unique_id<const N: usize>() -> Option<[u8; N]> {
    let mut uid = [0u8; N];
    // SAFETY: the field descriptor is ESP-IDF's; the buffer has the N * 8 bits read.
    esp!(unsafe {
        sys::esp_efuse_read_field_blob(
            ptr::addr_of_mut!(sys::ESP_EFUSE_OPTIONAL_UNIQUE_ID).cast(),
            uid.as_mut_ptr().cast(),
            N * 8,
        )
    })
    .ok()?;
    Some(uid)
}

/// Fill `buf` from the hardware random number generator.
pub(crate) fn fill_random(buf: &mut [u8]) {
    // SAFETY: buf is valid for buf.len() bytes.
    unsafe { sys::esp_fill_random(buf.as_mut_ptr().cast(), buf.len()) };
}

/// The SAR ADC noise as the RNG's entropy source: needed while neither Wi-Fi
/// nor Bluetooth runs, and must be off before the radio starts.
pub(crate) fn adc_entropy_source(on: bool) {
    // SAFETY: plain ESP-IDF calls (the ADC is not used otherwise).
    unsafe {
        if on {
            sys::bootloader_random_enable();
        } else {
            sys::bootloader_random_disable();
        }
    }
}

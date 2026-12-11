//! What the Wi-Fi trace needs beyond esp-idf-svc's Wi-Fi driver: the TCP/IP stack
//! before a socket is made, and the radio for each start of the driver.

use esp_idf_svc::hal::modem::Modem;
use esp_idf_svc::sys::{self, esp, EspError};

/// Start lwIP (the TCP/IP task), if no one has yet: a socket made before it aborts
/// the firmware (lwIP's "Invalid mbox" assertion).  The Wi-Fi driver starts it too.
pub(crate) fn init_tcpip() -> Result<(), EspError> {
    // SAFETY: no arguments; ESP-IDF does nothing if the stack runs already.
    esp!(unsafe { sys::esp_netif_init() })
}

/// Wi-Fi's modem sleep on (the driver's default) or off.  With it the station listens
/// only at the AP's beacons, so a packet for it can wait one beacon interval.  Not to be
/// turned off in a build with Bluetooth: ESP-IDF wants it while the two share the radio.
#[cfg(esp_idf_euicc_iso7816_relay)]
pub(crate) fn set_modem_sleep(on: bool) -> Result<(), EspError> {
    let mode = if on { sys::wifi_ps_type_t_WIFI_PS_MIN_MODEM } else { sys::wifi_ps_type_t_WIFI_PS_NONE };
    // SAFETY: an enum argument; the driver is started (the station has joined).
    esp!(unsafe { sys::esp_wifi_set_ps(mode) })
}

/// The board's Wi-Fi station MAC address (derived from the base MAC: no driver needed).
pub(crate) fn station_mac() -> Option<[u8; 6]> {
    let mut mac = [0u8; 6];
    // SAFETY: a 6-byte buffer, as the call writes for the station's MAC.
    esp!(unsafe { sys::esp_read_mac(mac.as_mut_ptr(), sys::esp_mac_type_t_ESP_MAC_WIFI_STA) }).ok()?;
    Some(mac)
}

/// The access point the station is connected to: its MAC address (BSSID) and the
/// signal strength (dBm); None if it is not connected (or the driver does not run).
pub(crate) fn access_point() -> Option<([u8; 6], i8)> {
    let mut ap = sys::wifi_ap_record_t::default();
    // SAFETY: the driver fills the record; it answers an error, not touching it, if the
    // station is not connected or the driver is not started.
    esp!(unsafe { sys::esp_wifi_sta_get_ap_info(&mut ap) }).ok()?;
    Some((ap.bssid, ap.rssi))
}

/// The radio, for a start of the Wi-Fi driver (a start that fails drops it, so it is
/// made again for the next one).
pub(crate) fn modem() -> Modem<'static> {
    // SAFETY: only the Wi-Fi trace's manager task drives the radio through
    // esp-idf-hal, and it makes a Wi-Fi driver only while it has none (BLE uses the
    // NimBLE C API, not the Modem peripheral).
    unsafe { Modem::steal() }
}

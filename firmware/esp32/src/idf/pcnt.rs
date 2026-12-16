//! A rising-edge counter on a GPIO given by number: esp-idf-hal's PCNT unit
//! driver (it frees the unit and channel on drop).

use esp_idf_svc::hal::gpio::AnyInputPin;
use esp_idf_svc::hal::pcnt::config::{ChannelConfig, ChannelEdgeAction, UnitConfig};
use esp_idf_svc::hal::pcnt::PcntUnitDriver;
use esp_idf_svc::sys::{self, EspError};

use super::gpio::Pin;

/// Count the rising edges of `pin` from now on, up to `high_limit` (the
/// counter counts up only; the driver wants a negative low limit).
pub(crate) fn edge_counter(pin: Pin, high_limit: i32) -> Result<PcntUnitDriver<'static>, EspError> {
    let mut unit = PcntUnitDriver::new(&UnitConfig { low_limit: -1, high_limit, ..Default::default() })?;
    let pin = u8::try_from(pin).map_err(|_| EspError::from_infallible::<{ sys::ESP_ERR_INVALID_ARG }>())?;
    // SAFETY: the pin is a build option of the SIM contacts' CLK, used by this
    // counter only (no other driver is made for it).
    let pin = unsafe { AnyInputPin::steal(pin) };
    unit.add_channel(Some(pin), None::<AnyInputPin>, &ChannelConfig::default())?
        .set_edge_action(ChannelEdgeAction::Increase, ChannelEdgeAction::Hold)?;
    unit.enable()?;
    unit.start()?;
    Ok(unit)
}

/* TinyUSB headers for the Rust bindings (esp_tinyusb managed component): the
 * driver install, and the device stack's class driver interface used by the
 * custom CCID class (usbd_app_driver_get_cb). */
#include "tinyusb.h"
#include "tinyusb_default_config.h"
#include "device/usbd.h"
#include "device/usbd_pvt.h"

//! GPIO pins by number (the SIM contacts' pins are build options): their
//! configuration, level, and an edge latch that their interrupt sets.

use core::ffi::c_void;
use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::OnceLock;

use esp_idf_svc::sys;

use super::rtos::TaskHandle;
use super::{step, StepError};

/// A GPIO number.
pub(crate) type Pin = sys::gpio_num_t;

/// `gpio_install_isr_service` flags: the default interrupt level.
const ISR_FLAGS_DEFAULT: i32 = 0;

extern "C" {
    /// esp_private/gpio.h: open drain on a pin routed to a peripheral.
    fn gpio_od_enable(gpio_num: sys::gpio_num_t) -> sys::esp_err_t;
}

/// How a pin is used.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Mode {
    Input,
    /// Input and an open-drain output.
    InputOutputOpenDrain,
}

/// The pin's pull resistor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Pull {
    Up,
    Down,
}

/// Configure `pin`; `any_edge`: its interrupt on both edges (else none).
pub(crate) fn configure(pin: Pin, mode: Mode, pull: Pull, any_edge: bool) -> Result<(), StepError> {
    let config = sys::gpio_config_t {
        pin_bit_mask: 1u64 << pin,
        mode: match mode {
            Mode::Input => sys::gpio_mode_t_GPIO_MODE_INPUT,
            Mode::InputOutputOpenDrain => sys::gpio_mode_t_GPIO_MODE_INPUT_OUTPUT_OD,
        },
        pull_up_en: if pull == Pull::Up {
            sys::gpio_pullup_t_GPIO_PULLUP_ENABLE
        } else {
            sys::gpio_pullup_t_GPIO_PULLUP_DISABLE
        },
        pull_down_en: if pull == Pull::Down {
            sys::gpio_pulldown_t_GPIO_PULLDOWN_ENABLE
        } else {
            sys::gpio_pulldown_t_GPIO_PULLDOWN_DISABLE
        },
        intr_type: if any_edge {
            sys::gpio_int_type_t_GPIO_INTR_ANYEDGE
        } else {
            sys::gpio_int_type_t_GPIO_INTR_DISABLE
        },
    };
    // SAFETY: a valid, fully initialised configuration.
    step("gpio_config", unsafe { sys::gpio_config(&config) })
}

/// The pin's input level is high.
pub(crate) fn is_high(pin: Pin) -> bool {
    // SAFETY: a plain read of an input.
    unsafe { sys::gpio_get_level(pin) != 0 }
}

/// Set the pin's output level.
pub(crate) fn set_high(pin: Pin, high: bool) {
    // SAFETY: a plain register write.
    unsafe { sys::gpio_set_level(pin, u32::from(high)) };
}

/// Keep `pin` open drain with its pull-up after it was routed to a peripheral
/// (the UART): it never drives the line high.
pub(crate) fn keep_open_drain(pin: Pin) {
    // SAFETY: plain register writes.
    unsafe {
        gpio_od_enable(pin);
        sys::gpio_pullup_en(pin);
    }
}

/// An edge of an input pin since it was cleared: set by the pin's interrupt,
/// which also wakes a task.
pub(crate) struct EdgeLatch {
    edge: AtomicBool,
    /// when the last edge came (µs since boot, its low 32 bits)
    at_us: AtomicU32,
    task: OnceLock<TaskHandle>,
}

impl EdgeLatch {
    pub(crate) const fn new() -> EdgeLatch {
        EdgeLatch { edge: AtomicBool::new(false), at_us: AtomicU32::new(0), task: OnceLock::new() }
    }

    /// From now on every edge of `pin` (configured with `any_edge`) sets the
    /// latch and notifies `task` ([`TaskHandle::notify`]).
    pub(crate) fn listen(&'static self, pin: Pin, task: TaskHandle) -> Result<(), StepError> {
        let _ = self.task.set(task);
        // SAFETY: plain driver calls; the handler lives forever, its argument
        // is this latch, which does too.
        unsafe {
            sys::gpio_install_isr_service(ISR_FLAGS_DEFAULT); // ESP_ERR_INVALID_STATE if installed already
            step(
                "gpio_isr_handler_add",
                sys::gpio_isr_handler_add(pin, Some(edge_isr), ptr::from_ref(self).cast_mut().cast()),
            )
        }
    }

    /// An edge since [`clear`](Self::clear).
    pub(crate) fn is_set(&self) -> bool {
        self.edge.load(Ordering::Relaxed)
    }

    pub(crate) fn clear(&self) {
        self.edge.store(false, Ordering::Relaxed);
    }

    /// How long ago the last edge came (µs; wrapping after about 71 minutes).
    pub(crate) fn since_us(&self) -> u32 {
        // SAFETY: no arguments.
        let now = unsafe { sys::esp_timer_get_time() } as u32;
        now.wrapping_sub(self.at_us.load(Ordering::Relaxed))
    }
}

/// The interrupt of a pin an [`EdgeLatch`] listens to (only atomics and the
/// task notification: what an interrupt may use).
unsafe extern "C" fn edge_isr(arg: *mut c_void) {
    // SAFETY: the argument is the &'static EdgeLatch of EdgeLatch::listen.
    let latch = unsafe { &*arg.cast::<EdgeLatch>() };
    // SAFETY: no arguments; esp_timer_get_time may be called from an interrupt.
    latch.at_us.store(unsafe { sys::esp_timer_get_time() } as u32, Ordering::Relaxed);
    latch.edge.store(true, Ordering::Relaxed);
    if let Some(task) = latch.task.get() {
        task.notify_from_isr();
    }
}

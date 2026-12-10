//! FreeRTOS and ESP-IDF services the drivers share: tasks with their
//! FreeRTOS names, tick conversion and delays, the microsecond clock, task
//! notifications (also from an interrupt), queue sends by reference, and the
//! heap and stack statistics of `status`.

use core::ffi::CStr;
use core::ptr;

use esp_idf_svc::hal::cpu::Core;
use esp_idf_svc::hal::task::queue::Queue;
use esp_idf_svc::hal::task::thread::ThreadSpawnConfiguration;
use esp_idf_svc::sys::{self, EspError};

/// `xQueueGenericSend` copy position `queueSEND_TO_BACK` and its success value
/// `pdTRUE` (FreeRTOS queue.h).
const QUEUE_SEND_TO_BACK: sys::BaseType_t = 0;
const PD_TRUE: sys::BaseType_t = 1;

/// The second core of a dual-core chip (ESP32-S3), for work kept off the core
/// of the radio and the NimBLE host; None on a single-core chip (ESP32-C6, C3).
/// (The chips where esp-idf-hal has `Core::Core1`.)
#[cfg(any(esp32, esp32s3, esp32p4, esp32s31, esp32h4))]
pub(crate) const SECOND_CORE: Option<Core> = Some(Core::Core1);
#[cfg(not(any(esp32, esp32s3, esp32p4, esp32s31, esp32h4)))]
pub(crate) const SECOND_CORE: Option<Core> = None;

/// A task of the firmware: a std thread with a FreeRTOS task name (std threads
/// are all "pthread" in FreeRTOS otherwise), so `status` can report its stack
/// use.
pub(crate) struct TaskSpec {
    pub(crate) name: &'static CStr,
    /// Stack size in bytes.
    pub(crate) stack: usize,
    /// FreeRTOS priority; None: the pthread default (`CONFIG_PTHREAD_TASK_PRIO_DEFAULT`).
    pub(crate) priority: Option<u8>,
    /// The core the task is pinned to; None: the pthread default.
    pub(crate) core: Option<Core>,
}

/// Start `task` running `f`.
pub(crate) fn spawn_task(task: &TaskSpec, f: impl FnOnce() + Send + 'static) -> Result<(), EspError> {
    let previous = ThreadSpawnConfiguration::get();
    let mut conf = ThreadSpawnConfiguration { name: Some(task.name), stack_size: task.stack, ..Default::default() };
    if let Some(priority) = task.priority {
        conf.priority = priority;
    }
    if task.core.is_some() {
        conf.pin_to_core = task.core;
    }
    conf.set()?;
    let spawned =
        std::thread::Builder::new().name(task.name.to_string_lossy().into_owned()).stack_size(task.stack).spawn(f);
    let _ = previous.unwrap_or_default().set();
    spawned.map(drop).map_err(|_| EspError::from_infallible::<{ sys::ESP_ERR_NO_MEM }>())
}

/// `pdMS_TO_TICKS`: milliseconds as FreeRTOS ticks (rounded down).
pub(crate) fn ms_to_ticks(ms: u32) -> sys::TickType_t {
    (u64::from(ms) * u64::from(sys::configTICK_RATE_HZ) / 1000) as sys::TickType_t
}

/// Microseconds since boot (`esp_timer`).
pub(crate) fn now_us() -> i64 {
    // SAFETY: no arguments; callable from any task.
    unsafe { sys::esp_timer_get_time() }
}

/// A FreeRTOS task, to be notified from other tasks.
#[derive(Clone, Copy)]
pub(crate) struct TaskHandle(sys::TaskHandle_t);

// SAFETY: a FreeRTOS task handle may be used from any task.  The firmware's
// handles are of tasks that never end.
unsafe impl Send for TaskHandle {}
// SAFETY: as above.
unsafe impl Sync for TaskHandle {}

impl TaskHandle {
    /// The calling task.
    pub(crate) fn current() -> TaskHandle {
        // SAFETY: called from a task.
        TaskHandle(unsafe { sys::xTaskGetCurrentTaskHandle() })
    }

    /// The task of this name, if one runs.
    pub(crate) fn by_name(name: &CStr) -> Option<TaskHandle> {
        // SAFETY: a NUL-terminated name.
        let handle = unsafe { sys::xTaskGetHandle(name.as_ptr()) };
        (!handle.is_null()).then_some(TaskHandle(handle))
    }

    /// Increment the task's notification value (index 0): wakes it from
    /// [`wait_notification`].
    pub(crate) fn notify(self) {
        // SAFETY: a handle of a task that never ends; no previous value wanted.
        unsafe { sys::xTaskGenericNotify(self.0, 0, 0, sys::eNotifyAction_eIncrement, ptr::null_mut()) };
    }

    /// [`notify`](TaskHandle::notify) from an interrupt handler; switches to
    /// the task on return from the interrupt if it has a higher priority than
    /// the one interrupted.
    pub(crate) fn notify_from_isr(self) {
        let mut higher_priority_woken: sys::BaseType_t = 0;
        // SAFETY: a handle of a task that never ends; a valid out pointer.
        unsafe { sys::vTaskGenericNotifyGiveFromISR(self.0, 0, &mut higher_priority_woken) };
        if higher_priority_woken != 0 {
            // SAFETY: portYIELD_FROM_ISR (Xtensa: _frxt_setup_switch, RISC-V:
            // vPortYieldFromISR), called from the interrupt handler.
            #[cfg(esp_idf_idf_target_arch_xtensa)]
            unsafe {
                sys::_frxt_setup_switch()
            };
            #[cfg(esp_idf_idf_target_arch_riscv)]
            unsafe {
                sys::vPortYieldFromISR()
            };
        }
    }

    /// Bytes of the task's stack never used since it started.
    pub(crate) fn stack_unused(self) -> u32 {
        // SAFETY: a handle of a running task.
        unsafe { sys::uxTaskGetStackHighWaterMark(self.0) }
    }
}

/// Wait at most `ticks` for a notification of the calling task (index 0),
/// and clear it.
pub(crate) fn wait_notification(ticks: sys::TickType_t) {
    // SAFETY: the calling task's own notification.
    unsafe { sys::ulTaskGenericNotifyTake(0, 1, ticks) };
}

/// Block the calling task for `ticks` (at least until the next tick).
pub(crate) fn delay_ticks(ticks: sys::TickType_t) {
    // SAFETY: a plain FreeRTOS call from a task.
    unsafe { sys::vTaskDelay(ticks) };
}

/// Copy `item` to the back of `queue`, waiting at most `ticks` for room: false
/// if it stayed full.  `item` is copied by FreeRTOS straight from where it is
/// (`Queue::send_back` takes it by value: one more copy on the caller's stack,
/// which a large item on a shallow stack cannot afford).  Not from an interrupt.
pub(crate) fn send_to_back<T: Copy + Send + Sync>(queue: &Queue<T>, item: &T, ticks: sys::TickType_t) -> bool {
    // SAFETY: the queue's items are T (Queue::<T>::new), so FreeRTOS copies
    // size_of::<T>() bytes from `item`.
    let sent = unsafe { sys::xQueueGenericSend(queue.as_raw(), ptr::from_ref(item).cast(), ticks, QUEUE_SEND_TO_BACK) };
    sent == PD_TRUE
}

/// Bytes of the calling task's stack never used since it started.
pub(crate) fn stack_unused() -> u32 {
    // SAFETY: NULL is the calling task.
    unsafe { sys::uxTaskGetStackHighWaterMark(ptr::null_mut()) }
}

/// The internal 8-bit capable RAM (what a board without PSRAM has).
const INTERNAL_RAM: u32 = sys::MALLOC_CAP_INTERNAL | sys::MALLOC_CAP_8BIT;

/// The state of a heap.
pub(crate) struct HeapStats {
    pub(crate) free: usize,
    pub(crate) largest_block: usize,
    /// The least free since boot.
    pub(crate) minimum_free: usize,
}

/// The internal RAM heap.
pub(crate) fn internal_ram() -> HeapStats {
    // SAFETY: plain heap queries.
    unsafe {
        HeapStats {
            free: sys::heap_caps_get_free_size(INTERNAL_RAM),
            largest_block: sys::heap_caps_get_largest_free_block(INTERNAL_RAM),
            minimum_free: sys::heap_caps_get_minimum_free_size(INTERNAL_RAM),
        }
    }
}

/// Free PSRAM (0 without PSRAM).
pub(crate) fn psram_free() -> usize {
    // SAFETY: a plain heap query.
    unsafe { sys::heap_caps_get_free_size(sys::MALLOC_CAP_SPIRAM) }
}

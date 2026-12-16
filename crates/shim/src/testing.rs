//! Test support of the board's crate: the lock of the shared test storage, a
//! card on it, and the replay of the board's vectors (testdata/, recorded
//! with the C firmware) on freeEUICC's runner ([`freeeuicc::vectors`]) with
//! the board's own lines: its build options ("config stk=<bits> dummy=0|1")
//! and its console ("con <line>").

use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use std::sync::{Mutex, MutexGuard};

use freeeuicc::vectors::{self, Host};

use crate::board::{Board, BoardCard, StkMenu};
use crate::console::CONSOLE_MAX;
use crate::Euicc;

/// The storage keys of the board's own state.
pub(crate) const BOARD_KEYS: [&str; 5] = ["stk", "stk_profile", "ble", "aram", "aram_on"];

/// The lock of the tests that use the card's storage (the test platform's is
/// one for every test of the crate).
pub(crate) static CARD_LOCK: Mutex<()> = Mutex::new(());

/// The locks of the tests on the whole card: the card's, then the BLE
/// settings' (in the order the other tests take them).
pub(crate) struct Locks(#[allow(dead_code)] MutexGuard<'static, ()>, #[allow(dead_code)] MutexGuard<'static, ()>);

pub(crate) fn locks() -> Locks {
    let a = CARD_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let b = crate::ble::tests::LOCK.lock().unwrap_or_else(|e| e.into_inner());
    Locks(a, b)
}

/// Empty storage: the card's keys and the board's.
pub(crate) fn erase_all() {
    crate::platform::testing::init();
    vectors::erase_all(&BOARD_KEYS);
}

/// The ESP32-S3 controller's BLE transmit power levels (dBm), as the
/// firmware gives them.
pub(crate) const ESP32S3_TX_DBM: [i8; 16] = [-24, -21, -18, -15, -12, -9, -6, -3, 0, 3, 6, 9, 12, 15, 18, 20];

/// The board's configuration the vectors were recorded with: the C firmware's
/// names ("ESP32 eUICC", "BLE-eSIM-ESP32-...") and the ESP32-S3's transmit
/// power levels.
pub(crate) fn recorded_config() -> crate::Config {
    crate::Config {
        card: freeeuicc::Config { sas_accreditation_number: "ESP32-EUICC-TEST".into(), ..Default::default() },
        menu_title: "ESP32 eUICC".into(),
        ble_name_tag: "ESP32".into(),
        ble_tx_dbm: ESP32S3_TX_DBM.to_vec(),
        ..crate::Config::default()
    }
}

/// The board's card on the stored state, with these menu bits and dummy profile.
pub(crate) fn boot(stk: StkMenu, dummy: bool) -> Box<Euicc> {
    crate::platform::testing::init();
    crate::new(crate::Config { stk_menu: stk, dummy_profile: dummy, ..recorded_config() })
}

/// `f` with the board taken out of the card (as the card calls it).
pub(crate) fn with_board<R>(e: &mut Euicc, f: impl FnOnce(&mut Board, &mut Euicc) -> R) -> R {
    e.with_extension_as::<Board, R>(f).expect("the board's card")
}

/// The vectors' host: the board's card of the recorded build.
struct BoardHost {
    stk: StkMenu,
    dummy: bool,
}

const DEFAULT_MENU: StkMenu = StkMenu::from_bits(StkMenu::PROFILES.bits() | StkMenu::BLE.bits());

impl Host for BoardHost {
    fn boot(&mut self) -> Box<Euicc> {
        boot(self.stk, self.dummy)
    }

    fn line(&mut self, card: &mut Euicc, line: &str, words: &[&str]) -> Option<Option<String>> {
        match words[0] {
            "config" => {
                for o in &words[1..] {
                    let (k, v) = o.split_once('=').unwrap();
                    match k {
                        "stk" => self.stk = StkMenu::from_bits(v.parse().unwrap()),
                        "dummy" => self.dummy = v == "1",
                        _ => panic!("{line}: {o}"),
                    }
                }
                Some(None)
            }
            "erase" => {
                (self.stk, self.dummy) = (DEFAULT_MENU, true);
                Some(None)
            }
            "con" => Some(Some(
                card.console_command(&line[4..], CONSOLE_MAX)
                    .unwrap_or_default()
                    .replace('\\', "\\\\")
                    .replace('\n', "\\n"),
            )),
            _ => None,
        }
    }

    fn keys(&self) -> &[&str] {
        &BOARD_KEYS
    }
}

/// A vector file of the board: testdata/<dir>/<name>.txt
pub(crate) fn vector_path(dir: &str, name: &str) -> String {
    format!("{}/testdata/{}/{}.txt", env!("CARGO_MANIFEST_DIR"), dir, name)
}

/// Replay testdata/<dir>/<name>.txt on the board's card; the number of
/// answers compared.
pub(crate) fn run(dir: &str, name: &str) -> usize {
    let _l = locks();
    crate::platform::testing::init();
    vectors::run(&vector_path(dir, name), &mut BoardHost { stk: DEFAULT_MENU, dummy: true })
}

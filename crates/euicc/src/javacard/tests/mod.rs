//! Unit tests of the Java Card VM and runtime: the converter-built test
//! applets of host/testdata/javacard driven through the runtime (the checks of
//! the C core's former Python tests); the tools/jc_diff.py battery
//! against the commercial reference card (the ground truth) and against the
//! C runtime (the steps where this core now follows the card are listed);
//! the "jcs" record byte for byte; differential fuzzing (mutated load files,
//! damaged records) against C; known answers for the crypto natives.
//!
//! The vectors in crates/euicc/testdata/jc come from the C implementation
//! (build-host/libeuicc_host.so) through gen_jc_vectors.py and gen_jc_fuzz.py
//! there: JcShare / JcDiff / JcPeer load files (tools/jc_diff.py load_file),
//! their SAIP PE-Application elements, per battery step the host simulator's
//! full-card answer (jcdiff_sim.json), the C Java Card runtime's answer with
//! the same routing as `Uicc` below and the commercial card's
//! (host/testdata/javacard/jcdiff_commercial.json), the C "jcs" records, and
//! the C results for mutated load files / damaged records; crypto_kat.txt
//! from Python (hashlib, hmac, zlib, cryptography) through gen_crypto_kat.py.
//! Debugging: JC_FUZZ_LIST=1 lists the differential cases that differ,
//! JC_CASE=pos:byte,... with the ignored test debug_case prints one case.

use alloc::boxed::Box;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use std::sync::{Mutex, MutexGuard};

use rjcvm::testing as hooks;
use rjcvm::testing::{API_CLASSES, API_METHODS, API_PKGS};
use rjcvm::*;

/// the runtime of a card under test (the card is its host)
pub(crate) trait JcTest {
    /// a call into the runtime
    fn rt<R>(&mut self, f: impl FnOnce(&mut Rt<'_>) -> R) -> R;
    /// the runtime's state
    fn jcs(&mut self) -> &mut State;
}

impl JcTest for Euicc {
    fn rt<R>(&mut self, f: impl FnOnce(&mut Rt<'_>) -> R) -> R {
        self.with_jc(f).expect("the Java Card runtime is busy")
    }
    fn jcs(&mut self) -> &mut State {
        self.jc_state().expect("the Java Card runtime is busy")
    }
}

pub(crate) mod toolkit;
use crate::javacard::test_support::{install_code, load_code};
use crate::javacard::{ProfileAppError, ProfileApps};
use crate::platform::{plat, testing};
use crate::tlv::{Tag, Tlv};
use crate::Euicc;

const TEST_APPLET: &[u8] =
    include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../host/testdata/javacard/TestApplet.ijc"));
const SAIP_APPLET1: &[u8] =
    include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../host/testdata/javacard/saip_applet1.ijc"));
const SAIP_APPLET2: &[u8] =
    include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../host/testdata/javacard/saip_applet2.ijc"));
const JCDIFF_APPS: &[u8] = include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/jc/jcdiff_apps.der"));
const JCDIFF_BATTERY: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/jc/jcdiff_battery.txt"));
const JCS_JCDIFF: &[u8] = include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/jc/jcs_jcdiff.bin"));
const JCS_TESTAPPLET: &[u8] = include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/jc/jcs_testapplet.bin"));
const TESTAPPLET_STEPS: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/jc/testapplet_steps.txt"));
const JCDIFF_LF: &[u8] = include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/jc/JcDiff.ijc"));
const GP_STEPS: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/jc/gp_steps.txt"));
const JCS_GP: &[u8] = include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/jc/jcs_gp.bin"));

const AID1: &[u8] = &[0xF0, 0x00, 0x00, 0x00, 0x01, 0x01];
const CLS2: &[u8] = &[0xA0, 0x00, 0x00, 0x05, 0x59, 0x10, 0x10, 0x03, 0x44, 0x55, 0x66];
const INST2: &[u8] = &[0xA0, 0x00, 0x00, 0x05, 0x59, 0x10, 0x10, 0x03, 0x44, 0x55, 0x66, 0x01];
const ISDR: &[u8] = &[0xA0, 0x00, 0x00, 0x05, 0x59, 0x10, 0x10, 0xFF, 0xFF, 0xFF, 0xFF, 0x89, 0x00, 0x00, 0x01, 0x00];
/// the interfaces: the terminal's, USB, BLE
const IF_TERMINAL: i32 = Interface::TERMINAL.0 as i32;
const IF_USB: i32 = 1;
const IF_BLE: i32 = 2;

/// the interface of the commands that follow (IF_*)
fn set_interface(e: &mut Euicc, index: i32) {
    e.uicc.interface = crate::transport::Interface::from_index(index as usize).unwrap();
}

/// the "jcs" record's values (rjcvm rt.rs, the record layout): object kinds,
/// the transient flags, the native peer type of an OwnerPIN
const JO_ABOOL: u8 = 2;
const JO_ABYTE: u8 = 3;
const JO_AINT: u8 = 5;
const JF_T_RESET: u8 = 0x01;
const JF_T_DESELECT: u8 = 0x02;
const NAT_PIN: u8 = 2;

/// a slot as the recorded vectors give it (0xFF: the card's own)
fn slot(n: u8) -> Option<SlotId> {
    SlotId::new(n)
}

/// the package of a package table entry
fn pkg(index: usize) -> PackageId {
    PackageId::from_index(index).unwrap()
}

/// an applet / package as the recorded vectors show it: its index, -1 none
fn applet_code(a: Option<AppletId>) -> i32 {
    a.map_or(-1, |a| a.index() as i32)
}

fn package_code(p: Option<PackageId>) -> i32 {
    p.map_or(-1, |p| p.index() as i32)
}

/// the result of a deletion as the recorded vectors show it: 0, -1 not
/// found, -2 in use
fn delete_code(r: Result<(), DeleteError>) -> i32 {
    match r {
        Ok(()) => 0,
        Err(DeleteError::NotFound) => -1,
        Err(DeleteError::InUse) => -2,
    }
}

/// the tests share the process-wide in-memory storage: one at a time
pub(crate) use crate::javacard::test_support::LOCK;

fn h(s: &str) -> Vec<u8> {
    hex::decode(s.replace(' ', "")).unwrap()
}

fn card() -> (MutexGuard<'static, ()>, Box<Euicc>) {
    testing::init();
    let g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    plat().storage_erase("jcs").unwrap();
    plat().storage_erase("jtk").unwrap(); // the toolkit registry, uicc.access domains of earlier tests
    plat().storage_erase("jac").unwrap();
    for i in 0..JC_MAX_PKGS {
        plat().storage_erase(&alloc::format!("jcp{i}")).unwrap();
    }
    (g, Box::default())
}

/// The UICC routing of commands to applets for the tests,
/// per interface: channels, SELECT by AID, MANAGE CHANNEL, the ISD-R taking a
/// channel; a channel without applet answers '6D00' / '6A82'.
struct Uicc {
    /// the presented profile
    slot: Option<SlotId>,
    ch: [[Option<AppletId>; 4]; 3],
    open: [[bool; 4]; 3],
}

impl Uicc {
    fn new(slot: Option<SlotId>) -> Self {
        Uicc { slot, ch: [[None; 4]; 3], open: [[true, false, false, false]; 3] }
    }

    /// uicc_reset_channels of the current interface (+ jc_card_reset on the terminal's)
    fn reset(&mut self, e: &mut Euicc) {
        let f = e.uicc.interface.index();
        for i in 0..4 {
            if let Some(a) = self.ch[f][i].filter(|_| self.open[f][i]) {
                e.rt(|r| r.release(a));
            }
        }
        self.ch[f] = [None; 4];
        self.open[f] = [true, false, false, false];
        if e.uicc.interface.index() == IF_TERMINAL as usize {
            e.rt(|r| r.card_reset());
        }
    }

    fn call(e: &mut Euicc, select: bool, applet: AppletId, cn: u8, apdu: &[u8]) -> (Vec<u8>, u16) {
        const OMAX: usize = 1024;
        let r = if select {
            e.rt(|r| r.select(applet, cn, apdu, OMAX))
        } else {
            e.rt(|r| r.process(applet, cn, apdu, OMAX))
        };
        (r.data, r.sw.0)
    }

    fn apdu(&mut self, e: &mut Euicc, c: &[u8]) -> (Vec<u8>, u16) {
        let f = e.uicc.interface.index();
        let (cla, ins, p1, p2) = (c[0], c[1], c[2], c[3]);
        let cn = if cla & 0x40 != 0 { 4 + (cla & 0x0F) as usize } else { (cla & 0x03) as usize };
        let lc = if c.len() > 5 { c[4] as usize } else { 0 };
        let d = &c[5.min(c.len())..(5 + lc).min(c.len())];
        let iso = cla & 0x80 == 0;
        if iso && ins == 0x70 {
            // MANAGE CHANNEL
            if p1 == 0 {
                for n in 1..4 {
                    if !self.open[f][n] {
                        self.open[f][n] = true;
                        self.ch[f][n] = None;
                        return (vec![n as u8], 0x9000);
                    }
                }
                return (vec![], 0x6A81);
            }
            let p2 = p2 as usize;
            if p2 == 0 || p2 >= 4 {
                return (vec![], 0x6A86);
            }
            if !self.open[f][p2] {
                return (vec![], 0x6200);
            }
            if let Some(a) = self.ch[f][p2] {
                e.rt(|r| r.deselect(a));
            }
            self.ch[f][p2] = None;
            self.open[f][p2] = false;
            return (vec![], 0x9000);
        }
        if cn >= 4 || !self.open[f][cn] {
            return (vec![], 0x6881);
        }
        let sel_aid = iso && ins == 0xA4 && p1 == 0x04 && lc >= 5 && p2 & 0x40 == 0;
        let native = sel_aid && lc <= 16 && d == &ISDR[..lc];
        let ja = if sel_aid && !native { e.jcs().find_applet(d, self.slot) } else { None };
        if let Some(ja) = ja {
            if !e.rt(|r| r.can_select(ja, cn as u8)) {
                return (vec![], 0x6985);
            }
            if let Some(a) = self.ch[f][cn] {
                e.rt(|r| r.deselect(a));
            }
            self.ch[f][cn] = Some(ja);
            let (data, sw) = Self::call(e, true, ja, cn as u8, c);
            if (sw == 0x6999 || sw == 0x6985) && !e.rt(|r| r.is_selected_on(ja, cn as u8)) {
                self.ch[f][cn] = None;
            }
            return (data, sw);
        }
        if self.ch[f][cn].is_some_and(|a| !e.jcs().is_installed(a)) {
            self.ch[f][cn] = None;
        }
        if let Some(a) = self.ch[f][cn].filter(|_| iso && ins == 0xA4 && p1 == 0x04 && p2 & 0x40 != 0 && p2 & 0x20 == 0)
        {
            e.rt(|r| r.deselect(a));
            self.ch[f][cn] = None;
            return (vec![], 0x9000);
        }
        if let Some(a) = self.ch[f][cn] {
            if native {
                e.rt(|r| r.deselect(a));
                self.ch[f][cn] = None;
            } else {
                return Self::call(e, false, a, cn as u8, c);
            }
        }
        if sel_aid {
            return (vec![], if native { 0x9000 } else { 0x6A82 });
        }
        (vec![], 0x6D00)
    }

    /// as host/tests japdu / rjcvm/tools/jc_diff.py xmit: a '6Cxx' re-issued with that Le
    fn x(&mut self, e: &mut Euicc, c: &[u8]) -> (Vec<u8>, u16) {
        let (d, sw) = self.apdu(e, c);
        if sw >> 8 == 0x6C && c.len() == 5 && c[4] != sw as u8 {
            let mut c2 = c[..4].to_vec();
            c2.push(sw as u8);
            return self.apdu(e, &c2);
        }
        (d, sw)
    }

    fn j(&mut self, e: &mut Euicc, hex: &str) -> (Vec<u8>, u16) {
        self.x(e, &h(hex))
    }
}

// ------------------------------------------------------------ API tables

#[test]
fn api_tables() {
    assert_eq!(API_PKGS.len(), 10);
    assert_eq!(API_CLASSES.len(), 109);
    assert_eq!(API_METHODS.len(), 807);
    // sorted by (package, token): jc_api_class uses a binary search
    assert!(API_CLASSES.windows(2).all(|w| (w[0].pkg, w[0].token) < (w[1].pkg, w[1].token)));
    for c in API_CLASSES.iter() {
        assert!(c.ifs.len() <= 4);
        for i in 0..c.n_methods as usize {
            let m = &API_METHODS[c.first_method as usize + i];
            assert_eq!((m.pkg, m.cls), (c.pkg, c.token));
            assert!(m.arg_words <= 15, "{}", m.sig);
        }
    }
    const JPKG_FRAMEWORK: u8 = 1; // javacard.framework
    let iso = "javacard/framework/ISOException";
    assert_eq!(hooks::api_class_name(JPKG_FRAMEWORK, class_token(iso)), Some(iso));
    let throw_it = static_token(iso, "throwIt(S)V");
    assert_eq!(hooks::api_method_sig(JPKG_FRAMEWORK, class_token(iso), true, throw_it), Some("throwIt(S)V"));
    // every native of the C table binds
    let bound = hooks::bound_natives();
    assert!(bound > 120, "{bound}");
}

// ------------------------------------------------------------ TestApplet

static LAZY: Mutex<(Vec<u8>, u32)> = Mutex::new((Vec::new(), 0));

/// T=0 lazy receive: the command data the terminal sends after the procedure byte
fn lazy_fetch(_e: &mut Euicc, buf: &mut [u8]) -> Result<(), crate::javacard::NotReceived> {
    let mut l = LAZY.lock().unwrap();
    l.1 += 1;
    if l.0.len() != buf.len() {
        return Err(crate::javacard::NotReceived);
    }
    buf.copy_from_slice(&l.0);
    Ok(())
}

#[test]
fn testapplet() {
    let (_g, mut e) = card();
    let e = &mut *e;
    let pkg = e.rt(|r| r.load_package(TEST_APPLET, None)).unwrap();
    assert_eq!(e.rt(|r| r.load_package(TEST_APPLET, None)), Err(LoadError::AlreadyLoaded)); // duplicate package AID
    assert!(e.rt(|r| r.install_applet(pkg, AID1, AID1, &[], LifeCycle::SELECTABLE)).is_ok());
    assert!(e.rt(|r| r.install_applet(pkg, AID1, AID1, &[], LifeCycle::SELECTABLE)).is_err()); // AID in use
    assert_eq!(e.jcs().applet_count(), 1);
    let mut u = Uicc::new(None);
    u.reset(e);
    let (r, sw) = u.j(e, "00A4040006F00000000101");
    assert_eq!((sw, r), (0x9000, h("6F00")));
    let (r, sw) = u.j(e, "8001000003AABBCC");
    assert_eq!((sw, r), (0x9000, h("AABBCC")));
    let (r, sw) = u.j(e, "8002000002");
    assert_eq!((sw, r), (0x9000, h("0001")));
    let (r, sw) = u.j(e, "8002000002");
    assert_eq!((sw, r[1]), (0x9000, 2));
    let (r, sw) = u.j(e, "800300000411223344");
    assert_eq!((sw, r.len()), (0x9000, 0));
    let (r, sw) = u.j(e, "8004000004");
    assert_eq!((sw, r), (0x9000, h("11223344")));
    assert_eq!(u.j(e, "8005070002"), (h("0007"), 0x9000));
    assert_eq!(u.j(e, "8005090002"), (h("0709"), 0x9000));
    // PIN: wrong (63C2), secret refused, right, secret
    assert_eq!(u.j(e, "800600000431313131").1, 0x63C2);
    assert_eq!(u.j(e, "8007000006").1, 0x6982);
    assert_eq!(u.j(e, "800600000431323334").1, 0x9000);
    assert_eq!(u.j(e, "8007000006"), (b"SECRET".to_vec(), 0x9000));
    // arithmetic, loops, switch, virtual / super calls, object fields
    assert_eq!(u.j(e, "8008010003010203"), (h("002B0015"), 0x9000));
    let (r, sw) = u.j(e, "8008020003010203");
    assert_eq!((sw, r[2], r[3]), (0x9000, 0xFF, 0xFC));
    let (r, sw) = u.j(e, "8008030003010203");
    assert_eq!((sw, r[2], r[3]), (0x9000, 0x07, 0x00));
    let (r, sw) = u.j(e, "80080A0003010203");
    assert_eq!((sw, r[3]), (0x9000, 4)); // four compute() calls so far
    let (r, sw) = u.j(e, "8008640003010203");
    assert_eq!((sw, r[3]), (0x9000, 3));
    let (r, sw) = u.j(e, "8008070003010203");
    assert_eq!((sw, r[3]), (0x9000, 2));
    assert_eq!(u.j(e, "80096A8400"), (vec![], 0x6A84));
    // caught exceptions: index, null, arithmetic, ISOException, CardRuntimeException + finally
    assert_eq!(u.j(e, "800A000001"), (h("3F"), 0x9000));
    let (r, sw) = u.j(e, "800B000003616263"); // SHA-256("abc")
    assert_eq!((sw, r), (0x9000, crate::crypto::sha256(b"abc").to_vec()));
    let (r, sw) = u.j(e, "800C000303");
    assert_eq!((sw, r.len()), (0x9000, 3));
    // a transaction abort restores the counter and the array element
    assert_eq!(u.j(e, "800D000003"), (h("000211"), 0x9000));
    let (r, sw) = u.j(e, "800E000005");
    assert_eq!((sw, r.len(), r[1], r[2], r[3], r[4]), (0x9000, 5, 23, b'T', 5, 40));
    assert_eq!(u.j(e, "80FF000000").1, 0x6D00);
    assert_eq!(u.j(e, "00FF000000").1, 0x6E00);
    // re-select: CLEAR_ON_DESELECT cleared, PIN reset by select()
    assert_eq!(u.j(e, "00A4040006F00000000101").1, 0x9000);
    assert_eq!(u.j(e, "8005010002"), (h("0001"), 0x9000));
    assert_eq!(u.j(e, "8007000006").1, 0x6982);
    // applets on logical channels; the ISD-R is still reachable
    assert_eq!(u.j(e, "0070000001"), (h("01"), 0x9000));
    assert_eq!(u.j(e, "01A4040006F00000000101").1, 0x6985); // not MultiSelectable
    let (r, sw) = u.j(e, "8002000002");
    assert_eq!((sw, r[1]), (0x9000, 3)); // channel 0 still has it
    assert_eq!(u.j(e, "00A4040010A0000005591010FFFFFFFF8900000100").1, 0x9000); // the ISD-R takes channel 0
    assert_eq!(u.j(e, "01A4040006F00000000101").1, 0x9000);
    assert_eq!(u.j(e, "8102000002").1, 0x6E00); // the applet sees the channel number in CLA
                                                // a host interface cannot select it while the terminal has it
    set_interface(e, IF_BLE);
    u.reset(e);
    assert_eq!(u.j(e, "00A4040006F00000000101").1, 0x6985);
    set_interface(e, IF_TERMINAL);
    assert_eq!(u.j(e, "0070800100").1, 0x9000);
    set_interface(e, IF_BLE);
    assert_eq!(u.j(e, "00A4040006F00000000101"), (h("6F00"), 0x9000));
    u.reset(e); // releases it
    set_interface(e, IF_TERMINAL);
    assert_eq!(u.j(e, "00A4040006F00000000101").1, 0x9000);
    let (r, sw) = u.j(e, "8002000002");
    assert_eq!((sw, r[1]), (0x9000, 4));
    // persistence: reload the VM state from storage ("restart")
    let img = e.jcs().state_image();
    assert_eq!(crate::platform::storage_get("jcs").unwrap(), img);
    e.rt(|r| r.load_state());
    assert_eq!(e.jcs().applet_count(), 1);
    assert_eq!(e.jcs().state_image(), img);
    u.reset(e);
    assert_eq!(u.j(e, "00A4040006F00000000101").1, 0x9000);
    let (r, sw) = u.j(e, "8002000002");
    assert_eq!((sw, r[1]), (0x9000, 5));
    let (r, sw) = u.j(e, "8004000004");
    assert_eq!((sw, r[0]), (0x9000, 0x11));
    assert_eq!(u.j(e, "800600000431323334").1, 0x9000); // the PIN value persisted

    // T=0 lazy receive: a header only (P3 may be Lc or Le), the data on demand
    e.uicc.data_fetch = Some(lazy_fetch);
    *LAZY.lock().unwrap() = (vec![], 0);
    let (r, sw) = u.j(e, "8002000002"); // case 2: setOutgoing, nothing received
    assert_eq!((sw, r[1], LAZY.lock().unwrap().1), (0x9000, 6, 0));
    *LAZY.lock().unwrap() = (h("AABB"), 0);
    assert_eq!(u.j(e, "8003000002"), (vec![], 0x9000)); // case 3: setIncomingAndReceive fetches
    assert_eq!(LAZY.lock().unwrap().1, 1);
    assert_eq!(u.j(e, "8004000002"), (h("AABB"), 0x9000));
    *LAZY.lock().unwrap() = (h("112233"), 0);
    assert_eq!(u.j(e, "8001000003"), (h("112233"), 0x9000)); // case 4
    *LAZY.lock().unwrap() = (h("11"), 0); // the terminal does not deliver: APDUException.IO_ERROR
    assert_eq!(u.j(e, "8001000003").1, 0x6F00);
    e.uicc.data_fetch = None;
    u.reset(e);
    u.j(e, "00A4040006F00000000101");
    assert_eq!(u.j(e, "8004000002"), (h("AABB"), 0x9000));
    e.rt(|r| r.delete_slot(None));
    assert_eq!(e.jcs().applet_count(), 0);
    assert_eq!(u.j(e, "00A4040006F00000000101").1, 0x6A82);
    u.reset(e);

    // the GSMA sample applets from the TCA SAIP v3.0 annex (CAP format 2.2)
    let pkg = e.rt(|r| r.load_package(SAIP_APPLET2, None)).unwrap();
    assert!(e.rt(|r| r.testing().is_cap22(pkg)));
    assert!(e.rt(|r| r.install_applet(pkg, CLS2, INST2, &[0], LifeCycle::SELECTABLE)).is_ok());
    assert_eq!(u.j(e, "00A404000CA00000055910100344556601").1, 0x9000);
    let sw = u.j(e, "8000000000").1;
    assert!([0x9000, 0x6D00, 0x6E00].contains(&sw), "{sw:04X}");
    e.rt(|r| r.delete_slot(None));
    u.reset(e);
    // a toolkit applet: imports uicc.toolkit and uicc.usim.toolkit (TS 31.130), both provided
    assert!(e.rt(|r| r.load_package(SAIP_APPLET1, None)).is_ok());
    e.rt(|r| r.delete_slot(None));
    assert_eq!(e.jcs().applet_count(), 0);
    assert_eq!(e.rt(|r| r.testing().heap_used()), JC_APDU_BUF); // only the APDU buffer is left
}

#[test]
fn firewall() {
    let (_g, mut e) = card();
    let e = &mut *e;
    let p1 = e.rt(|r| r.load_package(TEST_APPLET, slot(0xFD))).unwrap();
    let p2 = e.rt(|r| r.load_package(SAIP_APPLET2, slot(0xFD))).unwrap();
    assert!(e.rt(|r| r.install_applet(p1, AID1, AID1, &[], LifeCycle::SELECTABLE)).is_ok());
    assert!(e.rt(|r| r.install_applet(p2, CLS2, INST2, &[0], LifeCycle::SELECTABLE)).is_ok());
    let (i1, i2) = (e.jcs().lookup_applet(AID1).unwrap(), e.jcs().lookup_applet(INST2).unwrap());
    let o1 = e.rt(|r| r.testing().applet_object(i1));
    e.rt(|r| r.testing().take_exception());
    e.rt(|r| r.testing().set_current_applet(Some(i2))); // code of the other package
    assert!(!e.rt(|r| r.testing().accessible(o1)));
    let x = e.rt(|r| r.testing().take_exception()).expect("an exception");
    assert_eq!(x.class_name(), Some("java/lang/SecurityException"));
    e.rt(|r| r.testing().set_current_applet(Some(i1))); // its own context
    assert!(e.rt(|r| r.testing().accessible(o1)) && e.rt(|r| r.testing().take_exception()).is_none());
    e.rt(|r| r.testing().set_current_applet(None));
    assert!(e.rt(|r| r.testing().accessible(o1))); // JCRE
    e.rt(|r| r.delete_slot(slot(0xFD)));
    assert_eq!(e.jcs().applet_count(), 0);
}

fn comp(tag: u8, d: &[u8]) -> Vec<u8> {
    let mut v = vec![tag, (d.len() >> 8) as u8, d.len() as u8];
    v.extend_from_slice(d);
    v
}

/// the class token of an API class (by name, from the link tables)
fn class_token(name: &str) -> u8 {
    API_CLASSES.iter().find(|c| c.name == name).unwrap_or_else(|| panic!("no API class {name}")).token
}

/// the static method token of an API method (class name, signature)
fn static_token(class: &str, sig: &str) -> u8 {
    let c = API_CLASSES.iter().find(|c| c.name == class).unwrap_or_else(|| panic!("no API class {class}"));
    let methods = &API_METHODS[c.first_method as usize..][..c.n_methods as usize];
    methods.iter().find(|m| m.is_static && m.sig == sig).unwrap_or_else(|| panic!("no {class}.{sig}")).token
}

/// an API package (by name) as an import of a load file: (minor, major, AID),
/// the version the runtime has
fn api_import(name: &str) -> (u8, u8, &'static [u8]) {
    let p = API_PKGS.iter().find(|p| p.name == name).unwrap_or_else(|| panic!("no API package {name}"));
    (p.minor, p.major, p.aid)
}

/// an Import component's data: javacard.framework only
fn framework_import_component() -> Vec<u8> {
    let (minor, major, aid) = api_import("javacard/framework");
    [&[1, minor, major, aid.len() as u8][..], aid].concat()
}

#[test]
fn cyclic_interface_hierarchies() {
    // an interface listing itself as each of its 15 superinterfaces: every
    // interface of the hierarchy is examined once (instanceof Shareable)
    let (_g, mut e) = card();
    let e = &mut *e;
    let hdr = [0xDE, 0xCA, 0xFF, 0xED, 1, 2, 0, 0, 1, 6, 0xD0, 1, 2, 3, 4, 5];
    let imp = framework_import_component();
    let sfc = [0u8; 10];
    let nifs = 15u8;
    // interface_info at 0: ACC_INTERFACE | nifs, each superinterface itself
    let mut cls = vec![0x80 | nifs];
    for _ in 0..nifs {
        cls.extend_from_slice(&[0, 0]);
    }
    let coff = cls.len() as u8;
    // class_info: 1 interface, no superclass, no fields, no methods; implements interface 0
    cls.extend_from_slice(&[0x01, 0xFF, 0xFF, 0, 0, 0, 0, 0, 0, 0, 0x00, 0x00, 0]);
    // static method: new C; instanceof Shareable; pop; return
    let meth = [0u8, 0x02, 0x00, 0x8F, 0, 0, 0x95, 0, 0, 1, 0x3B, 0x7A];
    let cp = [0, 2, 1, 0, coff, 0, 1, 0x80, class_token("javacard/framework/Shareable"), 0];
    let lf = [comp(1, &hdr), comp(4, &imp), comp(5, &cp), comp(6, &cls), comp(7, &meth), comp(8, &sfc)].concat();
    let pkg = e.rt(|r| r.load_package(&lf, slot(0xFE))).unwrap();
    let t = std::time::Instant::now();
    let r = e.rt(|r| r.testing().call_method(pkg, 1, &[]));
    assert_eq!(r, hooks::CallEnd::Returned);
    assert!(t.elapsed() < std::time::Duration::from_secs(1), "{:?}", t.elapsed());
    e.rt(|r| r.delete_slot(slot(0xFE)));
}

#[test]
fn invokespecial_of_null() {
    // a private method called on null: NullPointerException (JCVM 7.5
    // invokespecial), not a call with a null `this`
    let (_g, mut e) = card();
    let e = &mut *e;
    let hdr = [0xDE, 0xCA, 0xFF, 0xED, 1, 2, 0, 0, 1, 6, 0xD0, 1, 2, 3, 4, 5];
    let imp = framework_import_component();
    let sfc = [0u8; 10];
    // static at 1: aconst_null; invokespecial cp 0; return
    // private at 8 (nargs 1): return
    let meth = [0u8, 0x01, 0x00, 0x01, 0x8C, 0x00, 0x00, 0x7A, 0x00, 0x10, 0x7A];
    let cp = [0, 1, 6, 0, 0, 8];
    let lf = [comp(1, &hdr), comp(4, &imp), comp(5, &cp), comp(7, &meth), comp(8, &sfc)].concat();
    let pkg = e.rt(|r| r.load_package(&lf, slot(0xFE))).unwrap();
    assert_eq!(e.rt(|r| r.testing().call_method(pkg, 1, &[])), hooks::CallEnd::Thrown);
    let x = e.rt(|r| r.testing().take_exception()).unwrap();
    assert_eq!(x.class_name(), Some("java/lang/NullPointerException"));
    e.rt(|r| r.delete_slot(slot(0xFE)));
}

#[test]
fn hostile_load_files() {
    // hand-made hostile load files must fail cleanly
    let (_g, mut e) = card();
    let e = &mut *e;
    let aid = [0xD0, 1, 2, 3, 4, 5];
    let hdr = [0xDE, 0xCA, 0xFF, 0xED, 1, 2, 0, 0, 1, 6, 0xD0, 1, 2, 3, 4, 5];
    let imp = framework_import_component();
    let sfc = [0u8; 10];
    // 1: nested frames that fill the operand stack exactly, then a native result
    let mut meth = vec![0u8];
    let off_a = meth.len() as u8;
    meth.extend_from_slice(&[0x80, 0, 3, 250, 0x8D, 0, 0, 0x7A]);
    let off_b = meth.len() as u8;
    meth.extend_from_slice(&[0x80, 0, 0, 250, 0x8D, 0, 1, 0x7A]);
    let off_c = meth.len() as u8;
    meth.extend_from_slice(&[0x80, 0, 0, 9, 0x8D, 0, 2, 0x41, 0x7A]); // JCSystem.getVersion()
    let jc_system = "javacard/framework/JCSystem";
    let get_version = [class_token(jc_system), static_token(jc_system, "getVersion()S")];
    let cp = [0, 3, 6, 0, 0, off_b, 6, 0, 0, off_c, 6, 0x80, get_version[0], get_version[1]];
    let app = [1, 6, 0xD0, 1, 2, 3, 4, 5, 0, off_a];
    let blob = |cpc: &[u8], m: &[u8]| -> Vec<u8> {
        [comp(1, &hdr), comp(4, &imp), comp(3, &app), comp(5, cpc), comp(7, m), comp(8, &sfc)].concat()
    };
    let lf = blob(&cp, &meth);
    let pkg = e.rt(|r| r.load_package(&lf, slot(0xFE))).unwrap();
    assert!(e.rt(|r| r.install_applet(pkg, &aid, &aid, &[], LifeCycle::SELECTABLE)).is_err());
    assert!(e.rt(|r| r.testing().vm_idle()));
    e.rt(|r| r.delete_slot(slot(0xFE)));
    // 2: a constant pool count larger than the component
    let lf = blob(&[0xFF, 0xFF, 6, 0, 0, 1], &meth);
    assert_eq!(e.rt(|r| r.load_package(&lf, slot(0xFE))), Err(LoadError::InvalidLoadFile));
    // 3: a handler table longer than the method component
    let lf = blob(&cp, &[9, 0x80, 0, 0, 0, 0x7A]);
    assert_eq!(e.rt(|r| r.load_package(&lf, slot(0xFE))), Err(LoadError::InvalidLoadFile));
    assert_eq!(e.jcs().applet_count(), 0);
    // 4: an endless loop: the instruction budget ends it (VM error)
    let lf = blob(&cp, &[0, 0x80, 0, 3, 0, 0x70, 0x00]);
    let pkg = e.rt(|r| r.load_package(&lf, slot(0xFE))).unwrap();
    let t = std::time::Instant::now();
    assert_eq!(e.rt(|r| r.testing().call_method(pkg, 1, &[0, 0, 0])), hooks::CallEnd::Aborted);
    assert!(e.rt(|r| r.testing().take_exception()).is_none());
    std::println!("20M instructions: {:?}", t.elapsed());
    assert!(e.rt(|r| r.install_applet(pkg, &aid, &aid, &[], LifeCycle::SELECTABLE)).is_err());
    e.rt(|r| r.delete_slot(slot(0xFE)));
    // 5: a C4-wrapped load file is accepted
    let lf = blob(&cp, &meth);
    let mut c4 = vec![0xC4, 0x81, lf.len() as u8];
    c4.extend_from_slice(&lf);
    assert!(e.rt(|r| r.load_package(&c4, slot(0xFE))).is_ok());
    e.rt(|r| r.delete_slot(slot(0xFE)));
}

// ------------------------------------------------------------ rjcvm/tools/jc_diff.py battery

struct Step<'a> {
    label: &'a str,
    apdu: &'a str,
    sim_sw: &'a str,
    sim_data: &'a str,
    mask: &'a str,
    jc_sw: &'a str,
    jc_data: &'a str,
    com_sw: &'a str,
    com_data: &'a str,
}

fn battery() -> Vec<Step<'static>> {
    JCDIFF_BATTERY
        .lines()
        .map(|l| {
            let f: Vec<&str> = l.split('|').collect();
            Step {
                label: f[0],
                apdu: f[1],
                sim_sw: f[2],
                sim_data: f[3],
                mask: f[4],
                jc_sw: f[5],
                jc_data: f[6],
                com_sw: f[7],
                com_data: f[8],
            }
        })
        .collect()
}

/// battery steps whose answer this core takes from the commercial reference
/// card instead of the C core (docs/javacard-diff.md)
const FOLLOWS_COMMERCIAL: &[(&str, &str)] = &[
    ("jcsystem", "#1 getAppletShareableInterfaceObject of itself"),
    ("transactions", "#3 NonAtomic rolled back, #4 objects of an aborted transaction"),
    ("algorithms", "#5"),
    ("AES-256 ECB enc", "#5 AES-256 keys"),
    ("AES update(20)+doFinal(12)", "#6 update buffers a partial block"),
    ("uncaught 7", "#7 data kept with the error status word"),
    ("select JcDiff#1 on 1", "#2 its package is active on channel 0"),
    ("jcsystem on 1", "#2 (nothing selected on channel 1)"),
    ("counters on 1", "#2 (nothing selected on channel 1)"),
    ("counters #2 on 0", "#2 (the static counter)"),
    ("JcPeer -> JcDiff#1", "#1 shareable interface, firewall"),
    ("JcPeer -> JcDiff#2", "#1 shareable interface, firewall"),
    ("select JcDiff#1 (pings)", "#1 #2 (counters)"),
    ("counters #1 (pings)", "#1 #2 (counters)"),
    ("select JcDiff by partial AID", "#2 (counters)"),
];

/// battery steps where this core does not give the commercial card's answer
const NOT_COMMERCIAL: &[(&str, &str)] = &[
    ("APDU incoming length", "#8 getIncomingLength / getOffsetCdata per the API spec (the card answers 0)"),
    ("uncaught 13", "#10 GET RESPONSE with nothing pending goes to the applet (UICC / T=0 routing)"),
    ("command after the failed select", "#11 '6999' after a failed SELECT (UICC routing)"),
];
// #9 (80 10 / 80 12 to the selected applet): the harness routes them to the
// applet as the card does, which answers as there; the C UICC does not
// (uicc.rs), see "differing from the full-card simulator"

/// #4: this core throws NullPointerException (JCRE 7.6.3) for the use of an
/// object created in the aborted transaction, the commercial card
/// ISOException 8010: the answer of "transactions" there
const TRANSACTIONS_NPE: (&str, &str) = ("018010", "0a0000");

fn install_jcdiff(e: &mut Euicc) {
    e.profiles.set_installed_for_test(crate::rsp::profiles::SlotId::new(0).unwrap(), true);
    // the PE-Application elements of the jc_diff profile, as es10_bpp hands them over
    let mut st = ProfileApps::default();
    let mut o = 0;
    while o < JCDIFF_APPS.len() {
        let pe = Tlv::parse(&JCDIFF_APPS[o..]).unwrap();
        o += pe.raw.len();
        assert_eq!(e.jc_install_profile_app(&mut st, &pe, crate::rsp::profiles::SlotId::new(0).unwrap()), Ok(()));
    }
    assert_eq!(st.installed(), 3);
    assert_eq!(e.jcs().applet_count(), 3);
}

/// the answers of the battery steps (RESET and the toolkit steps: None)
fn run_battery(e: &mut Euicc) -> Vec<Option<(String, String)>> {
    let mut u = Uicc::new(slot(0));
    let mut res = Vec::new();
    for s in battery() {
        if s.apdu == "RESET" {
            u.reset(e);
            res.push(None);
        } else if s.jc_sw == "SKIP" {
            res.push(None);
        } else {
            let (d, sw) = u.x(e, &h(s.apdu));
            res.push(Some((alloc::format!("{sw:04X}"), hex::encode(&d))));
        }
    }
    res
}

/// jc_diff.py masked(): the card dependent bytes of a step's data
fn masked(data: &str, mask: &str) -> String {
    let mut d = hex::decode(data).unwrap();
    for m in mask.split(';').filter(|m| !m.is_empty()) {
        let (s, n) = m.split_once(',').unwrap();
        let (s, n): (i32, i32) = (s.parse().unwrap(), n.parse().unwrap());
        let s = if s < 0 { d.len() as i32 + s } else { s };
        for i in s.max(0)..(s + n).min(d.len() as i32) {
            d[i as usize] = 0xEE;
        }
    }
    hex::encode(d)
}

#[test]
fn host_power_on_and_reset_transients() {
    // a host interface's "power on" (PC/SC reset over USB, BLE) with no terminal
    // session: CLEAR_ON_RESET cleared as at a card reset (the commercial card in a
    // reader: "transient after reset" 00005a), unless the terminal is active or
    // another host interface has the package selected.  The JcDiff transient
    // step answers [CLEAR_ON_RESET, CLEAR_ON_DESELECT, persistent].
    let (_g, mut e) = card();
    let e = &mut *e;
    install_jcdiff(e);
    let mut u = Uicc::new(slot(0));
    let sel = "00a4040006f00000001101";
    let power_on = |u: &mut Uicc, e: &mut Euicc, ifc: i32, terminal: bool| {
        set_interface(e, ifc);
        u.reset(e); // its channels: selections released (CLEAR_ON_DESELECT)
        e.rt(|r| r.host_reset(terminal));
    };
    let read = |u: &mut Uicc, e: &mut Euicc| {
        assert_eq!(u.j(e, sel).1, 0x9000);
        let (d, sw) = u.j(e, "8042010000");
        assert_eq!(sw, 0x9000);
        hex::encode(d)
    };
    for (ifc, terminal, want) in [(IF_USB, false, "00005a"), (IF_BLE, false, "00005a"), (IF_USB, true, "5a005a")] {
        set_interface(e, ifc);
        assert_eq!(u.j(e, sel).1, 0x9000);
        assert_eq!(u.j(e, "8042005a00"), (h("5a5a5a"), 0x9000));
        power_on(&mut u, e, ifc, terminal);
        assert_eq!(read(&mut u, e), want, "interface {ifc}, terminal active {terminal}");
        power_on(&mut u, e, ifc, false);
    }
    // the package selected on USB: a BLE power on leaves its transients alone
    set_interface(e, IF_USB);
    assert_eq!(u.j(e, sel).1, 0x9000);
    assert_eq!(u.j(e, "8042005a00"), (h("5a5a5a"), 0x9000));
    power_on(&mut u, e, IF_BLE, false);
    set_interface(e, IF_USB);
    assert_eq!(u.j(e, "8042010000"), (h("5a5a5a"), 0x9000));
    set_interface(e, IF_TERMINAL);
}

#[test]
fn jcdiff_battery_as_commercial_card() {
    // the ground truth: every step the JC-level harness covers gives the
    // commercial reference card's answer (host/testdata/javacard/jcdiff_commercial.json),
    // except the documented decisions and the UICC / T=0 routing (NOT_COMMERCIAL)
    let (_g, mut e) = card();
    let e = &mut *e;
    install_jcdiff(e);
    let res = run_battery(e);
    let (mut same, mut skipped) = (0, Vec::new());
    for (s, r) in battery().iter().zip(&res) {
        let Some((sw, data)) = r else {
            if s.apdu != "RESET" {
                skipped.push(s.label);
            }
            continue;
        };
        if NOT_COMMERCIAL.iter().any(|(l, _)| *l == s.label) {
            assert_ne!((sw.as_str(), data.as_str()), (s.com_sw, s.com_data), "{} now as the commercial card", s.label);
            continue;
        }
        let mut want = String::from(s.com_data);
        if s.label == "transactions" {
            assert_eq!(want.matches(TRANSACTIONS_NPE.0).count(), 1);
            want = want.replace(TRANSACTIONS_NPE.0, TRANSACTIONS_NPE.1);
        }
        assert_eq!(
            (sw.as_str(), masked(data, s.mask)),
            (s.com_sw, masked(&want, s.mask)),
            "step {}: commercial {} {}",
            s.label,
            s.com_sw,
            s.com_data
        );
        same += 1;
    }
    std::println!("jc_diff battery: {same} steps as the commercial card; skipped (toolkit) {skipped:?}");
    assert_eq!(same, 89);
    assert_eq!(skipped, ["select HelloToolkit", "HelloToolkit state", "select unknown AID"]);
}

#[test]
fn c_vectors_in_sequence() {
    // the battery: the C runtime's answers, except the steps that follow the
    // commercial card (FOLLOWS_COMMERCIAL); then a TestApplet scenario and card
    // content management from a clean runtime, as gen_jc_vectors.py ran them
    let (_g, mut e) = card();
    let e = &mut *e;
    install_jcdiff(e);
    let res = run_battery(e);
    let (mut n, mut not_sim) = (0, Vec::new());
    for (s, r) in battery().iter().zip(&res) {
        let Some((sw, data)) = r else { continue };
        let follows = FOLLOWS_COMMERCIAL.iter().any(|(l, _)| *l == s.label);
        if follows {
            assert_ne!((sw.as_str(), data.as_str()), (s.jc_sw, s.jc_data), "{}: still as the C core", s.label);
            continue;
        }
        assert_eq!((sw.as_str(), data.as_str()), (s.jc_sw, s.jc_data), "step {}", s.label);
        n += 1;
        if (s.jc_sw, s.jc_data) != (s.sim_sw, s.sim_data) {
            not_sim.push(s.label);
        }
    }
    std::println!(
        "jc_diff battery: {n} steps as the C runtime, {} as the commercial card instead; \
         differing from the full-card simulator (UICC / T=0 routing): {not_sim:?}",
        FOLLOWS_COMMERCIAL.len()
    );
    assert_eq!(n + FOLLOWS_COMMERCIAL.len(), 92);
    assert_eq!(
        not_sim,
        ["uncaught 13", "80 10 (TERMINAL PROFILE INS) to the applet", "80 12 (FETCH INS) to the applet"]
    );
    // the state is saved and restored (another card: a restart)
    let img = e.jcs().state_image();
    assert_eq!(crate::platform::storage_get("jcs").unwrap(), img);
    let mut e2: Box<Euicc> = Box::default();
    e2.profiles.set_installed_for_test(crate::rsp::profiles::SlotId::new(0).unwrap(), true);
    e2.rt(|r| r.load_state());
    assert_eq!(e2.jcs().applet_count(), 3);
    assert_eq!(e2.jcs().state_image(), img);
    // the C core's record of the same battery (it differs: an AES-256 key, a
    // shareable interface's AID object): read by this core and written back
    // byte for byte (the same packages are stored under jcp0..2)
    plat().storage_write("jcs", JCS_JCDIFF).unwrap();
    e2.rt(|r| r.load_state());
    assert_eq!(e2.jcs().applet_count(), 3);
    assert!(e2.jcs().state_image() == JCS_JCDIFF);
    drop(e2);

    // a clean runtime (as gen_jc_vectors.py clean()), the TestApplet scenario:
    // its "jcs" record as the C one
    e.rt(|r| r.delete_slot(slot(0)));
    plat().storage_erase("jcs").unwrap();
    e.rt(|r| r.load_state());
    assert_eq!(e.jcs().applet_count(), 0);
    e.rt(|r| r.delete_slot(slot(0)));
    assert_eq!(e.jcs().applet_count(), 0);
    let pkg = e.rt(|r| r.load_package(TEST_APPLET, None)).unwrap();
    assert!(e.rt(|r| r.install_applet(pkg, AID1, AID1, &[], LifeCycle::SELECTABLE)).is_ok());
    let mut u = Uicc::new(slot(0));
    u.reset(e);
    for l in TESTAPPLET_STEPS.lines() {
        let f: Vec<&str> = l.split('|').collect();
        let (d, sw) = u.apdu(e, &h(f[0]));
        assert_eq!((alloc::format!("{sw:04X}"), hex::encode(&d)), (String::from(f[1]), String::from(f[2])), "{}", f[0]);
    }
    e.rt(|r| r.save_state()).unwrap();
    let img = e.jcs().state_image();
    assert!(img == JCS_TESTAPPLET, "jcs differs at {:?}", img.iter().zip(JCS_TESTAPPLET).position(|(a, b)| a != b));
    e.rt(|r| r.delete_slot(None));

    // then card content management (RAM) in slot 3 (from a clean runtime), as
    // gen_jc_vectors.py gp_scenario
    plat().storage_erase("jcs").unwrap();
    e.rt(|r| r.load_state());
    gp_scenario(e);
    assert_eq!(e.jcs().state_image(), b"JCS1E"); // everything deleted
}

fn gp_scenario(e: &mut Euicc) {
    let mut want = GP_STEPS.lines();
    let mut check = |got: String| assert_eq!(got.as_str(), want.next().unwrap());
    let (share, diff) = (include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/jc/JcShare.ijc")), JCDIFF_LF);
    let p_t = e.rt(|r| r.load_package(TEST_APPLET, slot(3)));
    let p_s = e.rt(|r| r.load_package(share, slot(3)));
    let p_d = e.rt(|r| r.load_package(diff, slot(3)));
    check(alloc::format!("load|{}|{}|{}", load_code(p_t), load_code(p_s), load_code(p_d)));
    let (p_t, p_d) = (p_t.unwrap(), p_d.unwrap());
    let (t, d) = (h("F00000000101"), h("F00000001101"));
    let di = |k: u8| [d.as_slice(), &[k]].concat();
    type Case<'a> = (&'a [u8], Vec<u8>, &'a str, u8, PackageId); // class, instance, parameters, life cycle, package
    let cases: [Case<'_>; 8] = [
        (&t, t.clone(), "C900", 7, p_t),
        (&t, t.clone(), "C900", 7, p_t),
        (&d, di(1), "C900", 3, p_d),
        (&d, di(2), "EF00C900", 7, p_d),
        (&d, di(3), "EF00", 7, p_d),
        (&d, di(4), "C9", 7, p_d),
        (&d, di(5), "C903010203", 7, p_d),
        (&t, di(6), "C900", 7, p_d),
    ];
    for (cls, inst, params, lcs, pk) in cases {
        let r = install_code(e.rt(|r| r.install_with_parameters(pk, cls, &inst, &h(params), LifeCycle(lcs))));
        check(alloc::format!("install|{}|{r}", hex::encode(&inst)));
    }
    check(alloc::format!("count|{}|{}", e.jcs().installed_count(slot(3)), e.jcs().installed_count(None)));
    let f11 = h("F000000011");
    check(alloc::format!(
        "in_slot|{}|{}|{}|{}",
        applet_code(e.jcs().applet_in_slot(&di(2), slot(3))),
        applet_code(e.jcs().applet_in_slot(&di(2), slot(4))),
        package_code(e.jcs().find_package(&f11, slot(3))),
        package_code(e.jcs().find_package(&f11, slot(2)))
    ));
    check(alloc::format!(
        "find|{}|{}|{}",
        applet_code(e.jcs().find_applet(&d, slot(3))),
        applet_code(e.jcs().find_applet(&di(5), slot(3))),
        applet_code(e.jcs().find_applet(&d, slot(2)))
    ));
    for p1 in [0x40u8, 0x20, 0x10] {
        for prefix in ["", "F0000000", "F000000011"] {
            for omax in [1000usize, 60] {
                let subset = RegistrySubset::from_p1(p1).unwrap();
                let mut next = StatusPosition::default();
                let mut pages = Vec::new();
                for _ in 0..10 {
                    let page = e.jcs().registry_status(subset, &h(prefix), slot(3), next, omax);
                    next = page.next;
                    pages.push(alloc::format!(
                        "{}/{}/{}",
                        hex::encode(&page.data),
                        page.next.entry,
                        i32::from(page.more)
                    ));
                    if !page.more {
                        break;
                    }
                }
                check(alloc::format!("status|{p1:02X}|{}|{omax}|{}", prefix.to_lowercase(), pages.join(";")));
            }
        }
    }
    // the C core's record here: read and written back byte for byte (this
    // core's differs: the JcDiff instances hold an AES-256 key)
    e.rt(|r| r.save_state()).unwrap();
    let mut e2: Box<Euicc> = Box::default();
    e2.profiles.set_installed_for_test(crate::rsp::profiles::SlotId::new(3).unwrap(), true);
    plat().storage_write("jcs", JCS_GP).unwrap();
    e2.rt(|r| r.load_state());
    assert_eq!(e2.jcs().installed_count(slot(3)), 4);
    assert!(e2.jcs().state_image() == JCS_GP);
    drop(e2);
    e.rt(|r| r.save_state()).unwrap();
    for (aid, rel) in [
        ("F000000011", false),
        ("F000000010", true),
        ("F0000000110105", false),
        ("F000000011", true),
        ("F000000010", false),
        ("F0000000FF", false),
        ("F00000000101", false),
        ("F000000001", false),
    ] {
        let r = delete_code(e.rt(|r| r.delete(&h(aid), rel, slot(3))));
        check(alloc::format!(
            "delete|{}|{}|{r}|{}",
            aid.to_lowercase(),
            i32::from(rel),
            e.jcs().installed_count(slot(3))
        ));
    }
    e.rt(|r| r.save_state()).unwrap();
    assert!(want.next().is_none());
}

#[test]
fn jcs_records() {
    // a record of every kind decodes and encodes back; corrupted ones are discarded
    let (_g, mut e) = card();
    let e = &mut *e;
    let pkg = e.rt(|r| r.load_package(TEST_APPLET, None)).unwrap();
    assert_eq!(pkg.index(), 0);
    assert!(e.rt(|r| r.install_applet(pkg, AID1, AID1, &[], LifeCycle::SELECTABLE)).is_ok());
    let img = e.jcs().state_image();
    assert_eq!(&img[..4], b"JCS1");
    assert_eq!(img[4], b'P');
    assert_eq!(*img.last().unwrap(), b'E');
    for cut in [5, 10, img.len() / 2, img.len() - 1] {
        plat().storage_write("jcs", &img[..cut]).unwrap();
        e.rt(|r| r.load_state());
        assert_eq!(e.jcs().applet_count(), 0, "cut {cut}");
    }
    // a native record with an inconsistent PIN length
    let mut bad = img.clone();
    let p = find_native(&bad, NAT_PIN).unwrap();
    bad[p + 7] = 17;
    plat().storage_write("jcs", &bad).unwrap();
    e.rt(|r| r.load_state());
    assert_eq!(e.jcs().applet_count(), 0);
    plat().storage_write("jcs", &img).unwrap();
    e.rt(|r| r.load_state());
    assert_eq!(e.jcs().applet_count(), 1);
    assert_eq!(e.jcs().state_image(), img);
    // a package of a profile slot without profile is removed at start-up
    e.rt(|r| r.delete_slot(None));
    install_jcdiff(e);
    e.profiles.set_installed_for_test(crate::rsp::profiles::SlotId::new(0).unwrap(), false);
    e.rt(|r| r.load_state());
    assert_eq!(e.jcs().applet_count(), 0);
    assert_eq!(e.jcs().package_count(), 0);
}

/// (offset, length) of the method component of a load file
fn meth_range(lf: &[u8]) -> Option<(usize, usize)> {
    let mut o = 0;
    while o + 3 <= lf.len() {
        let n = (lf[o + 1] as usize) << 8 | lf[o + 2] as usize;
        if lf[o] == 7 {
            return Some((o + 3, n.min(lf.len().saturating_sub(o + 3))));
        }
        o += 3 + n;
    }
    None
}

/// offset of the first native record of a type in a jcs image (walks the records)
fn find_native(b: &[u8], t: u8) -> Option<usize> {
    let mut o = 4;
    while o < b.len() {
        match b[o] {
            b'P' => o += 5 + ((b[o + 3] as usize) << 8 | b[o + 4] as usize),
            b'A' => o += 9 + b[o + 8] as usize,
            b'O' => {
                let kind = b[o + 3];
                let flags = b[o + 4];
                let n = (b[o + 10] as usize) << 8 | b[o + 11] as usize;
                o += 12;
                if flags & (JF_T_RESET | JF_T_DESELECT) == 0 {
                    o += n * match kind {
                        JO_ABOOL | JO_ABYTE => 1,
                        JO_AINT => 4,
                        _ => 2,
                    };
                }
                let has = b[o];
                o += 1;
                if has != 0 {
                    if b[o] == t {
                        return Some(o);
                    }
                    o += 80;
                }
            }
            _ => return None,
        }
    }
    None
}

// suspend / resume of a toolkit applet's send(): tk_tests.rs suspend_resume

// ------------------------------------------------------------ robustness

#[test]
fn mutated_load_files_and_records() {
    fuzz(40, 0x1234_5678);
}

/// a longer run: JC_FUZZ=<iterations> cargo test --release -p euicc fuzz_long -- --ignored
#[test]
#[ignore]
fn fuzz_long() {
    let n = std::env::var("JC_FUZZ").ok().and_then(|v| v.parse().ok()).unwrap_or(2000);
    let seed = std::env::var("JC_FUZZ_SEED").ok().and_then(|v| v.parse().ok()).unwrap_or(0xC0FFEE);
    fuzz(n, seed);
}

/// malformed load files, bytecode and stored records never panic
fn fuzz(iterations: usize, seed: u64) {
    let (_g, mut e) = card();
    let e = &mut *e;
    let mut seed: u64 = seed;
    let mut rnd = move || {
        seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        (seed >> 33) as usize
    };
    let mut u = Uicc::new(None);
    let (mut loaded, mut installed, mut cmds, mut sw9000) = (0, 0, 0, 0);
    let base: [&[u8]; 3] = [JCDIFF_LF, TEST_APPLET, SAIP_APPLET2];
    for it in 0..iterations {
        let mut lf = base[it % 3].to_vec();
        for _ in 0..1 + rnd() % 8 {
            // mostly the method component (bytecode), else anywhere
            let p = if rnd() % 2 == 0 {
                meth_range(&lf).map(|(o, l)| o + rnd() % l.max(1)).unwrap_or(0)
            } else {
                rnd() % lf.len()
            };
            let p = p.min(lf.len() - 1);
            lf[p] = rnd() as u8;
        }
        let cls = match it % 3 {
            0 => h("F00000001101"),
            1 => AID1.to_vec(),
            _ => CLS2.to_vec(),
        };
        if let Ok(pkg) = e.rt(|r| r.load_package(&lf, None)) {
            loaded += 1;
            let inst = [cls.as_slice(), &[it as u8]].concat()[..cls.len().min(15) + 1].to_vec();
            if e.rt(|r| r.install_applet(pkg, &cls, &inst, &[0], LifeCycle::SELECTABLE)).is_ok() {
                installed += 1;
                u.reset(e);
                let mut sel = vec![0x00, 0xA4, 0x04, 0x00, inst.len() as u8];
                sel.extend_from_slice(&inst);
                u.x(e, &sel);
                for _ in 0..12 {
                    let mut c = vec![0x80, (rnd() % 0x50) as u8, (rnd() % 12) as u8, (rnd() % 8) as u8];
                    let lc = rnd() % 40;
                    if lc > 0 {
                        c.push(lc as u8);
                        c.extend((0..lc).map(|_| rnd() as u8));
                    } else {
                        c.push((rnd() % 3) as u8 * 8);
                    }
                    cmds += 1;
                    if u.x(e, &c).1 == 0x9000 {
                        sw9000 += 1;
                    }
                }
            }
        }
        // the stored state, damaged
        let mut img = e.jcs().state_image();
        if img.len() > 8 {
            let p = 4 + rnd() % (img.len() - 4);
            img[p] ^= 1 << (rnd() % 8);
            plat().storage_write("jcs", &img).unwrap();
            e.rt(|r| r.load_state());
        }
        e.rt(|r| r.delete_slot(None));
        u = Uicc::new(None);
    }
    std::println!(
        "fuzz: {iterations} load files, {loaded} loaded, {installed} installed, {cmds} commands ({sw9000} 9000)"
    );
}

// ------------------------------------------------------------ differential fuzz (C answers)

const FUZZ_C: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/jc/fuzz_c.txt"));
const JCSHARE_LF: &[u8] = include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/jc/JcShare.ijc"));

#[test]
fn mutated_load_files_as_c() {
    differential_fuzz(false);
}

/// with the cases that run out of the instruction budget (slow in a debug
/// build): cargo test --release -p euicc mutated_load_files_as_c_all -- --ignored
#[test]
#[ignore]
fn mutated_load_files_as_c_all() {
    differential_fuzz(true);
}

/// the load files of fuzz_c.txt (TestApplet / JcDiff with random bytes
/// replaced, mostly bytecode): load, install, SELECT and commands give the C
/// runtime's results (gen_jc_fuzz.py)
fn differential_fuzz(slow_too: bool) {
    let (_g, mut e) = card();
    let e = &mut *e;
    let _c = crate::CCompat::on(); // the C runtime's answers
    let t_cmds = [
        "8001000003AABBCC",
        "8002000002",
        "800300000411223344",
        "8004000004",
        "8005070002",
        "800600000431313131",
        "8007000006",
        "800600000431323334",
        "8007000006",
        "8008010003010203",
        "8008020003010203",
        "80080A0003010203",
        "80096A8400",
        "800A000001",
        "800B000003616263",
        "800D000003",
        "800E000005",
        "80FF000000",
    ];
    let mut d_cmds: Vec<&str> = Vec::new();
    let mut on = false;
    for s in battery() {
        if s.label == "arith" {
            on = true;
        }
        if s.label == "reselect JcDiff#1" {
            break;
        }
        // (gen_jc_fuzz.py leaves out the commands that follow the commercial card now)
        let now_commercial =
            ["jcsystem", "transactions", "algorithms", "AES-256 ECB enc", "AES update(20)+doFinal(12)", "uncaught 7"];
        if on && s.apdu != "RESET" && !s.label.starts_with("random") && !now_commercial.contains(&s.label) {
            d_cmds.push(s.apdu);
        }
    }
    let (mut n, mut installed) = (0, 0);
    for (k, l) in FUZZ_C.lines().enumerate() {
        let f: Vec<&str> = l.split('|').collect();
        if f.get(6) == Some(&"S") && !slow_too {
            continue;
        }
        if f.get(6) == Some(&"N") {
            continue; // an algorithm the C core does not have (this one may: #5)
        }
        plat().storage_erase("jcs").unwrap();
        e.rt(|r| r.load_state()); // a clean runtime, as gen_jc_fuzz.py
        let (base, cls, cmds): (&[u8], &str, &[&str]) =
            if f[0] == "T" { (TEST_APPLET, "F00000000101", &t_cmds) } else { (JCDIFF_LF, "F00000001101", &d_cmds) };
        let mut lf = base.to_vec();
        for m in f[1].split(',') {
            let (p, v) = m.split_once(':').unwrap();
            lf[p.parse::<usize>().unwrap()] = v.parse().unwrap();
        }
        if f[0] == "D" {
            assert!(e.rt(|r| r.load_package(JCSHARE_LF, None)).is_ok());
        }
        let lr = e.rt(|r| r.load_package(&lf, None));
        let mut ir = -9;
        let mut sws = String::new();
        let mut hashed: Vec<u8> = Vec::new();
        if let Ok(pkg) = lr {
            let c = h(cls);
            ir = install_code(e.rt(|r| r.install_applet(pkg, &c, &c, &[0], LifeCycle::SELECTABLE)));
            if ir == 0 {
                installed += 1;
                let mut u = Uicc::new(None);
                u.reset(e);
                let sel = alloc::format!("00A40400{:02X}{}", c.len(), cls);
                for x in core::iter::once(sel.as_str()).chain(cmds.iter().copied()) {
                    let (d, sw) = u.apdu(e, &h(x));
                    // #7: this core keeps the data sent before an exception, the C
                    // core only with 9000 / 62xx / 63xx: compared as the C core
                    let d = if sw == 0x9000 || sw >> 8 == 0x62 || sw >> 8 == 0x63 { d } else { Vec::new() };
                    sws.push_str(&alloc::format!("{sw:04X}"));
                    hashed.extend_from_slice(&[(sw >> 8) as u8, sw as u8, (d.len() >> 8) as u8, d.len() as u8]);
                    hashed.extend_from_slice(&d);
                }
            }
        }
        e.rt(|r| r.delete_slot(None));
        let digest = if sws.is_empty() { String::new() } else { hex::encode(&crate::crypto::sha256(&hashed)[..8]) };
        if std::env::var("JC_FUZZ_LIST").is_ok() {
            if (load_code(lr).to_string(), ir.to_string(), sws.as_str(), digest.as_str())
                != (String::from(f[2]), String::from(f[3]), f[4], f[5])
            {
                std::println!("MISMATCH {k} {}|{}", f[0], f[1]);
            }
        } else {
            assert_eq!(
                (load_code(lr).to_string(), ir.to_string(), sws.as_str(), digest.as_str()),
                (String::from(f[2]), String::from(f[3]), f[4], f[5]),
                "case {k}: {l}"
            );
        }
        n += 1;
    }
    std::println!("differential fuzz: {n} mutated load files as the C runtime ({installed} installed)");
    assert!(n >= 380);
}

/// A PE-Application of a header, an optional load block and the instances.
fn pe_application(header: &[u8], load_block: Option<&Tlv<'_>>, instances: &[&Tlv<'_>]) -> Vec<u8> {
    let mut body = crate::tlv::tlv(Tag(0xA0), header);
    if let Some(lb) = load_block {
        body.extend_from_slice(lb.raw);
    }
    let list: Vec<u8> = instances.iter().flat_map(|i| i.raw.iter().copied()).collect();
    body.extend_from_slice(&crate::tlv::tlv(Tag(0xA2), &list));
    crate::tlv::tlv(Tag(0xA8), &body)
}

#[test]
fn saip_application_skips_per_package() {
    let (_g, mut e) = card();
    let e = &mut *e;
    let s5 = crate::rsp::profiles::SlotId::new(5).unwrap();
    let pes: Vec<Tlv<'_>> = {
        let mut v = Vec::new();
        let mut o = 0;
        while o < JCDIFF_APPS.len() {
            let t = Tlv::parse(&JCDIFF_APPS[o..]).unwrap();
            o += t.raw.len();
            v.push(t);
        }
        v
    };
    let diff = &pes[1];
    let diff_inst: Vec<Vec<u8>> = diff.find(Tag(0xA2)).unwrap().children().map(|i| i.raw.to_vec()).collect();
    let diff_i: Vec<Tlv<'_>> = diff_inst.iter().map(|i| Tlv::parse(i).unwrap()).collect();
    let lb = diff.find(Tag(0xA1)).unwrap();
    // a package of the slot loaded before
    assert!(e.rt(|r| r.load_package(TEST_APPLET, slot(5))).is_ok());
    let fields = [
        crate::tlv::tlv(Tag(0x4F), &h("F000000001")),
        crate::tlv::tlv(Tag(0x4F), &h("F00000000101")),
        crate::tlv::tlv(Tag(0x4F), &h("F0000000010101")),
        crate::tlv::tlv(Tag(0x82), &[0]),
        crate::tlv::tlv(Tag(0xC9), &[]),
    ]
    .concat();
    let other = crate::tlv::tlv(Tag(0x30), &fields);
    let other_i = Tlv::parse(&other).unwrap();
    // JcDiff's package skipped (no JcShare): the instance of the other package
    // in the same optional PE is still installed
    let mut st = ProfileApps::default();
    let mixed = pe_application(&[0x81, 0x01, 0x02], Some(&lb), &[&diff_i[0], &other_i]);
    assert_eq!(e.jc_install_profile_app(&mut st, &Tlv::parse(&mixed).unwrap(), s5), Ok(()));
    assert_eq!((st.installed(), st.skipped().count(), e.jcs().applet_count()), (1, 1, 1));
    // more optional PEs with unsupported packages than the table holds: skipped
    let skipped = pe_application(&[0x81, 0x01, 0x03], Some(&lb), &[&diff_i[0]]);
    for _ in 0..6 {
        assert_eq!(e.jc_install_profile_app(&mut st, &Tlv::parse(&skipped).unwrap(), s5), Ok(()));
    }
    // a mandated instance of a package an optional PE skipped
    let mandated = pe_application(&[0x80, 0x00, 0x81, 0x01, 0x04], None, &[&diff_i[1]]);
    assert_eq!(
        e.jc_install_profile_app(&mut st, &Tlv::parse(&mandated).unwrap(), s5),
        Err(ProfileAppError::UnknownPackage)
    );
    // lifeCycleState is one byte
    let mut bad = fields.clone();
    bad.extend_from_slice(&[0x83, 0x02, 0x07, 0x07]);
    let bad = crate::tlv::tlv(Tag(0x30), &bad);
    let bad_lcs = pe_application(&[0x81, 0x01, 0x05], None, &[&Tlv::parse(&bad).unwrap()]);
    assert_eq!(e.jc_install_profile_app(&mut st, &Tlv::parse(&bad_lcs).unwrap(), s5), Err(ProfileAppError::Malformed));
    // the PEHeader is not optional
    let no_header = crate::tlv::tlv(Tag(0xA8), &crate::tlv::tlv(Tag(0xA2), other_i.raw));
    assert_eq!(
        e.jc_install_profile_app(&mut st, &Tlv::parse(&no_header).unwrap(), s5),
        Err(ProfileAppError::Malformed)
    );
    assert_eq!(e.jcs().applet_count(), 1);
    e.rt(|r| r.delete_slot(slot(5)));
    // a short RAM script header
    assert!(!crate::javacard::ram_has_data(&[0x80]));
    assert!(crate::javacard::ram_has_data(&[0x80, 0xE6, 0x0C, 0x00, 0x10]));
}

/// A package of `classes` applet classes with 16-byte AIDs (no code to run).
fn many_applets(classes: u8) -> Vec<u8> {
    let hdr = [0xDE, 0xCA, 0xFF, 0xED, 1, 2, 0, 0, 1, 6, 0xD0, 1, 2, 3, 4, 5];
    let imp = framework_import_component();
    let sfc = [0u8; 10];
    let meth = [0u8, 0x00, 0x00, 0x7A];
    let cp = [0u8, 0];
    let mut app = vec![classes];
    for k in 0..classes {
        app.push(16);
        app.extend_from_slice(&[0xD0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, k]);
        app.extend_from_slice(&[0, 1]);
    }
    [comp(1, &hdr), comp(4, &imp), comp(3, &app), comp(5, &cp), comp(7, &meth), comp(8, &sfc)].concat()
}

#[test]
fn get_status_of_load_files_with_many_modules() {
    let (_g, mut e) = card();
    let e = &mut *e;
    e.fs.slot = crate::rsp::profiles::SlotId::new(3);
    // a load file whose entry with all its modules is larger than a PoR's page
    assert!(e.rt(|r| r.load_package(&many_applets(9), slot(3))).is_ok());
    let all =
        e.jcs().registry_status(RegistrySubset::LoadFilesAndModules, &[], slot(3), StatusPosition::default(), 1000);
    assert_eq!(all.data.iter().filter(|&&b| b == 0x84).count(), 9); // every module
    assert_eq!((all.data.len(), all.more), (3 + 16 + 9 * 18, false));
    // GET STATUS: the entry with the modules that fit, then [next] the same
    // entry with the others, each module once
    let entry = |d: &[u8]| -> (Vec<u8>, Vec<Vec<u8>>) {
        let t = Tlv::parse(d).unwrap();
        assert_eq!((t.tag, t.raw.len()), (Tag(0xE3), d.len()));
        let modules = t.children().filter(|f| f.tag == Tag(0x84)).map(|f| f.val.to_vec()).collect();
        (t.children().take_while(|f| f.tag != Tag(0x84)).flat_map(|f| f.raw.to_vec()).collect(), modules)
    };
    let mut modules = Vec::new();
    let mut header = None;
    let mut sws = Vec::new();
    for c in ["80F21002024F00", "80F21003024F00", "80F21003024F00", "80F21003024F00"] {
        let r = e.ram_exec(&h(c));
        sws.push(r.sw);
        if r.sw == crate::apdu::Sw::CONDITIONS_NOT_SATISFIED {
            break;
        }
        assert!(r.data.len() <= 84);
        let (hd, m) = entry(&r.data);
        assert!(!m.is_empty() && header.get_or_insert(hd.clone()) == &hd); // the entry repeated
        modules.extend(m);
        if r.sw == crate::apdu::Sw::OK {
            break;
        }
    }
    let more = crate::apdu::Sw(rjcvm::Sw::MORE_DATA.0); // '6310'
    assert_eq!(sws, [more, more, crate::apdu::Sw::OK]);
    let want: Vec<Vec<u8>> =
        (0..9u8).map(|k| [&[0xD0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14][..], &[k]].concat()).collect();
    assert_eq!(modules, want);
    assert_eq!(e.ram_exec(&h("80F21003024F00")).sw, crate::apdu::Sw::CONDITIONS_NOT_SATISFIED);
    // [next] in another slot does not continue this slot's search (nor,
    // back in this one, does it go on afterwards)
    assert_eq!(e.ram_exec(&h("80F21002024F00")).sw, more);
    e.fs.slot = crate::rsp::profiles::SlotId::new(4);
    assert_eq!(e.ram_exec(&h("80F21003024F00")).sw, crate::apdu::Sw::CONDITIONS_NOT_SATISFIED);
    e.fs.slot = crate::rsp::profiles::SlotId::new(3);
    assert_eq!(e.ram_exec(&h("80F21003024F00")).sw, crate::apdu::Sw::CONDITIONS_NOT_SATISFIED);
    // the ISD's entry is not continued, nor a search with other criteria
    assert_eq!(e.ram_exec(&h("80F28002024F00")).sw, crate::apdu::Sw::OK);
    assert_eq!(e.ram_exec(&h("80F28003024F00")).sw, crate::apdu::Sw::CONDITIONS_NOT_SATISFIED);
    e.rt(|r| r.delete_slot(slot(3)));
}

#[test]
fn card_content_commands_check_their_data() {
    let (_g, mut e) = card();
    let e = &mut *e;
    e.fs.slot = crate::rsp::profiles::SlotId::new(3);
    let pkg = e.rt(|r| r.load_package(TEST_APPLET, slot(3))).unwrap();
    let applet = e.rt(|r| r.install_applet(pkg, AID1, AID1, &[], LifeCycle::SELECTABLE)).unwrap();
    // DELETE: the AID, then a truncated TLV: nothing deleted
    let r = e.ram_exec(&h("80E40000094F06F00000000101C9"));
    assert_eq!((r.sw, e.jcs().installed_count(slot(3))), (crate::apdu::Sw::WRONG_DATA, 1));
    // INSTALL [make selectable] with a token: no tokens
    let r = e.ram_exec(&h("80E608000F000006F000000001010100000201AA"));
    assert_eq!(r.sw, crate::apdu::Sw::WRONG_DATA);
    // a command to an applet not selected on the channel; a SELECT whose Lc
    // names more data than it has: refused before select() runs; then such a
    // command to the selected applet
    assert_eq!(e.rt(|r| r.process(applet, 0, &h("8002000002"), 256)).sw, rjcvm::Sw::UNKNOWN);
    let s = e.rt(|r| r.select(applet, 0, &h("00A4040007F00000000101"), 256));
    assert_eq!((s.sw, e.rt(|r| r.is_selected_on(applet, 0))), (rjcvm::Sw::WRONG_LENGTH, false));
    let s = e.rt(|r| r.select(applet, 0, &h("00A4040006F00000000101"), 256));
    assert_eq!(s.sw, rjcvm::Sw::OK);
    assert_eq!(e.rt(|r| r.process(applet, 0, &h("800100000301"), 256)).sw, rjcvm::Sw::WRONG_LENGTH);
    assert_eq!(e.rt(|r| r.process(applet, 0, &h("8001000003AABBCC"), 256)).sw, rjcvm::Sw::OK);
    // locked (SET STATUS): no SELECT
    e.rt(|r| r.deselect(applet));
    assert_eq!(e.ram_exec(&h("80F0408306F00000000101")).sw, crate::apdu::Sw::OK);
    let s = e.rt(|r| r.select(applet, 0, &h("00A4040006F00000000101"), 256));
    assert_eq!(s.sw, rjcvm::Sw::FILE_NOT_FOUND);
    e.rt(|r| r.delete_slot(slot(3)));
}

#[test]
fn shareable_interface_object_of_a_broken_server() {
    // JcDiff whose virtual method table (class component, byte 154) names, for
    // getShareableInterfaceObject, a method that does not take its arguments:
    // getAppletShareableInterfaceObject of itself ('8039') aborts the VM, not a
    // null result
    let (_g, mut e) = card();
    let e = &mut *e;
    let mut lf = JCDIFF_LF.to_vec();
    lf[154] = 0x9B;
    assert!(e.rt(|r| r.load_package(JCSHARE_LF, None)).is_ok());
    let pkg = e.rt(|r| r.load_package(&lf, None)).unwrap();
    let cls = h("F00000001101");
    assert!(e.rt(|r| r.install_applet(pkg, &cls, &cls, &[0], LifeCycle::SELECTABLE)).is_ok());
    let mut u = Uicc::new(None);
    u.reset(e);
    assert_eq!(u.apdu(e, &h("00A4040006F00000001101")).1, 0x9000);
    assert_eq!(u.apdu(e, &h("8039000000")).1, 0x6F00);
    u.reset(e);
    e.rt(|r| r.delete_slot(None));
}

#[test]
fn install_make_selectable_takes_install_parameters() {
    let (_g, mut e) = card();
    let e = &mut *e;
    e.fs.slot = crate::rsp::profiles::SlotId::new(3);
    assert!(e.rt(|r| r.load_package(TEST_APPLET, slot(3))).is_ok());
    // the life cycle state of the instance in its GET STATUS entry
    let life_cycle = |e: &mut Euicc| e.ram_exec(&h("80F24002024F00")).data.get(13).copied();
    // INSTALL [for install], C9 empty: INSTALLED
    let r = e.ram_exec(&h("80E604001A05F00000000106F0000000010106F00000000101010002C90000"));
    assert_eq!((r.sw, life_cycle(e)), (crate::apdu::Sw::OK, Some(LifeCycle::INSTALLED.0)));
    // INSTALL [for make selectable] with malformed install parameters: refused;
    // with well-formed ones (C9 empty, GP 11.5.2.3.7): SELECTABLE
    let r = e.ram_exec(&h("80E608000F000006F00000000101010002C90500"));
    assert_eq!((r.sw, life_cycle(e)), (crate::apdu::Sw::WRONG_DATA, Some(LifeCycle::INSTALLED.0)));
    let r = e.ram_exec(&h("80E608000F000006F00000000101010002C90000"));
    assert_eq!((r.sw, life_cycle(e)), (crate::apdu::Sw::OK, Some(LifeCycle::SELECTABLE.0)));
    e.rt(|r| r.delete_slot(slot(3)));
}

#[test]
fn saip_application_skip_and_mandated() {
    // a PE-Application whose package imports an API (here: a library package)
    // this card does not have: skipped with its instances unless mandated
    let (_g, mut e) = card();
    let e = &mut *e;
    let pes: Vec<Tlv<'_>> = {
        let mut v = Vec::new();
        let mut o = 0;
        while o < JCDIFF_APPS.len() {
            let t = Tlv::parse(&JCDIFF_APPS[o..]).unwrap();
            o += t.raw.len();
            v.push(t);
        }
        v
    };
    assert_eq!(pes.len(), 3); // JcShare, JcDiff (2 instances), JcPeer
    let mut st = ProfileApps::default();
    assert_eq!(e.jc_install_profile_app(&mut st, &pes[1], crate::rsp::profiles::SlotId::new(5).unwrap()), Ok(())); // JcDiff without JcShare
    assert_eq!((st.installed(), st.skipped().count(), e.jcs().applet_count()), (0, 1, 0));
    assert_eq!(st.skipped().next(), Some(h("F000000011").as_slice()));
    // mandated: the profile cannot be installed
    let mut body = pes[1].val.to_vec();
    let hdr = Tlv::parse(&body).unwrap();
    assert_eq!(hdr.tag, Tag(0xA0));
    let hl = hdr.raw.len();
    let mut nh = hdr.val.to_vec();
    nh.extend_from_slice(&[0x80, 0x00]); // PEHeader.mandated
    let mut mand = crate::tlv::tlv(Tag(0xA0), &nh);
    mand.extend_from_slice(&body.split_off(hl));
    let pe = crate::tlv::tlv(Tag(0xA8), &mand);
    let mut st = ProfileApps::default();
    assert_eq!(
        e.jc_install_profile_app(&mut st, &Tlv::parse(&pe).unwrap(), crate::rsp::profiles::SlotId::new(5).unwrap()),
        Err(ProfileAppError::LoadRejected)
    );
    // a whole profile: other elements are ignored, applets installed in order
    let mut upp = crate::tlv::tlv(Tag(0xA0), &[0x80, 0x01, 0x02]);
    upp.extend_from_slice(JCDIFF_APPS);
    assert_eq!(e.jc_install_profile_apps(&upp, crate::rsp::profiles::SlotId::new(5).unwrap()), Ok(()));
    assert_eq!(e.jcs().installed_count(slot(5)), 3);
    assert!(e.jc_install_profile_apps(&upp[..upp.len() - 1], crate::rsp::profiles::SlotId::new(6).unwrap()).is_err()); // truncated
    e.rt(|r| r.delete_slot(slot(5)));
    e.rt(|r| r.delete_slot(slot(6)));
    assert_eq!(e.jcs().applet_count(), 0);
}

#[test]
fn saip_application_skipped_packages() {
    // more optional packages skipped than the runtime holds packages (they are
    // not loaded): the instances of each are skipped; a package loaded by a
    // later PE is no longer skipped
    let (_g, mut e) = card();
    let e = &mut *e;
    let slot5 = crate::rsp::profiles::SlotId::new(5).unwrap();
    let jcdiff = Tlv::parse(JCDIFF_APPS).map(|t| t.raw.len()).and_then(|n| Tlv::parse(&JCDIFF_APPS[n..])).unwrap();
    let jcdiff = jcdiff.find(Tag(0xA1)).and_then(|lb| lb.find(Tag(0xC4))).unwrap().val; // imports JcShare, not loaded
    let tlv = crate::tlv::tlv;
    // a PE-Application: a load block (if any) and instances
    let pe = |aid: &[u8], load_file: Option<&[u8]>, instances: &[&[u8]]| -> Vec<u8> {
        let mut body = tlv(Tag(0xA0), &[0x81, 0x01, 0x01]);
        if let Some(lf) = load_file {
            body.extend(tlv(Tag(0xA1), &[tlv(Tag(0x4F), aid), tlv(Tag(0xC4), lf)].concat()));
        }
        if !instances.is_empty() {
            // package, class, instance, privileges, parameters
            let instance = |i: &[u8]| {
                [
                    tlv(Tag(0x4F), aid),
                    tlv(Tag(0x4F), i),
                    tlv(Tag(0x4F), i),
                    tlv(Tag(0x82), &[0; 3]),
                    tlv(Tag(0xC9), &[]),
                ]
            };
            let list: Vec<u8> = instances.iter().flat_map(|i| tlv(Tag(0x30), &instance(i).concat())).collect();
            body.extend(tlv(Tag(0xA2), &list));
        }
        tlv(Tag(0xA8), &body)
    };
    let mut install = |st: &mut ProfileApps, pe: &[u8]| e.jc_install_profile_app(st, &Tlv::parse(pe).unwrap(), slot5);
    let mut st = ProfileApps::default();
    let aids: Vec<Vec<u8>> = (0..2 * JC_MAX_PKGS as u8).map(|k| vec![0xD0, 1, 2, 3, 4, k]).collect();
    for aid in &aids {
        assert_eq!(install(&mut st, &pe(aid, Some(jcdiff), &[])), Ok(()));
    }
    assert_eq!(st.skipped().count(), aids.len());
    let last = aids.last().unwrap();
    assert_eq!(install(&mut st, &pe(last, None, &[&[last.as_slice(), &[1]].concat()])), Ok(()));
    // skipped, then loaded: its instance installed
    let cls = h("F00000000101");
    assert_eq!(install(&mut st, &pe(&h("F000000001"), Some(jcdiff), &[])), Ok(()));
    assert_eq!(install(&mut st, &pe(&h("F000000001"), Some(TEST_APPLET), &[&cls])), Ok(()));
    assert_eq!((st.installed(), st.skipped().count()), (1, aids.len()));
    e.rt(|r| r.delete_slot(slot(5)));
}

#[test]
fn restored_object_flags() {
    // a "jcs" object record keeps the transient type, ENTRY_POINT and DEAD;
    // the runtime's own flags in a damaged record are not taken
    let (_g, mut e) = card();
    let e = &mut *e;
    let pkg = e.rt(|r| r.load_package(TEST_APPLET, None)).unwrap();
    assert!(e.rt(|r| r.install_applet(pkg, AID1, AID1, &[], LifeCycle::SELECTABLE)).is_ok());
    let img = e.jcs().state_image();
    // the first object record: 'O' handle(2) kind flags ...
    let mut o = 4;
    loop {
        match img[o] {
            b'P' => o += 5 + ((img[o + 3] as usize) << 8 | img[o + 4] as usize),
            b'A' => o += 9 + img[o + 8] as usize,
            _ => break,
        }
    }
    assert_eq!(img[o], b'O');
    for bit in [0x04u8, 0x08, 0x20, 0x80] {
        let mut bad = img.clone();
        bad[o + 4] |= bit;
        plat().storage_write("jcs", &bad).unwrap();
        e.rt(|r| r.load_state());
        assert_eq!((e.jcs().applet_count(), e.jcs().state_image() == img), (1, true), "flag {bit:02X}");
    }
    // an object of an aborted transaction stays dead across a restart
    let mut dead = img.clone();
    dead[o + 4] |= 0x40;
    plat().storage_write("jcs", &dead).unwrap();
    e.rt(|r| r.load_state());
    assert_eq!(e.jcs().state_image()[o + 4] & 0x40, 0x40);
}

#[test]
fn damaged_jcs_records_are_not_an_end() {
    // an invalid record before 'E', a package record twice: a damaged image,
    // discarded (not the records before it restored)
    let (_g, mut e) = card();
    let e = &mut *e;
    let pkg = e.rt(|r| r.load_package(TEST_APPLET, None)).unwrap();
    assert!(e.rt(|r| r.install_applet(pkg, AID1, AID1, &[], LifeCycle::SELECTABLE)).is_ok());
    let img = e.jcs().state_image();
    assert_eq!((img[4], img.last()), (b'P', Some(&b'E')));
    let first_package = &img[4..4 + 5 + ((img[7] as usize) << 8 | img[8] as usize)];
    let with = |record: &[u8]| [&img[..img.len() - 1], record, b"E"].concat();
    for (what, damaged) in [("package 9", with(&[b'P', 9, 0xFF, 0, 0])), ("package twice", with(first_package))] {
        plat().storage_write("jcs", &damaged).unwrap();
        e.rt(|r| r.load_state());
        assert_eq!(e.jcs().applet_count(), 0, "{what}");
    }
    plat().storage_write("jcs", &img).unwrap();
    e.rt(|r| r.load_state());
    assert_eq!(e.jcs().applet_count(), 1);
}

#[test]
fn damaged_jcs_records_as_c() {
    // fuzz_jcs.txt (gen_jc_fuzz.py): a state with TestApplet and the TCA
    // sample applet 2 (x2), its "jcs" record damaged; what jc_load_state restores (saved again) is
    // what the C runtime restores
    let (_g, mut e) = card();
    let e = &mut *e;
    let c = crate::CCompat::on(); // the C runtime's answers
    let mut lines = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/jc/fuzz_jcs.txt")).lines();
    e.rt(|r| r.load_state()); // a clean runtime
    assert_eq!(e.rt(|r| r.load_package(TEST_APPLET, None)), Ok(pkg(0)));
    assert_eq!(e.rt(|r| r.load_package(SAIP_APPLET2, None)), Ok(pkg(1)));
    assert!(e.rt(|r| r.install_applet(pkg(0), AID1, AID1, &[0], LifeCycle::SELECTABLE)).is_ok());
    for k in [1u8, 2] {
        let inst = [CLS2, &[k]].concat();
        assert!(e.rt(|r| r.install_applet(pkg(1), CLS2, &inst, &[0], LifeCycle::SELECTABLE)).is_ok());
    }
    let base = crate::platform::storage_get("jcs").unwrap();
    assert_eq!(lines.next().unwrap(), alloc::format!("base|{}", hex::encode(&crate::crypto::sha256(&base)[..8])));
    let mut restored = 0;
    for (k, l) in lines.enumerate() {
        let f: Vec<&str> = l.split('|').collect();
        let mut img = base.clone();
        for m in f[0].split(',') {
            if let Some(n) = m.strip_prefix("cut") {
                img.truncate(n.parse().unwrap());
            } else {
                let (p, v) = m.split_once(':').unwrap();
                img[p.parse::<usize>().unwrap()] = v.parse().unwrap();
            }
        }
        plat().storage_write("jcs", &img).unwrap();
        e.rt(|r| r.load_state());
        let n = e.jcs().applet_count();
        e.rt(|r| r.save_state()).unwrap();
        let got = crate::platform::storage_get("jcs").unwrap();
        assert_eq!(
            (n.to_string(), hex::encode(&crate::crypto::sha256(&got)[..8])),
            (String::from(f[1]), String::from(f[2])),
            "case {k}: {l}"
        );
        restored += i32::from(n > 0);
    }
    std::println!("damaged jcs records: 300 as the C runtime ({restored} restored)");
    // this runtime: an object of a class whose package is not loaded (case 45: an
    // instance's package byte set to 19) discards the state, the C runtime kept it
    drop(c);
    let mut img = base.clone();
    img[208] = 19;
    plat().storage_write("jcs", &img).unwrap();
    e.rt(|r| r.load_state());
    assert_eq!(e.jcs().applet_count(), 0);
}

/// debugging: one mutated JcDiff (JC_CASE="pos:byte,..."), every answer printed
#[test]
#[ignore]
fn debug_case() {
    let (_g, mut e) = card();
    let e = &mut *e;
    let muts = std::env::var("JC_CASE").unwrap_or_default();
    let mut lf = JCDIFF_LF.to_vec();
    for m in muts.split(',').filter(|m| !m.is_empty()) {
        let (p, v) = m.split_once(':').unwrap();
        lf[p.parse::<usize>().unwrap()] = v.parse().unwrap();
    }
    assert!(e.rt(|r| r.load_package(JCSHARE_LF, None)).is_ok());
    let pk = e.rt(|r| r.load_package(&lf, None)).unwrap();
    let c = h("F00000001101");
    std::println!("install {:?}", e.rt(|r| r.install_applet(pk, &c, &c, &[0], LifeCycle::SELECTABLE)));
    let mut u = Uicc::new(None);
    u.reset(e);
    let now_commercial =
        ["jcsystem", "transactions", "algorithms", "AES-256 ECB enc", "AES update(20)+doFinal(12)", "uncaught 7"];
    let mut on = false;
    let mut cmds = vec![("select", "00A4040006F00000001101")];
    for s in battery() {
        if s.label == "arith" {
            on = true;
        }
        if s.label == "reselect JcDiff#1" {
            break;
        }
        if on && s.apdu != "RESET" && !s.label.starts_with("random") && !now_commercial.contains(&s.label) {
            cmds.push((s.label, s.apdu));
        }
    }
    for (l, x) in cmds {
        let (d, sw) = u.apdu(e, &h(x));
        std::println!("{l}|{sw:04X}|{}", hex::encode(&d));
    }
}

// ------------------------------------------------------------ crypto natives (known answers)

/// call an API native directly (no bytecode): Ok(result) or Err((exception class token, reason))
fn api(e: &mut Euicc, cls: &str, sig: &str, args: &[i16]) -> Result<i32, (u16, i16)> {
    let mut a = args.to_vec();
    let (call, x) = e.rt(|r| {
        let mut t = r.testing();
        t.take_exception();
        let call = t.call_native(cls, sig, &mut a).unwrap_or_else(|| panic!("no native {cls}.{sig}"));
        (call, t.take_exception())
    });
    match x {
        Some(x) => Err((x.class as u16, x.reason)), // the class token
        None => Ok(call.ret),
    }
}

/// an object handle
type Jref = u16;

fn barr(e: &mut Euicc, d: &[u8]) -> Jref {
    e.rt(|r| r.testing().new_byte_array(d))
}

fn bread(e: &mut Euicc, a: Jref, n: usize) -> Vec<u8> {
    e.rt(|r| r.testing().array_bytes(a, n))
}

const KS: &str = "javacard/security";

fn key(e: &mut Euicc, t: u8, bits: i16) -> Jref {
    api(e, "javacard/security/KeyBuilder", "buildKey(BSZ)Ljavacard/security/Key;", &[i16::from(t), bits, 0]).unwrap()
        as Jref
}

fn set(e: &mut Euicc, k: Jref, cls: &str, sig: &str, v: &[u8]) {
    let b = barr(e, v);
    let args: Vec<i16> =
        if sig.ends_with("([BS)V") { vec![k as i16, b as i16, 0] } else { vec![k as i16, b as i16, 0, v.len() as i16] };
    api(e, &alloc::format!("{KS}/{cls}"), sig, &args).unwrap();
}

/// a secret key of KeyBuilder type t with the value v
fn secret_key(e: &mut Euicc, t: u8, v: &[u8]) -> Jref {
    match t {
        21 => {
            let k = key(e, 21, 64);
            set(e, k, "HMACKey", "setKey([BSS)V", v);
            k
        }
        _ => {
            let k = key(e, t, 8 * v.len() as i16);
            set(e, k, if t == 3 { "DESKey" } else { "AESKey" }, "setKey([BS)V", v);
            k
        }
    }
}

/// the data split at pseudo-random points (update calls)
fn pieces(d: &[u8], seed: usize) -> Vec<&[u8]> {
    let mut out = Vec::new();
    let mut o = 0;
    let mut s = seed;
    while o < d.len() {
        s = s.wrapping_mul(1103515245).wrapping_add(12345);
        let n = (1 + (s >> 8) % 23).min(d.len() - o);
        out.push(&d[o..o + n]);
        o += n;
    }
    out
}

/// a - b of 32-byte big-endian integers (a >= b)
fn sub_be(a: &[u8; 32], b: &[u8]) -> [u8; 32] {
    let mut r = [0u8; 32];
    let mut borrow = 0i16;
    for i in (0..32).rev() {
        let d = i16::from(a[i]) - i16::from(b[i]) - borrow;
        borrow = i16::from(d < 0);
        r[i] = d.rem_euclid(256) as u8;
    }
    r
}

#[test]
fn crypto_known_answers() {
    let (_g, mut e) = card();
    let e = &mut *e;
    let (mut n, mut rsa) = (0, Vec::new());
    for (line, l) in
        include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/jc/crypto_kat.txt")).lines().enumerate()
    {
        e.rt(|r| r.testing().collect_garbage()); // (the objects of the vector before)
        let out = barr(e, &[0; 1024]);
        let f: Vec<&str> = l.split('|').collect();
        let x = |i: usize| h(f[i]);
        let num = |i: usize| f[i].parse::<i16>().unwrap();
        match f[0] {
            "digest" => {
                let md = api(
                    e,
                    "javacard/security/MessageDigest",
                    "getInstance(BZ)Ljavacard/security/MessageDigest;",
                    &[num(1), 0],
                )
                .unwrap();
                let m = x(2);
                let parts = pieces(&m, line);
                for (i, p) in parts.iter().enumerate() {
                    if i + 1 < parts.len() {
                        let b = barr(e, p);
                        api(
                            e,
                            "javacard/security/MessageDigest",
                            "update([BSS)V",
                            &[md as i16, b as i16, 0, p.len() as i16],
                        )
                        .unwrap();
                    }
                }
                let last = parts.last().copied().unwrap_or(&[]);
                let b = barr(e, last);
                let r = api(
                    e,
                    "javacard/security/MessageDigest",
                    "doFinal([BSS[BS)S",
                    &[md as i16, b as i16, 0, last.len() as i16, out as i16, 0],
                )
                .unwrap();
                assert_eq!(bread(e, out, r as usize), x(3), "line {line}: {l}");
                let len = api(e, "javacard/security/MessageDigest", "getLength()B", &[md as i16]).unwrap();
                assert_eq!(len as usize, x(3).len());
            }
            "cipher" => {
                let k = secret_key(e, num(2) as u8, &x(3));
                let c = api(e, "javacardx/crypto/Cipher", "getInstance(BZ)Ljavacardx/crypto/Cipher;", &[num(1), 0])
                    .unwrap() as Jref;
                let iv = x(4);
                let init = |e: &mut Euicc| {
                    if iv.is_empty() {
                        api(
                            e,
                            "javacardx/crypto/Cipher",
                            "init(Ljavacard/security/Key;B)V",
                            &[c as i16, k as i16, num(5)],
                        )
                        .unwrap();
                    } else {
                        let b = barr(e, &iv);
                        api(
                            e,
                            "javacardx/crypto/Cipher",
                            "init(Ljavacard/security/Key;B[BSS)V",
                            &[c as i16, k as i16, num(5), b as i16, 0, iv.len() as i16],
                        )
                        .unwrap();
                    }
                };
                init(e);
                let input = x(6);
                // one doFinal, then update pieces + doFinal (the state back after doFinal)
                let b = barr(e, &input);
                let r = api(
                    e,
                    "javacardx/crypto/Cipher",
                    "doFinal([BSS[BS)S",
                    &[c as i16, b as i16, 0, input.len() as i16, out as i16, 0],
                )
                .unwrap();
                assert_eq!(bread(e, out, r as usize), x(7), "line {line}: {l}");
                // doFinal reset the IV to 0 (Cipher API): an IV of the line is given again
                if !iv.is_empty() {
                    init(e);
                }
                let mut got = Vec::new();
                let parts = pieces(&input, line);
                for p in parts.iter().take(parts.len().saturating_sub(1)) {
                    let b = barr(e, p);
                    let r = api(
                        e,
                        "javacardx/crypto/Cipher",
                        "update([BSS[BS)S",
                        &[c as i16, b as i16, 0, p.len() as i16, out as i16, 0],
                    )
                    .unwrap();
                    got.extend_from_slice(&bread(e, out, r as usize));
                }
                let last = parts.last().copied().unwrap_or(&[]);
                let b = barr(e, last);
                let r = api(
                    e,
                    "javacardx/crypto/Cipher",
                    "doFinal([BSS[BS)S",
                    &[c as i16, b as i16, 0, last.len() as i16, out as i16, 0],
                )
                .unwrap();
                got.extend_from_slice(&bread(e, out, r as usize));
                assert_eq!(got, x(7), "line {line} in pieces: {l}");
            }
            "mac" => {
                let kt = num(2) as u8;
                let k = secret_key(e, kt, &x(3));
                let s =
                    api(e, "javacard/security/Signature", "getInstance(BZ)Ljavacard/security/Signature;", &[num(1), 0])
                        .unwrap() as Jref;
                let iv = x(4);
                let init = |e: &mut Euicc, mode: i16| {
                    if iv.is_empty() {
                        api(
                            e,
                            "javacard/security/Signature",
                            "init(Ljavacard/security/Key;B)V",
                            &[s as i16, k as i16, mode],
                        )
                        .unwrap();
                    } else {
                        let b = barr(e, &iv);
                        api(
                            e,
                            "javacard/security/Signature",
                            "init(Ljavacard/security/Key;B[BSS)V",
                            &[s as i16, k as i16, mode, b as i16, 0, iv.len() as i16],
                        )
                        .unwrap();
                    }
                };
                init(e, 1);
                let m = x(5);
                let parts = pieces(&m, line);
                for p in parts.iter().take(parts.len().saturating_sub(1)) {
                    let b = barr(e, p);
                    api(e, "javacard/security/Signature", "update([BSS)V", &[s as i16, b as i16, 0, p.len() as i16])
                        .unwrap();
                }
                let last = parts.last().copied().unwrap_or(&[]);
                let b = barr(e, last);
                let r = api(
                    e,
                    "javacard/security/Signature",
                    "sign([BSS[BS)S",
                    &[s as i16, b as i16, 0, last.len() as i16, out as i16, 0],
                )
                .unwrap();
                assert_eq!(bread(e, out, r as usize), x(6), "line {line}: {l}");
                let len = api(e, "javacard/security/Signature", "getLength()S", &[s as i16]).unwrap();
                assert_eq!(len as usize, x(6).len());
                init(e, 2);
                let mb = barr(e, &m);
                let mut mac = x(6);
                let sb = barr(e, &mac);
                let v = api(
                    e,
                    "javacard/security/Signature",
                    "verify([BSS[BSS)Z",
                    &[s as i16, mb as i16, 0, m.len() as i16, sb as i16, 0, mac.len() as i16],
                )
                .unwrap();
                assert_eq!(v, 1, "line {line} verify");
                mac[0] ^= 1;
                let sb = barr(e, &mac);
                let v = api(
                    e,
                    "javacard/security/Signature",
                    "verify([BSS[BSS)Z",
                    &[s as i16, mb as i16, 0, m.len() as i16, sb as i16, 0, mac.len() as i16],
                )
                .unwrap();
                assert_eq!(v, 0, "line {line} verify altered");
            }
            "ecdsa" => {
                let sk = key(e, 12, 256);
                set(e, sk, "ECPrivateKey", "setS([BSS)V", &x(2));
                let pk = key(e, 11, 256);
                set(e, pk, "ECPublicKey", "setW([BSS)V", &x(3));
                let s =
                    api(e, "javacard/security/Signature", "getInstance(BZ)Ljavacard/security/Signature;", &[num(1), 0])
                        .unwrap() as Jref;
                let m = x(4);
                let mb = barr(e, &m);
                let verify = |e: &mut Euicc, sig: &[u8]| {
                    api(e, "javacard/security/Signature", "init(Ljavacard/security/Key;B)V", &[s as i16, pk as i16, 2])
                        .unwrap();
                    let sb = barr(e, sig);
                    api(
                        e,
                        "javacard/security/Signature",
                        "verify([BSS[BSS)Z",
                        &[s as i16, mb as i16, 0, m.len() as i16, sb as i16, 0, sig.len() as i16],
                    )
                    .unwrap()
                };
                assert_eq!(verify(e, &x(5)), 1, "line {line}: the Python signature");
                api(e, "javacard/security/Signature", "init(Ljavacard/security/Key;B)V", &[s as i16, sk as i16, 1])
                    .unwrap();
                let r = api(
                    e,
                    "javacard/security/Signature",
                    "sign([BSS[BS)S",
                    &[s as i16, mb as i16, 0, m.len() as i16, out as i16, 0],
                )
                .unwrap();
                let mut sig = bread(e, out, r as usize);
                assert_eq!(verify(e, &sig), 1, "line {line}: own signature");
                let last = sig.len() - 1;
                sig[last] ^= 1;
                assert_eq!(verify(e, &sig), 0);
            }
            "ecdh" => {
                let sk = key(e, 12, 256);
                set(e, sk, "ECPrivateKey", "setS([BSS)V", &x(1));
                let peer = x(2);
                let pb = barr(e, &peer);
                for (alg, want) in [(3i16, x(3)), (1, crate::crypto::sha1(&x(3)).to_vec())] {
                    let ka = api(
                        e,
                        "javacard/security/KeyAgreement",
                        "getInstance(BZ)Ljavacard/security/KeyAgreement;",
                        &[alg, 0],
                    )
                    .unwrap();
                    api(
                        e,
                        "javacard/security/KeyAgreement",
                        "init(Ljavacard/security/PrivateKey;)V",
                        &[ka as i16, sk as i16],
                    )
                    .unwrap();
                    let r = api(
                        e,
                        "javacard/security/KeyAgreement",
                        "generateSecret([BSS[BS)S",
                        &[ka as i16, pb as i16, 0, 65, out as i16, 0],
                    )
                    .unwrap();
                    assert_eq!(bread(e, out, r as usize), want, "line {line}");
                }
            }
            "rsa" => rsa = f[1..].iter().map(|v| h(v)).collect(),
            "rsasig" | "rsaraw" => {
                // the key of the "rsa" line: public, private (n, d) and CRT
                let pubk = key(e, 4, 1024);
                set(e, pubk, "RSAPublicKey", "setModulus([BSS)V", &rsa[0]);
                set(e, pubk, "RSAPublicKey", "setExponent([BSS)V", &rsa[1]);
                let privk = key(e, 5, 1024);
                set(e, privk, "RSAPrivateKey", "setModulus([BSS)V", &rsa[0]);
                set(e, privk, "RSAPrivateKey", "setExponent([BSS)V", &rsa[2]);
                let crt = key(e, 6, 1024);
                for (i, m) in ["setP", "setQ", "setDP1", "setDQ1", "setPQ"].iter().enumerate() {
                    set(e, crt, "RSAPrivateCrtKey", &alloc::format!("{m}([BSS)V"), &rsa[3 + i]);
                }
                if f[0] == "rsasig" {
                    let s = api(
                        e,
                        "javacard/security/Signature",
                        "getInstance(BZ)Ljavacard/security/Signature;",
                        &[num(1), 0],
                    )
                    .unwrap() as Jref;
                    let m = x(2);
                    let mb = barr(e, &m);
                    for k in [privk, crt] {
                        api(
                            e,
                            "javacard/security/Signature",
                            "init(Ljavacard/security/Key;B)V",
                            &[s as i16, k as i16, 1],
                        )
                        .unwrap();
                        let r = api(
                            e,
                            "javacard/security/Signature",
                            "sign([BSS[BS)S",
                            &[s as i16, mb as i16, 0, m.len() as i16, out as i16, 0],
                        )
                        .unwrap();
                        assert_eq!(bread(e, out, r as usize), x(3), "line {line}");
                    }
                    api(
                        e,
                        "javacard/security/Signature",
                        "init(Ljavacard/security/Key;B)V",
                        &[s as i16, pubk as i16, 2],
                    )
                    .unwrap();
                    let sig = x(3);
                    let sb = barr(e, &sig);
                    let v = api(
                        e,
                        "javacard/security/Signature",
                        "verify([BSS[BSS)Z",
                        &[s as i16, mb as i16, 0, m.len() as i16, sb as i16, 0, 128],
                    )
                    .unwrap();
                    assert_eq!(v, 1);
                } else {
                    let c = api(e, "javacardx/crypto/Cipher", "getInstance(BZ)Ljavacardx/crypto/Cipher;", &[12, 0])
                        .unwrap() as Jref;
                    api(e, "javacardx/crypto/Cipher", "init(Ljavacard/security/Key;B)V", &[c as i16, pubk as i16, 2])
                        .unwrap();
                    let input = x(1);
                    let ib = barr(e, &input);
                    let r = api(
                        e,
                        "javacardx/crypto/Cipher",
                        "doFinal([BSS[BS)S",
                        &[c as i16, ib as i16, 0, 128, out as i16, 0],
                    )
                    .unwrap();
                    assert_eq!(bread(e, out, r as usize), x(2), "line {line}: m^e mod n");
                    for k in [privk, crt] {
                        let cb = barr(e, &x(2));
                        api(e, "javacardx/crypto/Cipher", "init(Ljavacard/security/Key;B)V", &[c as i16, k as i16, 1])
                            .unwrap();
                        let r = api(
                            e,
                            "javacardx/crypto/Cipher",
                            "doFinal([BSS[BS)S",
                            &[c as i16, cb as i16, 0, 128, out as i16, 0],
                        )
                        .unwrap();
                        assert_eq!(bread(e, out, r as usize), input, "line {line}: back");
                    }
                    // PKCS#1 v1.5 (random padding): there and back
                    let c = api(e, "javacardx/crypto/Cipher", "getInstance(BZ)Ljavacardx/crypto/Cipher;", &[10, 0])
                        .unwrap() as Jref;
                    let msg = h("48656C6C6F2C204A61766120436172642100");
                    let mb = barr(e, &msg);
                    api(e, "javacardx/crypto/Cipher", "init(Ljavacard/security/Key;B)V", &[c as i16, pubk as i16, 2])
                        .unwrap();
                    let r = api(
                        e,
                        "javacardx/crypto/Cipher",
                        "doFinal([BSS[BS)S",
                        &[c as i16, mb as i16, 0, msg.len() as i16, out as i16, 0],
                    )
                    .unwrap();
                    assert_eq!(r, 128);
                    let ct = bread(e, out, 128);
                    let cb = barr(e, &ct);
                    api(e, "javacardx/crypto/Cipher", "init(Ljavacard/security/Key;B)V", &[c as i16, crt as i16, 1])
                        .unwrap();
                    let r = api(
                        e,
                        "javacardx/crypto/Cipher",
                        "doFinal([BSS[BS)S",
                        &[c as i16, cb as i16, 0, 128, out as i16, 0],
                    )
                    .unwrap();
                    assert_eq!(bread(e, out, r as usize), msg);
                }
            }
            "crc" => {
                let cs =
                    api(e, "javacard/security/Checksum", "getInstance(BZ)Ljavacard/security/Checksum;", &[num(1), 0])
                        .unwrap();
                let init = u32::from_str_radix(f[2], 16).unwrap();
                let l = if num(1) == 1 { 2 } else { 4 };
                if init != 0 {
                    let iv = &init.to_be_bytes()[4 - l..];
                    let b = barr(e, iv);
                    api(e, "javacard/security/Checksum", "init([BSS)V", &[cs as i16, b as i16, 0, l as i16]).unwrap();
                }
                let d = x(3);
                let (a, b2) = d.split_at(d.len() / 3);
                let ab = barr(e, a);
                api(e, "javacard/security/Checksum", "update([BSS)V", &[cs as i16, ab as i16, 0, a.len() as i16])
                    .unwrap();
                let bb = barr(e, b2);
                let r = api(
                    e,
                    "javacard/security/Checksum",
                    "doFinal([BSS[BS)S",
                    &[cs as i16, bb as i16, 0, b2.len() as i16, out as i16, 0],
                )
                .unwrap();
                let v = u32::from_str_radix(f[4], 16).unwrap();
                assert_eq!(bread(e, out, r as usize), v.to_be_bytes()[4 - l..].to_vec(), "line {line}");
            }
            _ => panic!("{l}"),
        }
        n += 1;
    }
    std::println!("crypto: {n} known answers");
    assert_eq!(n, 485);
}

#[test]
fn crypto_key_pairs_and_checks() {
    let crypto_exception = u16::from(class_token("javacard/security/CryptoException"));
    let (_g, mut e) = card();
    let e = &mut *e;
    let out = barr(e, &[0; 512]);
    // the curve constants: G = 1 G, -G = (n - 1) G
    for c in hooks::curves() {
        let mut one = [0u8; 32];
        one[31] = 1;
        assert_eq!(crate::crypto::ec_public_key(crate::crypto::Curve::from_i8(c.curve).unwrap(), &one).unwrap(), c.g);
        let mut nm1 = c.r;
        nm1[31] -= 1;
        let neg = crate::crypto::ec_public_key(crate::crypto::Curve::from_i8(c.curve).unwrap(), &nm1).unwrap();
        assert_eq!(neg[1..33], c.g[1..33]);
        assert_eq!(neg[33..], sub_be(&c.p, &c.g[33..])); // y(-G) = p - y(G)
    }
    let kp_new = |e: &mut Euicc| e.rt(|r| r.testing().new_instance("javacard/security/KeyPair"));
    let sigi = |e: &mut Euicc, alg: i16| {
        api(e, "javacard/security/Signature", "getInstance(BZ)Ljavacard/security/Signature;", &[alg, 0]).unwrap()
            as Jref
    };
    // KeyPair(ALG_EC_FP, 256): P-256 parameters by default, sign / verify
    let kp = kp_new(e);
    api(e, "javacard/security/KeyPair", "<init>(BS)V", &[kp as i16, 5, 256]).unwrap();
    api(e, "javacard/security/KeyPair", "genKeyPair()V", &[kp as i16]).unwrap();
    let pubk =
        api(e, "javacard/security/KeyPair", "getPublic()Ljavacard/security/PublicKey;", &[kp as i16]).unwrap() as Jref;
    let privk = api(e, "javacard/security/KeyPair", "getPrivate()Ljavacard/security/PrivateKey;", &[kp as i16]).unwrap()
        as Jref;
    assert_eq!(api(e, "javacard/security/ECPublicKey", "getW([BS)S", &[pubk as i16, out as i16, 0]).unwrap(), 65);
    assert_eq!(api(e, "javacard/security/ECPrivateKey", "getA([BS)S", &[privk as i16, out as i16, 0]).unwrap(), 32);
    let [p256, bp256] = hooks::curves();
    assert_eq!(bread(e, out, 32), p256.a);
    assert_eq!(api(e, "javacard/security/Key", "isInitialized()Z", &[privk as i16]).unwrap(), 1);
    let s = sigi(e, 33);
    let m = barr(e, b"message");
    api(e, "javacard/security/Signature", "init(Ljavacard/security/Key;B)V", &[s as i16, privk as i16, 1]).unwrap();
    let r =
        api(e, "javacard/security/Signature", "sign([BSS[BS)S", &[s as i16, m as i16, 0, 7, out as i16, 0]).unwrap();
    let sig = bread(e, out, r as usize);
    let sb = barr(e, &sig);
    api(e, "javacard/security/Signature", "init(Ljavacard/security/Key;B)V", &[s as i16, pubk as i16, 2]).unwrap();
    assert_eq!(
        api(
            e,
            "javacard/security/Signature",
            "verify([BSS[BSS)Z",
            &[s as i16, m as i16, 0, 7, sb as i16, 0, sig.len() as i16]
        )
        .unwrap(),
        1
    );
    // sign in verify mode, a public key for signing, an uninitialized key
    assert_eq!(
        api(e, "javacard/security/Signature", "sign([BSS[BS)S", &[s as i16, m as i16, 0, 7, out as i16, 0]),
        Err((crypto_exception, 4))
    );
    assert_eq!(
        api(e, "javacard/security/Signature", "init(Ljavacard/security/Key;B)V", &[s as i16, pubk as i16, 1]),
        Err((crypto_exception, 1))
    );
    let fresh = key(e, 12, 256);
    assert_eq!(
        api(e, "javacard/security/Signature", "init(Ljavacard/security/Key;B)V", &[s as i16, fresh as i16, 1]),
        Err((crypto_exception, 2))
    );
    // brainpoolP256r1 parameters set on the key: brainpool keys
    let kp2 = kp_new(e);
    api(e, "javacard/security/KeyPair", "<init>(BS)V", &[kp2 as i16, 5, 256]).unwrap();
    let p2 =
        api(e, "javacard/security/KeyPair", "getPublic()Ljavacard/security/PublicKey;", &[kp2 as i16]).unwrap() as Jref;
    for (m, v) in
        [("setFieldFP", &bp256.p[..]), ("setA", &bp256.a), ("setB", &bp256.b), ("setG", &bp256.g), ("setR", &bp256.r)]
    {
        set(e, p2, "ECKey", &alloc::format!("{m}([BSS)V"), v);
    }
    api(e, "javacard/security/KeyPair", "genKeyPair()V", &[kp2 as i16]).unwrap();
    let w = {
        api(e, "javacard/security/ECPublicKey", "getW([BS)S", &[p2 as i16, out as i16, 0]).unwrap();
        bread(e, out, 65)
    };
    assert!(crate::crypto::ec_valid_point(crate::crypto::Curve::BrpP256, &w));
    // RSA-512 key pair (CRT): sign / verify, encrypt / decrypt
    let kp3 = kp_new(e);
    api(e, "javacard/security/KeyPair", "<init>(BS)V", &[kp3 as i16, 2, 512]).unwrap();
    api(e, "javacard/security/KeyPair", "genKeyPair()V", &[kp3 as i16]).unwrap();
    let rp =
        api(e, "javacard/security/KeyPair", "getPublic()Ljavacard/security/PublicKey;", &[kp3 as i16]).unwrap() as Jref;
    let rq = api(e, "javacard/security/KeyPair", "getPrivate()Ljavacard/security/PrivateKey;", &[kp3 as i16]).unwrap()
        as Jref;
    assert_eq!(api(e, "javacard/security/RSAPublicKey", "getModulus([BS)S", &[rp as i16, out as i16, 0]).unwrap(), 64);
    let s = sigi(e, 40);
    api(e, "javacard/security/Signature", "init(Ljavacard/security/Key;B)V", &[s as i16, rq as i16, 1]).unwrap();
    let r =
        api(e, "javacard/security/Signature", "sign([BSS[BS)S", &[s as i16, m as i16, 0, 7, out as i16, 0]).unwrap();
    assert_eq!(r, 64);
    let sig = bread(e, out, 64);
    let sb = barr(e, &sig);
    api(e, "javacard/security/Signature", "init(Ljavacard/security/Key;B)V", &[s as i16, rp as i16, 2]).unwrap();
    assert_eq!(
        api(e, "javacard/security/Signature", "verify([BSS[BSS)Z", &[s as i16, m as i16, 0, 7, sb as i16, 0, 64])
            .unwrap(),
        1
    );
    // AES: 192-bit keys; update keeps a partial block; NOPAD doFinal needs whole blocks
    let k = secret_key(e, 15, &[7u8; 24]);
    let c = api(e, "javacardx/crypto/Cipher", "getInstance(BZ)Ljavacardx/crypto/Cipher;", &[14, 0]).unwrap() as Jref;
    api(e, "javacardx/crypto/Cipher", "init(Ljavacard/security/Key;B)V", &[c as i16, k as i16, 2]).unwrap();
    let d = barr(e, &[1u8; 20]);
    assert_eq!(
        api(e, "javacardx/crypto/Cipher", "update([BSS[BS)S", &[c as i16, d as i16, 0, 20, out as i16, 0]).unwrap(),
        16
    );
    assert_eq!(
        api(e, "javacardx/crypto/Cipher", "doFinal([BSS[BS)S", &[c as i16, d as i16, 0, 5, out as i16, 0]),
        Err((crypto_exception, 5))
    );
    assert_eq!(
        api(e, "javacardx/crypto/Cipher", "doFinal([BSS[BS)S", &[c as i16, d as i16, 0, 12, out as i16, 0]).unwrap(),
        16
    );
    // unsupported: RIPEMD-160, Rijndael-192 blocks, DSA
    assert_eq!(
        api(e, "javacard/security/MessageDigest", "getInstance(BZ)Ljavacard/security/MessageDigest;", &[3, 0]),
        Err((crypto_exception, 3))
    );
    assert_eq!(
        api(e, "javacardx/crypto/Cipher", "getInstance(BZ)Ljavacardx/crypto/Cipher;", &[18, 0]),
        Err((crypto_exception, 3))
    );
    assert_eq!(
        api(e, "javacard/security/Signature", "getInstance(BZ)Ljavacard/security/Signature;", &[14, 0]),
        Err((crypto_exception, 3))
    );
    assert_eq!(
        api(e, "javacard/security/KeyBuilder", "buildKey(BSZ)Ljavacard/security/Key;", &[15, 100, 0]),
        Err((crypto_exception, 3))
    );
    // the key material survives a restart ("X" records): the same keys on another card
    e.rt(|r| r.save_state()).unwrap();
    let img = e.jcs().state_image();
    let mut e2: Box<Euicc> = Box::default();
    e2.rt(|r| r.load_state());
    assert_eq!(e2.jcs().state_image(), img);
    for k in [rp, rq, pubk, privk] {
        let (a, b) = (e.rt(|r| r.testing().key_material(k)).unwrap(), e2.rt(|r| r.testing().key_material(k)).unwrap());
        assert!(!a.components.is_empty() && a.components == b.components && a.initialized && b.initialized);
    }
    let kp3n = e2.rt(|r| r.testing().key_material(kp3)).unwrap();
    assert_eq!((kp3n.key, kp3n.key2), (rp, rq));
}

#[test]
fn crypto_parameter_checks() {
    // CryptoException: ILLEGAL_VALUE 1, NO_SUCH_ALGORITHM 3
    let crypto_exception = u16::from(class_token("javacard/security/CryptoException"));
    let (_g, mut e) = card();
    let e = &mut *e;
    let out = barr(e, &[0; 256]);
    // buildKey with keyEncryption: the flag is ignored, a plain key
    let k = api(e, "javacard/security/KeyBuilder", "buildKey(BSZ)Ljavacard/security/Key;", &[15, 128, 1]);
    assert!(k.is_ok_and(|k| k != 0));
    // KeyPair(public, private) of mismatched lengths
    let kp = e.rt(|r| r.testing().new_instance("javacard/security/KeyPair"));
    let (rsa_pub, rsa_priv) = (key(e, 4, 2048), key(e, 5, 1024));
    let ctor = "<init>(Ljavacard/security/PublicKey;Ljavacard/security/PrivateKey;)V";
    assert_eq!(
        api(e, "javacard/security/KeyPair", ctor, &[kp as i16, rsa_pub as i16, rsa_priv as i16]),
        Err((crypto_exception, 1))
    );
    let rsa_priv2 = key(e, 5, 2048);
    assert!(api(e, "javacard/security/KeyPair", ctor, &[kp as i16, rsa_pub as i16, rsa_priv2 as i16]).is_ok());
    // RSA CRT components are half the modulus
    let crt = key(e, 6, 1024);
    let p = barr(e, &[0xC3; 128]);
    assert_eq!(
        api(e, "javacard/security/RSAPrivateCrtKey", "setP([BSS)V", &[crt as i16, p as i16, 0, 128]),
        Err((crypto_exception, 1))
    );
    assert!(api(e, "javacard/security/RSAPrivateCrtKey", "setP([BSS)V", &[crt as i16, p as i16, 0, 64]).is_ok());
    // AES-CMAC takes no initial chaining value
    let k = secret_key(e, 15, &[7u8; 16]);
    let cmac = api(e, "javacard/security/Signature", "getInstance(BZ)Ljavacard/security/Signature;", &[49, 0]).unwrap();
    let iv = barr(e, &[1u8; 16]);
    let init_iv = "init(Ljavacard/security/Key;B[BSS)V";
    assert_eq!(
        api(e, "javacard/security/Signature", init_iv, &[cmac as i16, k as i16, 1, iv as i16, 0, 16]),
        Err((crypto_exception, 1))
    );
    assert!(
        api(e, "javacard/security/Signature", "init(Ljavacard/security/Key;B)V", &[cmac as i16, k as i16, 1]).is_ok()
    );
    // ECDSA: the INTEGERs of the signature are positive and minimally encoded
    let kp = e.rt(|r| r.testing().new_instance("javacard/security/KeyPair"));
    api(e, "javacard/security/KeyPair", "<init>(BS)V", &[kp as i16, 5, 256]).unwrap();
    api(e, "javacard/security/KeyPair", "genKeyPair()V", &[kp as i16]).unwrap();
    let pubk = api(e, "javacard/security/KeyPair", "getPublic()Ljavacard/security/PublicKey;", &[kp as i16]).unwrap();
    let privk =
        api(e, "javacard/security/KeyPair", "getPrivate()Ljavacard/security/PrivateKey;", &[kp as i16]).unwrap();
    let s = api(e, "javacard/security/Signature", "getInstance(BZ)Ljavacard/security/Signature;", &[33, 0]).unwrap();
    let m = barr(e, b"message");
    let verify = |e: &mut Euicc, sig: &[u8]| {
        let sb = barr(e, sig);
        api(e, "javacard/security/Signature", "init(Ljavacard/security/Key;B)V", &[s as i16, pubk as i16, 2]).unwrap();
        let args = [s as i16, m as i16, 0, 7, sb as i16, 0, sig.len() as i16];
        api(e, "javacard/security/Signature", "verify([BSS[BSS)Z", &args).unwrap()
    };
    api(e, "javacard/security/Signature", "init(Ljavacard/security/Key;B)V", &[s as i16, privk as i16, 1]).unwrap();
    let n =
        api(e, "javacard/security/Signature", "sign([BSS[BS)S", &[s as i16, m as i16, 0, 7, out as i16, 0]).unwrap();
    let sig = bread(e, out, n as usize);
    assert_eq!(verify(e, &sig), 1);
    // the INTEGERs r and s re-encoded: the same values, verified before
    let ints = {
        let (rl, sl) = (sig[3] as usize, sig[5 + sig[3] as usize] as usize);
        [sig[4..4 + rl].to_vec(), sig[6 + rl..6 + rl + sl].to_vec()]
    };
    let der = |r: &[u8], s: &[u8]| {
        let body = [&[0x02, r.len() as u8][..], r, &[0x02, s.len() as u8], s].concat();
        [&[0x30, body.len() as u8][..], &body].concat()
    };
    assert_eq!(der(&ints[0], &ints[1]), sig);
    for (k, v) in ints.iter().enumerate() {
        // a leading zero byte too many
        let mut x = ints.clone();
        x[k] = [&[0u8][..], v].concat();
        assert_eq!(verify(e, &der(&x[0], &x[1])), 0, "{k}: {}", hex::encode(der(&x[0], &x[1])));
        // a value with its high bit set, without the zero byte: negative
        if v[0] == 0 {
            let mut x = ints.clone();
            x[k] = v[1..].to_vec();
            assert_eq!(verify(e, &der(&x[0], &x[1])), 0, "{k}: {}", hex::encode(der(&x[0], &x[1])));
        }
    }
    assert_eq!(verify(e, &sig), 1);
}

#[test]
fn crypto_natives_random_arguments() {
    // every crypto native with random arguments (handles of every kind of
    // object, negative / large values): exceptions, never a panic
    let (_g, mut e) = card();
    let e = &mut *e;
    let n = std::env::var("JC_NATIVE_FUZZ").ok().and_then(|v| v.parse().ok()).unwrap_or(3000);
    let mut seed: u64 = 77;
    let mut rnd = move || {
        seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        (seed >> 33) as usize
    };
    let methods = hooks::crypto_natives();
    assert_eq!(methods.len(), hooks::crypto_native_count());
    let base: Vec<i16> = vec![0, -1, 1, 2, 7, 16, 32, 64, 128, 255, 256, 1000, 32767, -32768];
    let mut pool = base.clone();
    let (mut calls, mut ok) = (0, 0);
    for round in 0..n {
        if round % 300 == 0 {
            // a clean runtime, arrays, a key of every kind, KeyPair objects
            plat().storage_erase("jcs").unwrap();
            e.rt(|r| r.load_state());
            pool = base.clone();
            for len in [0usize, 5, 8, 16, 24, 33, 65, 128, 200] {
                let d: Vec<u8> = (0..len).map(|_| rnd() as u8).collect();
                pool.push(barr(e, &d) as i16);
            }
            for (t, b) in [
                (3u8, 64i16),
                (3, 192),
                (15, 128),
                (15, 256),
                (21, 64),
                (11, 256),
                (12, 256),
                (4, 512),
                (5, 512),
                (6, 512),
            ] {
                pool.push(key(e, t, b) as i16);
            }
            for _ in 0..3 {
                pool.push(e.rt(|r| r.testing().new_instance("javacard/security/KeyPair")) as i16);
            }
        }
        let (cls, m) = methods[rnd() % methods.len()];
        let n = m.arg_words as usize + usize::from(!m.is_static || m.sig.starts_with('<'));
        let mut a: Vec<i16> = (0..n).map(|_| pool[rnd() % pool.len()]).collect();
        if m.is_static && !m.sig.starts_with('<') {
            a[0] = (rnd() % 50) as i16; // an algorithm / type
            if a.len() > 1 && rnd() % 2 == 0 {
                a[1] = [64i16, 128, 192, 256, 512][rnd() % 5]; // a key size
            }
        }
        let (call, x) = e.rt(|r| {
            let mut t = r.testing();
            t.take_exception();
            let call = t.call_native(cls, m.sig, &mut a).expect("a crypto native");
            (call, t.take_exception())
        });
        calls += 1;
        if x.is_none() {
            ok += 1;
            if m.ret == b'L' && call.ret != 0 {
                pool.push(call.ret as i16); // a new object (getInstance, buildKey, getPublic ...)
            }
        }
    }
    std::println!("crypto natives: {calls} random calls, {ok} without an exception");
}

#[test]
fn restore_client_package_below_its_library() {
    // review: packages were linked in package-slot order on restore, so a client in a
    // lower slot than the library it imports dropped the whole applet state
    let (_g, mut e) = card();
    let e = &mut *e;
    let pt = e.rt(|r| r.load_package(TEST_APPLET, slot(3)));
    let ps = e.rt(|r| r.load_package(JCSHARE_LF, slot(3)));
    assert_eq!((pt, ps), (Ok(pkg(0)), Ok(pkg(1))));
    assert_eq!(e.rt(|r| r.delete(&h("F000000001"), false, slot(3))), Ok(())); // frees package slot 0
    let pd = e.rt(|r| r.load_package(JCDIFF_LF, slot(3))).unwrap();
    assert_eq!(pd, pkg(0)); // JcDiff (imports JcShare) now sits below JcShare
    let d = h("F00000001101");
    assert!(e.rt(|r| r.install_with_parameters(pd, &d, &d, &h("C900"), LifeCycle::SELECTABLE)).is_ok());
    e.rt(|r| r.save_state()).unwrap();
    let mut e2: Box<Euicc> = Box::default();
    e2.profiles.set_installed_for_test(crate::rsp::profiles::SlotId::new(3).unwrap(), true);
    e2.rt(|r| r.load_state());
    assert_eq!(e2.jcs().installed_count(slot(3)), 1);
    assert!(e2.jcs().state_image() == e.jcs().state_image());
}

// ------------------------------------------------------------ hand-made code, API checks

/// a hand-made CAP 2.1 load file (package D0 01 02 03 04 05): its imports
/// (minor, major, AID), constant pool entries, Class component (none if
/// empty) and Method component; no static fields
fn load_file(imports: &[(u8, u8, &[u8])], cp: &[[u8; 4]], cls: &[u8], meth: &[u8]) -> Vec<u8> {
    let hdr = [0xDE, 0xCA, 0xFF, 0xED, 1, 2, 0, 0, 1, 6, 0xD0, 1, 2, 3, 4, 5];
    let mut imp = vec![imports.len() as u8];
    for &(minor, major, aid) in imports {
        imp.extend_from_slice(&[minor, major, aid.len() as u8]);
        imp.extend_from_slice(aid);
    }
    let mut pool = (cp.len() as u16).to_be_bytes().to_vec();
    pool.extend(cp.iter().flatten());
    let classes = if cls.is_empty() { Vec::new() } else { comp(6, cls) };
    [comp(1, &hdr), comp(4, &imp), comp(5, &pool), classes, comp(7, meth), comp(8, &[0; 10])].concat()
}

#[test]
fn invokevirtual_gives_the_method_the_receiver_checked() {
    // invokevirtual of A's method token 1 (2 cells: this and an argument) on
    // an object of the unrelated class B, whose method token 1 takes 1 cell:
    // B's method would run with `this` = the argument cell (null here; another
    // context's object would pass the firewall check of the receiver), so the
    // call is refused, as for invokeinterface
    let (_g, mut e) = card();
    let e = &mut *e;
    // class A at 0, B at 12: no superclass, public method token 1 (at 20, 23)
    let class = |method: u8| [0x00, 0xFF, 0xFF, 0, 0, 0, 1, 1, 0, 0, 0, method];
    let cls = [class(20), class(23)].concat();
    #[rustfmt::skip]
    let meth = [
        0,
        // 1: new B; aconst_null; invokevirtual A.1; return
        0x02, 0x00, 0x8F, 0, 0, 0x01, 0x8B, 0, 1, 0x7A,
        // 11: new B; invokevirtual B.1; return
        0x01, 0x00, 0x8F, 0, 0, 0x8B, 0, 2, 0x7A,
        // 20: A.1 (nargs 2): return
        0x00, 0x20, 0x7A,
        // 23: B.1 (nargs 1): aload_0; ifnonnull +5; aload_0; arraylength; pop; return
        0x01, 0x10, 0x18, 0x67, 5, 0x18, 0x92, 0x3B, 0x7A,
    ];
    let cp = [[1, 0, 12, 0], [3, 0, 0, 1], [3, 0, 12, 1]]; // Classref B, A.1, B.1
    let lf = load_file(&[api_import("javacard/framework")], &cp, &cls, &meth);
    let pkg = e.rt(|r| r.load_package(&lf, slot(0xFE))).unwrap();
    assert_eq!(e.rt(|r| r.testing().call_method(pkg, 11, &[])), hooks::CallEnd::Returned);
    assert_eq!(e.rt(|r| r.testing().call_method(pkg, 1, &[])), hooks::CallEnd::Aborted);
    assert!(e.rt(|r| r.testing().take_exception()).is_none()); // B.1 did not run (NullPointerException)
    e.rt(|r| r.delete_slot(slot(0xFE)));
}

#[test]
fn shareable_interface_object_of_a_broken_server_natively() {
    // getAppletShareableInterfaceObject of the server whose
    // getShareableInterfaceObject does not take its arguments (as
    // shareable_interface_object_of_a_broken_server), its native called
    // directly: the VM's abort is its end, not a null result
    let (_g, mut e) = card();
    let e = &mut *e;
    let mut lf = JCDIFF_LF.to_vec();
    lf[154] = 0x9B;
    assert!(e.rt(|r| r.load_package(JCSHARE_LF, None)).is_ok());
    let pkg = e.rt(|r| r.load_package(&lf, None)).unwrap();
    let cls = h("F00000001101");
    assert!(e.rt(|r| r.install_applet(pkg, &cls, &cls, &[0], LifeCycle::SELECTABLE)).is_ok());
    let b = barr(e, &cls);
    const SYSTEM: &str = "javacard/framework/JCSystem";
    let aid = api(e, SYSTEM, "lookupAID([BSB)Ljavacard/framework/AID;", &[b as i16, 0, 6]).unwrap();
    assert!(aid != 0);
    const SIO: &str = "getAppletShareableInterfaceObject(Ljavacard/framework/AID;B)Ljavacard/framework/Shareable;";
    let call = e.rt(|r| r.testing().call_native(SYSTEM, SIO, &[aid as i16, 1])).unwrap();
    assert_eq!((call.failed, e.rt(|r| r.testing().take_exception())), (true, None));
    e.rt(|r| r.delete_slot(None));
}

/// KeyBuilder.TYPE_HMAC
const TYPE_HMAC: u8 = 21;

#[test]
fn hmac_key_length_is_a_byte() {
    // HMACKey.getKey returns a byte: a 128-byte key's length is (byte) 128,
    // the cell -128 (as the VM pushes a byte), not 0x0080
    let (_g, mut e) = card();
    let e = &mut *e;
    let k = key(e, TYPE_HMAC, 128);
    let v: Vec<u8> = (0..128).collect();
    set(e, k, "HMACKey", "setKey([BSS)V", &v);
    let out = barr(e, &[0; 128]);
    assert_eq!(api(e, "javacard/security/HMACKey", "getKey([BS)B", &[k as i16, out as i16, 0]), Ok(-128));
    assert_eq!(bread(e, out, 128), v);
}

#[test]
fn cleared_key_of_an_aborted_transaction() {
    // clearKey() (and a component set) inside a transaction that aborts: the
    // key is back as it was, its components with its initialized flag (they
    // went their own ways: initialized, but no key: UNINITIALIZED_KEY)
    let (_g, mut e) = card();
    let e = &mut *e;
    const SYSTEM: &str = "javacard/framework/JCSystem";
    const HMAC: &str = "javacard/security/HMACKey";
    let k = key(e, TYPE_HMAC, 64);
    let v = [0x5Au8; 32];
    set(e, k, "HMACKey", "setKey([BSS)V", &v);
    let out = barr(e, &[0; 64]);
    for change in ["clearKey()V", "setKey([BSS)V"] {
        api(e, SYSTEM, "beginTransaction()V", &[]).unwrap();
        if change == "clearKey()V" {
            api(e, HMAC, change, &[k as i16]).unwrap();
        } else {
            set(e, k, "HMACKey", change, &[0xA5; 16]);
        }
        api(e, SYSTEM, "abortTransaction()V", &[]).unwrap();
        assert_eq!(api(e, HMAC, "isInitialized()Z", &[k as i16]), Ok(1), "{change}");
        assert_eq!(api(e, HMAC, "getKey([BS)B", &[k as i16, out as i16, 0]), Ok(32), "{change}");
        assert_eq!(bread(e, out, 32), v, "{change}");
    }
}

#[test]
fn cipher_after_a_card_reset() {
    // "a tear or card reset event resets an initialized Cipher object to the
    // state it was in when previously initialized via a call to init()"
    // (javacardx.crypto.Cipher): the CBC chaining value and a partial block
    // do not carry over
    let (_g, mut e) = card();
    let e = &mut *e;
    let p = e.rt(|r| r.load_package(TEST_APPLET, None)).unwrap();
    assert!(e.rt(|r| r.install_applet(p, AID1, AID1, &[], LifeCycle::SELECTABLE)).is_ok());
    let applet = e.jcs().lookup_applet(AID1).unwrap();
    e.rt(|r| r.testing().set_current_applet(Some(applet))); // objects of its package
    const CIPHER: &str = "javacardx/crypto/Cipher";
    const AES_CBC_NOPAD: i16 = 13;
    const MODE_ENCRYPT: i16 = 2;
    let k = secret_key(e, 15, &[0x11; 16]);
    let iv = barr(e, &[0x22; 16]);
    let c = api(e, CIPHER, "getInstance(BZ)Ljavacardx/crypto/Cipher;", &[AES_CBC_NOPAD, 0]).unwrap() as Jref;
    api(e, CIPHER, "init(Ljavacard/security/Key;B[BSS)V", &[c as i16, k as i16, MODE_ENCRYPT, iv as i16, 0, 16])
        .unwrap();
    let input = barr(e, &[0x33; 21]);
    let (first, again) = (barr(e, &[0; 16]), barr(e, &[0; 16]));
    let update = "update([BSS[BS)S";
    assert_eq!(api(e, CIPHER, update, &[c as i16, input as i16, 0, 21, first as i16, 0]), Ok(16));
    e.rt(|r| r.card_reset());
    e.rt(|r| r.testing().set_current_applet(Some(applet)));
    let do_final = "doFinal([BSS[BS)S";
    assert_eq!(api(e, CIPHER, do_final, &[c as i16, input as i16, 0, 16, again as i16, 0]), Ok(16));
    assert_eq!(bread(e, again, 16), bread(e, first, 16)); // the first block again, with the IV
    e.rt(|r| r.delete_slot(None));
}

#[test]
fn aid_arguments_firewall_and_dead_objects() {
    // AID.equals(Object): an AID object another context made is not
    // accessible (SecurityException, javacard.framework.AID); one of an
    // aborted transaction is null (JCRE 7.6.3): not equal
    let (_g, mut e) = card();
    let e = &mut *e;
    let p1 = e.rt(|r| r.load_package(TEST_APPLET, None)).unwrap();
    let p2 = e.rt(|r| r.load_package(SAIP_APPLET2, None)).unwrap();
    assert!(e.rt(|r| r.install_applet(p1, AID1, AID1, &[], LifeCycle::SELECTABLE)).is_ok());
    assert!(e.rt(|r| r.install_applet(p2, CLS2, INST2, &[0], LifeCycle::SELECTABLE)).is_ok());
    let (i1, i2) = (e.jcs().lookup_applet(AID1).unwrap(), e.jcs().lookup_applet(INST2).unwrap());
    const AID: &str = "javacard/framework/AID";
    const SYSTEM: &str = "javacard/framework/JCSystem";
    let b = barr(e, AID1);
    let card_aid = api(e, SYSTEM, "lookupAID([BSB)Ljavacard/framework/AID;", &[b as i16, 0, 6]).unwrap() as i16;
    let new_aid = |e: &mut Euicc| {
        let a = e.rt(|r| r.testing().new_instance(AID));
        api(e, AID, "<init>([BSB)V", &[a as i16, b as i16, 0, 6]).unwrap();
        a as i16
    };
    e.rt(|r| r.testing().set_current_applet(Some(i1)));
    let own = new_aid(e);
    api(e, SYSTEM, "beginTransaction()V", &[]).unwrap();
    let dead = new_aid(e);
    api(e, SYSTEM, "abortTransaction()V", &[]).unwrap();
    let equals = "equals(Ljava/lang/Object;)Z";
    assert_eq!(api(e, AID, equals, &[card_aid, own]), Ok(1));
    assert_eq!(api(e, AID, equals, &[card_aid, dead]), Ok(0));
    assert_eq!(api(e, AID, "RIDEquals(Ljavacard/framework/AID;)Z", &[card_aid, dead]), Ok(0));
    e.rt(|r| r.testing().set_current_applet(Some(i2))); // code of the other package
    let security = u16::from(API_CLASSES.iter().find(|c| c.name == "java/lang/SecurityException").unwrap().token);
    assert_eq!(api(e, AID, equals, &[card_aid, own]), Err((security, 0)));
    e.rt(|r| r.testing().set_current_applet(None));
    e.rt(|r| r.delete_slot(None));
}

#[test]
fn short_command_with_lc_0_is_no_command() {
    // a 6-byte command whose P3 is 00 (the start of an extended length body,
    // ISO/IEC 7816-3 12.1.3): '6700', before select() or process() runs
    let (_g, mut e) = card();
    let e = &mut *e;
    let p = e.rt(|r| r.load_package(TEST_APPLET, None)).unwrap();
    assert!(e.rt(|r| r.install_applet(p, AID1, AID1, &[], LifeCycle::SELECTABLE)).is_ok());
    let applet = e.jcs().lookup_applet(AID1).unwrap();
    assert_eq!(e.rt(|r| r.select(applet, 0, &h("00A404000000"), 256)).sw, rjcvm::Sw::WRONG_LENGTH);
    assert_eq!(e.rt(|r| r.select(applet, 0, &h("00A4040006F00000000101"), 256)).sw, rjcvm::Sw::OK);
    assert_eq!(e.rt(|r| r.process(applet, 0, &h("8010000000FF"), 256)).sw, rjcvm::Sw::WRONG_LENGTH);
    e.rt(|r| r.deselect(applet));
    e.rt(|r| r.delete_slot(None));
}

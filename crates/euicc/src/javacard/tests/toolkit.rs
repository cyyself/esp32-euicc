//! Unit tests of the UICC toolkit (tk.rs) and uicc.access (access.rs): the C
//! core's toolkit test applets (host/testdata/javacard: HelloToolkit,
//! EventToolkit, UsatTest, AvailTest, FileTest, SuciTest) driven through the
//! scenarios of crates/euicc/testdata/jctk, whose results come from the C core
//! (gen_jctk_vectors.py): proactive commands, status words, the applets'
//! answers, the "jtk" and "jac" records byte for byte, the FileView commands
//! run on the file system, and the natives called directly with random
//! arguments.
//!
//! The APDUs go through the UICC dispatch; [`sim`] stands in for the SIM
//! Toolkit side as the scenarios need it (the reference runs have the card's
//! own menu off).
// TODO(integration): drop `sim` and run the scenarios with uicc/stk.

use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use std::sync::MutexGuard;

use super::JcTest;
use crate::platform::{plat, testing};
use crate::Euicc;
use rjcvm::FileCtx;
use rjcvm::*;
use sim::Rec;

const TS48: &[u8] =
    include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../host/testdata/TS48v5_SAIP2.3_NoBERTLV.der"));
const V_HELLO: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/jctk/hello.txt"));
const V_EVENTS: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/jctk/events.txt"));
const V_USAT: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/jctk/usat.txt"));
const V_AVAIL: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/jctk/avail.txt"));
const V_FILEVIEW: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/jctk/fileview.txt"));
const V_SUCI: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/jctk/suci.txt"));
const V_NATIVES: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/jctk/natives.txt"));
const V_NATIVES2: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/jctk/natives2.txt"));

const SLOT: u8 = 0;

#[allow(dead_code)] // parts serve only some scenarios
pub(crate) mod sim {
    //! Test double of the SIM Toolkit side of the reference runs (command
    //! numbers, terminal profile, the system proactive commands SET UP EVENT
    //! LIST / POLL INTERVAL / POLLING OFF; the card's own menu off), per test
    //! thread; and the check of the FileView commands against the recorded
    //! ones (testdata/jctk).

    use super::super::JcTest;
    use crate::Euicc;
    use alloc::collections::VecDeque;
    use alloc::format;
    use alloc::string::String;
    use alloc::vec;
    use alloc::vec::Vec;
    use core::cell::RefCell;
    use rjcvm::FileCtx;

    /// a recorded FileView command: the context before, the access domain,
    /// the command, the response, the context after
    pub enum Rec {
        Exec { before: FileCtx, adp: u8, add: [u8; 3], capdu: Vec<u8>, rapdu: Vec<u8>, after: FileCtx },
        Sfi { before: FileCtx, sfi: u8, sw: u16, after: FileCtx },
    }

    #[derive(Default)]
    pub struct Sim {
        /// the TERMINAL PROFILE (its first 32 bytes)
        pub tp: Vec<u8>,
        /// the number of the last proactive command
        pub num: u8,
        /// a system command waits for its TERMINAL RESPONSE
        pub sys: bool,
        /// the type and qualifier of the card's last command (with `num`)
        pub typ: u8,
        pub qual: u8,
        /// the event list and the poll interval last sent to the terminal
        pub ev_sent: Vec<u8>,
        pub poll_sent: u16,
        /// the recorded FileView commands still to come
        pub ctx_log: VecDeque<Rec>,
        /// differences of the FileView commands to the recorded ones
        pub mismatch: Vec<String>,
    }

    std::thread_local! {
        static SIM: RefCell<Option<Sim>> = const { RefCell::new(None) };
    }

    pub fn install(s: Sim) {
        SIM.with(|c| *c.borrow_mut() = Some(s));
    }

    pub fn remove() {
        SIM.with(|c| *c.borrow_mut() = None);
    }

    pub fn active() -> bool {
        SIM.with(|c| c.borrow().is_some())
    }

    /// f on the installed double (None: not installed); f must not call into the card
    pub fn with<R>(f: impl FnOnce(&mut Sim) -> R) -> Option<R> {
        SIM.with(|c| c.borrow_mut().as_mut().map(f))
    }

    impl Sim {
        pub fn command_number(&mut self) -> u8 {
            self.num = self.num % 0xFE + 1;
            self.num
        }

        /// a card reset: no terminal profile, no system command waiting
        pub fn stk_reset(&mut self) {
            self.tp.clear();
            self.sys = false;
        }

        fn tp_bit(&self, byte: usize, bit: u8) -> bool {
            self.tp.get(byte).is_some_and(|b| b & bit != 0)
        }
    }

    /// a system proactive command: command details, device identities, `tlvs`
    fn system_command(e: &mut Euicc, type_: u8, tlvs: &[u8]) {
        let Some(num) = with(|s| {
            let n = s.command_number();
            s.qual = 0x00;
            s.typ = type_;
            n
        }) else {
            return;
        };
        let mut b = vec![0x81, 0x03, num, type_, 0x00, 0x82, 0x02, 0x81, 0x82];
        b.extend_from_slice(tlvs);
        let mut c = vec![0xD0];
        if b.len() > 127 {
            c.push(0x81);
        }
        c.push(b.len() as u8);
        c.extend_from_slice(&b);
        let _ = e.set_proactive_command(&c);
        with(|s| s.sys = true);
    }

    /// the next system command (the menu off): SET UP EVENT LIST when the
    /// registrations differ from what the terminal has, POLL INTERVAL /
    /// POLLING OFF, else the applets waiting for the ProactiveHandler
    pub fn sys_update(e: &mut Euicc) {
        let Some(sys) = with(|s| s.sys) else { return };
        if !e.terminal_profile_received()
            || e.proactive_pending()
            || e.rt(|r| r.toolkit().session_active())
            || sys
            || e.proactive_refresh_outstanding()
        {
            return;
        }
        let ev = e.rt(|r| r.toolkit().event_list());
        let n = ev.len();
        let send_ev = with(|s| s.tp_bit(4, 0x01) && s.ev_sent[..] != ev[..n]).unwrap_or(false);
        if send_ev {
            let mut t = vec![0x99, n as u8];
            t.extend_from_slice(&ev[..n]);
            system_command(e, 0x05, &t);
            with(|s| s.ev_sent = ev[..n].to_vec());
            return;
        }
        let poll = e.rt(|r| r.toolkit().poll_interval());
        let send_poll = with(|s| poll != s.poll_sent && if poll != 0 { s.tp_bit(2, 0x20) } else { s.tp_bit(2, 0x40) })
            .unwrap_or(false);
        if send_poll {
            if poll != 0 {
                let d = if poll > 255 { [0x00, (poll / 60).min(255) as u8] } else { [0x01, poll as u8] };
                system_command(e, 0x03, &[0x84, 0x02, d[0], d[1]]);
            } else {
                system_command(e, 0x04, &[]);
            }
            with(|s| s.poll_sent = poll);
            return;
        }
        e.rt(|r| r.toolkit().handler_available()); // nothing of the card's: applets waiting for the ProactiveHandler
    }

    /// TERMINAL PROFILE: keeps its first 32 bytes and resets the system commands sent
    pub fn terminal_profile(e: &mut Euicc, d: &[u8]) {
        with(|s| {
            s.tp = d[..d.len().min(32)].to_vec();
            s.sys = false;
            s.ev_sent.clear();
            s.poll_sent = 0;
        });
        e.rt(|r| r.toolkit().profile_download()); // toolkit applets registered to EVENT_PROFILE_DOWNLOAD
        sys_update(e);
    }

    /// TERMINAL RESPONSE (the card's menu off): the status word
    pub fn terminal_response(e: &mut Euicc, d: &[u8]) -> u16 {
        if e.rt(|r| r.toolkit().terminal_response(d)).is_some() {
            sys_update(e);
            return 0x9000;
        }
        // command details, result (simple TLVs, as the BER parser sees them)
        let mut det: Option<&[u8]> = None;
        let mut res: Option<&[u8]> = None;
        let mut o = 0;
        while o < d.len() {
            if o + 2 > d.len() {
                return 0x6A80;
            }
            let (mut l, mut h) = (d[o + 1] as usize, 2);
            if l == 0x81 {
                if o + 3 > d.len() {
                    return 0x6A80;
                }
                l = d[o + 2] as usize;
                h = 3;
            } else if l > 0x81 {
                return 0x6A80;
            }
            if o + h + l > d.len() {
                return 0x6A80;
            }
            let v = &d[o + h..o + h + l];
            match d[o] & 0x7F {
                0x01 => det = Some(v),
                0x03 => res = Some(v),
                _ => {}
            }
            o += h + l;
        }
        let (Some(det), Some(res)) = (det, res) else { return 0x6A80 };
        if det.len() < 3 || res.is_empty() {
            return 0x6A80;
        }
        // the command the card sent last (s_num also counts the applets' commands): a
        // system command, nothing follows; else not ours (e.g. after a reset): our state stays
        with(|s| {
            if s.sys && det[0] == s.num && det[1] == s.typ && det[2] == s.qual {
                s.sys = false;
            }
        });
        sys_update(e);
        0x9000
    }

    /// a FileView command, checked against the next recorded one
    pub fn check_exec(before: &FileCtx, adp: u8, add: &[u8; 3], capdu: &[u8], rapdu: &[u8], after: &FileCtx) {
        with(|s| match s.ctx_log.pop_front() {
            Some(Rec::Exec { before: b, adp: ra, add: rd, capdu: rc, rapdu: rr, after: af })
                if b == *before && ra == adp && rd == *add && rc == capdu && rr == rapdu && af == *after => {}
            Some(Rec::Exec { before: b, adp: ra, add: rd, capdu: rc, rapdu: rr, after: af }) => {
                s.mismatch.push(format!(
                    "uicc_ctx_exec {:?} {:02X} {} {} -> {} {:?}; C: {:?} {:02X} {} {} -> {} {:?}",
                    before,
                    adp,
                    hex::encode_upper(add),
                    hex::encode_upper(capdu),
                    hex::encode_upper(rapdu),
                    after,
                    b,
                    ra,
                    hex::encode_upper(rd),
                    hex::encode_upper(&rc),
                    hex::encode_upper(&rr),
                    af
                ))
            }
            _ => s.mismatch.push(format!("uicc_ctx_exec {}: not run by C", hex::encode_upper(capdu))),
        });
    }

    /// a FileView SFI selection, checked against the next recorded one
    pub fn check_sfi(before: &FileCtx, sfi: u8, sw: u16, after: &FileCtx) {
        with(|s| match s.ctx_log.pop_front() {
            Some(Rec::Sfi { before: b, sfi: f, sw: w, after: af })
                if b == *before && f == sfi && w == sw && af == *after => {}
            _ => {
                s.mismatch.push(format!("uicc_ctx_select_sfi {:?} {} -> {:04X} {:?}: not as C", before, sfi, sw, after))
            }
        });
    }
}

fn h(s: &str) -> Vec<u8> {
    if s == "-" {
        return Vec::new();
    }
    hex::decode(s).unwrap_or_else(|e| panic!("hex {s}: {e}"))
}

fn hx(b: &[u8]) -> String {
    if b.is_empty() {
        String::from("-")
    } else {
        hex::encode_upper(b)
    }
}

/// a card with the TS.48 profile's file system presented (slot 0), no applets,
/// the stk test double installed
fn card() -> (MutexGuard<'static, ()>, Box<Euicc>) {
    testing::init();
    let g = super::LOCK.lock().unwrap_or_else(|e| e.into_inner());
    for k in ["jcs", "jtk", "jac"] {
        plat().storage_erase(k).unwrap();
    }
    for i in 0..JC_MAX_PKGS {
        plat().storage_erase(&format!("jcp{i}")).unwrap();
    }
    let mut e: Box<Euicc> = Box::default();
    e.cfg.stk_menu = crate::StkMenu::NONE; // as the C reference runs
    e.cfg.dummy_profile = false;
    let im = crate::saip::build_fs(TS48, None).expect("TS.48 file system");
    let slot = crate::rsp::profiles::SlotId::new(SLOT.into()).unwrap();
    e.fs.activate(im, Some(slot));
    e.profiles.set_installed_for_test(slot, true);
    e.rt(|r| r.load_state());
    sim::install(sim::Sim::default());
    (g, e)
}

/// a command on the terminal interface: (data, SW)
fn apdu(e: &mut Euicc, c: &[u8]) -> (Vec<u8>, u16) {
    let r = e.process_command(c, 1024);
    (r.data, r.sw.0)
}

/// the pending exception (class / reason), cleared
fn take_exception(e: &mut Euicc) -> String {
    match e.rt(|r| r.testing().take_exception()) {
        None => String::from("-"),
        Some(x) => format!("{:06X}/{:04X}", x.class, x.reason as u16),
    }
}

fn pending_of(e: &Euicc) -> u8 {
    u8::from(e.proactive_pending())
}

fn stored(key: &str) -> Vec<u8> {
    crate::platform::storage_get(key).unwrap_or_default()
}

fn parse_ctx(f: &[&str]) -> FileCtx {
    let v: Vec<i16> = f.iter().map(|x| x.parse().unwrap()).collect();
    FileCtx { app: v[0], adf: v[1], cur_df: v[2], cur_ef: v[3], cur_rec: v[4] }
}

/// one operation of a scenario; its result as the C core's line shows it
fn run_op(e: &mut Euicc, op: &str, a: &[&str]) -> String {
    match op {
        "install" => format!(
            "{}",
            if e.jc_install_profile_apps(&h(a[1]), crate::rsp::profiles::SlotId::new(a[0].parse().unwrap()).unwrap())
                .is_ok()
            {
                0
            } else {
                -1
            }
        ),
        "apdu" => {
            let cmd = h(a[0]);
            let (d, sw) = apdu(e, &cmd);
            let shown = if cmd[1] == 0xF2 { String::from("*") } else { hx(&d) };
            format!("{shown} {sw:04X}")
        }
        "reset" => {
            e.reset_card_session();
            String::from("-")
        }
        "restart" => {
            e.rt(|r| r.load_state());
            String::from("-")
        }
        "delete" => {
            e.rt(|r| r.delete_slot(SlotId::new(a[0].parse().unwrap())));
            String::from("-")
        }
        "menu" => {
            let id = u8::from_str_radix(a[0], 16).unwrap();
            let rc = match e.rt(|r| r.toolkit().menu_selection(id, a[1] == "1")) {
                None => -1, // no such entry
                Some(ToolkitSession::Ended) => 0,
                Some(ToolkitSession::Waiting) => 1,
            };
            format!("{rc}")
        }
        "fsms" => {
            let applet = AppletId::from_index(a[0].parse().unwrap()).unwrap();
            let p = e
                .rt(|r| r.toolkit().formatted_sms(applet, &h(a[1]), a[2].parse().unwrap(), a[3].parse().unwrap(), 100));
            format!("{} {} {} {}", p.data.len(), u8::from(p.success), hx(&p.data), pending_of(e))
        }
        "usms" => {
            let r = e.rt(|r| r.toolkit().unformatted_sms(&h(a[0]), 256));
            let (rc, data) = r.map_or((-1, Vec::new()), |r| (i32::from(r.sw.0), r.data));
            format!("{} {} {}", rc, hx(&data), pending_of(e))
        }
        "fupd" => {
            let aid = h(a[0]);
            let df = if aid.is_empty() { Some(crate::uicc::fs::NodeId::from_index(0u16)) } else { e.fs.find_adf(&aid) };
            let df = df.expect("the ADF");
            let node = e.fs.find_child(df, u16::from_str_radix(a[1], 16).unwrap()).expect("the file");
            let tag = h(a[5]);
            let update = FileUpdate {
                node: node.index(),
                remote: a[2] == "1",
                offset: a[3].parse().unwrap(),
                length: a[4].parse().unwrap(),
                tag: &tag,
                value_len: a[6].parse().unwrap(),
                deleted: a[7] == "1",
            };
            e.rt(|r| r.toolkit().file_updated(&update));
            format!("{}", pending_of(e))
        }
        "rfmdone" => {
            e.rt(|r| r.toolkit().remote_update_done());
            format!("{}", pending_of(e))
        }
        "desel" => {
            e.rt(|r| r.toolkit().application_deselected(&h(a[0])));
            format!("{}", pending_of(e))
        }
        "tar" => {
            let t: [u8; 3] = h(a[0]).try_into().unwrap();
            match e.rt(|r| r.toolkit().sms_tar(&t)) {
                Some((applet, msl)) => format!("{} {}", applet.index(), msl),
                None => String::from("-1 0"),
            }
        }
        "suci" => {
            let (rc, suci) = match e.rt(|r| r.suci(&h(a[0]), 256)) {
                Ok(Some(suci)) => (1, suci),
                Ok(None) => (0, Vec::new()),
                Err(SuciError::Invalid) => (-1, Vec::new()),
                Err(SuciError::Busy) => (-2, Vec::new()),
            };
            format!("{} {}", rc, hx(&suci))
        }
        "query" => {
            let cnt = e.rt(|r| r.toolkit().menu_count());
            let items: Vec<String> = (0..cnt)
                .map(|k| {
                    let m = e.jc_tk_menu_get(k).expect("menu entry");
                    format!("{:02X}/{}/{:02X}/{}", m.id, hx(&m.text), m.next_action, u8::from(m.help))
                })
                .collect();
            let ev = e.rt(|r| r.toolkit().event_list());
            format!(
                "{} {} {} {} {}",
                cnt,
                if items.is_empty() { String::from("-") } else { items.join(",") },
                hx(&ev),
                e.rt(|r| r.toolkit().poll_interval()),
                u8::from(e.rt(|r| r.toolkit().session_active()))
            )
        }
        "store" => format!("{} {}", hx(&stored("jtk")), hx(&stored("jac"))),
        // the natives called directly
        "ctx" => {
            let applet = usize::try_from(a[0].parse::<i32>().unwrap()).ok().and_then(AppletId::from_index);
            e.rt(|r| r.testing().set_current_applet(applet));
            String::from("-")
        }
        "new" => {
            let r = e.rt(|r| {
                r.testing().new_object(
                    a[0].parse().unwrap(),
                    u32::from_str_radix(a[1], 16).unwrap(),
                    a[2].parse().unwrap(),
                    a[3].parse().unwrap(),
                )
            });
            format!("{} {}", r, take_exception(e))
        }
        "fill" => {
            let d = h(a[1]);
            e.rt(|r| r.testing().fill_object(a[0].parse().unwrap(), &d));
            String::from("-")
        }
        "setnat" => {
            let aid = h(a[3]);
            let alg: u8 = a[2].parse().unwrap();
            let (r0, k): (u16, u8) = (a[0].parse().unwrap(), a[1].parse().unwrap());
            e.rt(|r| r.testing().set_native(r0, k, alg, &aid));
            take_exception(e)
        }
        "appobj" => match e.jcs().lookup_applet(&h(a[0])) {
            Some(i) => format!("{} {}", i.index(), e.rt(|r| r.testing().applet_object(i))),
            None => String::from("-1 0"),
        },
        "regobj" => format!("{}", e.rt(|r| r.testing().toolkit_registry_object(a[0].parse().unwrap()))),
        "nat" => {
            let name = a[0];
            let n: usize = a[1].parse().unwrap();
            let mut args = [0i16; 16];
            for (i, x) in a[2..2 + n].iter().enumerate() {
                args[i] = x.parse().unwrap();
            }
            let call = e.rt(|r| r.testing().call_uicc_native(name, &mut args[..n])).expect(name);
            let ex = take_exception(e);
            e.rt(|r| r.testing().unpark());
            format!("{} {} {}", u8::from(call.failed), call.ret as i16, ex)
        }
        "dump" => {
            let (kind, len, data) = e.rt(|r| r.testing().dump_object(a[0].parse().unwrap())).expect("an object");
            format!("{} {} {}", kind, len, hx(&data))
        }
        _ => panic!("operation {op}"),
    }
}

/// replay a scenario of the C core; the failures (line, operation, C, Rust)
fn replay(e: &mut Euicc, text: &str) -> Vec<String> {
    let mut fails = Vec::new();
    let mut ops = 0;
    for (no, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let f: Vec<&str> = line.split(' ').collect();
        match f[0] {
            "X" => {
                let rec = Rec::Exec {
                    before: parse_ctx(&f[1..6]),
                    adp: u8::from_str_radix(f[6], 16).unwrap(),
                    add: h(f[7]).try_into().unwrap(),
                    capdu: h(f[8]),
                    rapdu: h(f[9]),
                    after: parse_ctx(&f[10..15]),
                };
                sim::with(|s| s.ctx_log.push_back(rec));
                continue;
            }
            "S" => {
                let rec = Rec::Sfi {
                    before: parse_ctx(&f[1..6]),
                    sfi: f[6].parse().unwrap(),
                    sw: u16::from_str_radix(f[7], 16).unwrap(),
                    after: parse_ctx(&f[8..13]),
                };
                sim::with(|s| s.ctx_log.push_back(rec));
                continue;
            }
            _ => {}
        }
        let eq = f.iter().position(|x| *x == "=").unwrap_or_else(|| panic!("line {}: no result", no + 1));
        let want = f[eq + 1..].join(" ");
        let got = run_op(e, f[0], &f[1..eq]);
        ops += 1;
        let (mism, left) = sim::with(|s| (core::mem::take(&mut s.mismatch), s.ctx_log.len())).unwrap();
        if got != want || !mism.is_empty() || left != 0 {
            let short = |s: &str| if s.len() > 300 { format!("{}...", &s[..300]) } else { String::from(s) };
            fails.push(format!(
                "line {}: {} {}\n   C:    {}\n   Rust: {}{}{}",
                no + 1,
                f[0],
                short(&f[1..eq].join(" ")),
                short(&want),
                short(&got),
                if mism.is_empty() { String::new() } else { format!("\n   FileView: {}", mism.join("; ")) },
                if left == 0 { String::new() } else { format!("\n   {left} FileView command(s) of C not run") }
            ));
            sim::with(|s| s.ctx_log.clear());
            if fails.len() >= 10 {
                break;
            }
        }
    }
    std::println!("{ops} operations replayed, {} differ", fails.len());
    assert!(ops >= 20 || !fails.is_empty(), "{ops} operations");
    fails
}

fn scenario(text: &str) {
    let _c = crate::CCompat::on(); // replays the C core's vectors
    let (_g, mut e) = card();
    let fails = replay(&mut e, text);
    sim::remove();
    assert!(fails.is_empty(), "{} difference(s) to the C core:\n{}", fails.len(), fails.join("\n"));
}

// ------------------------------------------------------------ the C scenarios

/// HelloToolkit: menu entries from the install parameters, the Menu Entries'
/// list, DISPLAY TEXT / SELECT ITEM / GET INPUT across send(), disable /
/// enable, SET UP MENU refused, a registry change undone by an aborted
/// transaction, help, user abort, reset during a session, persistence, deletion
#[test]
fn hello_toolkit_as_c() {
    scenario(V_HELLO);
}

/// EventToolkit: event download, event list / poll interval system commands,
/// busy 9300, PROACTIVE_HANDLER_AVAILABLE, STATUS polling, timers, channels,
/// call control / unrecognized envelope with the EnvelopeResponseHandler,
/// HandlerBuilder, cell broadcast pages, USSD, file update events, application
/// deselect, terminal capability, first command after ATR
#[test]
fn event_toolkit_as_c() {
    scenario(V_EVENTS);
}

/// UsatTest: formatted SMS-PP (TAR, MSL, USATEnvelopeHandler, posted PoR
/// data), unformatted SMS-PP
#[test]
fn usat_as_c() {
    scenario(V_USAT);
}

/// AvailTest: a handler-available registration from install(), send() parks
/// the applet until the TERMINAL RESPONSE; toolkit parameters checked
#[test]
fn avail_as_c() {
    scenario(V_AVAIL);
}

/// FileTest: UICC and ADF views, access domains, SFI, records, search, status,
/// the recorded FileView commands
#[test]
fn fileview_as_c() {
    scenario(V_FILEVIEW);
}

/// SuciTest: the SUCICalculator registry and GET IDENTITY
#[test]
fn suci_as_c() {
    scenario(V_SUCI);
}

/// the natives called directly with random arguments, as the C core answered
/// them: HandlerBuilder handlers with every ViewHandler / EditHandler /
/// ProactiveHandler / ProactiveResponseHandler / BER-TLV operation,
/// TerminalProfile, the ToolkitRegistry of installed applets (menu entries,
/// events, timers, poll interval, file events), FileView commands of every
/// kind, the SUCI registry
#[test]
fn natives_as_c() {
    scenario(V_NATIVES);
    scenario(V_NATIVES2);
}

// ------------------------------------------------------------ record images

#[test]
fn jtk_record_layout() {
    // a C record with menu entries, registrations and objects decodes and encodes
    // to the same bytes; the fields are at the C offsets
    let jtk = text_records(V_HELLO, 2)
        .into_iter()
        .find(|j| j.len() == tk::STORE_SIZE && j[12] == 2 && j[912 + 178] != 0)
        .unwrap();
    let s = tk::Store::decode(&jtk).unwrap();
    assert_eq!(s.encode(), jtk);
    // the magic and the size lead the record (decode checks them)
    assert_eq!(u32::from_le_bytes(jtk[..4].try_into().unwrap()), 0x334B_544A);
    assert_eq!(u32::from_le_bytes(jtk[4..8].try_into().unwrap()) as usize, tk::STORE_SIZE);
    assert_eq!(s.menu().count(), 2);
    let e0 = s.menu().next().unwrap();
    assert_eq!((e0.id(), e0.text()), (0x11, &b"Echo"[..]));
    let r = s.applet(AppletId::from_index(0).unwrap());
    assert_eq!(jtk[912], 1); // the toolkit flag of applet 0
    assert_eq!((r.toolkit(), r.priority(), r.menu_entries(), r.max_text()), (true, 1, (2, 2), 0x10));
    assert_eq!(r.requested_entries(), (&[0, 1][..], &[0, 0x11][..]));
    let (registry_object, interface_object) = r.objects();
    assert!(registry_object != 0 && interface_object != 0);
    assert_eq!(u16::from_le_bytes([jtk[912 + 176], jtk[912 + 177]]), registry_object);
    // padding bytes survive the round trip
    let mut j2 = jtk.clone();
    j2[912 + 55] = 0xA5;
    j2[909] = 0x5A;
    assert_eq!(tk::Store::decode(&j2).unwrap().encode(), j2);
    assert!(tk::Store::decode(&jtk[1..]).is_none());
}

#[test]
fn stale_handles_keep_the_registration() {
    // a stored registration whose registry object and ToolkitInterface handles
    // name nothing (a damaged record): the handles are dropped, not the
    // registration (its menu entries stay; the ToolkitInterface is asked for
    // again when the applet is triggered)
    let (_g, mut e) = card();
    let e = &mut *e;
    // Hello STK installed, its menu entry selected once (its session through),
    // its applet selected on a channel and the channel closed
    let hello: Vec<&str> = V_HELLO.lines().take(23).collect();
    assert!(hello[18].starts_with("query = 1 ") && hello[22].starts_with("apdu 0070800100 "));
    let fails = replay(e, &hello.join("\n"));
    assert!(fails.is_empty(), "{fails:?}");
    // applet 0's registration in the record: its toolkit flag, its objects
    let (toolkit, objects) = (912, 912 + 176);
    let mut jtk = stored("jtk");
    assert!(jtk[toolkit] == 1 && jtk[objects..objects + 4] != [0; 4]);
    let menu = e.rt(|r| r.toolkit().menu_count());
    jtk[objects..objects + 4].copy_from_slice(&[0xFF, 0x7F, 0xFE, 0x7F]);
    plat().storage_write("jtk", &jtk).unwrap();
    e.rt(|r| r.load_state());
    let jtk = stored("jtk");
    assert_eq!((jtk[toolkit], &jtk[objects..objects + 4]), (1, &[0u8; 4][..]));
    assert_eq!(e.rt(|r| r.toolkit().menu_count()), menu);
    // triggered again: the ToolkitInterface asked for (and cached) again
    assert_eq!(e.rt(|r| r.toolkit().menu_selection(0x80, false)), Some(ToolkitSession::Waiting));
    assert!(stored("jtk")[objects + 2..objects + 4] != [0; 2]);
    sim::remove();
}

/// the store lines' jtk (field 2) / jac (field 3) records of a scenario
fn text_records(text: &str, field: usize) -> Vec<Vec<u8>> {
    text.lines()
        .filter(|l| l.starts_with("store = "))
        .map(|l| l.split(' ').nth(field).unwrap())
        .filter(|x| *x != "-")
        .map(h)
        .collect()
}

#[test]
fn jac_record_layout() {
    let jac = text_records(V_FILEVIEW, 3).into_iter().find(|j| j.len() == access::STORE_SIZE && j[4] == 2).unwrap();
    let s = access::Store::decode(&jac).unwrap();
    assert_eq!(s.encode(), jac);
    // the magic leads the record (decode checks it)
    assert_eq!(u32::from_le_bytes(jac[..4].try_into().unwrap()), 0x3243_414A);
    let a0 = AppletId::from_index(0).unwrap();
    let d = s.domains(a0);
    assert_eq!(d.len(), 2);
    assert_eq!((d[0].aid().len(), d[0].rights().parameter()), (0, 0x00));
    assert_eq!((d[1].aid().len(), d[1].rights().parameter(), d[1].rights().data()), (7, 0x02, [0x01, 0x00, 0x04]));
    // an ADP the card does not have (a damaged record): that domain gives no
    // access, the rest of the record stays (an unused slot: nothing changes)
    let adp = |applet: usize, slot: usize| 12 + 21 * (4 * applet + slot) + 17;
    let mut damaged = jac.clone();
    damaged[adp(0, 3)] = 0x05;
    let s2 = access::Store::decode(&damaged).unwrap();
    assert_eq!(s2.domains(a0), d);
    damaged[adp(0, 0)] = 0x05;
    let s2 = access::Store::decode(&damaged).unwrap();
    assert_eq!(s2.domains(a0)[0].rights(), access::AccessRights::NoAccess);
    assert_eq!(s2.domains(a0)[1], d[1]);
    let sc = text_records(V_SUCI, 3).into_iter().next().unwrap();
    let s = access::Store::decode(&sc).unwrap();
    assert_eq!(s.encode(), sc);
    assert_eq!(sc[684], 1); // the calculator of applet 0 is used
    let c = s.calculator(a0).unwrap();
    assert!(c.aid().is_empty() && c.object() != 0);
    assert_eq!(u16::from_le_bytes([sc[684 + 18], sc[684 + 19]]), c.object());
}

// ------------------------------------------------------------ the C core's checks

const AV_PKG: &[u8] = &[0xF0, 0x00, 0x00, 0x00, 0x07];
const AV_AID: &[u8] = &[0xF0, 0x00, 0x00, 0x00, 0x07, 0x01];
const AVAIL_TEST: &[u8] =
    include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../host/testdata/javacard/AvailTest.ijc"));

/// suspend / resume through the toolkit (the VM keeps the parked frames aside,
/// the TERMINAL RESPONSE resumes them), as jc/tests.rs suspend_resume did with
/// test natives before the toolkit was ported
#[test]
fn suspend_resume() {
    let (_g, mut e) = card();
    let e = &mut *e;
    let pkg = e.rt(|r| r.load_package(AVAIL_TEST, SlotId::new(SLOT))).unwrap();
    assert!(e.rt(|r| r.testing().toolkit_parameters_acceptable(Some(&[0x01, 0x00, 0x00, 0x00]))));
    assert!(e.rt(|r| r.install_applet(pkg, AV_AID, AV_AID, &[], LifeCycle::SELECTABLE)).is_ok());
    assert!(e.jcs().lookup_applet(AV_AID).is_some());
    e.reset_card_session();
    let tp = h("801000000AFFFFFFFF7F9F00DFFF00");
    let (_, sw) = apdu(e, &tp);
    assert_eq!(sw, 0x9113); // DISPLAY TEXT "Ready" pending: the applet is parked
    assert!(e.rt(|r| r.toolkit().session_active()) && e.rt(|r| r.toolkit().awaits_terminal_response()));
    assert!(e.rt(|r| r.testing().vm_idle())); // the frames are kept aside
    e.rt(|r| r.testing().collect_garbage()); // the parked stack is a root: nothing of it is freed
    let (cmd, sw) = apdu(e, &h("8012000013"));
    assert_eq!((hx(&cmd), sw), (String::from("D0118103012180820281028D06045265616479"), 0x9000));
    // a TERMINAL RESPONSE to another command: not the applet's
    assert_eq!(e.rt(|r| r.toolkit().terminal_response(&h("810302218082028281830100"))), None);
    let (_, sw) = apdu(e, &h("801400000C810301218082028281830100"));
    assert_eq!(sw, 0x9000);
    assert!(!e.rt(|r| r.toolkit().session_active()));
    assert!(e.rt(|r| r.testing().vm_idle()));
    // deregistered when triggered: once
    let (_, sw) = apdu(e, &h("80F2000C00"));
    assert_eq!(sw, 0x9000);
    sim::remove();
    let _ = AV_PKG;
}

#[test]
fn init_get_input_checks() {
    // ProactiveHandler.initGetInput: the handler and the text range checked
    // before the response lengths (one byte each, the minimum not above the
    // maximum: ToolkitException.BAD_INPUT_PARAMETER)
    let (_g, mut e) = card();
    let e = &mut *e;
    // a native's result and the exception it threw ("class/reason", "" for none)
    let nat = |e: &mut Euicc, name: &str, args: &[i16]| -> (i32, String) {
        let call = e.rt(|r| r.testing().call_uicc_native(name, args)).expect(name);
        let x = e.rt(|r| r.testing().take_exception());
        (call.ret, x.map(|x| format!("{}/{}", x.class_name().unwrap_or("?"), x.reason)).unwrap_or_default())
    };
    const BUILD: &str = "uicc/system/HandlerBuilder.buildTLVHandler(BS)Luicc/toolkit/ViewHandler;";
    const INIT: &str = "uicc/toolkit/ProactiveHandler.initGetInput(BB[BSSSS)V";
    let (handler, _) = nat(e, BUILD, &[1, 64]); // an EditHandler
    let text = i16::try_from(e.rt(|r| r.testing().new_byte_array(b"Hello"))).unwrap();
    let handler = i16::try_from(handler).unwrap();
    let bad_input = String::from("uicc/toolkit/ToolkitException/14");
    assert_eq!(nat(e, INIT, &[handler, 0, 4, text, 0, 5, 1, 10]).1, "");
    assert_eq!(nat(e, INIT, &[handler, 0, 4, text, 0, 5, 10, 10]).1, "");
    assert_eq!(nat(e, INIT, &[handler, 0, 4, text, 0, 5, 10, 1]).1, bad_input);
    assert_eq!(nat(e, INIT, &[handler, 0, 4, text, 0, 5, -1, 10]).1, bad_input);
    assert_eq!(nat(e, INIT, &[handler, 0, 4, text, 0, 5, 0, 256]).1, bad_input);
    assert_eq!(nat(e, INIT, &[handler, 0, 4, 0, 0, 5, -1, 300]).1, "java/lang/NullPointerException/0");
    assert_eq!(nat(e, INIT, &[handler, 0, 4, text, 1, 5, 10, 1]).1, "java/lang/ArrayIndexOutOfBoundsException/0");
    sim::remove();
}

#[test]
fn install_params() {
    // TS 102 226 8.2.1.3.2.2.1 as the C core reads it (the avail / fileview
    // scenarios check installations with such parameters end to end)
    let (_g, mut e) = card();
    for (p, ok) in [
        ("01001002", false),                                   // 2 entries, none given
        ("0100100200000111", true),                            // (last, by the runtime), (1, 0x11)
        ("0100100200110111", false),                           // an identifier twice
        ("010010010080", false),                               // an identifier of the runtime
        ("01090000", false),                                   // 9 timers
        ("010000090000000000000000000000000000000000", false), // 9 menu entries
        ("0100000007000008", true),                            // 7 channels, no MSL, no TAR, 8 services
        ("0100000008", false),                                 // 8 channels
        ("0100000000020112", true),                            // MSL '12'
        ("0100000000020212", false),                           // another MSL mechanism
        ("01000000000112", false),
        ("01000000000003C00001", true), // TAR C00001
        ("01000000000002C000", false),
        ("0100000000000009", false), // 9 services
        ("010000", false),
    ] {
        assert_eq!(e.rt(|r| r.testing().toolkit_parameters_acceptable(Some(&h(p)))), ok, "{p}");
    }
    assert!(!e.rt(|r| r.testing().toolkit_parameters_acceptable(Some(&[0u8; 65])))); // longer than the C buffer
    assert!(e.rt(|r| r.testing().toolkit_parameters_acceptable(None)));
    // UICC Access Application specific parameters (TS 102 226 8.2.1.3.2.2.2)
    for (p, ok) in [
        ("00010000", true),          // UICC: full access
        ("0001FF00", true),          // UICC: none
        ("00010500", false),         // ADP '05'
        ("00 04 02010004 00", true), // ADD PIN1 + ALWAYS
        ("07 A0000000871002 04 02010004 00", true),
        ("04 A0000000 01 00 00", false),                     // an AID of 4 bytes
        ("000100", false),                                   // no DAP length
        ("00010001", false),                                 // a DAP longer than the data
        ("0000", false),                                     // no ADP
        ("0001000000010000000100000001000000010000", false), // 5 domains
    ] {
        let p: String = p.chars().filter(|c| !c.is_whitespace()).collect();
        assert_eq!(e.rt(|r| r.testing().access_parameters_acceptable(Some(&h(&p)))), ok, "{p}");
    }
    assert!(e.rt(|r| r.testing().access_parameters_acceptable(None)));
    sim::remove();
}

// ------------------------------------------------------------ hand-made code, natives

/// the virtual method token of an API method (API package index, class
/// token, signature)
fn api_token(package: u8, class: u8, sig: &str) -> u8 {
    rjcvm::testing::API_METHODS
        .iter()
        .find(|m| m.pkg == package && m.cls == class && !m.is_static && m.sig == sig)
        .unwrap()
        .token
}

#[test]
fn proactive_handler_methods_need_a_proactive_handler() {
    // invokeinterface ProactiveHandler.init / send on the applet's own
    // EditHandler (HandlerBuilder), outside any toolkit session: an
    // EditHandler is no ProactiveHandler, so the calls are refused (they
    // composed and sent a DISPLAY TEXT through the system ProactiveHandler's
    // list); the EditHandler's own interfaces work
    let (_g, mut e) = card();
    let e = &mut *e;
    const SYSTEM: &[u8] = &[0xA0, 0, 0, 0, 0x09, 0, 0x05, 0xFF, 0xFF, 0xFF, 0xFF, 0x89, 0x13, 0, 0, 0];
    const TOOLKIT: &[u8] = &[0xA0, 0, 0, 0, 0x09, 0, 0x05, 0xFF, 0xFF, 0xFF, 0xFF, 0x89, 0x12, 0, 0, 0];
    // (API package 4: uicc.toolkit; class 0 ViewHandler, 5 ProactiveHandler)
    let (init, send, length) =
        (api_token(4, 5, "init(BBB)V"), api_token(4, 5, "send()B"), api_token(4, 0, "getLength()S"));
    #[rustfmt::skip]
    let meth = [
        0,
        // 1: HandlerBuilder.buildTLVHandler(EDIT_HANDLER, 64); dup;
        // init(DISPLAY TEXT, 0x80, display); send(); pop; return
        0x05, 0x00, 0x04, 0x10, 0x40, 0x8D, 0, 0, 0x3D, 0x10, 0x21, 0x10, 0x80, 0x10, 0x02,
        0x8E, 4, 0, 1, init, 0x8E, 1, 0, 1, send, 0x3B, 0x7A,
        // 28: HandlerBuilder.buildTLVHandler(EDIT_HANDLER, 64); getLength(); pop; return
        0x02, 0x00, 0x04, 0x10, 0x40, 0x8D, 0, 0, 0x8E, 1, 0, 2, length, 0x3B, 0x7A,
    ];
    // HandlerBuilder.buildTLVHandler(BS), ProactiveHandler, ViewHandler
    let cp = [[6, 0x80, 0, 0], [1, 0x81, 5, 0], [1, 0x81, 0, 0]];
    let lf = super::load_file(&[(0, 1, SYSTEM), (0, 1, TOOLKIT)], &cp, &[], &meth);
    let pkg = e.rt(|r| r.load_package(&lf, SlotId::new(SLOT))).unwrap();
    assert_eq!(e.rt(|r| r.testing().call_method(pkg, 28, &[])), rjcvm::testing::CallEnd::Returned);
    assert_eq!(e.rt(|r| r.testing().call_method(pkg, 1, &[])), rjcvm::testing::CallEnd::Aborted);
    assert_eq!(pending_of(e), 0); // no proactive command
    e.rt(|r| r.delete_slot(SlotId::new(SLOT)));
    sim::remove();
}

/// a native of the UICC APIs called directly: its result, the exception it
/// threw ("class/reason", "" for none)
fn uicc_native(e: &mut Euicc, name: &str, args: &[i16]) -> (i32, String) {
    let call = e.rt(|r| r.testing().call_uicc_native(name, args)).expect(name);
    let x = e.rt(|r| r.testing().take_exception());
    (call.ret, x.map(|x| format!("{}/{}", x.class_name().unwrap_or("?"), x.reason)).unwrap_or_default())
}

/// a Java Card API native called directly (no exception expected): its result
fn jc_native(e: &mut Euicc, class: &str, sig: &str, args: &[i16]) -> i32 {
    let call = e.rt(|r| r.testing().call_native(class, sig, args)).expect(sig);
    assert_eq!(e.rt(|r| r.testing().take_exception()), None, "{sig}");
    call.ret
}

/// the natives scenario's applets installed (FileTest, index 2: full access
/// to the UICC's files) and its arrays made
fn natives_setup(e: &mut Euicc) {
    let setup: Vec<&str> = V_NATIVES.lines().take(39).collect();
    let fails = replay(e, &setup.join("\n"));
    assert!(fails.is_empty(), "{fails:?}");
}

const UICC_VIEW: &str = "uicc/access/UICCSystem.getTheUICCView(B)Luicc/access/FileView;";
const SELECT: &str = "uicc/access/FileView.select(S)V";
const READ_RECORD: &str = "uicc/access/FileView.readRecord(SBS[BSS)S";
const UPDATE_RECORD: &str = "uicc/access/FileView.updateRecord(SBS[BSS)V";
const FRAMEWORK_SYSTEM: &str = "javacard/framework/JCSystem";

#[test]
fn partial_record_update_by_number() {
    // updateRecord(2, REC_ACC_MODE_ABSOLUTE, offset 1, 2 bytes) with record 1
    // current: record 2 is read, patched and written back; record 1 stays (a
    // record read by number leaves the record pointer, TS 102 221 11.1.5)
    let (_g, mut e) = card();
    let e = &mut *e;
    natives_setup(e);
    const NEXT: i16 = 2;
    const ABSOLUTE: i16 = 4;
    e.rt(|r| r.testing().set_current_applet(AppletId::from_index(2)));
    let (view, x) = uicc_native(e, UICC_VIEW, &[0]);
    assert_eq!(x, "");
    let view = view as i16;
    assert_eq!(uicc_native(e, SELECT, &[view, 0x2F00]).1, ""); // EF DIR, linear fixed
    let mf = crate::uicc::fs::NodeId::from_index(0u16);
    let dir = e.fs.find_child(mf, 0x2F00).and_then(|n| e.fs.node(n)).unwrap();
    assert!(dir.record_len > 3 && dir.record_count >= 2);
    let len = dir.record_len as i16;
    let buffer = e.rt(|r| r.testing().new_byte_array(&[0; 255])) as i16;
    let record = |e: &mut Euicc, number: i16, mode: i16| {
        let (n, x) = uicc_native(e, READ_RECORD, &[view, number, mode, 0, buffer, 0, len]);
        assert_eq!((n, x.as_str()), (i32::from(len), ""), "record {number}");
        e.rt(|r| r.testing().array_bytes(buffer as u16, len as usize))
    };
    let (r1, r2) = (record(e, 1, ABSOLUTE), record(e, 2, ABSOLUTE));
    assert_eq!(record(e, 0, NEXT), r1); // record 1 current
    let patch = e.rt(|r| r.testing().new_byte_array(&[0xAB, 0xCD])) as i16;
    assert_eq!(uicc_native(e, UPDATE_RECORD, &[view, 2, ABSOLUTE, 1, patch, 0, 2]).1, "");
    let mut patched = r2.clone();
    patched[1..3].copy_from_slice(&[0xAB, 0xCD]);
    assert_eq!((record(e, 1, ABSOLUTE), record(e, 2, ABSOLUTE)), (r1, patched));
    sim::remove();
}

#[test]
fn views_of_an_aborted_transaction_free_their_context() {
    // FileViews made and used inside transactions that abort (dead, JCRE
    // 7.6.3) leave their file contexts free for the next views: no
    // UICCException.INTERNAL_ERROR after the 16th
    let (_g, mut e) = card();
    let e = &mut *e;
    natives_setup(e);
    e.rt(|r| r.testing().set_current_applet(AppletId::from_index(2)));
    let mut dead = 0;
    for _ in 0..16 {
        jc_native(e, FRAMEWORK_SYSTEM, "beginTransaction()V", &[]);
        let (view, x) = uicc_native(e, UICC_VIEW, &[0]);
        assert_eq!(x, "");
        assert_eq!(uicc_native(e, SELECT, &[view as i16, 0x3F00]).1, "");
        jc_native(e, FRAMEWORK_SYSTEM, "abortTransaction()V", &[]);
        dead = view as i16;
    }
    assert_eq!(uicc_native(e, SELECT, &[dead, 0x3F00]).1, "java/lang/NullPointerException/0");
    let (view, _) = uicc_native(e, UICC_VIEW, &[0]);
    assert_eq!(uicc_native(e, SELECT, &[view as i16, 0x3F00]).1, "");
    sim::remove();
}

#[test]
fn volatile_array_cleared_at_a_reset() {
    // UICCPlatform.getTheVolatileByteArray(): the global CLEAR_ON_RESET
    // array of every applet is cleared at a card reset, also once the
    // package whose context first asked for it is gone
    let (_g, mut e) = card();
    let e = &mut *e;
    natives_setup(e);
    e.rt(|r| r.testing().set_current_applet(AppletId::from_index(3))); // SuciTest
    let (array, x) = uicc_native(e, "uicc/system/UICCPlatform.getTheVolatileByteArray()[B", &[]);
    assert_eq!(x, "");
    let array = array as u16;
    e.rt(|r| r.testing().fill_object(array, &[1, 2, 3, 4]));
    e.rt(|r| r.testing().set_current_applet(None));
    assert_eq!(e.rt(|r| r.delete(&[0xF0, 0, 0, 0, 0x06], true, SlotId::new(SLOT))), Ok(()));
    assert_eq!(e.rt(|r| r.testing().array_bytes(array, 4)), [1, 2, 3, 4]);
    e.reset_card_session();
    assert_eq!(e.rt(|r| r.testing().array_bytes(array, 4)), [0; 4]);
    sim::remove();
}

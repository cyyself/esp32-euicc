//! The APDU-level vectors made with the C core (testdata/uicc, see
//! testdata/README.md):
//! the same profiles, commands and answers.
use super::*;
use crate::crypto::{self, Curve};
use crate::es10::tests::{rsp_keys, RSP_LOCK};
use crate::rsp::profiles::SlotId;
use crate::tlv::{self, Tag, TlvIter};
use crate::transport::t0::{CommandData, Header};
use crate::uicc::fs::NodeFlags;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use std::println;

/// Profile slot `n`.
fn slot(n: usize) -> SlotId {
    SlotId::new(n).unwrap()
}

fn hx(s: &str) -> Vec<u8> {
    hex::decode(s).unwrap_or_else(|e| panic!("hex {s}: {e}"))
}

fn package(name: &str) -> Vec<u8> {
    let p = format!("{}/../../host/testdata/{}.der", env!("CARGO_MANIFEST_DIR"), name);
    std::fs::read(&p).unwrap_or_else(|e| panic!("{p}: {e}"))
}

/// A variant of a package as the vectors name it: the AKA PEs' AlgoParameter replaced, a PE before the End PE
fn variant(upp: &[u8], aka: Option<&[u8]>, extra: &[u8], gfm: Option<&[u8]>) -> Vec<u8> {
    let mut out = Vec::new();
    for pe in TlvIter::new(upp) {
        if pe.tag == Tag(0xAA) {
            if let Some(g) = gfm {
                out.extend_from_slice(g);
            }
        }
        match aka {
            Some(a) if pe.tag == Tag(0xA4) => {
                let mut v = pe.find(Tag(0xA0)).unwrap().raw.to_vec();
                v.extend_from_slice(&tlv::tlv(Tag(0xA1), &tlv::tlv(Tag(0xA1), a)));
                v.extend_from_slice(extra);
                out.extend_from_slice(&tlv::tlv(Tag(0xA4), &v));
            }
            _ => out.extend_from_slice(pe.raw),
        }
    }
    out
}

fn fs_hash(e: &Euicc) -> String {
    let mut d = Vec::new();
    for (i, n) in e.fs.nodes.iter().enumerate() {
        d.extend_from_slice(&n.encode());
        d.extend_from_slice(e.fs.content(NodeId::from_index(i)));
    }
    hex::encode(crypto::sha256(&d))
}

/// the MSIN of an ECIES SUCI output (TS 33.501 C.3), the MAC checked
fn suci_plain(scheme: u8, sk: &[u8], so: &[u8]) -> Vec<u8> {
    let el = if scheme == 1 { 32 } else { 33 };
    let (eph, rest) = so.split_at(el);
    let (ct, tag) = rest.split_at(rest.len() - 8);
    let z = if scheme == 1 {
        let s = x25519_dalek::StaticSecret::from(<[u8; 32]>::try_from(sk).unwrap());
        *s.diffie_hellman(&x25519_dalek::PublicKey::from(<[u8; 32]>::try_from(eph).unwrap())).as_bytes()
    } else {
        crypto::ecdh(Curve::NistP256, sk.try_into().unwrap(), eph).unwrap()
    };
    let k: [u8; 64] = crypto::kdf_x963(&z, eph);
    assert_eq!(&crypto::hmac_sha256(&k[32..], ct, &[])[..8], tag, "SUCI MAC");
    let mut pt = ct.to_vec();
    crypto::aes_ctr(k[..16].try_into().unwrap(), k[16..32].try_into().unwrap(), &mut pt);
    pt
}

fn sw_of(r: &[u8]) -> &[u8] {
    &r[r.len().saturating_sub(2)..]
}

/// The response APDU in a buffer of `rmax` bytes (as the C function wrote it):
/// nothing without room for the status word.
fn transceive(rmax: usize, f: impl FnOnce(usize) -> crate::apdu::Response) -> Vec<u8> {
    if rmax < 2 {
        return Vec::new();
    }
    f(rmax).to_bytes()
}

/// A node index as the vectors show it (-1: none).
fn c_node(n: Option<NodeId>) -> i32 {
    n.map_or(-1, |n| i32::from(u16::from(n)))
}

/// A FileView context as the C core printed it: app (3: an ADF), adf, DF, EF, record.
fn c_context(x: &FileViewContext) -> String {
    let app = if x.adf.is_some() { 3 } else { 0 };
    format!("{} {} {} {} {}", app, c_node(x.adf), x.df.index(), c_node(x.ef), x.record.unwrap_or(0))
}

/// Replay testdata/uicc/<name>.txt
fn run(name: &str) {
    let _c = crate::CCompat::on(); // replays the C core's vectors
                                   // the storage keys of the slots (file systems written by flush, AKA
                                   // journals) are those of the RSP tests: one at a time, from empty storage
    let _g = RSP_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    // and the Java Card runtime's ("jcs", "jcp<n>"), with its tests
    let _j = crate::javacard::test_support::LOCK.lock().unwrap_or_else(|e| e.into_inner());
    crate::platform::testing::init();
    let erase = || {
        let p = crate::platform::plat();
        rsp_keys().iter().for_each(|k| _ = p.storage_erase(k));
        p.storage_erase("jcs").unwrap();
        (0..crate::javacard::JC_MAX_PKGS).for_each(|i| _ = p.storage_erase(&format!("jcp{i}")));
    };
    erase();
    let path = crate::uicc::ota::tests::vector_path("uicc", name);
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    let mut e = std::boxed::Box::<Euicc>::default();
    e.cfg.stk_menu = crate::StkMenu::NONE;
    e.identity.use_builtin(); // the SGP.26 credentials and EID, as the C core's
    let mut rmax = 300usize;
    let mut ctx: Option<FileViewContext> = None;
    let mut compared = 0;
    for (ln, line) in text.lines().enumerate() {
        let ln = ln + 1;
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (mut cmd, want) = match line.split_once(" => ") {
            Some((c, w)) => (c, Some(w)),
            None => (line, None),
        };
        let mut tag: Option<&str> = None;
        if let Some(rest) = cmd.strip_prefix('[') {
            let (t, c) = rest.split_once("] ").unwrap();
            tag = Some(t);
            cmd = c;
        }
        let w: std::vec::Vec<&str> = cmd.split(' ').collect();
        let mut got: Option<String> = None;
        let mut resp: Option<Vec<u8>> = None;
        match w[0] {
            "profile" => {
                let mut upp = package(w[1]);
                // -1: a file system in RAM only
                let slot = usize::try_from(w[2].parse::<i32>().unwrap()).ok().and_then(SlotId::new);
                let (mut aka, mut extra, mut gfm) = (None, Vec::new(), None);
                for o in &w[3..] {
                    let (k, v) = o.split_once('=').unwrap();
                    match k {
                        "aka" => aka = Some(hx(v)),
                        "extra" => extra = hx(v),
                        "gfm" => gfm = Some(hx(v)),
                        _ => panic!("{ln}: {o}"),
                    }
                }
                upp = variant(&upp, aka.as_deref(), &extra, gfm.as_deref());
                let im = crate::saip::build_fs(&upp, None).unwrap_or_else(|er| panic!("{ln}: build_fs {er}"));
                e.fs.activate(im, slot);
                e.profiles.set_enabled_for_test(slot);
            }
            "unload" => {
                e.fs.unload();
                e.profiles.set_enabled_for_test(None);
            }
            "reset" => e.reset_card_session(),
            "if" => e.uicc.interface = Interface::from_index(w[1].parse().unwrap()).unwrap(),
            #[cfg(javacard)]
            "jcload" => {
                let lf = std::fs::read(format!("{}/../../host/testdata/javacard/{}", env!("CARGO_MANIFEST_DIR"), w[1]))
                    .unwrap();
                let slot = u8::from_str_radix(w[2], 16).unwrap();
                let r = e.with_jc(|rt| rt.load_package(&lf, rjcvm::SlotId::new(slot))).unwrap();
                got = Some(format!("{}", crate::javacard::test_support::load_code(r)));
            }
            #[cfg(javacard)]
            "jcinstall" => {
                let params = if w[4] == "-" { Vec::new() } else { hx(w[4]) };
                let (pkg, lcs) = (
                    rjcvm::PackageId::from_index(w[1].parse().unwrap()).unwrap(),
                    u8::from_str_radix(w[5], 16).unwrap(),
                );
                let r = e
                    .with_jc(|rt| rt.install_applet(pkg, &hx(w[2]), &hx(w[3]), &params, rjcvm::LifeCycle(lcs)))
                    .unwrap();
                got = Some(format!("{}", crate::javacard::test_support::install_code(r)));
            }
            #[cfg(javacard)]
            "jcdelete" => e.jc_delete_slot(crate::rsp::profiles::SlotId::new(usize::from_str_radix(w[1], 16).unwrap())),
            "chreset" => {
                e.reset_channels();
                e.reset_pin_session();
            }
            "fschanged" => e.file_system_changed(),
            "rmax" => rmax = w[1].parse().unwrap(),
            "rfmbegin" => {
                let aid = if w[1] == "-" { Vec::new() } else { hx(w[1]) };
                e.rfm_begin(&aid);
            }
            "rfmend" => e.rfm_end(),
            "abegin" => {
                let add: [u8; 3] = hx(w[2]).try_into().unwrap();
                e.access.begin_rfm(u8::from_str_radix(w[1], 16).unwrap(), &add);
            }
            "aend" => e.access.end_rfm(),
            "ctxinit" => {
                let adf: i32 = w[1].parse().unwrap();
                ctx = Some(e.file_view_context(usize::try_from(adf).ok().map(NodeId::from_index)));
            }
            "prefresh" => e.request_refresh(),
            "japply" => e.restore_aka_journal(SlotId::new(w[1].parse().unwrap()).unwrap()),
            "jerase" => e.erase_aka_journal(SlotId::new(w[1].parse().unwrap()).unwrap()),
            "rfm" => resp = Some(transceive(rmax, |max| e.process_command(&hx(w[1]), max))),
            "ctx" => {
                let x = ctx.as_mut().expect("ctxinit first");
                resp = Some(transceive(rmax, |max| e.file_view_command(x, &hx(w[1]), max)));
            }
            "ctxsfi" => {
                let x = ctx.as_mut().expect("ctxinit first");
                let sw = e.file_view_select_sfi(x, w[1].parse().unwrap()).err().unwrap_or(crate::apdu::Sw::OK);
                got = Some(format!("{sw}"));
            }
            "ctxget" => got = Some(c_context(ctx.as_ref().expect("ctxinit first"))),
            "hasdata" => {
                let h = hx(w[1]);
                let case = |ins| {
                    let header = Header { cla: h[0], ins: crate::apdu::Ins(ins), p1: h[1], p2: h[2], p3: h[3] };
                    match e.command_case(&header) {
                        CommandData::None => '0',
                        CommandData::Lc => '1',
                        CommandData::OnDemand => '2',
                    }
                };
                got = Some((0..=255u8).map(case).collect());
            }
            "pset" => got = Some(format!("{}", u8::from(e.set_proactive_command(&hx(w[1])).is_ok()))),
            "pstate" => {
                got = Some(format!(
                    "{} {} {}",
                    u8::from(e.proactive_pending()),
                    e.proactive_pending_type().map_or(-1, i32::from),
                    u8::from(e.proactive_refresh_outstanding())
                ))
            }
            "hash" => got = Some(fs_hash(&e)),
            "store" => got = Some(crate::platform::storage_get(w[1]).map_or("-".into(), hex::encode_upper)),
            _ => resp = Some(transceive(rmax, |max| e.process_command(&hx(cmd), max))),
        }
        if let Some(r) = &resp {
            got = Some(hex::encode_upper(r));
        }
        let (Some(want), Some(got)) = (want, got) else {
            assert!(want.is_none(), "{name}:{ln}: no answer for {line}");
            continue;
        };
        match tag {
            Some("len") => {
                let (r, wv) = (resp.unwrap(), hx(want));
                assert_eq!((r.len(), sw_of(&r)), (wv.len(), sw_of(&wv)), "{name}:{ln}: {line}");
            }
            Some(t) if t.starts_with("suci ") => {
                let mut it = t.split(' ').skip(1);
                let scheme: u8 = it.next().unwrap().parse().unwrap();
                let sk = hx(it.next().unwrap());
                let (r, wv) = (resp.unwrap(), hx(want));
                assert_eq!((r.len(), sw_of(&r), &r[..10]), (wv.len(), sw_of(&wv), &wv[..10]), "{name}:{ln}: {line}");
                let n = r.len() - 2;
                assert_eq!(suci_plain(scheme, &sk, &r[10..n]), suci_plain(scheme, &sk, &wv[10..n]), "{name}:{ln}");
            }
            _ => {
                // answers that intentionally follow the commercial reference card
                // instead of the C core (docs/javacard-diff.md)
                let want = match (name, ln) {
                    ("applet", 33) => "6D00".into(), // #9: FETCH, nothing pending, goes to the applet
                    // ARA-M: an OMAPI rule (with AID-REF-DO) besides each carrier-privilege
                    // rule, "*" on the ISD-R only (aram.rs); the refresh tag follows the layout
                    ("channels", 208 | 218) => "DF20081045D07E2525787B9000".into(),
                    ("channels", 209 | 212) | ("applet", 71) => aram_default_part(0),
                    ("channels", 210 | 213) => aram_default_part(1), // GET DATA [Next]
                    ("channels", 214) => aram_default_part(2),
                    _ => alloc::string::String::from(want),
                };
                assert_eq!(got, want, "{name}:{ln}: {line}")
            }
        }
        compared += 1;
    }
    println!("{name}: {compared} answers compared");
    assert!(compared > 0);
    erase();
}

/// The community keys the ARA-M rules name (`aram.rs`), in their order.
const ARAM_COMMUNITY: [&str; 7] = [
    "2A2FA878BC7C3354C2CF82935A5945A3EDAE4AFA",
    "C47350C7BA682B34A3E584A0D58463EA42B1AD73",
    "D1C0F48B370E74D4EA4770ED4C3CD70A3198D31F",
    "114514191909BEEF280CA91DE875403B03999682",
    "65D0571854AFEC519A90F92D7C5D8CF8148DA373",
    "6666666666A2BD0BAF0A822766B4F6522500A655",
    "8D48ECFAF44C5752145EE28B3EB7429CC6627E98",
];

/// GET DATA [All] on the ARA-M with the default "*,community", built from GP SEAC
/// by hand: per community key a carrier-privilege rule (C1 + PERM-AR-DO) and an
/// OMAPI rule (4F 00 + C1), then all apps on the ISD-R (4F <ISD-R> C1 00). The
/// Response-ALL-AR-DO comes in parts of 255 bytes: part `n` with its '9000'
/// (part 0 answers GET DATA [All], the others GET DATA [Next]).
fn aram_default_part(n: usize) -> String {
    let mut rules = String::new();
    for k in ARAM_COMMUNITY {
        rules += &format!("E22AE116C114{k}E310D00101D10101DB080000000000000001");
        rules += &format!("E222E1184F00C114{k}E306D00101D10101");
    }
    rules += "E21EE1144F10A0000005591010FFFFFFFF8900000100C100E306D00101D10101";
    let all = format!("FF4082{:04X}{rules}", rules.len() / 2);
    let part = &all[(n * 510).min(all.len())..((n + 1) * 510).min(all.len())];
    assert!(!part.is_empty(), "the rules have no part {n}");
    format!("{part}9000")
}

#[test]
fn vectors_fs() {
    run("fs");
}

#[test]
fn vectors_channels() {
    run("channels");
}

#[test]
fn vectors_card() {
    run("card");
}

#[test]
fn vectors_hasdata() {
    run("hasdata");
}

#[test]
fn vectors_pins() {
    run("pins");
}

#[test]
fn vectors_auth() {
    run("auth");
}

#[test]
fn vectors_sqnopts() {
    run("sqnopts");
}

#[test]
fn vectors_testalgo() {
    run("testalgo");
}

#[test]
fn vectors_tuak() {
    run("tuak");
}

#[test]
fn vectors_authcnt() {
    run("authcnt");
}

#[test]
fn vectors_gba() {
    run("gba");
}

#[test]
fn vectors_suci() {
    run("suci");
}

#[test]
fn vectors_bertlv() {
    run("bertlv");
}

#[test]
fn vectors_dflink() {
    run("dflink");
}

#[test]
fn vectors_rfm() {
    run("rfm");
}

#[cfg(javacard)]
#[test]
fn vectors_applet() {
    run("applet");
}

#[test]
fn vectors_fuzz() {
    run("fuzz");
}

/// review fixes: AUTHENTICATE / GET IDENTITY need PIN1 (TS 31.102 7.1.1, 7.5), a
/// deactivated file answers 6283, the blocking attempt 63C0, RFM scripts run the
/// TS 102 226 commands only
#[test]
fn pin_gating_deactivated_files_rfm_commands() {
    let _g = RSP_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _j = crate::javacard::test_support::LOCK.lock().unwrap_or_else(|e| e.into_inner());
    crate::platform::testing::init();
    let mut e = std::boxed::Box::<Euicc>::default();
    e.cfg.stk_menu = crate::StkMenu::NONE;
    e.identity.use_builtin();
    let upp = variant(
        &package("TS48v5_SAIP2.3_NoBERTLV"),
        Some(&hx("8001018101008210000102030405060708090A0B0C0D0E0F8310101112131415161718191A1B1C1D1E1F")),
        &[],
        None,
    );
    let im = crate::saip::build_fs(&upp, None).unwrap();
    e.fs.activate(im, SlotId::new(2));
    e.profiles.set_enabled_for_test(SlotId::new(2));
    e.reset_card_session();
    let x = |e: &mut Euicc, c: &str| -> u16 { e.process_command(&hx(c), 300).sw.0 };
    let sel = "00A404040CA0000000871002FF49FF0589";
    let auth3g = "0088008122101111111111111111111111111111111110B2BA03FF7AAC8000E0DD076B884D70FB";
    assert_eq!(x(&mut e, sel), 0x9000);
    assert_eq!(x(&mut e, "002800010830303030FFFFFFFF"), 0x9000); // ENABLE PIN1
    e.reset_card_session();
    assert_eq!(x(&mut e, sel), 0x9000);
    assert_eq!(x(&mut e, "0020000100"), 0x63C3);
    assert_eq!(x(&mut e, auth3g), 0x6982);
    assert_eq!(x(&mut e, "0088008011101111111111111111111111111111111100"), 0x6982);
    assert_eq!(x(&mut e, "8078000100"), 0x6982); // GET IDENTITY (SUCI)
    assert_eq!(x(&mut e, "002000010830303030FFFFFFFF"), 0x9000); // VERIFY PIN1
    assert_ne!(x(&mut e, auth3g), 0x6982);
    // DEACTIVATE / ACTIVATE (ADM1)
    assert_eq!(x(&mut e, "0020000A083535353535353535"), 0x9000);
    assert_eq!(x(&mut e, "00A40004026F07"), 0x9000);
    assert_eq!(x(&mut e, "0004000000"), 0x9000);
    assert_eq!(x(&mut e, "00A40004026F07"), 0x6283);
    assert_eq!(x(&mut e, "00B0000009"), 0x6283);
    assert_eq!(x(&mut e, "00D6000001FF"), 0x6283);
    assert_eq!(x(&mut e, "0044000000"), 0x9000);
    assert_eq!(x(&mut e, "00B0000009"), 0x9000);
    // with data: the named file (here from the ADF, by FID)
    assert_eq!(x(&mut e, "00040000026F07"), 0x9000);
    assert_eq!(x(&mut e, "00B0000009"), 0x6283);
    assert_eq!(x(&mut e, "00440000026F07"), 0x9000);
    assert_eq!(x(&mut e, "00B0000009"), 0x9000);
    // with data, only by FID or path: by DF name it is refused
    assert_eq!(x(&mut e, "00040400026F07"), 0x6A86);
    assert_eq!(x(&mut e, "0004000100"), 0x6A86); // P2 must be 00
                                                 // a DF named: 6981, and the selection stays (6F07, readable)
    assert_eq!(x(&mut e, "00040900027FFF"), 0x6981);
    assert_eq!(x(&mut e, "00B0000009"), 0x9000);
    // "readable and updatable when deactivated": SELECT warns, READ works
    assert_eq!(x(&mut e, "0004000000"), 0x9000);
    let k = e.fs.nodes.iter().position(|n| n.fid == 0x6F07).unwrap();
    e.fs.nodes[k].flags.insert(NodeFlags::RW_DEACTIVATED);
    assert_eq!(x(&mut e, "00A40004026F07"), 0x6283);
    assert_eq!(x(&mut e, "00B0000009"), 0x9000);
    e.fs.nodes[k].flags.remove(NodeFlags::RW_DEACTIVATED);
    assert_eq!(x(&mut e, "0044000000"), 0x9000);
    // wrong PIN1: 63C2, 63C1, then 63C0 for the attempt that blocks, 6983 after
    for want in [0x63C2, 0x63C1, 0x63C0, 0x6983] {
        assert_eq!(x(&mut e, "00200001083131313131313131"), want);
    }
    // a termination SELECT names the channel's application: here ISD-R
    assert_eq!(x(&mut e, "00A4040410A0000005591010FFFFFFFF8900000100"), 0x9000);
    assert_eq!(x(&mut e, "00A4044C10A0000005591010FFFFFFFF8900000200"), 0x6A82);
    assert_eq!(x(&mut e, "00A4044C10A0000005591010FFFFFFFF8900000100"), 0x9000);
    assert_eq!(x(&mut e, "00A4044C10A0000005591010FFFFFFFF8900000100"), 0x6A82); // nothing left
                                                                                 // RFM: no AUTHENTICATE / GET CHALLENGE in a script; STATUS is fine
    e.rfm_begin(&hx("A0000000871002FF49FF0589"));
    e.access.begin_rfm(0, &[0, 0, 0]);
    let y = |e: &mut Euicc, c: &str| -> u16 { e.process_command(&hx(c), 300).sw.0 };
    assert_eq!(y(&mut e, "0088008011101111111111111111111111111111111100"), 0x6D00);
    assert_eq!(y(&mut e, "0084000008"), 0x6D00);
    assert_ne!(y(&mut e, "80F2000000"), 0x6D00);
    e.access.end_rfm();
    e.rfm_end();
    crate::platform::plat().storage_erase("p2q").unwrap();
    crate::platform::plat().storage_erase("p2f").unwrap();
}

/// TS 102 221 11.1.9 - 11.1.13 on a disabled PIN: VERIFY / CHANGE / DISABLE are
/// refused with 6984 (Table 10.16) and spend nothing; UNBLOCK enables it
#[test]
fn disabled_pin_rules() {
    let _g = RSP_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _j = crate::javacard::test_support::LOCK.lock().unwrap_or_else(|e| e.into_inner());
    crate::platform::testing::init();
    let x = |e: &mut Euicc, c: &str| -> u16 { e.process_command(&hx(c), 300).sw.0 };
    let mut e = std::boxed::Box::<Euicc>::default();
    e.cfg.stk_menu = crate::StkMenu::NONE;
    e.identity.use_builtin();
    let upp = package("TS48v5_SAIP2.3_NoBERTLV");
    let im = crate::saip::build_fs(&upp, None).unwrap();
    im.store(slot(2)).unwrap();
    e.fs.activate(crate::uicc::fs::read(slot(2)).unwrap(), Some(slot(2)));
    e.profiles.set_enabled_for_test(crate::rsp::profiles::SlotId::new(2));
    e.reset_card_session();
    assert_eq!(x(&mut e, "002000010830303030FFFFFFFF"), 0x6984); // VERIFY
    assert_eq!(x(&mut e, "002000010831313131FFFFFFFF"), 0x6984); // a wrong one: not counted
    assert_eq!(x(&mut e, "0020000100"), 0x63C3);
    assert_eq!(x(&mut e, "002400011030303030FFFFFFFF32323232FFFFFFFF"), 0x6984); // CHANGE
    assert_eq!(x(&mut e, "002600010830303030FFFFFFFF"), 0x6984); // DISABLE: already
                                                                 // UNBLOCK with PUK1 (11111111): new PIN 9999, and PIN1 enabled
    assert_eq!(x(&mut e, "002C000110313131313131313139393939FFFFFFFF"), 0x9000);
    assert_eq!(x(&mut e, "002800010839393939FFFFFFFF"), 0x6984); // ENABLE: already
    assert_eq!(x(&mut e, "002000010839393939FFFFFFFF"), 0x9000);
    assert_eq!(x(&mut e, "002600010839393939FFFFFFFF"), 0x9000); // and it can be disabled again
    crate::uicc::fs::erase(slot(2)).unwrap();
}

/// Config::pin_counter_first: a VERIFY spends the attempt in storage before the
/// comparison; a power cut (the file system reloaded from storage, nothing flushed
/// after the command) never gives an attempt back.  Off: a right PIN writes nothing.
#[test]
fn pin_counter_first() {
    let _g = RSP_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _j = crate::javacard::test_support::LOCK.lock().unwrap_or_else(|e| e.into_inner());
    crate::platform::testing::init();
    let x = |e: &mut Euicc, c: &str| -> u16 { e.process_command(&hx(c), 300).sw.0 };
    // power loss right after the command: what storage has, a new session
    let power_cut = |e: &mut Euicc| {
        let im = crate::uicc::fs::read(slot(2)).unwrap();
        e.fs.activate(im, Some(slot(2)));
        e.reset_card_session();
    };
    let (right, wrong) = ("002000010830303030FFFFFFFF", "00200001083131313131313131");
    for first in [true, false] {
        let mut e = std::boxed::Box::<Euicc>::default();
        e.cfg.stk_menu = crate::StkMenu::NONE;
        e.cfg.pin_counter_first = first;
        e.identity.use_builtin();
        let upp = package("TS48v5_SAIP2.3_NoBERTLV");
        let im = crate::saip::build_fs(&upp, None).unwrap();
        im.store(slot(2)).unwrap();
        e.fs.activate(crate::uicc::fs::read(slot(2)).unwrap(), Some(slot(2)));
        e.profiles.set_enabled_for_test(crate::rsp::profiles::SlotId::new(2));
        e.reset_card_session();
        // PIN1 of this profile is disabled: VERIFY is refused (6984), nothing spent
        assert_eq!(x(&mut e, right), 0x6984);
        assert_eq!(x(&mut e, "0020000100"), 0x63C3);
        assert_eq!(x(&mut e, "002800010830303030FFFFFFFF"), 0x9000); // ENABLE PIN1
        e.flush();
        power_cut(&mut e);
        assert_eq!(x(&mut e, "0020000100"), 0x63C3);
        assert_eq!(x(&mut e, right), 0x9000);
        power_cut(&mut e);
        // on: the attempt was stored before the comparison, the restore not yet
        assert_eq!(x(&mut e, "0020000100"), if first { 0x63C2 } else { 0x63C3 }, "first={first}");
        assert_eq!(x(&mut e, right), 0x9000);
        // on: the restore is due at the next idle tick (not 3 s later)
        assert_eq!(e.flush_due(), first, "first={first}");
        e.flush();
        power_cut(&mut e);
        assert_eq!(x(&mut e, "0020000100"), 0x63C3); // restored and stored
                                                     // a wrong PIN is stored before the answer in both modes
        assert_eq!(x(&mut e, wrong), 0x63C2);
        power_cut(&mut e);
        assert_eq!(x(&mut e, "0020000100"), 0x63C2);
        assert_eq!(x(&mut e, right), 0x9000);
        e.flush();
        crate::uicc::fs::erase(slot(2)).unwrap();
    }
}

/// review: with Config::pin_counter_first, a VERIFY whose spent attempt is
/// not stored ('6581') compares nothing and spends nothing: the counter in RAM
/// is the one before it, so the last attempt does not block the PIN, nor end
/// its verification on another interface (before, both; and the right PIN was
/// '6983' afterwards)
#[test]
fn pin_counter_first_not_stored() {
    use crate::transport::Interface;
    let _g = RSP_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _j = crate::javacard::test_support::LOCK.lock().unwrap_or_else(|e| e.into_inner());
    crate::platform::testing::init();
    let x = |e: &mut Euicc, c: &str| -> u16 { e.process_command(&hx(c), 300).sw.0 };
    let (right, wrong, status) = ("002000010830303030FFFFFFFF", "00200001083131313131313131", "0020000100");
    let mut e = std::boxed::Box::<Euicc>::default();
    e.cfg.stk_menu = crate::StkMenu::NONE;
    e.cfg.pin_counter_first = true;
    e.identity.use_builtin();
    let im = crate::saip::build_fs(&package("TS48v5_SAIP2.3_NoBERTLV"), None).unwrap();
    im.store(slot(2)).unwrap();
    e.fs.activate(crate::uicc::fs::read(slot(2)).unwrap(), Some(slot(2)));
    e.profiles.set_enabled_for_test(crate::rsp::profiles::SlotId::new(2));
    e.reset_card_session();
    assert_eq!(x(&mut e, "002800010830303030FFFFFFFF"), 0x9000); // ENABLE PIN1
    e.flush();
    // PIN1 verified over USB, two wrong attempts on the terminal: one left
    e.uicc.interface = Interface::Usb;
    e.reset_card_session();
    assert_eq!(x(&mut e, right), 0x9000);
    e.uicc.interface = Interface::Terminal;
    assert_eq!((x(&mut e, wrong), x(&mut e, wrong)), (0x63C2, 0x63C1));
    {
        let _f = crate::platform::testing::fail_storage();
        assert_eq!(x(&mut e, right), 0x6581);
    }
    assert_eq!(x(&mut e, status), 0x63C1, "the attempt is not spent");
    e.uicc.interface = Interface::Usb;
    assert_eq!(x(&mut e, status), 0x9000, "still verified over USB");
    e.uicc.interface = Interface::Terminal;
    assert_eq!(x(&mut e, right), 0x9000);
    e.flush();
    crate::uicc::fs::erase(slot(2)).unwrap();
}

/// A card on a hand-made file system (no profile, unrestricted access): the
/// MF, a cyclic EF '6F01' (3 records of 2 bytes), a link '6F02' to it and a
/// BER-TLV EF '6F03' of 32 bytes.
fn card_on_test_files() -> std::boxed::Box<Euicc> {
    use crate::uicc::fs::{Builder, FileType, LifeCycle, Node};
    crate::platform::testing::init();
    let mut b = Builder::new().unwrap();
    let file = |typ, fid, parent, record_len: u16, record_count: u16, size| Node {
        typ,
        fid,
        parent,
        record_len,
        record_count,
        size,
        life_cycle: LifeCycle::ACTIVATED,
        ..Node::default()
    };
    let mf = b.add(&file(FileType::Mf, 0x3F00, None, 0, 0, 0), 0).unwrap();
    let cyclic = b.add(&file(FileType::Cyclic, 0x6F01, Some(mf), 2, 3, 6), 0xFF).unwrap();
    let link = b.add(&file(FileType::Cyclic, 0x6F02, Some(mf), 0, 0, 0), 0xFF).unwrap();
    b.link(link, cyclic);
    b.add(&file(FileType::BerTlv, 0x6F03, Some(mf), 0, 0, 32), 0xFF).unwrap();
    let mut e = std::boxed::Box::<Euicc>::default();
    e.cfg.stk_menu = crate::StkMenu::NONE;
    e.identity.use_builtin();
    e.fs.activate(b.finish().unwrap(), None);
    e.reset_card_session();
    e
}

/// The response APDU of a command, as hex.
fn answer(e: &mut Euicc, capdu: &str) -> String {
    hex::encode_upper(e.process_command(&hx(capdu), 300).to_bytes())
}

/// review fixes of the card's commands (each failed before its fix)
#[test]
fn review_command_fixes() {
    let _g = RSP_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _j = crate::javacard::test_support::LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut e = card_on_test_files();
    let x = |e: &mut Euicc, c: &str| answer(e, c);
    // a cyclic EF is updated in PREVIOUS mode with P1 '00' only (TS 102 221 11.1.6)
    assert_eq!(x(&mut e, "00A4000C026F01"), "9000");
    assert_eq!(x(&mut e, "00DC010302AABB"), "6A86");
    assert_eq!(x(&mut e, "00B2010402"), "FFFF9000", "nothing was written");
    assert_eq!(x(&mut e, "00DC000302AABB"), "9000");
    // a link shares the cyclic file: its record 1 is the newest one too
    assert_eq!(x(&mut e, "00A4000C026F02"), "9000");
    assert_eq!(x(&mut e, "00B2010402"), "AABB9000");
    assert_eq!(x(&mut e, "00DC000302CCDD"), "9000");
    assert_eq!(x(&mut e, "00A4000C026F01"), "9000");
    assert_eq!(x(&mut e, "00B2010402"), "CCDD9000");
    assert_eq!(x(&mut e, "00B2020402"), "AABB9000");
    // SET DATA with a length of 0 in the long form deletes the data object
    assert_eq!(x(&mut e, "00A4000C026F03"), "9000");
    assert_eq!(x(&mut e, "80DB0080038101AA"), "9000");
    assert_eq!(x(&mut e, "80CB00800181"), "8101AA9000");
    assert_eq!(x(&mut e, "80DB008003818100"), "9000");
    assert_eq!(x(&mut e, "80CB00800181"), "6A88");
    // RETRIEVE DATA: a next block asked for with data is refused, the transfer stays
    assert_eq!(x(&mut e, "80DB0080038101AA"), "9000");
    assert_eq!(x(&mut e, "80CB0080018101"), "8162F1");
    assert_eq!(x(&mut e, "80CB00000100"), "6700");
    assert_eq!(x(&mut e, "80CB000000"), "01AA9000");
    // GET CHALLENGE without random numbers: no (predictable) challenge
    assert_eq!(e.process_command(&hx("0084000008"), 300).data.len(), 8);
    {
        let _f = crate::platform::testing::fail_random();
        assert_eq!(x(&mut e, "0084000008"), "6F00");
    }
    // MANAGE CHANNEL with command data: refused, no channel opened
    assert_eq!(x(&mut e, "007000000101"), "6700");
    assert_eq!(x(&mut e, "0070000001"), "019000");
    // STATUS of a native application: an invalid P2 is refused
    assert_eq!(x(&mut e, "01A4040C10A0000005591010FFFFFFFF8900000100"), "9000");
    assert_eq!(x(&mut e, "81F200FF00"), "6A86");
    assert_eq!(x(&mut e, "81F2000C00"), "9000");
    assert_eq!(x(&mut e, "81F2000000"), "8410A0000005591010FFFFFFFF89000001009000");
}

/// review: a GET DATA [All] / [Next] transfer of the ARA-M rules is one
/// logical channel's (Android's telephony and OMAPI read them on two channels
/// at once; the default rules come in 3 parts); selecting the ARA-M again or
/// a new channel starts none, another interface's channels have their own
#[test]
fn aram_transfer_per_channel() {
    let _g = RSP_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _j = crate::javacard::test_support::LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut e = card_on_test_files();
    let x = |e: &mut Euicc, c: &str| answer(e, c);
    let select = "A4040C09A00000015141434C00";
    for (open, cla) in [("019000", "01"), ("029000", "02")] {
        assert_eq!(x(&mut e, "0070000001"), open);
        assert_eq!(x(&mut e, &(String::from(cla) + select)), "9000");
    }
    let (all1, all2, next1, next2) = ("81CAFF4000", "82CAFF4000", "81CAFF6000", "82CAFF6000");
    assert_eq!(x(&mut e, all1), aram_default_part(0));
    assert_eq!(x(&mut e, all2), aram_default_part(0));
    assert_eq!(x(&mut e, next1), aram_default_part(1));
    assert_eq!(x(&mut e, next2), aram_default_part(1));
    assert_eq!(x(&mut e, next1), aram_default_part(2));
    assert_eq!(x(&mut e, next1), "6985");
    assert_eq!(x(&mut e, next2), aram_default_part(2));
    // the ARA-M selected again: no [Next] of the earlier transfer
    assert_eq!(x(&mut e, all1), aram_default_part(0));
    assert_eq!(x(&mut e, &(String::from("01") + select)), "9000");
    assert_eq!(x(&mut e, next1), "6985");
    // a channel closed and opened again: none either
    assert_eq!(x(&mut e, all2), aram_default_part(0));
    assert_eq!(x(&mut e, "0070800200"), "9000");
    assert_eq!(x(&mut e, "0070000001"), "029000");
    assert_eq!(x(&mut e, &(String::from("02") + select)), "9000");
    assert_eq!(x(&mut e, next2), "6985");
    // channel 1 of the terminal and of USB
    assert_eq!(x(&mut e, all1), aram_default_part(0));
    e.reset_host_interface(crate::transport::Interface::Usb);
    e.uicc.interface = crate::transport::Interface::Usb;
    assert_eq!(x(&mut e, "0070000001"), "019000");
    assert_eq!(x(&mut e, &(String::from("01") + select)), "9000");
    assert_eq!(x(&mut e, all1), aram_default_part(0));
    assert_eq!(x(&mut e, next1), aram_default_part(1));
    e.uicc.interface = crate::transport::Interface::Terminal;
    assert_eq!(x(&mut e, next1), aram_default_part(1));
}

/// review: the blocks of a STORE DATA command are those of one logical
/// channel (GlobalPlatform 11.11.2): another channel's blocks never join
/// them, and its one-block commands do not end them
#[test]
fn store_data_per_channel() {
    let _g = RSP_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _j = crate::javacard::test_support::LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut e = card_on_test_files();
    let x = |e: &mut Euicc, c: &str| answer(e, c);
    let eid = String::from("BF3E125A10") + &hex::encode_upper(e.identity.eid()) + "9000";
    for open in ["0070000001", "0070000002"] {
        x(&mut e, open);
    }
    for cla in ["01", "02"] {
        assert_eq!(x(&mut e, &(String::from(cla) + "A4040C10A0000005591010FFFFFFFF8900000100")), "9000");
    }
    // GetEID in two blocks on channel 1, a GetEID in one block on channel 2 between them
    assert_eq!(x(&mut e, "81E2110003BF3E03"), "9000");
    assert_eq!(x(&mut e, "82E2910006BF3E035C015A"), eid);
    assert_eq!(x(&mut e, "81E29101035C015A"), eid);
    // channel 2's block 1 does not continue channel 1's command
    assert_eq!(x(&mut e, "81E2110003BF3E03"), "9000");
    assert_eq!(x(&mut e, "82E29101035C015A"), "6A86");
    assert_eq!(x(&mut e, "81E29101035C015A"), eid);
    // selecting the ISD-R again on channel 2 leaves channel 1's command
    assert_eq!(x(&mut e, "81E2110003BF3E03"), "9000");
    assert_eq!(x(&mut e, "02A4040C10A0000005591010FFFFFFFF8900000100"), "9000");
    assert_eq!(x(&mut e, "81E29101035C015A"), eid);
}

/// review: OR / AND templates of an access rule nest at most 8 deep; a
/// deeper condition is not fulfilled (each level costs stack: a rule of a
/// profile could have overflowed it)
#[test]
fn access_rule_nesting() {
    use crate::uicc::fs::{ArrRef, Builder, FileType, LifeCycle, Node};
    let _g = RSP_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _j = crate::javacard::test_support::LOCK.lock().unwrap_or_else(|e| e.into_inner());
    crate::platform::testing::init();
    // "read: ALWAYS" inside `depth` nested OR templates
    let rule = |depth: usize| {
        let mut sc = std::vec![0x90, 0x00];
        for _ in 0..depth {
            sc = [&[0xA0, sc.len() as u8][..], &sc].concat();
        }
        let mut r = [&[0x80, 0x01, 0x01][..], &sc].concat();
        r.resize(64, 0xFF);
        r
    };
    let node = |typ, fid, parent, record_len: u16, record_count: u16, size, arr| Node {
        typ,
        fid,
        parent,
        record_len,
        record_count,
        size,
        arr,
        life_cycle: LifeCycle::ACTIVATED,
        ..Node::default()
    };
    let mut b = Builder::new().unwrap();
    let mf = b.add(&node(FileType::Mf, 0x3F00, None, 0, 0, 0, ArrRef::default()), 0).unwrap();
    let arr = b.add(&node(FileType::LinearFixed, 0x2F06, Some(mf), 64, 2, 128, ArrRef::default()), 0xFF).unwrap();
    b.content_mut(arr).copy_from_slice(&[rule(8), rule(20)].concat());
    for (fid, record) in [(0x6F10, 1), (0x6F11, 2)] {
        b.add(&node(FileType::Transparent, fid, Some(mf), 0, 0, 1, ArrRef::new(0x2F06, record)), 0xAB).unwrap();
    }
    let mut e = std::boxed::Box::<Euicc>::default();
    e.cfg.stk_menu = crate::StkMenu::NONE;
    e.fs.activate(b.finish().unwrap(), None);
    e.reset_card_session();
    for (select, read) in [("00A4000C026F10", "AB9000"), ("00A4000C026F11", "6982")] {
        assert_eq!(answer(&mut e, select), "9000");
        assert_eq!(answer(&mut e, "00B0000001"), read, "{select}");
    }
}

/// A USIM card on slot 6 (MILENAGE with authCounterMax 3, OPc 0) and the
/// 3G AUTHENTICATE of RAND 00..0F with SQN 0x20 (SEQ 1, IND 0).
fn usim_card_and_3g_auth() -> (std::boxed::Box<Euicc>, String) {
    use crate::uicc::fs::{FileType, FID_INT_AKA};
    use crate::uicc::naa::{milenage, AkaParams};
    crate::platform::testing::init();
    let aka = "8001018101008210000102030405060708090A0B0C0D0E0F8310000000000000000000000000000000008603000003";
    let upp = variant(&package("TS48v5_SAIP2.3_NoBERTLV"), Some(&hx(aka)), &[], None);
    let mut e = std::boxed::Box::<Euicc>::default();
    e.cfg.stk_menu = crate::StkMenu::NONE;
    e.identity.use_builtin();
    e.fs.activate(crate::saip::build_fs(&upp, None).unwrap(), SlotId::new(6));
    e.profiles.set_enabled_for_test(SlotId::new(6));
    e.reset_card_session();
    assert_eq!(answer(&mut e, "00A4040C0CA0000000871002FF49FF0589"), "9000");
    let node = e.fs.find(|x| x.typ == FileType::Internal && x.fid == FID_INT_AKA).unwrap();
    let params = AkaParams::from_bytes(e.fs.content(node)).unwrap();
    let rand: [u8; 16] = core::array::from_fn(|i| i as u8);
    let (sqn, amf) = ([0, 0, 0, 0, 0, 0x20], [0x80, 0x00]);
    let (mac_a, _) = milenage::f1(&params, &rand, &sqn, &amf);
    let ak = milenage::f2345(&params, &rand).ak;
    let autn: Vec<u8> = sqn.iter().zip(&ak).map(|(s, a)| s ^ a).chain(amf).chain(mac_a).collect();
    let auth = format!("0088008122 10{} 10{}", hex::encode_upper(rand), hex::encode_upper(autn)).replace(' ', "");
    (e, auth)
}

/// review: an AUTHENTICATE whose AKA journal is not stored ('6581') leaves no
/// trace in RAM either: the SQN, the authCounterMax count and the file
/// system's dirty state are those before it, so the same challenge succeeds
/// once the storage works (before, it was a synchronisation failure); and the
/// commands after it are not answered '6581' for it
#[test]
fn authenticate_without_journal_changes_nothing() {
    use crate::uicc::fs::{FileType, FID_INT_AKA, FID_INT_AUTHCNT};
    let _g = RSP_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _j = crate::javacard::test_support::LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (mut e, auth) = usim_card_and_3g_auth();
    e.flush();
    let file =
        |e: &Euicc, fid| e.fs.content(e.fs.find(|x| x.typ == FileType::Internal && x.fid == fid).unwrap()).to_vec();
    let (aka, count) = (file(&e, FID_INT_AKA), file(&e, FID_INT_AUTHCNT));
    {
        let _f = crate::platform::testing::fail_storage();
        assert_eq!(answer(&mut e, &auth), "6581");
        assert_eq!((file(&e, FID_INT_AKA), file(&e, FID_INT_AUTHCNT)), (aka.clone(), count.clone()));
        assert!(!e.fs.dirty, "nothing to write");
        assert_eq!(answer(&mut e, "008800810100"), "6A80", "nothing changed, nothing to store");
    }
    let r = answer(&mut e, &auth);
    assert!(r.starts_with("DB08") && r.ends_with("9000"), "{r}");
    assert_ne!(file(&e, FID_INT_AKA), aka, "the SQN accepted now");
    let p = crate::platform::plat();
    for k in ["p6q", "p6f", "p6F"] {
        let _ = p.storage_erase(k);
    }
    crate::uicc::fs::erase(slot(6)).unwrap();
}

/// review fixes of AUTHENTICATE and the PINs
#[test]
fn review_naa_fixes() {
    let _g = RSP_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _j = crate::javacard::test_support::LOCK.lock().unwrap_or_else(|e| e.into_inner());
    crate::platform::testing::init();
    let x = |e: &mut Euicc, c: &str| answer(e, c);
    let usim = "00A4040C0CA0000000871002FF49FF0589";
    let gsm_auth = "008800801110000102030405060708090A0B0C0D0E0F";
    // MILENAGE with authCounterMax 3: each AUTHENTICATE goes to the AKA journal
    let aka = "8001018101008210000102030405060708090A0B0C0D0E0F8310000000000000000000000000000000008603000003";
    let upp = variant(&package("TS48v5_SAIP2.3_NoBERTLV"), Some(&hx(aka)), &[], None);
    let mut e = std::boxed::Box::<Euicc>::default();
    e.cfg.stk_menu = crate::StkMenu::NONE;
    e.identity.use_builtin();
    e.fs.activate(crate::saip::build_fs(&upp, None).unwrap(), SlotId::new(6));
    e.profiles.set_enabled_for_test(SlotId::new(6));
    e.reset_card_session();
    assert_eq!(x(&mut e, usim), "9000");
    // the journal not stored: no answer (a power loss would give the count back)
    {
        let _f = crate::platform::testing::fail_storage();
        assert_eq!(x(&mut e, gsm_auth), "6581");
    }
    assert_eq!(x(&mut e, gsm_auth), "044022672E08989647F82CD90C679000");
    // the GSM context needs service n°38 (TS 31.102 7.1.2.1)
    let adf = e.fs.find_adf(&hx("A0000000871002FF49FF0589")).unwrap();
    let ust = e.fs.find_child(adf, 0x6F38).unwrap();
    e.fs.content_mut(ust)[4] &= !0x20;
    assert_eq!(x(&mut e, gsm_auth), "9864");
    e.fs.content_mut(ust)[4] |= 0x20;
    // a wrong PIN whose spent attempt is not stored: no retry count either
    assert_eq!(x(&mut e, "002800010830303030FFFFFFFF"), "9000"); // ENABLE PIN1
    e.flush();
    {
        let _f = crate::platform::testing::fail_storage();
        assert_eq!(x(&mut e, "00200001083131313131313131"), "6581");
    }
    assert_eq!(x(&mut e, "0020000100"), "63C2", "the attempt is spent (and stored with the next flush)");
    // PIN1 verified on the terminal, then blocked over USB: no longer verified on the terminal
    assert_eq!(x(&mut e, "002000010830303030FFFFFFFF"), "9000");
    assert_ne!(x(&mut e, "8078000100"), "6982", "GET IDENTITY with PIN1 verified");
    e.uicc.interface = crate::transport::Interface::Usb;
    e.reset_card_session();
    for want in ["63C2", "63C1", "63C0"] {
        assert_eq!(x(&mut e, "00200001083131313131313131"), want);
    }
    e.uicc.interface = crate::transport::Interface::Terminal;
    assert_eq!(x(&mut e, "8078000100"), "6982", "GET IDENTITY with PIN1 blocked");
    assert_eq!(x(&mut e, gsm_auth), "6982");
    // unblocked over USB: the terminal's verification from before the block does not
    // count again (before, it did)
    e.uicc.interface = crate::transport::Interface::Usb;
    assert_eq!(x(&mut e, "002C000110313131313131313130303030FFFFFFFF"), "9000"); // UNBLOCK PIN1 with PUK1
    e.uicc.interface = crate::transport::Interface::Terminal;
    assert_eq!(x(&mut e, "8078000100"), "6982", "GET IDENTITY with PIN1 unblocked elsewhere");
    assert_eq!(x(&mut e, "002000010830303030FFFFFFFF"), "9000");
    assert_ne!(x(&mut e, "8078000100"), "6982", "GET IDENTITY with PIN1 verified again");
    let p = crate::platform::plat();
    for k in ["p6q", "p6f", "p6F"] {
        let _ = p.storage_erase(k);
    }
    crate::uicc::fs::erase(slot(6)).unwrap();
}

/// the GSM context of AUTHENTICATE: EF.UST service n°38 (GSM security
/// context), not n°27 (GSM access); none in an ISIM
#[test]
fn gsm_security_context() {
    crate::platform::testing::init();
    let x = |e: &mut Euicc, c: &str| answer(e, c);
    let gsm_auth = "008800801110000102030405060708090A0B0C0D0E0F";
    let mut e = std::boxed::Box::<Euicc>::default();
    e.cfg.stk_menu = crate::StkMenu::NONE;
    e.fs.activate(crate::saip::build_fs(&package("TS48v5_SAIP2.3_NoBERTLV"), None).unwrap(), None);
    e.reset_card_session();
    let adf = e.fs.find_adf(&hx("A0000000871002FF49FF0589")).unwrap();
    let ust = e.fs.find_child(adf, 0x6F38).unwrap();
    assert_eq!(x(&mut e, "00A4040C0CA0000000871002FF49FF0589"), "9000");
    // service n°38 without n°27: answered
    e.fs.content_mut(ust)[3] &= !0x04;
    let answered = x(&mut e, gsm_auth);
    assert!(answered.starts_with("04") && answered.ends_with("9000"), "{answered}");
    // n°27 without n°38: refused
    e.fs.content_mut(ust)[3] |= 0x04;
    e.fs.content_mut(ust)[4] &= !0x20;
    assert_eq!(x(&mut e, gsm_auth), "9864");
    e.fs.content_mut(ust)[4] |= 0x20;
    assert!(x(&mut e, gsm_auth).ends_with("9000"));
    // an ISIM (no EF.UST, and TS 31.103 7.1.2 has no GSM context): refused
    assert_eq!(x(&mut e, "00A4040C0CA0000000871004FF49FF0589"), "9000");
    assert_eq!(x(&mut e, gsm_auth), "9864");
}

//! Differential tests of the OTA (and, through the same runner, of the SIM
//! Toolkit menu and the console) against the C core: the vectors of
//! testdata/ota and testdata/stk (see testdata/README.md), replayed on
//! the whole card (the UICC runs the RFM commands, the Java Card runtime the
//! RAM ones, uicc::stk the menu), and unit tests of the secured packets.
use super::*;
use crate::crypto;
use crate::platform::{plat, storage_get};
use crate::saip::OTA_CFG_SIZE;
use crate::uicc::fs::NODE_SIZE;
use alloc::boxed::Box;
use alloc::collections::BTreeSet;
use alloc::format;
use alloc::string::String;
use std::println;
use std::sync::MutexGuard;

fn hx(s: &str) -> Vec<u8> {
    hex::decode(s).unwrap_or_else(|e| panic!("hex {s}: {e}"))
}

fn package(name: &str) -> Vec<u8> {
    let p = format!("{}/../../host/testdata/{}.der", env!("CARGO_MANIFEST_DIR"), name);
    std::fs::read(&p).unwrap_or_else(|e| panic!("{p}: {e}"))
}

/// the storage keys of a slot (profile record, file system, AKA journal)
fn slot_keys(slot: i32) -> Vec<String> {
    let mut v: Vec<String> = ['m', 'F', 'f', 'q'].iter().map(|k| format!("p{slot}{k}")).collect();
    for g in ['A', 'B'] {
        for i in 0..256 {
            v.push(format!("p{slot}{g}{i:02X}"));
        }
    }
    v
}

/// The locks of every storage key group the card touches (RSP, Java Card,
/// BLE settings, identity), in the order the other tests take them.
pub(crate) struct Locks(
    #[allow(dead_code)] MutexGuard<'static, ()>,
    #[allow(dead_code)] MutexGuard<'static, ()>,
    #[allow(dead_code)] MutexGuard<'static, ()>,
    #[allow(dead_code)] MutexGuard<'static, ()>,
);

pub(crate) fn locks() -> Locks {
    let a = crate::es10::tests::RSP_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let b = crate::javacard::test_support::LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let c = crate::ble::tests::LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let d = crate::rsp::identity::tests::IDN_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    Locks(a, b, c, d)
}

/// empty storage (the keys the card may write)
pub(crate) fn erase_all() {
    crate::platform::testing::init();
    let p = plat();
    for s in 0..8 {
        slot_keys(s).iter().for_each(|k| _ = p.storage_erase(k));
    }
    for k in ["st", "nt", "jcs", "stk", "stk_profile", "ble", "aram", "idn", "selftest"] {
        p.storage_erase(k).unwrap();
    }
    (0..crate::javacard::JC_MAX_PKGS).for_each(|i| _ = p.storage_erase(&format!("jcp{i}")));
}

/// `euicc_init` on the stored state, with the menu bits and the dummy profile of the build
pub(crate) fn boot(stk: crate::StkMenu, dummy: bool) -> Box<Euicc> {
    let cfg = crate::Config { stk_menu: stk, dummy_profile: dummy, ..crate::Config::default() };
    Box::new(Euicc::new(cfg))
}

/// the vectors' "hash": each node (44 bytes) and its content
fn fs_hash(e: &Euicc) -> String {
    let mut d = Vec::new();
    for (i, x) in e.fs.nodes.iter().enumerate() {
        let b: [u8; NODE_SIZE] = x.encode();
        d.extend_from_slice(&b);
        d.extend_from_slice(e.fs.content(NodeId::from_index(i)));
    }
    hex::encode(crypto::sha256(&d))
}

fn stored_str(v: Option<&[u8]>) -> String {
    match v {
        None => String::from("-"),
        Some(v) if v.len() > 64 => format!("#{}:{}", v.len(), hex::encode(crypto::sha256(v))),
        Some(v) => hex::encode_upper(v),
    }
}

/// a vector file: testdata/<dir>/<name>.txt
pub(crate) fn vector_path(dir: &str, name: &str) -> String {
    format!("{}/testdata/{}/{}.txt", env!("CARGO_MANIFEST_DIR"), dir, name)
}

/// Replay testdata/<dir>/<name>.txt; returns the number of answers compared.
pub(crate) fn run(dir: &str, name: &str) -> usize {
    let _c = crate::CCompat::on(); // replays the C core's vectors
    let _l = locks();
    erase_all();
    let path = vector_path(dir, name);
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    let (mut stk, mut dummy) = (crate::StkMenu::PROFILES | crate::StkMenu::BLE, true);
    let mut e: Box<Euicc> = boot(stk, dummy);
    let mut rmax = 300usize;
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut compared = 0usize;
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
        let w: Vec<&str> = cmd.split(' ').collect();
        let got: String = match w[0] {
            "config" => {
                for o in &w[1..] {
                    let (k, v) = o.split_once('=').unwrap();
                    match k {
                        "stk" => stk = crate::StkMenu::from_bits(v.parse().unwrap()),
                        "dummy" => dummy = v == "1",
                        _ => panic!("{name}:{ln}: {o}"),
                    }
                }
                continue;
            }
            "W" => {
                if w[2] == "-" {
                    plat().storage_erase(w[1]).unwrap();
                } else {
                    plat().storage_write(w[1], &hx(w[2])).unwrap();
                }
                continue;
            }
            "FS" => {
                let im = crate::saip::build_fs(&package(w[2]), None).unwrap_or_else(|er| panic!("{name}:{ln}: {er}"));
                im.store(crate::rsp::profiles::SlotId::new(w[1].parse().unwrap()).unwrap()).unwrap();
                continue;
            }
            "erase" => {
                erase_all();
                (stk, dummy) = (crate::StkMenu::PROFILES | crate::StkMenu::BLE, true);
                e = boot(stk, dummy);
                continue;
            }
            "init" | "restart" => {
                e = boot(stk, dummy);
                continue;
            }
            "reset" => {
                e.card_reset();
                continue;
            }
            "prefresh" => {
                e.request_refresh();
                continue;
            }
            "flush" => {
                e.flush();
                continue;
            }
            "rmax" => {
                rmax = w[1].parse().unwrap();
                continue;
            }
            "KS" => {
                for k in slot_keys(w[1].parse().unwrap()) {
                    if !seen.contains(&k) {
                        assert!(storage_get(&k).is_none(), "{name}:{ln}: {k} stored, absent in C");
                    }
                }
                seen.clear();
                continue;
            }
            "K" => {
                seen.insert(String::from(w[1]));
                stored_str(storage_get(w[1]).as_deref())
            }
            "hash" => fs_hash(&e),
            "con" => e
                .console_command(&cmd[4..], crate::card::console::CONSOLE_MAX)
                .unwrap_or_default()
                .replace('\\', "\\\\")
                .replace('\n', "\\n"),
            _ => {
                let r = if rmax < 2 { Vec::new() } else { e.process_command(&hx(cmd), rmax).to_bytes() };
                hex::encode_upper(&r)
            }
        };
        let want = want.unwrap_or_else(|| panic!("{name}:{ln}: no answer for {line}"));
        match tag {
            Some(t) if t.starts_with("rnd ") => {
                // the first n bytes of an APDU response (n characters of a console reply), its
                // status word (the reply's last line)
                let n: usize = t[4..].parse().unwrap();
                let (g, w) = (got.as_bytes(), want.as_bytes());
                // the SW: 4 hex digits; a console reply's "OK\n" (escaped): 4 characters
                let (pre, suf) = if cmd.starts_with("con ") { (n, 4) } else { (2 * n, 4) };
                assert!(
                    g.len() == w.len() && g[g.len() - suf..] == w[w.len() - suf..] && g[..pre] == w[..pre],
                    "{name}:{ln}: {line}\n got {got}"
                );
            }
            _ => assert_eq!(got, want, "{name}:{ln}: {line}"),
        }
        compared += 1;
    }
    println!("{dir}/{name}: {compared} answers compared");
    erase_all();
    compared
}

#[test]
fn vectors_rfm() {
    assert!(run("ota", "rfm") > 100);
}

#[cfg(javacard)]
#[test]
fn vectors_ram() {
    assert!(run("ota", "ram") > 100);
}

#[cfg(javacard)]
#[test]
fn vectors_toolkit() {
    assert!(run("ota", "toolkit") > 40);
}

#[test]
fn vectors_errors() {
    assert!(run("ota", "errors") > 400);
}

// ------------------------------------------------------------- unit tests

#[test]
fn security_levels() {
    use packet::CommandSecurity as S;
    // SPI octet 1 against the minimum security level
    assert!(S(0x16).meets(S(0x16)) && S(0x16).meets(S(0x12)) && S(0x1E).meets(S(0x16)));
    assert!(!S(0x12).meets(S(0x16)) && !S(0x06).meets(S(0x12)) && !S(0x00).meets(S(0x02)));
    assert!(S(0x00).meets(S(0x00)) && S(0x01).meets(S(0x01)));
    assert_eq!(S(0x16).integrity(), Integrity::CryptographicChecksum);
    assert_eq!(S(0x16).counter(), CounterMode::Higher);
    assert!(S(0x16).is_ciphered() && !S(0x12).is_ciphered());
    assert_eq!(S::RAM_MINIMUM, S(0x12));
    // SPI octet 2: PoR wanted, its security; a refused packet's PoR is unsecured
    let por = packet::PorSecurity(0x39);
    assert!(por.wanted(PorStatus::Ok) && por.by_sms_submit() && por.is_ciphered());
    assert_eq!(por.integrity(), Integrity::CryptographicChecksum);
    assert_eq!(por.unsecured(), packet::PorSecurity(0x21));
    assert!(
        !packet::PorSecurity(0x02).wanted(PorStatus::Ok) && packet::PorSecurity(0x02).wanted(PorStatus::CounterLow)
    );
    assert!(!packet::PorSecurity(0x00).wanted(PorStatus::CounterLow));
    // errors halt a script, warnings and procedure bytes do not
    for sw in [0x9000, 0x9100, 0x6110, 0x6200, 0x62F1, 0x63C2, 0x9F10] {
        assert!(!script::ends_script(Sw(sw)), "{sw:04X}");
    }
    for sw in [0x6982, 0x6A82, 0x6700, 0x6D00, 0x9300, 0x6F00] {
        assert!(script::ends_script(Sw(sw)), "{sw:04X}");
    }
}

#[test]
fn checksums() {
    use config::{Algorithm, Key, KeyError, KeyType};
    use packet::KeyIndicator as K;
    // TS 102 225: AES CMAC (first 8 bytes), 3DES CBC-MAC with zero padding (the last block)
    let k: [u8; 32] = core::array::from_fn(|i| if i < 16 { i as u8 } else { 0 });
    let aes = Key { key_type: KeyType::Aes, len: 16, value: k };
    let des = Key { key_type: KeyType::Des, len: 16, value: k };
    let a = b"0123456789abcdef";
    let b = b"tail";
    assert_eq!(
        aes.checksum(K(0x20), a, b).unwrap()[..],
        crypto::aes_cmac(&k[..16].try_into().unwrap(), b"0123456789abcdeftail")[..8]
    );
    let mut m = Vec::from(&b"0123456789abcdeftail"[..]);
    m.resize(24, 0);
    assert_eq!(crypto::des_cbc(&k[..16], true, &mut m), Ok(()));
    assert_eq!(des.checksum(K(0x15), a, b).unwrap()[..], m[16..]);
    assert_eq!(des.checksum(K(0x15), &[], &[]).unwrap().len(), 8); // one zero block
                                                                   // the algorithm from the KIc / KID nibble, else from the key type; a nibble that
                                                                   // does not fit the provisioned key (AES key as 3DES, DES key as AES), DES-ECB,
                                                                   // reserved or proprietary values: refused
    assert_eq!((aes.algorithm(K(0x20)), des.algorithm(K(0x10))), (Ok(Algorithm::Aes), Ok(Algorithm::Des)));
    assert_eq!((aes.algorithm(K(0x22)), des.algorithm(K(0x15))), (Ok(Algorithm::Aes), Ok(Algorithm::Des)));
    assert_eq!((des.algorithm(K(0x22)), aes.algorithm(K(0x25))), (Err(KeyError::Algorithm), Err(KeyError::Algorithm)));
    for bad in [0x0Du8, 0x03, 0x07, 0x06, 0x0A, 0x0E] {
        assert!(des.algorithm(K(0x10 | bad)).is_err() && aes.algorithm(K(0x10 | bad)).is_err(), "{bad:02X}");
    }
    assert_eq!((des.algorithm(K(0x11)), des.algorithm(K(0x19))), (Ok(Algorithm::Des), Ok(Algorithm::Des)));
    // an AES key of another length, a DES key of 32 bytes: refused
    assert!(Key { len: 24, ..aes }.checksum(K(0x22), a, b).is_err());
    assert!(Key { len: 32, ..des }.encipher(K(0x15), &mut [0u8; 8]).is_err());
    assert!(aes.encipher(K(0x22), &mut [0u8; 8]).is_err());
    assert!(des.encipher(K(0x15), &mut [0u8; 7]).is_err());
    // the key set (KVN) and the algorithm of a KIc / KID
    assert_eq!((K(0x25).key_set(), K(0x25).family(), K(0x25).mode()), (2, packet::AlgorithmFamily::Des, 1));
}

#[test]
fn ota_cfg_layout() {
    use config::{RfmInstance, OFF_ADD, OFF_COUNTERS, OFF_RFM, RFM_SIZE};
    // the offsets of the stored configuration
    assert_eq!((OFF_RFM, OFF_COUNTERS, OTA_CFG_V1_SIZE, OFF_ADD + 3 * OTA_MAX_RFM), (580, 836, 916, OTA_CFG_SIZE));
    assert_eq!(config::counter_range(0x0F), 911..916);
    let mut b = [0u8; RFM_SIZE];
    b[..3].copy_from_slice(&[0xB0, 0x01, 0x40]);
    b[12] = 1;
    b[13] = 0x16;
    b[14] = 0x02;
    b[15] = 7;
    b[16..23].copy_from_slice(&[0xA0, 0, 0, 0, 0x87, 0x10, 0x02]);
    let r = RfmInstance::decode(&b);
    assert_eq!((r.minimum_security, r.access_domain, r.adf_aid()), (CommandSecurity(0x16), 0x02, &b[16..23]));
    b[15] = 17; // beyond the array (a damaged image): no ADF
    assert!(RfmInstance::decode(&b).adf_aid().is_empty());
}

#[test]
fn headers() {
    // SMS-DELIVER, (U)SIM data download, a CPI and a 16-bit concatenation reference
    let tpdu = hx("44048121437FF6000000000000000B087000080400AB03010011");
    let sms = SmsDeliver::parse(&tpdu).unwrap_or_else(|_| panic!("parse"));
    assert_eq!(sms.originator, hx("04812143"));
    let c = sms.header.concatenation.unwrap();
    assert!(sms.header.command_packet && c.wide);
    assert_eq!((c.reference, c.count, c.sequence, sms.payload_offset), (0x00AB, 3, 1, 24));
    // an element beyond the header: malformed
    assert!(UserDataHeader::parse(&[3, 0x70, 2, 0]).is_none());
    assert_eq!(UserDataHeader::parse(&[2, 0x70, 0]).map(|(h, n)| (h.command_packet, n)), Some((true, 3)));
    // a command packet: CPL CHL SPI KIc KID TAR | CNTR PCNTR
    let mut p = CommandPacket::new(hx("000F0D1601151500000000000000000001")).unwrap();
    assert!(p.is_supported());
    let h = *p.header();
    assert_eq!(
        (h.spi.command, h.kic.key_set(), h.tar, h.counter),
        (CommandSecurity(0x16), 1, Tar([0, 0, 0]), Counter::default())
    );
    assert_eq!(format!("{}", Tar([0xB0, 0x01, 0x0A])), "B0010A");
    assert!(CommandPacket::new(hx("000D0D16")).is_none());
    // not ciphered (SPI 02): opened as it is
    let mut q = CommandPacket::new(hx("000F0D0001151500000000000000050501")).unwrap();
    assert_eq!(q.open(None), Ok(()));
    assert_eq!(q.header().counter.value(), 5);
    assert_eq!(q.secured_data(), Err(PorStatus::SecurityError)); // PCNTR beyond the data
    assert_eq!(p.open(None), Err(PorStatus::CipheringError)); // ciphered, no key
}

/// review: an expanded script ends once no further R-APDU fits the response
/// (TS 102 226 5.2.1.1): a command after a response that filled it is not
/// executed (before, it ran and its status could not be reported)
#[test]
fn expanded_script_ends_when_full() {
    let _l = locks();
    erase_all();
    let mut e = boot(crate::StkMenu::PROFILES | crate::StkMenu::BLE, true); // the dummy profile
    let rfm = config::Rfm {
        instance: config::RfmInstance::decode(&[0; config::RFM_SIZE]),
        access_domain_data: Default::default(),
    };
    let mf = e.fs.mf().unwrap();
    let iccid = e.fs.find_child(mf, 0x2FE2).unwrap();
    let before = e.fs.content(iccid).to_vec();
    // SELECT EF.ICCID, READ BINARY of its 10 bytes (an R-APDU of 14), UPDATE BINARY of them
    let script = hx(&"AA21 2207 00A4000C022FE2 2205 00B000000A 220F 00D600000A 00112233445566778899".replace(' ', ""));
    // 16 bytes of R-APDUs: after the first one no other fits
    let answer = e.run_script(ScriptTarget::Rfm(&rfm), &script, 16 + 5);
    let mut want = hx("AB11800102230C");
    want.extend_from_slice(&before);
    want.extend_from_slice(&[0x90, 0x00]);
    assert_eq!(hex::encode(&answer), hex::encode(&want));
    assert_eq!(e.fs.content(iccid), &before[..], "the UPDATE BINARY did not run");
    erase_all();
}

/// review: from 128 executed commands their number takes two bytes ('80 02
/// 00 80'); the R-APDUs leave room for it (before, a full list made the
/// answer 97 bytes and none was sent although every command ran)
#[test]
fn expanded_script_of_128_commands() {
    let _l = locks();
    erase_all();
    let mut e = boot(crate::StkMenu::PROFILES | crate::StkMenu::BLE, true); // the dummy profile
    let rfm = config::Rfm {
        instance: config::RfmInstance::decode(&[0; config::RFM_SIZE]),
        access_domain_data: Default::default(),
    };
    let mf = e.fs.mf().unwrap();
    let iccid = e.fs.content(e.fs.find_child(mf, 0x2FE2).unwrap()).to_vec();
    // 121 SELECT EF.ICCID, then 7 READ BINARY of its 10 bytes (R-APDUs of 14)
    let commands = ["2207 00A4000C022FE2".repeat(121), "2205 00B000000A".repeat(7)].concat().replace(' ', "");
    let script = crate::tlv::tlv(crate::tlv::Tag(0xAA), &hx(&commands));
    let answer = e.run_script(ScriptTarget::Rfm(&rfm), &script, script::MAX_POR_DATA);
    // 6 whole R-APDUs, the 7th cut to what fits ('62F1')
    let mut want = hx("AB5E80020080");
    for _ in 0..6 {
        want.extend_from_slice(&[0x23, 0x0C]);
        want.extend_from_slice(&iccid);
        want.extend_from_slice(&[0x90, 0x00]);
    }
    want.extend_from_slice(&[0x23, 0x04, iccid[0], iccid[1], 0x62, 0xF1]);
    assert_eq!(hex::encode(&answer), hex::encode(&want));
    erase_all();
}

/// review: a RAM command's response longer than a script takes is cut in its
/// data; its status word stays (before, two data bytes became the SW)
#[test]
fn script_response_keeps_its_status() {
    let r = script::script_response(Response { data: alloc::vec![0xAA; 400], sw: Sw::OK });
    assert_eq!((r.data.len(), r.sw), (298, Sw::OK));
    let r = script::script_response(Response { data: alloc::vec![0xAA; 10], sw: Sw(0x6310) });
    assert_eq!((r.data.len(), r.sw), (10, Sw(0x6310)));
}

/// review: an OTA counter that could not be stored runs no command (after a
/// reset the packet would be accepted again): '07', insufficient memory
#[test]
fn counter_not_stored() {
    use crate::uicc::fs::{Builder, FileType, Node, FID_INT_OTA};
    let _l = locks();
    erase_all();
    let mut b = Builder::new().unwrap();
    let mf = b.add(&Node { typ: FileType::Mf, fid: 0x3F00, ..Node::default() }, 0).unwrap();
    let cfg = Node {
        typ: FileType::Internal,
        fid: FID_INT_OTA,
        parent: Some(mf),
        size: OTA_CFG_SIZE as u32,
        ..Node::default()
    };
    let node = b.add(&cfg, 0).unwrap();
    let mut e = boot(crate::StkMenu::NONE, false);
    let slot = crate::rsp::profiles::SlotId::new(5).unwrap();
    e.fs.activate(b.finish().unwrap(), Some(slot));
    let counter = Counter([0, 0, 0, 0, 7]);
    {
        let _f = crate::platform::testing::fail_storage();
        assert_eq!(e.store_ota_counter(node, 1, counter), Err(PorStatus::InsufficientMemory));
    }
    // review: nor is it kept in RAM (a retry of the packet would be CounterLow, a
    // later flush would store it); the file system's other changes stay to be stored
    assert_eq!(e.fs.content(node)[config::counter_range(1)], [0; 5]);
    assert!(e.fs.dirty);
    assert_eq!(e.store_ota_counter(node, 1, counter), Ok(()));
    assert!(!e.fs.dirty);
    assert_eq!(e.fs.content(node)[config::counter_range(1)], [0, 0, 0, 0, 7]);
    erase_all();
}

/// review: only a packet whose cryptographic checksum was verified moves a
/// key set's counter (TS 102 225 5.1.4: the counter is updated once the
/// security checks passed); without one, a checked counter is still checked
/// but not raised (before, one unauthenticated packet with CNTR FFFFFFFFFF to
/// a TAR that asks no security blocked the key set's OTA for good)
#[test]
fn counter_moves_with_a_checksum_only() {
    use crate::uicc::fs::NodeId;
    let e = Euicc::default();
    let config = |last: u8| PacketConfig {
        node: NodeId::from_index(0u16),
        rfm: None,
        cipher_key: None,
        checksum_key: None,
        counter: Counter([0, 0, 0, 0, last]),
    };
    // SPI1 b5b4: '01' no checking (0x08), '10' higher (0x10), '11' one higher (0x18)
    let header = |spi1: u8, counter: [u8; 5]| {
        let mut h = *CommandPacket::new(hx(&format!("000F0D{spi1:02X}001010B000010000000000000001"))).unwrap().header();
        h.counter = Counter(counter);
        h
    };
    let (top, next) = ([0xFF; 5], [0, 0, 0, 0, 2]);
    for (spi1, rx) in [(0x08, top), (0x10, top), (0x18, next)] {
        assert_eq!(e.check_ota_counter(&header(spi1, rx), false, &config(1)), Ok(false), "{spi1:02X}");
        assert_eq!(e.check_ota_counter(&header(spi1, rx), true, &config(1)), Ok(true), "{spi1:02X}");
    }
    // still checked without a checksum
    assert_eq!(e.check_ota_counter(&header(0x10, [0, 0, 0, 0, 1]), false, &config(1)), Err(PorStatus::CounterLow));
    assert_eq!(e.check_ota_counter(&header(0x18, [0, 0, 0, 0, 3]), false, &config(1)), Err(PorStatus::CounterHigh));
    assert_eq!(e.check_ota_counter(&header(0x00, top), true, &config(1)), Ok(false), "no counter");
}

/// review: a PoR asked for ciphered (or with a cryptographic checksum) whose
/// key set the profile lacks is not sent, rather than in the clear
#[test]
fn por_secured_as_asked() {
    use crate::uicc::fs::{Builder, FileType, Node, FID_INT_OTA};
    let mut b = Builder::new().unwrap();
    let mf = b.add(&Node { typ: FileType::Mf, fid: 0x3F00, ..Node::default() }, 0).unwrap();
    let cfg = Node {
        typ: FileType::Internal,
        fid: FID_INT_OTA,
        parent: Some(mf),
        size: OTA_CFG_SIZE as u32,
        ..Node::default()
    };
    b.add(&cfg, 0).unwrap(); // no keys
    let fs = b.finish().unwrap();
    let config = StoredConfig::find(&fs).unwrap();
    let packet = CommandPacket::new(hx("000F0D0001151500000000000000000001")).unwrap();
    let response = |security| ResponsePacket {
        command: packet.header(),
        security: packet::PorSecurity(security),
        status: PorStatus::Ok,
        data: &[0x01, 0x90, 0x00],
    };
    assert!(response(0x01).encode(&config, 255).is_some(), "no security asked: sent");
    assert!(response(0x11).encode(&config, 255).is_none(), "ciphered, no KIc key");
    assert!(response(0x09).encode(&config, 255).is_none(), "a checksum, no KID key");
}

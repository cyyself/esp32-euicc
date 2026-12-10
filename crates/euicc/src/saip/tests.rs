use super::fcp::{DefaultValue, InitialContent};
use super::*;
use crate::tlv::Tag;
use crate::uicc::fs::testutil::*;
use crate::Euicc;
use alloc::format;
use alloc::string::String;

fn result(upp: &[u8], iccid: Option<&[u8; 10]>) -> String {
    match build_fs(upp, iccid) {
        Ok(im) => {
            let b = im.to_bytes();
            format!("0 {} {}", sha_hex(&b), b.len())
        }
        Err(e) => format!("{e} -"),
    }
}

fn pes(upp: &[u8]) -> Vec<&[u8]> {
    TlvIter::new(upp).map(|t| t.raw).collect()
}

fn mutate(upp: &[u8], op: &str, a: &[usize]) -> Vec<u8> {
    let mut p = pes(upp);
    match op {
        "flip" => {
            let mut b = upp.to_vec();
            b[a[0]] ^= a[1] as u8;
            b
        }
        "trunc" => upp[..a[0]].to_vec(),
        "drop" => {
            p.remove(a[0]);
            p.concat()
        }
        "dup" => {
            p.insert(a[0], p[a[0]]);
            p.concat()
        }
        "swap" => {
            p.swap(a[0], a[0] + 1);
            p.concat()
        }
        _ => panic!("{op}"),
    }
}

/// A crafted package of saip.txt: its PEs, `@k` the PE `k` of `base`, else
/// hex; "-" none.
fn raw_package(spec: &str, base: &[&[u8]]) -> Vec<u8> {
    if spec == "-" {
        return Vec::new();
    }
    spec.split(',')
        .flat_map(|p| match p.strip_prefix('@') {
            Some(k) => base[k.parse::<usize>().unwrap()].to_vec(),
            None => hex::decode(p).unwrap(),
        })
        .collect()
}

/// saip.txt: the images of the test profile packages, of mutations of them
/// (PEs dropped, doubled, swapped, cut, bytes flipped) and of crafted
/// packages, or the ErrorReason, as the C core has them.
#[test]
fn saip_vectors() {
    let _c = crate::CCompat::on(); // the C core's vectors
    let text = std::fs::read_to_string(testdata("saip.txt")).unwrap();
    let mut cache: alloc::collections::BTreeMap<String, Vec<u8>> = Default::default();
    let gfm = package("SAIP2.1_gfmsuci");
    let base = pes(&gfm);
    let mut n = [0usize; 3];
    for (ln, w, expect) in vector_lines(&text) {
        let iccid_arg =
            |s: &str| -> Option<[u8; 10]> { (s != "-").then(|| hex::decode(s).unwrap().try_into().unwrap()) };
        let got = match w[0] {
            "pkg" | "mut" => {
                let upp = cache.entry(w[1].into()).or_insert_with(|| package(w[1])).clone();
                let ic = iccid_arg(w[2]);
                if w[0] == "pkg" {
                    n[0] += 1;
                    result(&upp, ic.as_ref())
                } else {
                    n[1] += 1;
                    let a: Vec<usize> = w[4..].iter().map(|x| x.parse().unwrap()).collect();
                    result(&mutate(&upp, w[3], &a), ic.as_ref())
                }
            }
            "raw" => {
                n[2] += 1;
                result(&raw_package(w[2], &base), iccid_arg(w[3]).as_ref())
            }
            op => panic!("line {ln}: {op}"),
        };
        assert_eq!(Some(got.as_str()), expect, "line {ln}: {}", w[..w.len().min(5)].join(" "));
    }
    assert!(n[0] >= 9 && n[1] > 900 && n[2] > 60, "{n:?}");
}

#[test]
fn streaming_as_whole() {
    // PE by PE (the BPP installation) gives the image build_fs gives
    let upp = package("TS48v5_SAIP2.3_NoBERTLV");
    let whole = build_fs(&upp, None).unwrap().to_bytes();
    let mut c = Installer::begin(None, upp.len()).unwrap();
    for pe in TlvIter::new(&upp) {
        assert!(!c.ended());
        c.process(&pe).unwrap();
    }
    assert!(c.ended());
    // after the End PE: ignored
    c.process(&Tlv::parse(&[0xA9, 0x05, 0xA0, 0x03, 0x80, 0x01, 0x00]).unwrap()).unwrap();
    assert_eq!(c.finish().unwrap().to_bytes(), whole);
    let mut e = Euicc::default();
    assert!(e.saip.begin(None, upp.len()).is_ok());
    for pe in TlvIter::new(&upp) {
        e.saip.process(&pe).unwrap();
    }
    assert!(e.saip.ended());
    assert_eq!(e.saip.finish().unwrap().to_bytes(), whole);
    assert!(
        e.saip.installer.is_none() && e.saip.finish().is_err() && e.saip.process(&Tlv::parse(&upp).unwrap()).is_err()
    );
    assert!(e.saip.begin(None, 10).is_ok());
    e.saip.abort();
    let end = Tlv::parse(&[0xAA, 0x07, 0xA0, 0x05, 0x80, 0x00, 0x81, 0x01, 0x1f]).unwrap();
    let mut c = Installer::begin(None, 100).unwrap();
    assert_eq!(c.process(&end), Err(InstallError::PeProcessing)); // no header before it
    assert!(c.ended());
    assert_eq!(c.process(&end), Ok(()));
    assert_eq!(c.finish().err(), Some(InstallError::PeProcessing)); // no MF
    let mut c = Installer::begin(Some(&[0x11; 10]), 100).unwrap();
    let hdr = TlvIter::new(&upp).next().unwrap();
    assert_eq!(c.process(&hdr), Err(InstallError::DataMismatch));
    assert_eq!(c.process(&hdr), Err(InstallError::DataMismatch)); // still no header
    assert!(e.saip.installer.is_none());
    assert_eq!(format!("{} {}", InstallError::InsufficientMemory, InstallError::DataMismatch as u32), "10 13");
}

#[test]
fn generated_tables() {
    assert_eq!(TEMPLATES.len(), 28);
    assert_eq!(TEMPLATES.iter().map(|t| t.files.len()).sum::<usize>(), 767);
    let mf = &TEMPLATES[0];
    assert_eq!(
        (mf.name, mf.oid, mf.files.len(), mf.created_by_default, mf.optional, mf.base),
        ("FilesAtMF", &[0x67, 0x81, 0x0f, 0x01, 0x02, 0x01][..], 6, true, false, TemplateBase::Mf)
    );
    let f = &mf.files[1];
    assert_eq!(
        (f.fid, f.typ, f.size, f.arr, f.sfi, f.tag_number, f.content_required, f.default_value),
        (0x2f05, FileType::Transparent, 2, 1, 5, 3, false, Some("FF...FF"))
    );
    assert_eq!(TEMPLATES.iter().find(|t| t.name == "FilesCsimOptionalV2").unwrap().base, TemplateBase::Csim);
    assert_eq!(&crate::card::selftest_profile::SELFTEST_UPP[..], &package("SAIP2.1_gfmsuci")[..]);
    assert_eq!(crate::rsp::dummy_profile::DUMMY_UPP.len(), 6865);
}

#[test]
fn patterns() {
    let default = |p: &str, repeat: bool, o: &mut [u8]| InitialContent::Default(DefaultValue::parse(p, repeat)).fill(o);
    let mut o = [0u8; 8];
    default("FF...FF", false, &mut o);
    assert_eq!(o, [0xFF; 8]);
    default("07FF...FF", false, &mut o);
    assert_eq!(o, [0x07, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]);
    default("0102...0304", false, &mut o);
    assert_eq!(o, [1, 2, 2, 2, 2, 2, 3, 4]);
    default("F00000", true, &mut o);
    assert_eq!(o, [0xF0, 0, 0, 0xF0, 0, 0, 0xF0, 0]);
    default("F00000", false, &mut o);
    assert_eq!(o, [0xF0, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]);
    default("0102030405060708090A...0B", false, &mut o[..3]);
    assert_eq!(&o[..3], &[1, 2, 3]);
    default("zz", false, &mut o);
    assert_eq!(o, [0xFF; 8]);
    InitialContent::Fill(&[1, 2]).fill(&mut o);
    assert_eq!(o, [1, 2, 2, 2, 2, 2, 2, 2]);
    InitialContent::Repeat(&[1, 2, 3]).fill(&mut o);
    assert_eq!(o, [1, 2, 3, 1, 2, 3, 1, 2]);
    assert_eq!(field_tag(2), Tag(0xA2));
    assert_eq!(field_tag(47), Tag(0xBF2F));
    assert_eq!(image_hint(12000), 12000 * 11 / 4 + 2048);
    assert_eq!(image_hint(100_000), 100_000 + 40 * 1024);
}

#[test]
fn internal_node_layouts() {
    let mut t = PinTable { n_pins: 1, n_puks: 1, ..PinTable::default() };
    t.pins[0] = PinEntry {
        key: KeyRef(1),
        value: *b"1234\xff\xff\xff\xff",
        puk: Some(KeyRef(1)),
        attributes: PinAttributes(7),
        max: 3,
        left: 3,
        context: 0,
    };
    t.puks[15] = PinEntry { key: KeyRef(0x81), context: 5, ..PinEntry::default() };
    let b = t.to_bytes();
    assert_eq!(hex::encode(&b[..19]), "010100000131323334ffffffff010703030000");
    assert_eq!(b[4 + 15 * 31], 0x81);
    assert_eq!(b[4 + 15 * 31 + 14], 5);
    let mut o = OtaConfig { key_count: 1, ..OtaConfig::default() };
    o.keys[15] = OtaKey { kvn: 1, kid: 2, typ: 0x88, len: 16, key: [0xAA; 32] };
    o.rfm[7] = OtaRfm {
        tars: [[1, 2, 3], [0; 3], [0; 3], [4, 5, 6]],
        tar_count: 2,
        msl: 0x16,
        access: 2,
        adf_aid_len: 7,
        adf_aid: [0xA0; 16],
    };
    o.rfm_add[7] = [7, 8, 9];
    let b = o.encode();
    assert_eq!(&b[4 + 36 * 15..4 + 36 * 15 + 5], &[1, 2, 0x88, 16, 0xAA]);
    assert_eq!(&b[580 + 32 * 7..580 + 32 * 7 + 17], &[1, 2, 3, 0, 0, 0, 0, 0, 0, 4, 5, 6, 2, 0x16, 2, 7, 0xA0]);
    assert_eq!(&b[937..940], &[7, 8, 9]);
    let mut p = AkaParams::default();
    milenage::default_constants(&mut p);
    let b = p.to_bytes();
    assert_eq!(&b[68..73], &[0x40, 0, 0x20, 0x40, 0x60]);
    assert_eq!((b[73 + 15], b[73 + 31], b[73 + 47], b[73 + 63], b[73 + 79]), (0, 1, 2, 4, 8));
    let params = |opts: u8| AkaParams { opts, ..AkaParams::default() };
    assert_eq!(
        (
            tuak::res_len(&params(0x03)),
            tuak::res_len(&params(0x05)),
            tuak::mac_len(&params(0x10)),
            tuak::mac_len(&params(0x18))
        ),
        (Some(32), None, Some(32), None)
    );
}

/// review: a GenericFileManagement EF without shortEFID gets the SFI of its FID's
/// 5 low bits (SAIP 8.3.2, TS 102 222 6.3)
#[test]
fn gfm_ef_sfi_from_fid() {
    let upp = package("TS48v5_SAIP2.3_NoBERTLV");
    let build = |compat: bool| {
        crate::C_COMPAT.with(|c| c.set(compat));
        let im = build_fs(&upp, None).unwrap();
        crate::C_COMPAT.with(|c| c.set(false));
        im
    };
    let (c, r) = (build(true), build(false));
    assert_eq!(c.len(), r.len());
    let mut changed = 0;
    for ((_, a), (_, b)) in c.iter().zip(r.iter()) {
        if a.sfi != b.sfi {
            // only EFs that had none, now with their FID's 5 low bits
            assert!(a.sfi == 0 && !b.is_df() && u16::from(b.sfi) == b.fid & 0x1F, "{:04X}", b.fid);
            changed += 1;
        }
    }
    assert!(changed > 0);
}

/// review: an RFM PE without uiccAccessDomain gives no file access ('FF')
#[test]
fn rfm_without_access_domain() {
    let raw = hex::decode("a719a00580008101104f10a000000559101000ff00000001aabbcc").unwrap();
    let pe = Tlv::parse(&raw).unwrap();
    for (compat, want) in [(true, 0x00u8), (false, 0xFF)] {
        crate::C_COMPAT.with(|c| c.set(compat));
        let mut c = Installer::begin(None, 0).unwrap();
        c.rfm(&pe).unwrap();
        crate::C_COMPAT.with(|c| c.set(false));
        assert_eq!(c.ota.rfm[0].access, want);
    }
}

/// PE-PHONEBOOK's EFs (parent path 5F3A: their own base DF) are created
#[test]
fn phonebook_template_files() {
    let upp = package("TS48v5_SAIP2.3_NoBERTLV");
    // DF.PHONEBOOK with defaults, EF.PBR with an FCP and contents
    let pbr = hex::decode("a312a10a820442210020800200208304a8ffffff").unwrap();
    let mut pe = hex::decode("a0038101508106 67810f010206 a200".replace(' ', "")).unwrap();
    pe.extend_from_slice(&pbr);
    let mut phonebook = std::vec![0xBB, pe.len() as u8];
    phonebook.extend_from_slice(&pe);
    let mut pes = Vec::new();
    for t in TlvIter::new(&upp) {
        if t.tag == Tag(0xAA) {
            pes.extend_from_slice(&phonebook);
        }
        pes.extend_from_slice(t.raw);
    }
    let find = |compat: bool| {
        crate::C_COMPAT.with(|c| c.set(compat));
        let im = build_fs(&pes, None).unwrap();
        crate::C_COMPAT.with(|c| c.set(false));
        // the PE is FilesUsimDfPhonebook (base ADF.USIM): MF / ADF.USIM / 5F3A / EF.PBR,
        // not the DF.TELECOM / 5F3A that the profile's PE-TELECOM has
        let usim = |i: NodeId| {
            let n = &im[i];
            n.typ == FileType::Adf && n.aid[..7] == [0xA0, 0x00, 0x00, 0x00, 0x87, 0x10, 0x02]
        };
        let pb = im.find(|n| n.fid == 0x5F3A && n.typ == FileType::Df && n.parent.is_some_and(usim));
        let pbr = im.find(|n| n.fid == 0x4F30 && pb.is_some_and(|d| n.parent == Some(d)));
        (pb.is_some(), pbr.is_some())
    };
    assert_eq!(find(true), (true, true));
    assert_eq!(find(false), (true, true));
}

/// review: the key material of an akaParameter PE (K, OPc: the parameters
/// and their stored form) is wiped once the PE is processed, on every exit
/// (BEFORE wiped its one buffer; the refactor had left the copies)
#[test]
fn aka_key_material_wiped() {
    let mut keys = core::mem::ManuallyDrop::new(AkaKeyMaterial::new());
    keys.params.k = [0xA5; 32];
    keys.params.opc = [0x5A; 32];
    keys.params.klen = 16;
    keys.stored = [0xA5; AkaParams::SIZE];
    // SAFETY: dropped once, then only its bytes read (the memory is still the
    // local's; the fields are byte arrays, so there is no padding)
    let bytes = unsafe {
        core::mem::ManuallyDrop::drop(&mut keys);
        core::slice::from_raw_parts(core::ptr::addr_of!(keys).cast::<u8>(), core::mem::size_of::<AkaKeyMaterial>())
    };
    assert!(bytes.iter().all(|&b| b == 0));
}

/// review: the generator's guarantees the installer relies on (it refuses a
/// template file without an EF.ARR record or without its PE field, and the
/// default values fit [`fcp::HexBytes`])
#[test]
fn template_rows_complete() {
    for t in TEMPLATES {
        for f in t.files {
            assert_ne!(f.arr, 0, "{} {:04X}", t.name, f.fid);
            for part in f.default_value.iter().flat_map(|v| v.split("...")) {
                let h = super::fcp::HexBytes::parse(part.as_bytes());
                assert_eq!(h.as_slice().len() * 2, part.len(), "{} {:04X} {part}", t.name, f.fid);
            }
        }
    }
}

/// An FCP the SAIP `Fcp` (8.3.2) does not allow fails (the C core read it
/// leniently: kept for its vectors)
#[test]
fn fcp_constraints() {
    let parse = |h: &str| {
        let raw = hex::decode(std::format!("62{:02x}{h}", h.len() / 2)).unwrap();
        let t = Tlv::parse(&raw).unwrap();
        let strict = Fcp::parse(&t)
            .map(|f| (f.fid, f.size, f.sfi, f.life_cycle.0, f.arr.map(|a| a.as_bytes().len())))
            .map_err(drop);
        let compat = {
            let _c = crate::CCompat::on();
            Fcp::parse(&t)
                .map(|f| (f.fid, f.size, f.sfi, f.life_cycle.0, f.arr.map(|a| a.as_bytes().len())))
                .map_err(drop)
        };
        (strict, compat)
    };
    let ok = parse("820241218302 6f01 800200 0a 880150 8a0105 8b0103".replace(' ', "").as_str());
    assert_eq!(
        ok,
        (Ok((Some(0x6F01), Some(10), Some(10), 5, Some(1))), Ok((Some(0x6F01), Some(10), Some(10), 5, Some(1))))
    );
    for (bad, compat) in [
        ("8a00", (None, None, None, 5, None)),                     // lcsi SIZE(1)
        ("8b00", (None, None, None, 5, None)),                     // securityAttributesReferenced SIZE(1..3)
        ("83026f0183026f02", (Some(0x6F02), None, None, 5, None)), // a field twice
        ("88020800", (None, None, Some(1), 5, None)),              // shortEFID SIZE(0..1)
        ("80050000000100", (None, Some(1), None, 5, None)),        // efFileSize over 4 bytes
        ("8000", (None, Some(0), None, 5, None)),                  // efFileSize empty
        ("83016f", (None, None, None, 5, None)),                   // fileID SIZE(2)
        ("820141", (None, None, None, 5, None)),                   // fileDescriptor SIZE(2..4)
        ("8403a00000", (None, None, None, 5, None)),               // dfName SIZE(5..16)
        ("83026f018a05", (Some(0x6F01), None, None, 5, None)),     // a truncated field
    ] {
        assert_eq!(parse(bad), (Err(()), Ok(compat)), "{bad}");
    }
}

/// The package with PE `index` (an `@k` index of [`raw_package`]) replaced by `pe`.
fn replace_pe(upp: &[u8], index: usize, pe: &[u8]) -> Vec<u8> {
    let mut p = pes(upp);
    p[index] = pe;
    p.concat()
}

/// `pe` rebuilt with its field `tag` changed by `f` (none: removed).
fn edit_field(pe: &Tlv<'_>, tag: Tag, f: impl Fn(&Tlv<'_>) -> Option<Vec<u8>>) -> Vec<u8> {
    let val: Vec<u8> =
        pe.children().flat_map(|t| if t.tag == tag { f(&t).unwrap_or_default() } else { t.raw.to_vec() }).collect();
    crate::tlv::tlv(pe.tag, &val)
}

/// The result of a package with the corrected rules and with the C core's.
fn strict_and_compat(upp: &[u8]) -> (String, String) {
    let strict = result(upp, None);
    let _c = crate::CCompat::on();
    (strict, result(upp, None))
}

/// review: malformed or incomplete PEs fail (the C core installed them): a
/// template created by default without a content-required file (a mandatory
/// field of its ASN.1), a PE, a File or a GFM command with a truncated
/// element, a GFM createFCP with an invalid FCP
#[test]
fn incomplete_pes_fail() {
    let upp = package("SAIP2.1_gfmsuci");
    let usim = Tlv::parse(pes(&upp)[4]).unwrap();
    assert_eq!(usim.tag, Tag(0xB3));
    let ok = |r: &str| r.starts_with("0 ");
    // EF.IMSI (field [3]) left out
    let (strict, compat) = strict_and_compat(&replace_pe(&upp, 4, &edit_field(&usim, Tag(0xA3), |_| None)));
    assert!(strict == "12 -" && ok(&compat), "{strict} / {compat}");
    // EF.IMSI with a truncated fillFileContent after its FCP
    let truncated =
        edit_field(&usim, Tag(0xA3), |t| Some(crate::tlv::tlv(t.tag, &[t.val, &[0x83, 0x05, 0x01]].concat())));
    let (strict, compat) = strict_and_compat(&replace_pe(&upp, 4, &truncated));
    assert!(strict == "12 -" && ok(&compat), "{strict} / {compat}");
    // the AKA PE with a truncated element after its own
    let aka = pes(&upp)[8];
    let aka = crate::tlv::tlv(Tag(0xA4), &[&aka[2..], &[0x84, 0x06, 0x00]].concat());
    let (strict, compat) = strict_and_compat(&replace_pe(&upp, 8, &aka));
    assert!(strict == "12 -" && ok(&compat), "{strict} / {compat}");
    // a GFM: in the MF, an EF 6F01 of 2 bytes, then a fillFileContent cut short
    let gfm = hex::decode("a121a0058000810110a118301680023f00620c820241218302 6f0180020002 8105aabb".replace(' ', ""))
        .unwrap();
    let mut p = pes(&upp);
    p.insert(13, &gfm);
    let (strict, compat) = strict_and_compat(&p.concat());
    assert!(strict == "12 -" && ok(&compat), "{strict} / {compat}");
    // the same GFM without the truncated element: installed either way (the
    // images differ: the corrected rules give the EF the SFI of its FID)
    let gfm = hex::decode("a11da0058000810110a114301280023f00620c820241218302 6f0180020002".replace(' ', "")).unwrap();
    let mut p = pes(&upp);
    p.insert(13, &gfm);
    let (strict, compat) = strict_and_compat(&p.concat());
    assert!(ok(&strict) && ok(&compat), "{strict} / {compat}");
    // a GFM createFCP with an invalid FCP (lcsi without a value)
    let gfm =
        hex::decode("a11fa0058000810110a116301480023f00620e820241218302 6f0180020002 8a00".replace(' ', "")).unwrap();
    let mut p = pes(&upp);
    p.insert(13, &gfm);
    let (strict, compat) = strict_and_compat(&p.concat());
    assert!(strict == "12 -" && ok(&compat), "{strict} / {compat}");
}

/// review: crafted C vectors (saip.txt) that the corrected rules refuse: 65536
/// more records than the 16-bit count holds, an AKA mapping without a
/// source, more PINs than the PIN table holds; an AKA mapping with a source
/// installs as before
#[test]
fn c_vectors_with_corrected_rules() {
    let text = std::fs::read_to_string(testdata("saip.txt")).unwrap();
    let gfm = package("SAIP2.1_gfmsuci");
    let base = pes(&gfm);
    let vector = |name: &str| {
        let (_, w, expect) = vector_lines(&text).find(|(_, w, _)| w[0] == "raw" && w[1] == name).unwrap();
        (raw_package(w[2], &base), String::from(expect.unwrap()))
    };
    for (name, strict) in [
        ("gfm_records_u16_wrap5", "12 -"),
        ("gfm_adf_aka_map_miss", "12 -"),
        ("pins_many", "10 -"),
        ("pins_local_ctx", "10 -"),
    ] {
        let (upp, compat) = vector(name);
        assert!(compat.starts_with("0 "), "{name}: {compat}");
        assert_eq!(result(&upp, None), strict, "{name}");
    }
    // the ADF the GFM creates gets the keys of ADF.USIM
    let (upp, _) = vector("gfm_adf_aka_map");
    let im = build_fs(&upp, None).unwrap();
    let k = |aid: &[u8]| {
        let adf = im.find(|n| n.typ == FileType::Adf && n.aid_starts_with(aid)).unwrap();
        let aka = im.find(|n| n.typ == FileType::Internal && n.fid == FID_INT_AKA && n.parent == Some(adf)).unwrap();
        AkaParams::from_bytes(im.content(aka)).unwrap().k
    };
    assert_eq!(k(&hex::decode("a0000000871002ff49ff0589").unwrap()), k(&AID_USIM));
}

/// review: an AKA mapping names one NAA by its AID (an ApplicationIdentifier,
/// 5 to 16 bytes): an empty source matched every NAA, and of several with
/// AKA parameters the last one's keys were taken (the C core's behaviour)
#[test]
fn aka_mapping_source_is_one_naa() {
    let upp = package("TS48v5_SAIP2.3_NoBERTLV");
    // an AKA PE before the End PE (for the ISIM, the last NAA) mapping `source`
    let mapped = |source: &[u8]| {
        let header = hex::decode("a00580008101 30".replace(' ', "")).unwrap();
        let mapping = crate::tlv::tlv(
            Tag(0xA0),
            &[crate::tlv::tlv(Tag(0x80), &[0x00]), crate::tlv::tlv(Tag(0x81), source)].concat(),
        );
        let pe = crate::tlv::tlv(Tag(0xA4), &[header, crate::tlv::tlv(Tag(0xA1), &mapping)].concat());
        let mut p = pes(&upp);
        p.insert(p.len() - 1, &pe);
        p.concat()
    };
    let usim = hex::decode("a0000000871002ff49ff0589").unwrap();
    assert!(result(&mapped(&usim), None).starts_with("0 "));
    // empty; too long; the RID of the USIM and the ISIM, both with AKA parameters
    for source in [&[][..], &[0xA0; 17], &usim[..5]] {
        let (strict, compat) = strict_and_compat(&mapped(source));
        assert_eq!(strict, "12 -", "{}", hex::encode(source));
        assert!(compat.starts_with("0 "), "{}: {compat}", hex::encode(source));
    }
}

/// review: a file of the package with the FID of an internal file (FF01, the
/// AKA parameters) neither receives the keys nor replaces the internal file
#[test]
fn internal_files_kept_from_package_files() {
    let upp = package("SAIP2.1_gfmsuci");
    let im = build_fs(&upp, None).unwrap();
    let is_usim = |n: &Node| n.typ == FileType::Adf && n.aid_starts_with(&AID_USIM);
    let adf = im.find(is_usim).unwrap();
    let aka = |im: &Image| {
        im.find(|n| n.typ == FileType::Internal && n.fid == FID_INT_AKA && n.parent == Some(adf))
            .map(|k| im.content(k).to_vec())
    };
    let keys = aka(&im).unwrap();
    // a GFM: in the ADF, a transparent EF FF01 of 16 bytes
    let [hi, lo] = im[adf].fid.to_be_bytes();
    let cmd = [
        &[0x80, 0x04, 0x3F, 0x00, hi, lo][..],
        &hex::decode("620c82024121 8302ff01 80020010".replace(' ', "")).unwrap(),
    ]
    .concat();
    let gfm =
        [&hex::decode("a0058000810110").unwrap()[..], &crate::tlv::tlv(Tag(0xA1), &crate::tlv::tlv(Tag(0x30), &cmd))]
            .concat();
    let gfm = crate::tlv::tlv(Tag(0xA1), &gfm);
    // before the AKA PE (8) and again before the End PE (13)
    let mut p = pes(&upp);
    p.insert(13, &gfm);
    p.insert(8, &gfm);
    let im2 = build_fs(&p.concat(), None).unwrap();
    assert_eq!(im2.find(is_usim), Some(adf));
    assert_eq!(aka(&im2).as_ref(), Some(&keys));
    let efs: Vec<NodeId> =
        im2.iter().filter(|(_, n)| n.fid == 0xFF01 && n.typ == FileType::Transparent).map(|(id, _)| id).collect();
    assert_eq!(efs.len(), 1);
    assert!(im2.content(efs[0]).iter().all(|&b| b == UNSET));
}

/// review: a linkPath (and a GFM filePath) never resolves to an internal
/// file of the installation: a link FF04 under the MF to the USIM's AKA
/// parameters (FF01) is not made (before: an internal file sharing K, which
/// the authCounterMax count of AUTHENTICATE overwrote), and a link to a
/// package EF FF01 of the ADF reaches that EF, not the internal file
#[test]
fn links_never_reach_internal_files() {
    let upp = package("SAIP2.1_gfmsuci");
    let im = build_fs(&upp, None).unwrap();
    let is_usim = |n: &Node| n.typ == FileType::Adf && n.aid_starts_with(&AID_USIM);
    let adf = im.find(is_usim).unwrap();
    let [hi, lo] = im[adf].fid.to_be_bytes();
    // GFM in the MF: createFCP of `fcp`, before the End PE (13)
    let with_gfm = |fcps: &[&str]| {
        let mut cmds = Vec::new();
        for fcp in fcps {
            let fcp = hex::decode(fcp.replace("ADF", &std::format!("{hi:02X}{lo:02X}")).replace(' ', "")).unwrap();
            cmds.extend(crate::tlv::tlv(Tag(0x30), &[&[0x80, 0x02, 0x3F, 0x00][..], &fcp].concat()));
        }
        let gfm = [&hex::decode("a0058000810110").unwrap()[..], &crate::tlv::tlv(Tag(0xA1), &cmds)].concat();
        let mut p = pes(&upp);
        let gfm = crate::tlv::tlv(Tag(0xA1), &gfm);
        p.insert(13, &gfm);
        build_fs(&p.concat(), None)
    };
    // a transparent EF FF04 linked to ADF/FF01
    match with_gfm(&["620e82024121 8302ff04 c704ADFff01"]) {
        Ok(im2) => {
            let aka =
                im2.find(|n| n.typ == FileType::Internal && n.fid == FID_INT_AKA && n.parent == Some(adf)).unwrap();
            let shared: Vec<NodeId> =
                im2.iter().filter(|&(id, _)| id != aka && im2.same_content(id, aka)).map(|(id, _)| id).collect();
            assert!(shared.is_empty(), "the AKA parameters are shared with {shared:?}");
        }
        Err(e) => assert_eq!(e, InstallError::PeProcessing),
    }
    // a package EF FF01 in the ADF, then a link 6FF0 in the MF to ADF/FF01
    let im2 = {
        let mut cmds = Vec::new();
        let ef = hex::decode("620c820241218302ff0180020010").unwrap();
        cmds.extend(crate::tlv::tlv(Tag(0x30), &[&[0x80, 0x04, 0x3F, 0x00, hi, lo][..], &ef].concat()));
        let link =
            hex::decode(std::format!("620e82024121 8302 6ff0 c704{hi:02X}{lo:02X}ff01").replace(' ', "")).unwrap();
        cmds.extend(crate::tlv::tlv(Tag(0x30), &[&[0x80, 0x02, 0x3F, 0x00][..], &link].concat()));
        let gfm = [&hex::decode("a0058000810110").unwrap()[..], &crate::tlv::tlv(Tag(0xA1), &cmds)].concat();
        let gfm = crate::tlv::tlv(Tag(0xA1), &gfm);
        let mut p = pes(&upp);
        p.insert(13, &gfm);
        build_fs(&p.concat(), None).unwrap()
    };
    let ef = im2.find(|n| n.fid == 0xFF01 && n.typ == FileType::Transparent).unwrap();
    let link = im2.find(|n| n.fid == 0x6FF0).unwrap();
    assert_eq!(im2[link].typ, FileType::Transparent);
    assert!(im2.same_content(link, ef), "the link shares the package EF");
}

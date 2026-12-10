use super::storage::{crc32, erase_in, read_from, store, stored_legacy_in, Key, Manifest};
use super::testutil::*;
use super::*;
use crate::rsp::profiles::SlotId;
use crate::tlv::Tag;
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};

fn id(i: usize) -> NodeId {
    NodeId::from_index(i)
}

#[test]
fn node_and_manifest_layout() {
    let n = Node {
        size: 0x0403_0201,
        offset: 0x0807_0605,
        fid: 0x6F07,
        parent: Some(id(0x7FFE)),
        record_len: 0x0D0C,
        record_count: 0x0F0E,
        typ: FileType::LinearFixed,
        sfi: 0x11,
        life_cycle: LifeCycle(0x12),
        arr: ArrRef::from_bytes(&[0x6F, 0x06, 0x02]).unwrap(),
        aid_len: 16,
        aid: *b"ABCDEFGHIJKLMNOP",
        shareable: true,
        last_record: 0x22,
        flags: NodeFlags::DF_LINK,
    };
    let b = n.encode();
    assert_eq!(&b[..24], &hex::decode("0102030405060708076ffe7f0c0d0e0f051112036f060210").unwrap()[..]);
    assert_eq!(&b[24..40], b"ABCDEFGHIJKLMNOP");
    assert_eq!(&b[40..], &[1, 0x22, 1, 0]);
    assert_eq!(Node::decode(&b), Some(n));
    // the MF: no parent (-1)
    let mf = Node { parent: None, ..n }.encode();
    assert_eq!(&mf[10..12], &[0xFF, 0xFF]);
    assert_eq!(Node::decode(&mf).unwrap().parent, None);
    // what no node can be
    for (off, v) in [(10, 0xFE), (16, 9), (19, 4), (23, 17)] {
        let mut x = mf;
        x[off] = v;
        assert_eq!(Node::decode(&x), None, "byte {off} = {v}");
    }
    let m = Manifest { magic: 0x3143_5346, generation: 1, rfu: 0, chunks: 9, total: 31672, crc: 0xCBF4_3926 };
    assert_eq!(hex::encode(m.encode()), "4653433101000900b87b00002639f4cb");
    assert_eq!(Manifest::decode(&m.encode()), m);
    assert_eq!(crc32(0, b"123456789"), 0xCBF4_3926);
    assert_eq!(crc32(crc32(0, b"1234"), b"56789"), 0xCBF4_3926);
    assert_eq!(Key::chunk(SlotId::new(3).unwrap(), 1, 0xA7).as_str(), "p3BA7");
    assert_eq!(Key::manifest(SlotId::new(0).unwrap()).as_str(), "p0F");
    assert_eq!(Key::legacy(SlotId::new(7).unwrap()).as_str(), "p7f");
    let mut b = Builder::new().unwrap();
    b.add(&Node { typ: FileType::Mf, size: 3, ..Node::default() }, 0xAB).unwrap();
    let im = b.finish().unwrap();
    assert_eq!(hex::encode(&im.to_bytes()[..16]), "55465331010001000300000000000000");
    assert_eq!(&im.to_bytes()[16 + NODE_SIZE..], &[0xAB; 3]);
}

#[test]
fn node_ids() {
    assert_eq!(NodeId::from_index(5usize).index(), 5);
    assert_eq!(u16::from(NodeId::from_index(7i32)), 7);
    // no index of an image
    for none in [NodeId::from_index(-1i32), NodeId::from_index(70_000usize)] {
        assert!(none.index() > NodeId::MAX_NODES);
    }
    let im = Image::empty(&EID).unwrap();
    assert!(im.node(NodeId::from_index(-1i32)).is_none() && im.content(NodeId::from_index(-1i32)).is_empty());
    assert_eq!(im.mf(), Some(id(0)));
    assert_eq!(
        im.iter().map(|(i, n)| (i.index(), n.fid)).collect::<std::vec::Vec<_>>(),
        [(0, 0x3F00), (1, 0x2FE2), (2, 0x2F00), (3, 0x2F06)]
    );
    assert_eq!(im[id(3)].arr.record(), Some((0x2F06, 1)));
    assert_eq!(ArrRef::from_bytes(&[1, 2]).unwrap().record(), None);
    assert!(ArrRef::from_bytes(&[1, 2, 3, 4]).is_none() && ArrRef::default().is_empty());
    assert!(LifeCycle(0x06).is_deactivated() && !LifeCycle(0x07).is_deactivated() && LifeCycle(0x0E).is_terminated());
    assert_eq!(FileType::from_descriptor(0x79), Some(FileType::BerTlv));
    assert_eq!(FileType::from_descriptor(0xB9), Some(FileType::Df));
    assert_eq!(FileType::from_descriptor(0x42), Some(FileType::LinearFixed));
    assert_eq!(FileType::from_descriptor(0x03), None);
}

#[test]
fn builder_pages_and_links() {
    let mut b = Builder::with_size_hint(100_000).unwrap();
    let mf = b.add(&Node { typ: FileType::Mf, fid: 0x3F00, ..Node::default() }, 0).unwrap();
    assert_eq!(mf, id(0));
    let mut ids = std::vec::Vec::new();
    for k in 0..21u16 {
        let size = if k == 7 { 9000 } else { 1000 };
        ids.push(
            b.add(
                &Node { typ: FileType::Transparent, fid: 0x6F00 + k, parent: Some(mf), size, ..Node::default() },
                k as u8,
            )
            .unwrap(),
        );
    }
    // 4 files per page; the large one a page of its own, the next one a new page
    assert_eq!(layout(b.image()), "0:4000,4000:3000,7000:9000,16000:4000,20000:4000,24000:4000,28000:1000");
    for (k, &i) in ids.iter().enumerate() {
        assert!(b.image().content(i).iter().all(|&x| x == k as u8));
    }
    b.content_mut(ids[3])[999] = 0xEE;
    let l = b.add(&Node { typ: FileType::Transparent, fid: 0x6FFF, parent: Some(mf), ..Node::default() }, 0).unwrap();
    b.link(l, ids[3]);
    assert_eq!(b.image().content(l)[999], 0xEE);
    assert!(b.image().same_content(l, ids[3]) && !b.image().same_content(l, ids[4]));
    assert!(b.image().same_content(mf, mf));
    assert_eq!(b.find_child(Some(mf), 0x6F05), Some(ids[5]));
    b.remove(ids[5]);
    assert_eq!(b.find_child(Some(mf), 0x6F05), None);
    assert_eq!(b.find_child(None, 0x3F00), Some(mf)); // the root
    let im = b.finish().unwrap();
    assert_eq!(layout(&im), "0:4000,4000:3000,7000:9000,16000:4000,20000:4000,24000:4000,28000:1000");
    assert_eq!(im.pages.last().unwrap().cap, 1000);
    // limits
    let mut b = Builder::new().unwrap();
    assert_eq!(b.add(&Node { size: 512 * 1024, ..Node::default() }, 0), Some(id(0)));
    assert!(b.add(&Node { size: 1, ..Node::default() }, 0).is_none() && b.failed());
    assert!(b.add(&Node::default(), 0).is_none());
    assert_eq!(b.finish().err(), Some(FsError::NoMemory));
    let mut b = Builder::new().unwrap();
    for _ in 0..NodeId::MAX_NODES {
        assert!(b.add(&Node::default(), 0).is_some());
    }
    assert!(b.add(&Node::default(), 0).is_none());
}

#[test]
fn empty_fs() {
    let im = Image::empty(&EID).unwrap();
    assert_eq!(im.len(), 4);
    let mut s = State::default();
    s.activate(im, None);
    let ic = s.find_child(id(0), 0x2FE2).unwrap();
    // ICCID 89 + EID digits 17..32 (4512345678901235) + Luhn (2), nibble-swapped
    assert_eq!(hex::encode(s.content(ic)), "985421436587092153f2");
    assert_eq!(s.find_child_sfi(id(0), 0x1E), s.find_child(id(0), 0x2F00));
    assert_eq!(s.content(s.find_child(id(0), 0x2F06).unwrap())[0], 0x80);
}

/// storage.txt: store / read / erase sequences, failed writes, power losses,
/// damaged storage; every result and the whole storage after each step as
/// the C core has them.
#[test]
fn storage_vectors() {
    let _c = crate::CCompat::on(); // the C core's vectors
    let text = std::fs::read_to_string(testdata("storage.txt")).unwrap();
    let tp = TestPlat::new();
    let mut images: BTreeMap<String, Image> = BTreeMap::new();
    let mut snaps: std::vec::Vec<BTreeMap<String, Vec<u8>>> = std::vec::Vec::new();
    let mut scenario = String::new();
    let mut checked = 0;
    for (ln, w, expect) in vector_lines(&text) {
        let num = |i: usize| -> i64 { w[i].parse().unwrap() };
        let slot = || SlotId::new(w[1].parse().unwrap()).unwrap();
        let res: String = match w[0] {
            "image" => {
                let im = named_image(w[1]);
                let b = im.to_bytes();
                assert_eq!(
                    (sha_hex(&b), b.len().to_string(), layout(&im)),
                    (w[2].to_string(), w[3].to_string(), w[4].to_string()),
                    "image {}",
                    w[1]
                );
                images.insert(w[1].to_string(), im);
                continue;
            }
            "scenario" => {
                scenario = w[1..].join(" ");
                tp.st().data.clear();
                continue;
            }
            "state" => {
                assert_eq!(tp.st().state(), w[1..].join(" "), "{scenario}: line {ln}");
                checked += 1;
                continue;
            }
            "store" => match store(&tp, &images[w[1]], SlotId::new(w[2].parse().unwrap()).unwrap()) {
                Ok(()) => "0".into(),
                Err(_) => "-1".into(),
            },
            "read" => match read_from(&tp, slot()) {
                Ok(im) => format!("0 {} {}", sha_hex(&im.to_bytes()), layout(&im)),
                Err(_) => "-1".into(),
            },
            "erase" => {
                erase_in(&tp, slot()).unwrap();
                "-".into()
            }
            "stored_legacy" => u8::from(stored_legacy_in(&tp, slot())).to_string(),
            "convert" => match read_from(&tp, slot()) {
                Ok(im) => format!("0 {}", if store(&tp, &im, slot()).is_ok() { 0 } else { -1 }),
                Err(_) => "-1 -".into(),
            },
            "legacy" => {
                tp.st().data.insert(format!("p{}f", w[1]), images[w[2]].to_bytes());
                "-".into()
            }
            "legacy_patch" => {
                let mut b = images[w[2]].to_bytes();
                let off = num(3) as usize;
                let p = hex::decode(w[4]).unwrap();
                b[off..off + p.len()].copy_from_slice(&p);
                tp.st().data.insert(format!("p{}f", w[1]), b);
                "-".into()
            }
            "blob_nodes" => {
                let n = num(2) as usize;
                let mut b = std::vec::Vec::new();
                b.extend_from_slice(&IMAGE_MAGIC.to_le_bytes());
                b.extend_from_slice(&IMAGE_VERSION.to_le_bytes());
                b.extend_from_slice(&(n as u16).to_le_bytes());
                b.extend_from_slice(&[0; 8]);
                let x = Node { typ: FileType::Transparent, ..Node::default() }.encode();
                for _ in 0..n {
                    b.extend_from_slice(&x);
                }
                tp.st().data.insert(format!("p{}f", w[1]), b);
                "-".into()
            }
            "put" => {
                let v = if w[2] == "-" { std::vec::Vec::new() } else { hex::decode(w[2]).unwrap() };
                tp.st().data.insert(w[1].to_string(), v);
                "-".into()
            }
            "del" => {
                tp.st().data.remove(w[1]);
                "-".into()
            }
            "flip" => {
                let mut s = tp.st();
                let v = s.data.get_mut(w[1]).unwrap();
                v[num(2) as usize] ^= num(3) as u8;
                "-".into()
            }
            "trunc" => {
                let mut s = tp.st();
                s.data.get_mut(w[1]).unwrap().truncate(num(2) as usize);
                "-".into()
            }
            "failwrite" => {
                tp.st().fail_write = num(1) as u32;
                "-".into()
            }
            "crash" => {
                tp.st().crash = num(1);
                "-".into()
            }
            "snap" => {
                let d = tp.st().data.clone();
                snaps.push(d);
                "-".into()
            }
            "restore" => {
                tp.st().data = snaps.pop().unwrap();
                "-".into()
            }
            op => panic!("line {ln}: {op}"),
        };
        assert_eq!(Some(res.as_str()), expect, "{scenario}: line {ln}: {}", w.join(" "));
        checked += 1;
    }
    assert!(checked > 1500, "{checked}");
}

/// The storage as the C firmware wrote it (slot 0: image A, slot 1: image B
/// stored twice, so in generation B) is read, and the Rust code writes the
/// same bytes.
#[test]
fn c_written_storage() {
    let _c = crate::CCompat::on(); // the C core's vectors
    let raw = std::fs::read(testdata("c_nvs.bin")).unwrap();
    let tp = TestPlat::new();
    let mut o = 0;
    while o < raw.len() {
        let kl = raw[o] as usize;
        let k = core::str::from_utf8(&raw[o + 1..o + 1 + kl]).unwrap().to_string();
        o += 1 + kl;
        let vl = u32::from_le_bytes(raw[o..o + 4].try_into().unwrap()) as usize;
        tp.st().data.insert(k, raw[o + 4..o + 4 + vl].to_vec());
        o += 4 + vl;
    }
    let c = tp.st().data.clone();
    assert!(c.contains_key("p0F") && c.contains_key("p0A07") && c.contains_key("p1B02") && !c.contains_key("p1A00"));
    let a = read_from(&tp, SlotId::new(0).unwrap()).unwrap();
    let b = read_from(&tp, SlotId::new(1).unwrap()).unwrap();
    assert_eq!(a.to_bytes(), named_image("A").to_bytes());
    assert_eq!(b.to_bytes(), named_image("B").to_bytes());
    let mut s = State::default();
    s.activate(a, SlotId::new(0));
    assert_eq!(s.slot, SlotId::new(0));
    let mf = s.mf().unwrap();
    assert!(s.find_child(mf, 0x2FE2).is_some());
    let tp2 = TestPlat::new();
    store(&tp2, &s, SlotId::new(0).unwrap()).unwrap();
    store(&tp2, &b, SlotId::new(1).unwrap()).unwrap();
    store(&tp2, &b, SlotId::new(1).unwrap()).unwrap();
    assert_eq!(tp2.st().data, c);
    // a chunk longer than a chunk (never written): refused
    tp2.st().data.get_mut("p0A00").unwrap().push(0);
    assert!(read_from(&tp2, SlotId::new(0).unwrap()).is_err());
}

/// fcp.txt: the FCP of every node of images A, B and E.
#[test]
fn fcp_vectors() {
    let _c = crate::CCompat::on(); // the C core's vectors
    let text = std::fs::read_to_string(testdata("fcp.txt")).unwrap();
    let mut images: BTreeMap<String, Image> = BTreeMap::new();
    let mut n = 0;
    for (ln, w, expect) in vector_lines(&text) {
        assert_eq!(w[0], "fcp");
        let im = images.entry(w[1].to_string()).or_insert_with(|| named_image(w[1]));
        let node = id(w[2].parse().unwrap());
        let max: usize = w[3].parse().unwrap();
        let psdo = w[4];
        let f = im.fcp(
            node,
            0x71,
            |_| match psdo {
                "-" => panic!("line {ln}: no PS_DO expected"),
                "empty" => std::vec::Vec::new(),
                h => hex::decode(h).unwrap(),
            },
            max,
        );
        let got = if f.is_empty() { "-".to_string() } else { hex::encode(&f) };
        assert_eq!(Some(got.as_str()), expect, "line {ln}");
        n += 1;
    }
    assert!(n > 600);
}

fn find_path(s: &Image, path: &[u16]) -> Option<NodeId> {
    let mut cur = s.nodes.iter().rposition(|x| x.typ == FileType::Mf).map(id);
    for &fid in &path[1..] {
        let parent = cur?;
        cur = s.nodes.iter().rposition(|x| x.parent == Some(parent) && x.fid == fid && x.typ != FileType::None).map(id);
    }
    cur
}

/// SAIP file systems (and GFM links) built into images.
#[test]
fn saip_images_lookups() {
    for name in ["TS48v5_SAIP2.3_NoBERTLV", "TS48v4_SAIP2.3_BERTLV", "TS48v5_SAIP2.1A_NoBERTLV"] {
        let upp = package(name);
        let hdr = crate::tlv::Tlv::parse(&upp).unwrap();
        let iccid: [u8; 10] = core::array::from_fn(|i| hdr.find(Tag(0x83)).unwrap().val[i].rotate_left(4));
        let mut s = State::default();
        s.activate(crate::saip::build_fs(&upp, Some(&iccid)).unwrap(), SlotId::new(0));
        let csim = s.find_adf(&hex::decode("A0000003431002").unwrap()).unwrap();
        let usim = s.find_adf(&hex::decode("A0000000871002").unwrap()).unwrap();
        let imsi_m = s.find_child(csim, 0x6F22).unwrap();
        assert_eq!(s[imsi_m].size, 10, "{name}");
        let cy = s.find_child(csim, 0x6F21).unwrap();
        assert_eq!(s[cy].typ, FileType::Cyclic);
        assert!(s.find_child(csim, 0x6F3C).is_some()); // EF.SMS from OPT-CSIM
        let ic = find_path(&s, &[0x3F00, 0x2FE2]).unwrap();
        assert_eq!(s.content(ic), iccid);
        assert!(find_path(&s, &[0x3F00, 0x2F00]).is_some());
        let imsi = s.find_child(usim, 0x6F07).unwrap();
        assert_eq!(s[imsi].size, 9);
        assert!(s.find_child(usim, 0x6F38).is_some());
        assert_eq!(s.app_of(imsi), Some(usim));
        assert_eq!(s.app_of(ic), s.app_of(id(0)));
        assert_eq!(s.find_child(usim, FID_INT_AKA), None); // hidden from the terminal
        let aka = s.find(|x| x.typ == FileType::Internal && x.fid == FID_INT_AKA).unwrap();
        assert!([1, 3].contains(&s.content(aka)[0]));
        assert_eq!(s.find_adf(&[0xA0, 0, 0]), None);
        let sfi = s[imsi].sfi;
        assert!(sfi == 0 || s.find_child_sfi(usim, sfi) == Some(imsi));
    }
    let upp = package("SAIP2.1_gfmsuci");
    let mut s = State::default();
    s.activate(crate::saip::build_fs(&upp, None).unwrap(), SlotId::new(1));
    let mf = s.mf().unwrap();
    let adf = s.find(|x| x.typ == FileType::Adf && x.aid[6] == 0x02).unwrap();
    let (am, au) = (s.find_child(mf, 0x2F06).unwrap(), s.find_child(adf, 0x6F06).unwrap());
    let (a, b) = (s[au], s[am]);
    assert!(a.offset == b.offset && a.size == b.size && a.typ == FileType::LinearFixed && a.record_len == b.record_len);
    assert!(s.same_content(am, au));
    s.content_mut(am)[0] ^= 0xFF;
    assert_eq!(s.content(au), s.content(am));
    s.unload();
    assert_eq!((s.len(), s.slot), (0, None));
}

/// review: an erase that fails stops the erase of a generation there, so the
/// chunks left are a run from chunk 0 that the next erase finds (before, the
/// chunks below were erased and the failed one was left over for good)
#[test]
fn failed_erase_keeps_the_run() {
    let tp = TestPlat::new();
    let slot = SlotId::new(4).unwrap();
    let im = named_image("A");
    assert!(im.image_size() > 2 * super::storage::CHUNK_SIZE, "three chunks or more");
    store(&tp, &im, slot).unwrap();
    let chunks =
        |tp: &TestPlat| tp.st().data.keys().filter(|k| k.starts_with("p4A")).cloned().collect::<std::vec::Vec<_>>();
    let all = chunks(&tp);
    assert!(all.len() >= 3);
    tp.st().fail_erase = Some(Key::chunk(slot, 0, 1).as_str().to_string());
    erase_in(&tp, slot).unwrap();
    assert_eq!(chunks(&tp), all[..2], "chunks 0 and 1 stay, the ones above went");
    tp.st().fail_erase = None;
    erase_in(&tp, slot).unwrap();
    assert!(tp.st().data.is_empty(), "the next erase finds the rest");
}

/// review: an erase whose erase of what names the image (the manifest, the
/// blob of earlier firmware) fails stops there: the slot reads as it was,
/// never as a manifest without its chunks (before, the chunks went)
#[test]
fn failed_manifest_erase_keeps_the_image() {
    let tp = TestPlat::new();
    let slot = SlotId::new(4).unwrap();
    let im = named_image("A");
    store(&tp, &im, slot).unwrap();
    let before = tp.st().data.clone();
    for key in [Key::manifest(slot), Key::legacy(slot)] {
        tp.st().fail_erase = Some(key.as_str().to_string());
        assert!(erase_in(&tp, slot).is_err());
        assert_eq!(tp.st().data, before, "nothing erased");
        assert_eq!(read_from(&tp, slot).unwrap().to_bytes(), im.to_bytes());
    }
    tp.st().fail_erase = None;
    assert!(erase_in(&tp, slot).is_ok());
    assert!(tp.st().data.is_empty());
}

/// review: the parent chains are walked once each (a deep chain of DFs does
/// not take quadratic time at start-up); a cycle is still found at its first node
#[test]
fn parent_chains_walked_once() {
    let n = NodeId::MAX_NODES;
    let mut nodes: std::vec::Vec<Node> =
        (0..n).map(|i| Node { typ: FileType::Df, parent: i.checked_sub(1).map(id), ..Node::default() }).collect();
    let t = std::time::Instant::now();
    assert!(super::storage::nodes_valid(&nodes, 0, None));
    assert!(t.elapsed() < std::time::Duration::from_secs(2), "{:?}", t.elapsed());
    nodes[5].parent = Some(id(7)); // 5 -> 7 -> 6 -> 5
    assert!(!super::storage::nodes_valid(&nodes, 0, None));
}

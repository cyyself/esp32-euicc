//! The stored file system image of a profile slot.
//!
//! The image ([`Image::for_each_part`]) is cut into chunks of [`CHUNK_SIZE`]
//! bytes (keys "p<slot><A|B><2 hex digits>"), and a manifest ("p<slot>F":
//! generation, chunks, length, CRC) written last makes a rewrite atomic: the
//! other generation is kept until the manifest names the new one.  An image
//! stored by earlier firmware as one blob ("p<slot>f") is read as well and
//! converted at start-up.

use alloc::vec::Vec;

use super::{try_bytes, FileType, FsError, Image, Node, NodeId, Page, HEADER_SIZE, IMAGE_MAGIC, NODE_SIZE, PAGE_SIZE};
use crate::layout;
use crate::loge;
use crate::platform::{plat, Platform, StorageError};
use crate::rsp::profiles::SlotId;

/// A storage chunk.
pub(super) const CHUNK_SIZE: usize = 4000;
/// The most chunks of an image (two hex digits in the key).
const MAX_CHUNKS: usize = 255;
/// "FSC1"
const MANIFEST_MAGIC: u32 = 0x3143_5346;
const MANIFEST_SIZE: usize = 16;

/// The manifest of a slot's image (16 bytes, little-endian).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct Manifest {
    pub(super) magic: u32,
    /// the generation of the chunks: 0 "p<slot>A..", 1 "p<slot>B.."
    pub(super) generation: u8,
    pub(super) rfu: u8,
    pub(super) chunks: u16,
    /// bytes of the image
    pub(super) total: u32,
    /// CRC-32 of the image
    pub(super) crc: u32,
}

impl Manifest {
    pub(super) fn encode(&self) -> [u8; MANIFEST_SIZE] {
        let mut w = layout::Writer::with_capacity(MANIFEST_SIZE);
        w.u32(self.magic).u8(self.generation).u8(self.rfu).u16(self.chunks).u32(self.total).u32(self.crc);
        w.into_array()
    }

    pub(super) fn decode(b: &[u8; MANIFEST_SIZE]) -> Manifest {
        Self::read(&mut layout::Reader::new(b)).unwrap_or_default() // (the array holds every field)
    }

    fn read(r: &mut layout::Reader<'_>) -> Option<Manifest> {
        Some(Manifest {
            magic: r.u32()?,
            generation: r.u8()?,
            rfu: r.u8()?,
            chunks: r.u16()?,
            total: r.u32()?,
            crc: r.u32()?,
        })
    }

    /// One that names a stored image.
    fn is_valid(&self) -> bool {
        self.magic == MANIFEST_MAGIC
            && self.generation < 2
            && self.chunks as usize <= MAX_CHUNKS
            && self.total as usize >= HEADER_SIZE
    }
}

/// A storage key of at most 5 characters.
pub(super) struct Key {
    bytes: [u8; 5],
    len: usize,
}

impl Key {
    pub(super) fn as_str(&self) -> &str {
        core::str::from_utf8(&self.bytes[..self.len]).unwrap_or("")
    }

    fn slot_char(slot: SlotId) -> u8 {
        b'0' + u8::from(slot)
    }

    /// "p<slot>F"
    pub(super) fn manifest(slot: SlotId) -> Key {
        Key { bytes: [b'p', Key::slot_char(slot), b'F', 0, 0], len: 3 }
    }

    /// "p<slot>f": the image as earlier firmware stored it
    pub(super) fn legacy(slot: SlotId) -> Key {
        Key { bytes: [b'p', Key::slot_char(slot), b'f', 0, 0], len: 3 }
    }

    /// "p<slot><A|B><index, 2 hex digits>"
    pub(super) fn chunk(slot: SlotId, generation: u8, index: usize) -> Key {
        const HEX: &[u8; 16] = b"0123456789ABCDEF";
        let digits = [HEX[(index >> 4) & 15], HEX[index & 15]];
        Key { bytes: [b'p', Key::slot_char(slot), b'A' + generation, digits[0], digits[1]], len: 5 }
    }
}

/// CRC-32 (IEEE 802.3, reflected), continued from `crc`.
pub(super) fn crc32(crc: u32, data: &[u8]) -> u32 {
    const POLY: u32 = 0xEDB8_8320;
    let mut c = !crc;
    for &b in data {
        c ^= u32::from(b);
        for _ in 0..8 {
            c = (c >> 1) ^ (POLY & 0u32.wrapping_sub(c & 1));
        }
    }
    !c
}

fn read_manifest(p: &dyn Platform, slot: SlotId) -> Option<Manifest> {
    let mut b = [0u8; MANIFEST_SIZE];
    if p.storage_read(Key::manifest(slot).as_str(), &mut b) != Some(MANIFEST_SIZE) {
        return None;
    }
    Some(Manifest::decode(&b)).filter(Manifest::is_valid)
}

fn key_exists(p: &dyn Platform, k: &Key) -> bool {
    p.storage_read(k.as_str(), &mut []).is_some_and(|n| n > 0)
}

/// Erase the chunks from `from` on of a generation, as long as they exist.
/// Chunks are written in order and erased from the last one down, so they
/// always form a run from..x that an interrupted erase leaves for the next
/// one to find; an erase that fails stops there, for the same reason.
fn erase_chunks(p: &dyn Platform, slot: SlotId, generation: u8, from: usize) {
    let mut end = from;
    while end <= MAX_CHUNKS && key_exists(p, &Key::chunk(slot, generation, end)) {
        end += 1;
    }
    for i in (from..end).rev() {
        if p.storage_erase(Key::chunk(slot, generation, i).as_str()).is_err() {
            break; // the chunks below it stay: the run is intact for the next erase
        }
    }
}

/// Writes an image as the chunks of one generation.
struct Writer<'a> {
    p: &'a dyn Platform,
    slot: SlotId,
    generation: u8,
    /// chunks written
    chunks: usize,
    buf: Vec<u8>,
    crc: u32,
    total: u32,
}

impl Writer<'_> {
    fn flush(&mut self) -> Result<(), FsError> {
        if self.buf.is_empty() {
            return Ok(());
        }
        if self.chunks >= MAX_CHUNKS {
            return Err(FsError::NoMemory);
        }
        let written = self.p.storage_write(Key::chunk(self.slot, self.generation, self.chunks).as_str(), &self.buf);
        self.chunks += 1;
        self.buf.clear();
        written.map_err(|_| FsError::Storage)
    }

    fn put(&mut self, data: &[u8]) -> Result<(), FsError> {
        self.crc = crc32(self.crc, data);
        self.total = self.total.wrapping_add(data.len() as u32);
        let mut data = data;
        while !data.is_empty() {
            let k = (CHUNK_SIZE - self.buf.len()).min(data.len());
            self.buf.extend_from_slice(&data[..k]);
            data = &data[k..];
            if self.buf.len() == CHUNK_SIZE {
                self.flush()?;
            }
        }
        Ok(())
    }

    /// The image's chunks; the manifest that names them.
    fn write(&mut self, im: &Image) -> Result<Manifest, FsError> {
        let mut r = Ok(());
        im.for_each_part(|part| {
            if r.is_ok() {
                r = self.put(part);
            }
        });
        r?;
        self.flush()?;
        let generation = self.generation;
        Ok(Manifest {
            magic: MANIFEST_MAGIC,
            generation,
            rfu: 0,
            chunks: self.chunks as u16,
            total: self.total,
            crc: self.crc,
        })
    }
}

/// Store `im` as slot's image in the storage of `p`.
pub(super) fn store(p: &dyn Platform, im: &Image, slot: SlotId) -> Result<(), FsError> {
    let generation = match read_manifest(p, slot) {
        Some(old) => u8::from(old.generation == 0),
        None => {
            // no readable manifest: never overwrite the only generation there
            // is (a manifest that could not be read this once may still name it)
            let a = key_exists(p, &Key::chunk(slot, 0, 0));
            u8::from(a && !key_exists(p, &Key::chunk(slot, 1, 0)))
        }
    };
    let mut buf = Vec::new();
    buf.try_reserve_exact(CHUNK_SIZE).map_err(|_| FsError::NoMemory)?;
    let mut w = Writer { p, slot, generation, chunks: 0, buf, crc: 0, total: 0 };
    let written = w.write(im);
    drop(w);
    let m = written.and_then(|m| {
        p.storage_write(Key::manifest(slot).as_str(), &m.encode()).map(|()| m).map_err(|_| FsError::Storage)
    });
    let m = match m {
        Ok(m) => m,
        Err(e) => {
            // not referenced: the manifest still names the old generation
            erase_chunks(p, slot, generation, 0);
            return Err(e);
        }
    };
    // from here the new image is the stored one: the rest goes
    erase_chunks(p, slot, generation, m.chunks as usize); // longer leftovers of this generation
    erase_chunks(p, slot, 1 - generation, 0);
    let k = Key::legacy(slot);
    if key_exists(p, &k) {
        let _ = p.storage_erase(k.as_str());
    }
    Ok(())
}

/// An image of earlier firmware (one blob) is stored for slot, and no chunked one.
pub(crate) fn stored_legacy(slot: SlotId) -> bool {
    stored_legacy_in(plat(), slot)
}

pub(super) fn stored_legacy_in(p: &dyn Platform, slot: SlotId) -> bool {
    read_manifest(p, slot).is_none() && key_exists(p, &Key::legacy(slot))
}

/// Remove slot's stored image (any form).  What names an image goes first,
/// then the chunks: interrupted, the slot reads either as it was or as
/// absent, never as a manifest without its chunks.  Err if what names the
/// image could not be erased: nothing else was (the slot reads as it was);
/// chunks left by a failed erase of a chunk are found by the next erase.
pub(crate) fn erase(slot: SlotId) -> Result<(), StorageError> {
    erase_in(plat(), slot)
}

pub(super) fn erase_in(p: &dyn Platform, slot: SlotId) -> Result<(), StorageError> {
    p.storage_erase(Key::legacy(slot).as_str())?;
    p.storage_erase(Key::manifest(slot).as_str())?;
    erase_chunks(p, slot, 0, 0);
    erase_chunks(p, slot, 1, 0);
    Ok(())
}

/// Reads a stored image: chunk by chunk, or the whole blob of earlier firmware.
struct Reader<'a> {
    p: &'a dyn Platform,
    slot: SlotId,
    generation: u8,
    /// the next chunk
    chunk: usize,
    chunks: usize,
    /// a chunk, or the whole image of earlier firmware
    buf: Vec<u8>,
    len: usize,
    pos: usize,
    whole: bool,
    crc: u32,
}

impl Reader<'_> {
    /// Fill `d` with the next bytes of the image.
    fn read_exact(&mut self, d: &mut [u8]) -> Result<(), FsError> {
        let mut o = 0;
        while o < d.len() {
            if self.pos == self.len {
                if self.whole || self.chunk >= self.chunks {
                    return Err(FsError::Corrupt);
                }
                let k = Key::chunk(self.slot, self.generation, self.chunk);
                self.chunk += 1;
                let got = match self.p.storage_read(k.as_str(), &mut self.buf[..CHUNK_SIZE]) {
                    Some(n) if n > 0 => n,
                    _ => return Err(FsError::Corrupt),
                };
                if got > CHUNK_SIZE {
                    return Err(FsError::Corrupt); // a chunk longer than a chunk: never written
                }
                self.len = got;
                self.pos = 0;
            }
            let k = (self.len - self.pos).min(d.len() - o);
            d[o..o + k].copy_from_slice(&self.buf[self.pos..self.pos + k]);
            self.crc = crc32(self.crc, &d[o..o + k]);
            self.pos += k;
            o += k;
        }
        Ok(())
    }
}

/// The nodes are an image's: their contents in the content part, their
/// parents nodes, record EFs of a geometry the record commands support, and
/// every parent chain ending (the walks to the MF rely on it).  `undecodable`:
/// the first node that was no node record at all.
pub(super) fn nodes_valid(nodes: &[Node], data_len: u32, undecodable: Option<usize>) -> bool {
    let n = nodes.len();
    for (i, x) in nodes.iter().enumerate() {
        let mut bad = undecodable == Some(i)
            || u64::from(x.offset) + u64::from(x.size) > u64::from(data_len)
            || x.parent.is_some_and(|p| p.index() >= n);
        if x.typ.has_records() {
            // the geometry the record commands rely on
            bad |= x.record_len == 0
                || x.record_len > 255
                || x.record_count == 0
                || x.record_count > 254
                || u32::from(x.record_len) * u32::from(x.record_count) != x.size
                || (x.typ == FileType::Cyclic && u16::from(x.last_record) >= x.record_count);
        }
        if bad {
            loge!("corrupt file system node {}", i);
            return false;
        }
    }
    // a walk ends at a node whose chain is known to end: each chain is walked
    // once, not once per node below it (without the memory: every chain whole)
    let mut ends: Vec<bool> = Vec::new();
    let memo = ends.try_reserve_exact(n).is_ok();
    if memo {
        ends.resize(n, false);
    }
    let known_to_end = |ends: &[bool], q: NodeId| ends.get(q.index()).copied().unwrap_or(false);
    for (i, x) in nodes.iter().enumerate() {
        let mut p = x.parent;
        let mut hops = 0;
        while let Some(q) = p.filter(|&q| hops < n && !known_to_end(&ends, q)) {
            hops += 1;
            p = nodes[q.index()].parent;
        }
        if p.is_some_and(|q| !known_to_end(&ends, q)) {
            loge!("corrupt file system: node {} in a parent cycle", i);
            return false;
        }
        if memo {
            let mut k = Some(i);
            while let Some(j) = k.filter(|&j| !ends[j]) {
                ends[j] = true;
                k = nodes[j].parent.map(NodeId::index);
            }
        }
    }
    true
}

/// The page cuts over the content: only where no file spans the cut, of
/// about [`PAGE_SIZE`] bytes.  (start, len) of each page.
fn page_cuts(nodes: &[Node], data_len: u32) -> Option<Vec<(u32, u32)>> {
    // the files with content by offset (16-bit indices: an image has at most
    // NodeId::MAX_NODES nodes)
    let mut order: Vec<u16> = Vec::new();
    order.try_reserve_exact(nodes.len()).ok()?;
    order.extend((0..nodes.len()).filter(|&i| nodes[i].size != 0).map(|i| i as u16));
    // by offset, then by index: the order of a stable sort (as glibc's qsort, a
    // merge sort), without the scratch memory a stable sort allocates
    order.sort_unstable_by_key(|&i| (nodes[i as usize].offset, i));
    let mut cuts = Vec::new();
    let (mut start, mut cover) = (0u32, 0u32);
    for j in 0..=order.len() {
        let (off, end) = match order.get(j).map(|&i| &nodes[i as usize]) {
            Some(x) => (x.offset, x.offset + x.size),
            None => (data_len, data_len),
        };
        let last = j == order.len();
        if last || (off >= cover && cover > start && end - start > PAGE_SIZE) {
            let page_end = if last { data_len } else { cover };
            if page_end > start {
                cuts.try_reserve(1).ok()?;
                cuts.push((start, page_end - start));
            }
            start = page_end;
        }
        cover = cover.max(end);
    }
    Some(cuts)
}

/// Pages over the content, cut only where no file spans the cut; then read into them.
fn read_pages(r: &mut Reader<'_>, im: &mut Image) -> Result<(), FsError> {
    let n = im.nodes.len();
    if n == 0 || n > NodeId::MAX_NODES {
        return Err(FsError::Corrupt);
    }
    let cuts = page_cuts(&im.nodes, im.data_len).ok_or(FsError::NoMemory)?;
    im.pages.try_reserve_exact(cuts.len().max(1)).map_err(|_| FsError::NoMemory)?;
    for &(start, len) in &cuts {
        let mut buf = try_bytes(len as usize).ok_or(FsError::NoMemory)?;
        r.read_exact(&mut buf)?;
        im.pages.push(Page { buf, start, cap: len });
    }
    // each node's content: in the page holding its first byte (files never span pages)
    if im.nodes.iter().all(|x| x.size == 0 || im.locate(x.offset, x.size).is_some()) {
        Ok(())
    } else {
        Err(FsError::Corrupt)
    }
}

/// Read slot's stored image.
pub(crate) fn read(slot: SlotId) -> Result<Image, FsError> {
    read_from(plat(), slot)
}

pub(super) fn read_from(p: &dyn Platform, slot: SlotId) -> Result<Image, FsError> {
    let manifest = read_manifest(p, slot);
    let mut r =
        Reader { p, slot, generation: 0, chunk: 0, chunks: 0, buf: Vec::new(), len: 0, pos: 0, whole: false, crc: 0 };
    let total = match manifest {
        Some(m) => {
            r.generation = m.generation;
            r.chunks = m.chunks as usize;
            r.buf = try_bytes(CHUNK_SIZE).ok_or(FsError::NoMemory)?;
            u64::from(m.total)
        }
        None => {
            // one blob, as earlier firmware stored it
            let k = Key::legacy(slot);
            let l = match p.storage_read(k.as_str(), &mut []) {
                Some(l) if l > HEADER_SIZE => l,
                _ => return Err(FsError::NotStored),
            };
            r.buf = try_bytes(l).ok_or(FsError::NoMemory)?;
            if p.storage_read(k.as_str(), &mut r.buf) != Some(l) {
                return Err(FsError::Corrupt);
            }
            r.len = l;
            r.whole = true;
            l as u64
        }
    };
    let mut h = [0u8; HEADER_SIZE];
    let header_read = r.read_exact(&mut h);
    let magic = u32::from_le_bytes([h[0], h[1], h[2], h[3]]);
    let n = u16::from_le_bytes([h[6], h[7]]) as usize;
    let data_len = u32::from_le_bytes([h[8], h[9], h[10], h[11]]);
    if header_read.is_err()
        || magic != IMAGE_MAGIC
        || n == 0
        || HEADER_SIZE as u64 + n as u64 * NODE_SIZE as u64 + u64::from(data_len) != total
    {
        loge!("invalid file system image (slot {})", slot);
        return Err(FsError::Corrupt);
    }
    let mut im = Image { data_len, ..Image::default() };
    im.nodes.try_reserve_exact(n).map_err(|_| FsError::NoMemory)?;
    let mut undecodable = None;
    for i in 0..n {
        let mut b = [0u8; NODE_SIZE];
        r.read_exact(&mut b)?;
        im.nodes.push(Node::decode(&b).unwrap_or_else(|| {
            undecodable.get_or_insert(i);
            Node::default()
        }));
    }
    if !nodes_valid(&im.nodes, im.data_len, undecodable) {
        return Err(FsError::Corrupt);
    }
    read_pages(&mut r, &mut im)?;
    if let Some(m) = manifest {
        if r.crc != m.crc {
            loge!("file system image of slot {}: CRC mismatch", slot);
            return Err(FsError::Corrupt);
        }
    }
    Ok(im)
}

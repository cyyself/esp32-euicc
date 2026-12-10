//! UICC file system (ETSI TS 102 221) of a profile.
//!
//! A file system image is the byte stream
//!   header (16 bytes) | node[n] (44 bytes each) | content (data_len bytes)
//! where each node's offset and size are its content's place in the content
//! part.  It is built once at profile installation ([`crate::saip`] with a
//! [`Builder`]), stored in persistent storage ([`storage`]) and read into RAM
//! when the profile is enabled.  Updates by the terminal modify the content in
//! place; the image is written back after a debounce.
//!
//! In RAM no part needs one large block (internal RAM of a board without
//! PSRAM is fragmented): the nodes are one array, the content is held in pages
//! of up to [`PAGE_SIZE`] bytes, each a run of whole files (a larger file a
//! page of its own); a node's content is found through its offset in the page
//! holding that offset (a link has its target's offset, so it shares the
//! content).
//!
//! The image of the enabled profile is [`State`], which dereferences to its
//! [`Image`]: `self.fs.content(id)`, `self.fs.find_child(df, fid)`.  Nodes are
//! named by [`NodeId`].

mod builder;
mod fcp;
mod storage;
#[cfg(test)]
mod tests;
#[cfg(test)]
pub(crate) mod testutil;

use alloc::vec::Vec;
use core::fmt;
use core::ops::{Deref, DerefMut, Index, IndexMut};

use crate::layout::{Reader, Writer};
use crate::platform::plat;
use crate::rsp::profiles::SlotId;

pub(crate) use builder::Builder;
pub(crate) use fcp::{descriptor, tag};
pub(crate) use storage::{erase, read, stored_legacy};

/// File identifiers of TS 102 221 (13) and of the internal files of a profile.
pub(crate) mod fid {
    /// the MF
    pub(crate) const MF: u16 = 0x3F00;
    /// EF.ICCID (TS 102 221 13.2)
    pub(crate) const ICCID: u16 = 0x2FE2;
    /// EF.DIR (TS 102 221 13.1)
    pub(crate) const DIR: u16 = 0x2F00;
    /// EF.ARR at the MF (TS 102 221 13.4)
    pub(crate) const ARR_MF: u16 = 0x2F06;
    /// EF.ARR of a DF or an ADF
    pub(crate) const ARR_DF: u16 = 0x6F06;
}

/// The AKA parameters of a NAA (`AkaParams`), internal file of its ADF.
pub(crate) const FID_INT_AKA: u16 = 0xFF01;
/// The PIN table (`PinTable`), internal file of the MF.
pub(crate) const FID_INT_PINS: u16 = 0xFF02;
/// The OTA (SCP80) keys and RFM instances of the profile, internal file of the MF.
pub(crate) const FID_INT_OTA: u16 = 0xFF03;
/// SAIP authCounterMax: max (3 bytes) || count (3 bytes), internal file of the MF.
pub(crate) const FID_INT_AUTHCNT: u16 = 0xFF04;

/// The size of a content page in RAM (a larger file has a page of its own).
pub(crate) const PAGE_SIZE: u32 = 4096;

/// The size of a stored node (its [`Node::encode`]).
pub(crate) const NODE_SIZE: usize = 44;

/// A node of a file system image: its index in the node array.
///
/// The stored image keeps node indices in 16 bits (a parent as an `i16`,
/// -1 for none), so an image has at most [`NodeId::MAX_NODES`] nodes.  Any
/// id may be given to the lookups of an [`Image`]: one that names none of its
/// nodes finds nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct NodeId(u16);

impl NodeId {
    /// The most nodes an image has.
    pub(crate) const MAX_NODES: usize = i16::MAX as usize;

    /// The id of node `index` of an image (whose indices all fit, see
    /// [`MAX_NODES`](Self::MAX_NODES)).
    fn at(index: usize) -> NodeId {
        NodeId(index as u16)
    }

    /// The id of node `index`: an index that no image has (a negative one,
    /// which the stored journal entries and the Java Card file contexts use
    /// for none) gives an id that names no node.
    pub(crate) fn from_index<T: TryInto<u16>>(index: T) -> NodeId {
        NodeId(index.try_into().unwrap_or(u16::MAX))
    }

    /// The node's index in the node array.
    pub(crate) const fn index(self) -> usize {
        self.0 as usize
    }
}

impl From<NodeId> for u16 {
    fn from(id: NodeId) -> u16 {
        id.0
    }
}

/// The type of a file (and of the nodes that are no file), as stored in the
/// image.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum FileType {
    /// no file: a node replaced during the installation (node indices stay)
    #[default]
    None = 0,
    Mf = 1,
    Df = 2,
    Adf = 3,
    /// transparent EF
    Transparent = 4,
    /// linear fixed EF
    LinearFixed = 5,
    /// cyclic EF
    Cyclic = 6,
    /// BER-TLV EF
    BerTlv = 7,
    /// internal (hidden) data of the card: NAA keys, PINs, OTA keys
    Internal = 8,
}

impl FileType {
    pub(crate) fn from_u8(v: u8) -> Option<FileType> {
        Some(match v {
            0 => FileType::None,
            1 => FileType::Mf,
            2 => FileType::Df,
            3 => FileType::Adf,
            4 => FileType::Transparent,
            5 => FileType::LinearFixed,
            6 => FileType::Cyclic,
            7 => FileType::BerTlv,
            8 => FileType::Internal,
            _ => return None,
        })
    }

    /// The MF, a DF or an ADF.
    pub(crate) fn is_df(self) -> bool {
        matches!(self, FileType::Mf | FileType::Df | FileType::Adf)
    }

    /// An EF the terminal can address (transparent, record or BER-TLV).
    pub(crate) fn is_ef(self) -> bool {
        matches!(self, FileType::Transparent | FileType::LinearFixed | FileType::Cyclic | FileType::BerTlv)
    }

    /// A linear fixed or cyclic EF (of records).
    pub(crate) fn has_records(self) -> bool {
        matches!(self, FileType::LinearFixed | FileType::Cyclic)
    }
}

/// The life cycle status integer of a file (LCSI, ISO/IEC 7816-4 Table 13,
/// TS 102 221 11.1.1.4.9).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct LifeCycle(pub(crate) u8);

impl LifeCycle {
    /// operational state, activated
    pub(crate) const ACTIVATED: LifeCycle = LifeCycle(0x05);
    /// operational state, deactivated
    pub(crate) const DEACTIVATED: LifeCycle = LifeCycle(0x04);
    /// '0000 01x0': operational, deactivated (b2 is free)
    const DEACTIVATED_MASK: u8 = 0xFD;
    /// '0000 11xx': termination state
    const TERMINATED_MASK: u8 = 0xFC;
    const TERMINATED: u8 = 0x0C;

    /// Operational and deactivated ('04' / '06'; '05' / '07' are activated).
    pub(crate) fn is_deactivated(self) -> bool {
        self.0 & Self::DEACTIVATED_MASK == Self::DEACTIVATED.0
    }

    /// In the termination state ('0C' to '0F').
    pub(crate) fn is_terminated(self) -> bool {
        self.0 & Self::TERMINATED_MASK == Self::TERMINATED
    }
}

/// Flags of a node.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct NodeFlags(u8);

impl NodeFlags {
    /// A DF link (SAIP 8.3.2 linkPath on a DF): its files are those of the DF
    /// whose index is in the node's `record_len` (unused for DFs).
    pub(crate) const DF_LINK: NodeFlags = NodeFlags(0x01);
    /// Readable and updatable when deactivated (special file information b7,
    /// TS 102 222 6.3).
    pub(crate) const RW_DEACTIVATED: NodeFlags = NodeFlags(0x02);

    pub(crate) fn contains(self, flag: NodeFlags) -> bool {
        self.0 & flag.0 == flag.0
    }

    pub(crate) fn insert(&mut self, flag: NodeFlags) {
        self.0 |= flag.0;
    }

    #[cfg(test)]
    pub(crate) fn remove(&mut self, flag: NodeFlags) {
        self.0 &= !flag.0;
    }
}

/// The security attributes of a file in the referenced format (FCP tag '8B',
/// TS 102 221 11.1.1.4.7.3): EF.ARR's FID and a record number, or (as a
/// profile package may give them) other forms that name no rule.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct ArrRef {
    len: u8,
    bytes: [u8; 3],
}

impl ArrRef {
    /// Record `record` of EF.ARR `fid`.
    pub(crate) fn new(fid: u16, record: u8) -> ArrRef {
        let [hi, lo] = fid.to_be_bytes();
        ArrRef { len: 3, bytes: [hi, lo, record] }
    }

    /// As an FCP carries them: 0 to 3 bytes.
    pub(crate) fn from_bytes(b: &[u8]) -> Option<ArrRef> {
        let mut bytes = [0u8; 3];
        bytes.get_mut(..b.len())?.copy_from_slice(b);
        Some(ArrRef { len: b.len() as u8, bytes })
    }

    /// The bytes of tag '8B'.
    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len as usize]
    }

    /// No security attributes: access is unrestricted.
    pub(crate) fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// EF.ARR's FID and the record number (the 3-byte form).
    pub(crate) fn record(&self) -> Option<(u16, u8)> {
        let [hi, lo, record] = self.bytes;
        (self.len == 3).then_some((u16::from_be_bytes([hi, lo]), record))
    }
}

/// A file (a node of the image).  Stored as [`NODE_SIZE`] bytes, little-endian
/// ([`encode`](Self::encode)).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Node {
    /// EF: content size (records: `record_len * record_count`); DF/ADF: PS_DO length
    pub(crate) size: u32,
    /// the content's (or PS_DO's) offset in the content part (the
    /// [`Builder`] places it)
    pub(crate) offset: u32,
    pub(crate) fid: u16,
    /// the DF the file is in; none for the MF
    pub(crate) parent: Option<NodeId>,
    /// record EFs: the record length; a DF link: its DF's index
    pub(crate) record_len: u16,
    pub(crate) record_count: u16,
    pub(crate) typ: FileType,
    /// 0: none (SFIs are 1 to 30)
    pub(crate) sfi: u8,
    pub(crate) life_cycle: LifeCycle,
    pub(crate) arr: ArrRef,
    pub(crate) aid_len: u8,
    pub(crate) aid: [u8; 16],
    pub(crate) shareable: bool,
    /// cyclic EFs: the index of the most recently updated record
    pub(crate) last_record: u8,
    pub(crate) flags: NodeFlags,
}

impl Node {
    pub(crate) fn is_df(&self) -> bool {
        self.typ.is_df()
    }

    pub(crate) fn is_deactivated(&self) -> bool {
        self.life_cycle.is_deactivated()
    }

    pub(crate) fn is_terminated(&self) -> bool {
        self.life_cycle.is_terminated()
    }

    /// The AID (`aid_len` bytes, at most 16).
    pub(crate) fn aid(&self) -> &[u8] {
        &self.aid[..(self.aid_len as usize).min(16)]
    }

    /// The AID starts with `prefix`.
    pub(crate) fn aid_starts_with(&self, prefix: &[u8]) -> bool {
        self.aid_len as usize >= prefix.len() && self.aid.starts_with(prefix)
    }

    /// The DF a DF link leads to.
    fn link_target(&self) -> Option<NodeId> {
        (self.flags.contains(NodeFlags::DF_LINK) && self.is_df()).then_some(NodeId(self.record_len))
    }

    /// Make this DF a link to DF `target`.
    pub(crate) fn set_link_target(&mut self, target: NodeId) {
        self.flags.insert(NodeFlags::DF_LINK);
        self.record_len = target.0;
    }

    /// The stored form: size, offset, FID, parent (-1: none), record length,
    /// number of records, type, SFI, LCSI, security attributes (length, 3
    /// bytes), AID (length, 16 bytes), shareable, last record, flags, a
    /// reserved byte.
    pub(crate) fn encode(&self) -> [u8; NODE_SIZE] {
        // (node numbers stay below 2^15: NodeId::MAX_NODES)
        let parent = self.parent.map_or(-1, |p| i16::try_from(p.0).unwrap_or(-1));
        let mut w = Writer::with_capacity(NODE_SIZE);
        w.u32(self.size).u32(self.offset).u16(self.fid).i16(parent).u16(self.record_len).u16(self.record_count);
        w.u8(self.typ as u8).u8(self.sfi).u8(self.life_cycle.0).u8(self.arr.len).bytes(&self.arr.bytes);
        w.u8(self.aid_len).bytes(&self.aid).u8(u8::from(self.shareable)).u8(self.last_record).u8(self.flags.0);
        w.u8(0); // reserved
        w.into_array()
    }

    /// The node of a stored record; none if it cannot be one (an unknown
    /// type, a parent below -1, an AID or security attributes too long).
    fn decode(b: &[u8; NODE_SIZE]) -> Option<Node> {
        let mut r = Reader::new(b);
        let (size, offset, fid) = (r.u32()?, r.u32()?, r.u16()?);
        let parent = match r.i16()? {
            -1 => None,
            p => Some(NodeId(u16::try_from(p).ok()?)),
        };
        let (record_len, record_count) = (r.u16()?, r.u16()?);
        let typ = FileType::from_u8(r.u8()?)?;
        let (sfi, life_cycle) = (r.u8()?, LifeCycle(r.u8()?));
        let arr = ArrRef { len: r.u8()?, bytes: r.array()? };
        let aid_len = r.u8()?;
        if usize::from(aid_len) > 16 || arr.len > 3 {
            return None;
        }
        Some(Node {
            size,
            offset,
            fid,
            parent,
            record_len,
            record_count,
            typ,
            sfi,
            life_cycle,
            arr,
            aid_len,
            aid: r.array()?,
            shareable: r.u8()? != 0,
            last_record: r.u8()?,
            flags: NodeFlags(r.u8()?),
        })
    }
}

/// A content page: `buf.len()` bytes in use of `cap` allocated.
#[derive(Debug, Default)]
struct Page {
    buf: Vec<u8>,
    /// its first byte's offset in the content
    start: u32,
    cap: u32,
}

impl Page {
    fn len(&self) -> u32 {
        self.buf.len() as u32
    }
}

/// Why a file system image could not be made, read or stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FsError {
    /// out of memory, or beyond the limits of an image
    NoMemory,
    /// no image is stored for the slot
    NotStored,
    /// the stored image is damaged
    Corrupt,
    /// the storage did not take a write
    Storage,
}

impl fmt::Display for FsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            FsError::NoMemory => "out of memory",
            FsError::NotStored => "no file system stored",
            FsError::Corrupt => "damaged file system image",
            FsError::Storage => "storage write failed",
        })
    }
}

/// A byte vector of `n` zero bytes, none if the memory is not there.
fn try_bytes(n: usize) -> Option<Vec<u8>> {
    let mut v = Vec::new();
    v.try_reserve_exact(n).ok()?;
    v.resize(n, 0);
    Some(v)
}

/// A file system image in RAM: the enabled profile's ([`State`]), or one
/// built ([`Builder`]) or read from storage.  (`pub` as the target of
/// [`State`]'s `Deref`.)
#[derive(Debug, Default)]
pub(crate) struct Image {
    /// the nodes, indexed by [`NodeId`]
    pub(crate) nodes: Vec<Node>,
    pages: Vec<Page>,
    /// the length of the content
    data_len: u32,
}

/// The size of the stored header (magic, version, number of nodes, content length).
const HEADER_SIZE: usize = 16;
/// "UFS1"
const IMAGE_MAGIC: u32 = 0x3153_4655;
const IMAGE_VERSION: u16 = 1;

impl Image {
    /// The number of nodes.
    pub(crate) fn len(&self) -> usize {
        self.nodes.len()
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    pub(crate) fn node(&self, id: NodeId) -> Option<&Node> {
        self.nodes.get(id.index())
    }

    pub(crate) fn node_mut(&mut self, id: NodeId) -> Option<&mut Node> {
        self.nodes.get_mut(id.index())
    }

    /// The nodes with their ids.
    pub(crate) fn iter(&self) -> impl Iterator<Item = (NodeId, &Node)> {
        self.nodes.iter().enumerate().map(|(i, n)| (NodeId::at(i), n))
    }

    /// The first node that `pred` accepts.
    pub(crate) fn find(&self, pred: impl Fn(&Node) -> bool) -> Option<NodeId> {
        self.nodes.iter().position(pred).map(NodeId::at)
    }

    /// The MF (the first one).
    pub(crate) fn mf(&self) -> Option<NodeId> {
        self.find(|x| x.typ == FileType::Mf)
    }

    /// The page holding content offset `offset` and the position in it, if
    /// `size` bytes from there lie in that page.
    fn locate(&self, offset: u32, size: u32) -> Option<(usize, usize)> {
        let k = self.pages.partition_point(|p| p.start + p.len() <= offset);
        let p = self.pages.get(k)?;
        if offset < p.start || u64::from(offset) + u64::from(size) > u64::from(p.start) + u64::from(p.len()) {
            return None;
        }
        Some((k, (offset - p.start) as usize))
    }

    /// The content of a node (`size` bytes; a link: its target's; empty for
    /// a node without content).
    pub(crate) fn content(&self, id: NodeId) -> &[u8] {
        let Some(x) = self.node(id).filter(|x| x.size != 0) else { return &[] };
        match self.locate(x.offset, x.size) {
            Some((k, pos)) => &self.pages[k].buf[pos..pos + x.size as usize],
            None => &[],
        }
    }

    pub(crate) fn content_mut(&mut self, id: NodeId) -> &mut [u8] {
        let Some(&x) = self.node(id).filter(|x| x.size != 0) else { return &mut [] };
        match self.locate(x.offset, x.size) {
            Some((k, pos)) => &mut self.pages[k].buf[pos..pos + x.size as usize],
            None => &mut [],
        }
    }

    /// Both nodes have the same content (a link and its target; all nodes
    /// without content share one empty content).
    pub(crate) fn same_content(&self, a: NodeId, b: NodeId) -> bool {
        match (self.node(a), self.node(b)) {
            (Some(x), Some(y)) => (x.size == 0 && y.size == 0) || (x.size != 0 && y.size != 0 && x.offset == y.offset),
            _ => false,
        }
    }

    /// The size of the stored image.
    pub(crate) fn image_size(&self) -> usize {
        HEADER_SIZE + self.nodes.len() * NODE_SIZE + self.data_len as usize
    }

    fn header(&self) -> [u8; HEADER_SIZE] {
        let mut h = [0u8; HEADER_SIZE];
        h[0..4].copy_from_slice(&IMAGE_MAGIC.to_le_bytes());
        h[4..6].copy_from_slice(&IMAGE_VERSION.to_le_bytes());
        h[6..8].copy_from_slice(&(self.nodes.len() as u16).to_le_bytes());
        h[8..12].copy_from_slice(&self.data_len.to_le_bytes());
        h
    }

    /// The parts of the stored image in order: header, nodes, content pages.
    fn for_each_part(&self, mut put: impl FnMut(&[u8])) {
        put(&self.header());
        for x in &self.nodes {
            put(&x.encode());
        }
        for p in &self.pages {
            put(&p.buf);
        }
    }

    /// The stored image (what [`store`](Self::store) writes, before cutting it into chunks).
    #[cfg(test)]
    pub(crate) fn to_bytes(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(self.image_size());
        self.for_each_part(|p| v.extend_from_slice(p));
        v
    }

    // ------------------------------------------------------------ lookups

    /// The DF a DF link leads to (followed at most 4 hops); `df` itself if it
    /// is no link.
    pub(crate) fn df_target(&self, df: NodeId) -> NodeId {
        let mut df = df;
        for _ in 0..4 {
            match self.node(df).and_then(Node::link_target) {
                Some(t) if t.index() < self.nodes.len() => df = t,
                _ => break,
            }
        }
        df
    }

    /// The file `fid` in DF `df` (the files of a DF link are its DF's),
    /// neither an ADF nor internal.
    pub(crate) fn find_child(&self, df: NodeId, fid: u16) -> Option<NodeId> {
        let df = Some(self.df_target(df));
        self.find(|x| {
            x.parent == df && x.fid == fid && !matches!(x.typ, FileType::Internal | FileType::Adf | FileType::None)
        })
    }

    /// The EF with short file identifier `sfi` (1 to 30) in DF `df`.
    pub(crate) fn find_child_sfi(&self, df: NodeId, sfi: u8) -> Option<NodeId> {
        if sfi == 0 {
            return None;
        }
        let df = Some(self.df_target(df));
        self.find(|x| x.parent == df && x.sfi == sfi && x.typ.is_ef())
    }

    /// The ADF of a (possibly partial, at least 5 bytes) AID.
    pub(crate) fn find_adf(&self, aid: &[u8]) -> Option<NodeId> {
        if !(5..=16).contains(&aid.len()) {
            return None;
        }
        self.find(|x| x.typ == FileType::Adf && x.aid_starts_with(aid))
    }

    pub(crate) fn is_df(&self, id: NodeId) -> bool {
        self.node(id).is_some_and(Node::is_df)
    }

    /// The ADF or MF a node belongs to.
    pub(crate) fn app_of(&self, id: NodeId) -> Option<NodeId> {
        let mut id = id;
        // the hop limit only matters for a parent cycle, which a stored image
        // cannot have
        for hops in 0.. {
            let x = self.node(id)?;
            if matches!(x.typ, FileType::Adf | FileType::Mf) || hops > self.nodes.len() {
                break;
            }
            id = x.parent?;
        }
        Some(id)
    }

    /// Store the image as slot's (chunks, then the manifest).
    pub(crate) fn store(&self, slot: SlotId) -> Result<(), FsError> {
        storage::store(plat(), self, slot)
    }
}

impl Index<NodeId> for Image {
    type Output = Node;

    /// The node `id` names (an id of this image's lookups).
    fn index(&self, id: NodeId) -> &Node {
        &self.nodes[id.index()]
    }
}

impl IndexMut<NodeId> for Image {
    fn index_mut(&mut self, id: NodeId) -> &mut Node {
        &mut self.nodes[id.index()]
    }
}

// ------------------------------------------------------------ the enabled file system

/// The enabled file system, the profile slot it belongs to and whether it
/// changed since it was stored.  Dereferences to its [`Image`].
#[derive(Debug, Default)]
pub(crate) struct State {
    image: Image,
    /// profile slot of the image, None for one kept in RAM only (the dummy
    /// profile's, the empty file system)
    pub(crate) slot: Option<SlotId>,
    /// changed since it was stored
    pub(crate) dirty: bool,
    /// when it became dirty ([`Platform::millis`](crate::platform::Platform::millis))
    pub(crate) dirty_ms: u32,
    /// the dummy profile's (presented while no profile is enabled, see
    /// [`crate::rsp::profiles`])
    pub(crate) dummy: bool,
}

impl Deref for State {
    type Target = Image;
    fn deref(&self) -> &Image {
        &self.image
    }
}

impl DerefMut for State {
    fn deref_mut(&mut self) -> &mut Image {
        &mut self.image
    }
}

impl State {
    /// No file system (its memory is released).
    pub(crate) fn unload(&mut self) {
        *self = State { dummy: self.dummy, ..State::default() };
    }

    /// The image becomes the enabled file system of `slot` (None: RAM only).
    pub(crate) fn activate(&mut self, image: Image, slot: Option<SlotId>) {
        *self = State { image, slot, dummy: self.dummy, ..State::default() };
    }

    /// The content changed: written back after the debounce
    /// ([`crate::card::FLUSH_DELAY_MS`]).
    pub(crate) fn mark_dirty(&mut self) {
        if !self.dirty {
            self.dirty_ms = plat().millis();
        }
        self.dirty = true;
    }

    /// As [`mark_dirty`](Self::mark_dirty), but due at once: the next idle
    /// tick writes it.
    pub(crate) fn mark_dirty_now(&mut self) {
        self.dirty = true;
        self.dirty_ms = plat().millis().wrapping_sub(crate::card::FLUSH_DELAY_MS + 1);
    }
}

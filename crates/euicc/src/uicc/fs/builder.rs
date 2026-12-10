//! Making a file system image: the installation of a profile package
//! ([`crate::saip`]) and the empty file system presented without a profile.

use alloc::vec::Vec;

use super::{fid, ArrRef, FileType, FsError, Image, LifeCycle, Node, NodeId, Page, PAGE_SIZE};
use crate::loge;

/// The most content an image is built with.
const MAX_DATA_LEN: u32 = 512 * 1024;
/// A last page with this much unused room is shrunk when the image is finished.
const SHRINK_MIN: u32 = 256;

/// An image being made: nodes are added one by one, each with its content.
#[derive(Debug)]
pub(crate) struct Builder {
    image: Image,
    /// the planned capacities of the node and page arrays
    node_capacity: usize,
    page_capacity: usize,
    /// a step ran out of memory or past a limit: [`finish`](Self::finish) fails
    failed: bool,
}

impl Builder {
    /// Start an image of about `size_hint` bytes (0: unknown), for the first
    /// allocations.  None if out of memory.
    pub(crate) fn with_size_hint(size_hint: usize) -> Option<Builder> {
        // about one node per 128 bytes of image (TS.48: 257 nodes, 31.7 KB)
        let nodes = if size_hint != 0 { size_hint / 128 + 16 } else { 64 }.clamp(32, 1024);
        let mut image = Image::default();
        image.nodes.try_reserve_exact(nodes).ok()?;
        Some(Builder { image, node_capacity: nodes, page_capacity: 0, failed: false })
    }

    pub(crate) fn new() -> Option<Builder> {
        Builder::with_size_hint(0)
    }

    /// The image so far.
    pub(crate) fn image(&self) -> &Image {
        &self.image
    }

    /// A step ran out of memory (or past the limits of an image).
    pub(crate) fn failed(&self) -> bool {
        self.failed
    }

    fn grow_nodes(&mut self) -> bool {
        let n = self.node_capacity + self.node_capacity / 2;
        if self.image.nodes.try_reserve_exact(n - self.image.nodes.len()).is_err() {
            loge!("FS build: out of memory ({} nodes)", n);
            self.failed = true;
            return false;
        }
        self.node_capacity = n;
        true
    }

    /// A new content page of `cap` bytes, starting at the current end of the content.
    fn new_page(&mut self, cap: u32) -> bool {
        let pages = &mut self.image.pages;
        if pages.len() == self.page_capacity {
            let n = if self.page_capacity != 0 { self.page_capacity * 2 } else { 8 };
            if pages.try_reserve_exact(n - pages.len()).is_err() {
                self.failed = true;
                return false;
            }
            self.page_capacity = n;
        }
        let mut buf = Vec::new();
        if buf.try_reserve_exact(cap as usize).is_err() {
            loge!("FS build: out of memory (a {} byte page)", cap);
            self.failed = true;
            return false;
        }
        pages.push(Page { buf, start: self.image.data_len, cap });
        true
    }

    /// Add a node like `proto`, with content of `proto.size` bytes filled with
    /// `fill`.  None if out of memory (the image fails then).
    pub(crate) fn add(&mut self, proto: &Node, fill: u8) -> Option<NodeId> {
        if self.failed {
            return None;
        }
        let need = proto.size;
        let im = &self.image;
        // the content never exceeds MAX_DATA_LEN
        if need > MAX_DATA_LEN.saturating_sub(im.data_len) || im.nodes.len() >= NodeId::MAX_NODES {
            self.failed = true;
            return None;
        }
        if im.nodes.len() == self.node_capacity && !self.grow_nodes() {
            return None;
        }
        if need != 0 {
            let fits = self.image.pages.last().is_some_and(|p| p.len() + need <= p.cap);
            // a larger file: a page of its own
            if !fits && !self.new_page(need.max(PAGE_SIZE)) {
                return None;
            }
            let p = self.image.pages.last_mut()?;
            p.buf.resize(p.buf.len() + need as usize, fill);
        }
        let im = &mut self.image;
        im.nodes.push(Node { offset: im.data_len, ..*proto });
        im.data_len += need;
        Some(NodeId::at(im.nodes.len() - 1))
    }

    /// Node `link` shares the content of node `target` (a link file).
    pub(crate) fn link(&mut self, link: NodeId, target: NodeId) {
        let t = self.image[target];
        let x = &mut self.image[link];
        x.offset = t.offset;
        x.size = t.size;
        x.record_len = t.record_len;
        x.record_count = t.record_count;
        x.last_record = t.last_record; // a cyclic file's newest record (kept in step by the record commands)
    }

    /// The file is replaced: its node stays (the indices do), as no file.
    pub(crate) fn remove(&mut self, id: NodeId) {
        if let Some(x) = self.image.node_mut(id) {
            x.typ = FileType::None;
            x.fid = 0;
        }
    }

    pub(crate) fn content_mut(&mut self, id: NodeId) -> &mut [u8] {
        self.image.content_mut(id)
    }

    /// The DF a DF link leads to; `df` itself if it is no link.
    pub(crate) fn df_target(&self, df: NodeId) -> NodeId {
        self.image.df_target(df)
    }

    /// The file `fid` (ADFs too, but no internal file: a path of the package
    /// never names those) in DF `parent` (the files of a DF link are its
    /// DF's); `parent` none: at the root.
    pub(crate) fn find_child(&self, parent: Option<NodeId>, fid: u16) -> Option<NodeId> {
        let parent = parent.map(|p| self.df_target(p));
        self.image.find(|x| x.parent == parent && x.fid == fid && !matches!(x.typ, FileType::None | FileType::Internal))
    }

    /// The image, its unused memory returned; an error if a step ran out of memory.
    pub(crate) fn finish(mut self) -> Result<Image, FsError> {
        if self.failed {
            return Err(FsError::NoMemory);
        }
        // the unused capacity: the node array shrinks, the last page to its size
        if !self.image.nodes.is_empty() {
            self.image.nodes.shrink_to_fit();
        }
        if let Some(p) = self.image.pages.last_mut() {
            if !p.buf.is_empty() && p.cap - p.len() >= SHRINK_MIN {
                p.buf.shrink_to_fit();
                p.cap = p.len();
            }
        }
        Ok(self.image)
    }
}

// ------------------------------------------------------------ the empty file system

/// The PS_DO of the MF: no PIN enabled, key reference ADM1 (TS 102 221 9.5.2).
const EMPTY_MF_PIN_STATUS: [u8; 6] = [0x90, 0x01, 0x00, 0x83, 0x01, 0x0A];
/// Record 1 of EF.ARR: read ALWAYS, update with ADM1 (TS 102 221 9.2.7);
/// no rule names deactivate or activate, which are never allowed.
const EMPTY_ARR_RECORD: [u8; 16] =
    [0x80, 0x01, 0x01, 0x90, 0x00, 0x80, 0x01, 0x02, 0xA4, 0x06, 0x83, 0x01, 0x0A, 0x95, 0x01, 0x08];
/// The SFI of EF.DIR (TS 102 221 13.1) and of EF.ARR (13.4).
const SFI_DIR: u8 = 0x1E;
const SFI_ARR: u8 = 0x06;
/// The ICCID's issuer identifier: 89 (telecommunication, ITU-T E.118).
const ICCID_MII: [u8; 2] = [8, 9];
/// ICCID digits: 18 + the Luhn check digit, in 10 bytes.
const ICCID_DIGITS: usize = 19;
const ICCID_SIZE: u32 = 10;
/// The record length of EF.DIR.
const DIR_RECORD_LEN: u16 = 32;

/// The Luhn check digit of `digits`.
fn luhn(digits: &[u8]) -> u8 {
    let sum: u32 = digits
        .iter()
        .rev()
        .enumerate()
        .map(|(i, &d)| {
            let d = u32::from(d);
            match i % 2 {
                0 if d * 2 > 9 => d * 2 - 9,
                0 => d * 2,
                _ => d,
            }
        })
        .sum();
    ((10 - sum % 10) % 10) as u8
}

impl Image {
    /// The minimal file system presented when no profile is enabled: the MF,
    /// EF.ICCID derived from the EID (so that the terminal sees a stable
    /// value), EF.DIR (one empty record) and EF.ARR.
    pub(crate) fn empty(eid: &[u8; 16]) -> Result<Image, FsError> {
        let mut b = Builder::new().ok_or(FsError::NoMemory)?;
        let arr = ArrRef::new(fid::ARR_MF, 1);
        let mf = Node {
            typ: FileType::Mf,
            fid: fid::MF,
            life_cycle: LifeCycle::ACTIVATED,
            size: EMPTY_MF_PIN_STATUS.len() as u32,
            arr,
            ..Node::default()
        };
        let mf = b.add(&mf, 0).ok_or(FsError::NoMemory)?;
        b.content_mut(mf).copy_from_slice(&EMPTY_MF_PIN_STATUS);

        // EF.ICCID: 89, EID digits 17 to 32 (its last 16), the check digit;
        // BCD, nibbles swapped, 'F' padded.  (Digits 15 to 32 are read, 89
        // replaces the first two: the ICCID terminals have seen stays.)
        let mut digits = [0u8; ICCID_DIGITS];
        for (k, d) in digits.iter_mut().enumerate().take(ICCID_DIGITS - 1) {
            let n = k + 14;
            *d = (eid[n / 2] >> if n % 2 != 0 { 0 } else { 4 }) & 0x0F;
        }
        digits[..2].copy_from_slice(&ICCID_MII);
        digits[ICCID_DIGITS - 1] = luhn(&digits[..ICCID_DIGITS - 1]);
        let mut ef = Node {
            typ: FileType::Transparent,
            fid: fid::ICCID,
            parent: Some(mf),
            life_cycle: LifeCycle::ACTIVATED,
            size: ICCID_SIZE,
            arr,
            ..Node::default()
        };
        let iccid = b.add(&ef, 0xFF).ok_or(FsError::NoMemory)?;
        for (c, pair) in b.content_mut(iccid).iter_mut().zip(digits.chunks(2)) {
            let hi = pair.get(1).copied().unwrap_or(0x0F);
            *c = (hi << 4) | pair[0];
        }

        // EF.DIR (one empty record)
        ef.fid = fid::DIR;
        ef.typ = FileType::LinearFixed;
        ef.record_len = DIR_RECORD_LEN;
        ef.record_count = 1;
        ef.size = u32::from(DIR_RECORD_LEN);
        ef.sfi = SFI_DIR;
        // (a failure fails the image at finish)
        let _ = b.add(&ef, 0xFF);

        // EF.ARR
        ef.fid = fid::ARR_MF;
        ef.record_len = EMPTY_ARR_RECORD.len() as u16;
        ef.record_count = 1;
        ef.size = EMPTY_ARR_RECORD.len() as u32;
        ef.sfi = SFI_ARR;
        let arr_ef = b.add(&ef, 0xFF).ok_or(FsError::NoMemory)?;
        b.content_mut(arr_ef).copy_from_slice(&EMPTY_ARR_RECORD);

        b.finish()
    }
}

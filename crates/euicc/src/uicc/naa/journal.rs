//! The AKA state journal of a profile slot (the storage record "p<slot>q",
//! [`SlotRecord::AkaJournal`]).
//!
//! The accepted SQNs and the authCounterMax count change at each
//! AUTHENTICATE.  Writing the whole file system then would wear the flash,
//! so they also go to this small record before the answer leaves the card;
//! it is applied over the file system image when the profile is loaded.
//!
//! The stored form is the C firmware's (all little-endian): magic (u32), the
//! number of entries (u16), a reserved u16, then the entries of
//! [`ENTRY_SIZE`] bytes: node (i16), FID, offset, length (u16 each) and the
//! bytes in a field of [`DATA_SIZE`].

use alloc::vec::Vec;

use crate::layout::{Reader, Writer};
use crate::platform::{plat, storage_get, StorageError};
use crate::rsp::profiles::{profile_key, SlotId, SlotRecord};
use crate::uicc::fs::{FileType, Image, Node, NodeId, FID_INT_AKA, FID_INT_AUTHCNT};
use crate::uicc::naa::{AkaParams, AuthCounter};

/// "SQJ1"
const MAGIC: u32 = 0x314A_5153;
/// The most entries of a journal.
const MAX_ENTRIES: usize = 6;
/// The size of the header: magic, number of entries, reserved.
const HEADER_SIZE: usize = 8;
/// The size of an entry: its header and its data field.
const ENTRY_SIZE: usize = 8 + DATA_SIZE;
/// The size of the data field of an entry.
const DATA_SIZE: usize = 192;

/// One entry: `len` bytes at `offset` of the internal file `fid`, node
/// `node` of the file system.
struct Entry {
    node: i16,
    fid: u16,
    offset: u16,
    len: u16,
    data: [u8; DATA_SIZE],
}

impl Entry {
    /// The entry of node `id`, if it is an internal file with AKA state.
    fn of(fs: &Image, id: NodeId, x: &Node) -> Option<Entry> {
        if x.typ != FileType::Internal {
            return None;
        }
        let (offset, len) = match x.fid {
            FID_INT_AKA if x.size as usize >= AkaParams::SIZE => (AkaParams::OFF_SQN, AkaParams::SQN_SIZE),
            FID_INT_AUTHCNT if x.size as usize >= AuthCounter::SIZE => {
                (AuthCounter::COUNT_OFFSET, AuthCounter::COUNT_LEN)
            }
            _ => return None,
        };
        let mut data = [0u8; DATA_SIZE];
        if let Some(c) = fs.content(id).get(offset..offset + len) {
            data[..len].copy_from_slice(c);
        }
        Some(Entry { node: i16::try_from(id.index()).ok()?, fid: x.fid, offset: offset as u16, len: len as u16, data })
    }

    /// The stored entry: node, FID, offset, length, the data.
    fn write(&self, w: &mut Writer) {
        w.i16(self.node).u16(self.fid).u16(self.offset).u16(self.len).bytes(&self.data);
    }

    fn read(r: &mut Reader<'_>) -> Option<Entry> {
        Some(Entry { node: r.i16()?, fid: r.u16()?, offset: r.u16()?, len: r.u16()?, data: r.array()? })
    }

    /// Writes the entry's bytes over its file, if `fs` has that internal
    /// file at its node and the bytes lie within it.
    fn apply_to(&self, fs: &mut Image) {
        let id = NodeId::from_index(self.node);
        let Some(x) = fs.node(id) else { return };
        let (offset, len) = (self.offset as usize, self.len as usize);
        if x.typ != FileType::Internal || x.fid != self.fid || len > DATA_SIZE || offset + len > x.size as usize {
            return;
        }
        if let Some(c) = fs.content_mut(id).get_mut(offset..offset + len) {
            c.copy_from_slice(&self.data[..len]);
        }
    }
}

/// The AKA state of a file system: the accepted SQNs of its NAAs and its
/// authCounterMax count.
pub(super) struct AkaJournal {
    entries: Vec<Entry>,
}

impl AkaJournal {
    /// The AKA state of `fs` (its first [`MAX_ENTRIES`] internal files with one).
    pub(super) fn of(fs: &Image) -> AkaJournal {
        AkaJournal { entries: fs.iter().filter_map(|(id, x)| Entry::of(fs, id, x)).take(MAX_ENTRIES).collect() }
    }

    /// The stored journal: the magic, the number of entries, two reserved
    /// bytes, the entries.
    fn to_bytes(&self) -> Vec<u8> {
        let mut w = Writer::with_capacity(HEADER_SIZE + self.entries.len() * ENTRY_SIZE);
        // (at most MAX_ENTRIES)
        w.u32(MAGIC).u16(u16::try_from(self.entries.len()).unwrap_or(u16::MAX)).u16(0);
        for e in &self.entries {
            e.write(&mut w);
        }
        w.into_vec()
    }

    /// The journal from its stored form (None if it is not one).
    fn from_bytes(j: &[u8]) -> Option<AkaJournal> {
        let mut r = Reader::new(j);
        let (magic, n) = (r.u32()?, usize::from(r.u16()?));
        if magic != MAGIC || n > MAX_ENTRIES || j.len() != HEADER_SIZE + n * ENTRY_SIZE {
            return None;
        }
        r.u16()?; // reserved
        let entries = (0..n).map(|_| Entry::read(&mut r)).collect::<Option<Vec<_>>>()?;
        Some(AkaJournal { entries })
    }

    /// Stores the journal as slot's.
    pub(super) fn store(&self, slot: SlotId) -> Result<(), StorageError> {
        plat().storage_write(&profile_key(slot, SlotRecord::AkaJournal), &self.to_bytes())
    }

    /// The journal stored for slot, if there is one.
    pub(super) fn load(slot: SlotId) -> Option<AkaJournal> {
        AkaJournal::from_bytes(&storage_get(&profile_key(slot, SlotRecord::AkaJournal))?)
    }

    /// Erases the journal of slot.
    pub(super) fn erase(slot: SlotId) {
        let _ = plat().storage_erase(&profile_key(slot, SlotRecord::AkaJournal));
    }

    /// Writes the journal's entries over `fs` (those that name an internal
    /// file of it at their node, within its size).
    pub(super) fn apply_to(&self, fs: &mut Image) {
        for e in &self.entries {
            e.apply_to(fs);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::uicc::fs::FID_INT_PINS;
    use crate::Euicc;

    /// A stored journal applies only its well-formed entries for the internal files.
    #[test]
    fn journal_apply() {
        crate::platform::testing::init();
        let upp = std::fs::read(alloc::format!(
            "{}/../../host/testdata/TS48v5_SAIP2.3_NoBERTLV.der",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap();
        let mut e = Euicc::default();
        let slot = SlotId::new(7).unwrap();
        e.fs.activate(crate::saip::build_fs(&upp, None).unwrap(), Some(slot));
        let aka = e.fs.find(|x| x.typ == FileType::Internal && x.fid == FID_INT_AKA).unwrap();
        let entry = |node: i16, fid: u16, off: u16, len: u16, fill: u8| {
            let mut v = Vec::new();
            v.extend_from_slice(&node.to_le_bytes());
            v.extend_from_slice(&fid.to_le_bytes());
            v.extend_from_slice(&off.to_le_bytes());
            v.extend_from_slice(&len.to_le_bytes());
            v.extend_from_slice(&[fill; DATA_SIZE]);
            v
        };
        let journal = |entries: &[Vec<u8>], magic: u32| {
            let mut j = Vec::new();
            j.extend_from_slice(&magic.to_le_bytes());
            j.extend_from_slice(&(entries.len() as u16).to_le_bytes());
            j.extend_from_slice(&[0, 0]);
            for x in entries {
                j.extend_from_slice(x);
            }
            j
        };
        let a = aka.index() as i16;
        let before = e.fs.content(aka).to_vec();
        let es = [
            entry(a, FID_INT_PINS, 165, 6, 0x11),   // another file
            entry(a, FID_INT_AKA, 165, 193, 0x22),  // longer than its data
            entry(a, FID_INT_AKA, 300, 61, 0x33),   // beyond the file
            entry(-1, FID_INT_AKA, 165, 6, 0x44),   // no node
            entry(9999, FID_INT_AKA, 165, 6, 0x55), // no node
            entry(a, FID_INT_AKA, 354, 6, 0x66),    // the last bytes
        ];
        for (j, applied) in [
            (journal(&es, MAGIC + 1), false),
            (journal(&es, MAGIC)[..HEADER_SIZE + 6 * ENTRY_SIZE - 1].to_vec(), false),
            (journal(&es, MAGIC), true),
        ] {
            plat().storage_write("p7q", &j).unwrap();
            e.restore_aka_journal(slot);
            let c = e.fs.content(aka);
            assert_eq!(c[..354], before[..354]);
            assert_eq!(c[354..360] == [0x66; 6], applied);
        }
        e.erase_aka_journal(slot);
        assert!(storage_get("p7q").is_none());
        e.restore_aka_journal(slot); // none: nothing
    }

    /// The journal of a file system: the accepted SQNs of each NAA and the count.
    #[test]
    fn journal_layout() {
        let upp = std::fs::read(alloc::format!(
            "{}/../../host/testdata/TS48v5_SAIP2.3_NoBERTLV.der",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap();
        let mut fs = crate::saip::build_fs(&upp, None).unwrap();
        let aka = fs.find(|x| x.typ == FileType::Internal && x.fid == FID_INT_AKA).unwrap();
        fs.content_mut(aka)[AkaParams::OFF_SQN..AkaParams::OFF_SQN + 6].copy_from_slice(&[1, 2, 3, 4, 5, 6]);
        let j = AkaJournal::of(&fs).to_bytes();
        assert_eq!(j[..4], *b"SQJ1");
        let n = u16::from_le_bytes([j[4], j[5]]) as usize;
        assert!(n >= 1 && j.len() == HEADER_SIZE + n * ENTRY_SIZE);
        let first = &j[HEADER_SIZE..HEADER_SIZE + ENTRY_SIZE];
        assert_eq!(first[..8], [(aka.index() & 0xFF) as u8, (aka.index() >> 8) as u8, 0x01, 0xFF, 165, 0, 192, 0]);
        assert_eq!(first[8..14], [1, 2, 3, 4, 5, 6]);
        assert_eq!(AkaJournal::from_bytes(&j).unwrap().to_bytes(), j);
    }
}

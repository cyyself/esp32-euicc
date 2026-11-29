//! BER-TLV files (ETSI TS 102 221 11.3): their data objects, RETRIEVE DATA
//! (11.3.1) and SET DATA (11.3.2), each over several blocks.

use alloc::vec::Vec;

use super::channel::ChannelId;
use super::command::{Command, LE_MAX};
use super::{FileChange, FileUpdate};
use crate::apdu::{CmdResult, Response, Sw};
use crate::uicc::access::Access;
use crate::uicc::fs::{FileType, NodeId};
use crate::Euicc;

/// The byte of the unused content after the data objects (a '00' ends them too).
const UNUSED: u8 = 0xFF;
/// The end of the data objects besides [`UNUSED`].
const END: u8 = 0x00;
/// b5 to b1 of a tag's first byte all set: the tag number follows.
const TAG_NUMBER_FOLLOWS: u8 = 0x1F;
/// b8 of a subsequent tag byte: another follows.
const TAG_MORE: u8 = 0x80;
/// The longest tag of a data object.
const TAG_MAX_LEN: usize = 3;
/// b8 of the first length byte: the long form, b7 to b1 the number of bytes that follow.
const LENGTH_LONG_FORM: u8 = 0x80;
/// The most length bytes of the long form.
const LENGTH_MAX_BYTES: usize = 3;
/// The long form of a tag list length: one byte follows ('81'), two ('82').
const LENGTH_ONE_BYTE: u8 = 0x81;
const LENGTH_TWO_BYTES: u8 = 0x82;

/// P2 of RETRIEVE DATA / SET DATA: the first block (with the tag).
const P2_FIRST_BLOCK: u8 = 0x80;
/// P2 of RETRIEVE DATA / SET DATA: the next block.
const P2_NEXT_BLOCK: u8 = 0x00;
/// P1 of RETRIEVE DATA / SET DATA.
const P1: u8 = 0x00;

/// The tag of a data object of a BER-TLV file: 1 to 3 bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ObjectTag {
    bytes: [u8; TAG_MAX_LEN],
    len: u8,
}

impl ObjectTag {
    /// '5C': the tag list of a file (TS 102 221 11.3.1).
    const TAG_LIST: ObjectTag = ObjectTag { bytes: [0x5C, 0, 0], len: 1 };

    /// The tag at the start of `d`; None at the end of the data objects
    /// ('00', 'FF') or if it is longer than 3 bytes.
    fn parse(d: &[u8]) -> Option<ObjectTag> {
        let &first = d.first()?;
        if first == END || first == UNUSED {
            return None;
        }
        let mut tag = ObjectTag { bytes: [first, 0, 0], len: 1 };
        if first & TAG_NUMBER_FOLLOWS == TAG_NUMBER_FOLLOWS {
            loop {
                let at = usize::from(tag.len);
                let &b = d.get(at).filter(|_| at < TAG_MAX_LEN)?;
                tag.bytes[at] = b;
                tag.len += 1;
                if b & TAG_MORE == 0 {
                    break;
                }
            }
        }
        Some(tag)
    }

    #[cfg_attr(not(javacard), allow(dead_code))] // the toolkit applets' file update events
    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len()]
    }

    fn len(&self) -> usize {
        usize::from(self.len)
    }
}

/// A BER-TLV length at the start of `d`: (the length, its bytes).
fn parse_length(d: &[u8]) -> Option<(usize, usize)> {
    let (&first, rest) = d.split_first()?;
    if first & LENGTH_LONG_FORM == 0 {
        return Some((usize::from(first), 1));
    }
    let n = usize::from(first & !LENGTH_LONG_FORM);
    if !(1..=LENGTH_MAX_BYTES).contains(&n) {
        return None;
    }
    let len = rest.get(..n)?.iter().fold(0, |len, &b| len << 8 | usize::from(b));
    Some((len, 1 + n))
}

/// The header of a data object.
#[derive(Clone, Copy, Debug)]
struct ObjectHeader {
    tag: ObjectTag,
    header_len: usize,
    value_len: usize,
}

impl ObjectHeader {
    /// The header of the data object at the start of `d`; None at the end
    /// of the data objects, or if it is malformed or its value does not fit.
    fn parse(d: &[u8]) -> Option<ObjectHeader> {
        let tag = ObjectTag::parse(d)?;
        let (value_len, length_len) = parse_length(d.get(tag.len()..)?)?;
        let header = ObjectHeader { tag, header_len: tag.len() + length_len, value_len };
        (header.total_len() <= d.len()).then_some(header)
    }

    /// The length of the whole data object.
    fn total_len(&self) -> usize {
        self.header_len + self.value_len
    }
}

/// The data objects of a file's content, with their offsets.
fn objects(content: &[u8]) -> impl Iterator<Item = (usize, ObjectHeader)> + '_ {
    let mut offset = 0;
    core::iter::from_fn(move || {
        let header = ObjectHeader::parse(content.get(offset..)?)?;
        let at = offset;
        offset += header.total_len();
        Some((at, header))
    })
}

/// The length of the data objects (the rest of the content is unused).
fn used_len(content: &[u8]) -> usize {
    objects(content).last().map_or(0, |(offset, h)| offset + h.total_len())
}

/// The data object with this tag: (its offset, its whole length).
fn find(content: &[u8], tag: ObjectTag) -> Option<(usize, usize)> {
    objects(content).find(|(_, h)| h.tag == tag).map(|(offset, h)| (offset, h.total_len()))
}

/// Remove the data object at `offset` (`len` bytes): the ones after it move up.
fn remove(content: &mut [u8], offset: usize, len: usize) {
    let used = used_len(content);
    content.copy_within(offset + len..used, offset);
    content[used - len..used].fill(UNUSED);
}

/// The tag list of a file's content: '5C' L and the tags of its data objects
/// (TS 102 221 11.3.1).
fn tag_list(content: &[u8]) -> impl Iterator<Item = u8> + '_ {
    let tags_len: usize = objects(content).map(|(_, h)| h.tag.len()).sum();
    let mut header = [ObjectTag::TAG_LIST.bytes[0], 0, 0, 0];
    let header_len = match tags_len {
        0..=0x7F => {
            header[1] = tags_len as u8;
            2
        }
        0x80..=0xFF => {
            header[1..3].copy_from_slice(&[LENGTH_ONE_BYTE, tags_len as u8]);
            3
        }
        _ => {
            let [.., high, low] = tags_len.to_be_bytes();
            header[1..4].copy_from_slice(&[LENGTH_TWO_BYTES, high, low]);
            4
        }
    };
    header
        .into_iter()
        .take(header_len)
        .chain(objects(content).flat_map(|(_, h)| h.tag.bytes.into_iter().take(h.tag.len())))
}

/// RETRIEVE DATA or SET DATA over several blocks on a channel.
#[derive(Debug)]
pub(super) enum Transfer {
    Retrieve(Retrieval),
    Set(StagedObject),
}

impl Transfer {
    /// The file of the transfer.
    pub(super) fn file(&self) -> NodeId {
        match self {
            Transfer::Retrieve(r) => r.ef,
            Transfer::Set(s) => s.ef,
        }
    }
}

/// What RETRIEVE DATA sends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Retrieved {
    /// a data object, from the file's content
    Object,
    /// the tag list, generated from the file at each block (any change ends the transfer)
    TagList,
}

/// RETRIEVE DATA in progress: what is left to send.
#[derive(Debug)]
pub(super) struct Retrieval {
    ef: NodeId,
    what: Retrieved,
    offset: usize,
    remaining: usize,
}

/// SET DATA over several blocks: the new data object, written to the file
/// once complete.
#[derive(Debug)]
pub(super) struct StagedObject {
    ef: NodeId,
    tag: ObjectTag,
    value_len: usize,
    /// the data object (header and value), `remaining` bytes of it to come
    bytes: Vec<u8>,
    remaining: usize,
}

impl Euicc {
    /// The current EF for RETRIEVE / SET DATA: an active BER-TLV file whose
    /// access condition `access` is met.
    fn bertlv_file(&self, channel: ChannelId, access: Access) -> Result<NodeId, Sw> {
        let ef = self.uicc.channel(channel).ef.ok_or(Sw::CMD_NOT_ALLOWED_NO_EF)?;
        if self.fs.node(ef).map(|n| n.typ) != Some(FileType::BerTlv) {
            return Err(Sw::CMD_INCOMPATIBLE);
        }
        if self.deactivated(ef) {
            return Err(Sw::FILE_INVALIDATED);
        }
        self.check_access(ef, access)?;
        Ok(ef)
    }

    /// The file changed: the RETRIEVE DATA transfers from it (or a link to
    /// it) on other channels end, their offsets are stale.
    fn end_retrievals(&mut self, ef: NodeId, except: ChannelId) {
        let fs = &self.fs;
        for (id, channel) in self.uicc.channels_mut() {
            if id != except
                && matches!(&channel.transfer, Some(Transfer::Retrieve(r)) if r.ef == ef || fs.same_content(r.ef, ef))
            {
                channel.transfer = None;
            }
        }
    }

    /// A data object of the file was written or deleted.
    fn object_changed(&mut self, ef: NodeId, except: ChannelId) {
        self.end_retrievals(ef, except);
        self.fs.mark_dirty();
    }

    fn object_updated(&mut self, ef: NodeId, tag: ObjectTag, value_len: usize, deleted: bool) {
        let value_len = u32::try_from(value_len).unwrap_or(u32::MAX);
        self.uicc.file_update =
            Some(FileUpdate { node: ef, change: FileChange::DataObject { tag, value_len, deleted } });
    }

    /// RETRIEVE DATA (TS 102 221 11.3.1): the first block (P2 '80', the
    /// data: the tag, '5C' the tag list) or the next one (P2 '00'); '62F1'
    /// while more is left.
    pub(super) fn retrieve_data(&mut self, channel: ChannelId, cmd: &Command<'_>, omax: usize) -> CmdResult {
        if cmd.p1 != P1 || !matches!(cmd.p2, P2_FIRST_BLOCK | P2_NEXT_BLOCK) {
            return Err(Sw::INCORRECT_P1P2);
        }
        let block = cmd.le.unwrap_or(LE_MAX).min(omax);
        if cmd.p2 == P2_FIRST_BLOCK {
            self.uicc.channel_mut(channel).transfer = None;
            let ef = self.bertlv_file(channel, Access::Read)?;
            let tag = ObjectTag::parse(cmd.data).filter(|t| t.len() == cmd.data.len()).ok_or(Sw::WRONG_DATA)?;
            let content = self.fs.content(ef);
            let retrieval = if tag == ObjectTag::TAG_LIST {
                Retrieval { ef, what: Retrieved::TagList, offset: 0, remaining: tag_list(content).count() }
            } else {
                let (offset, len) = find(content, tag).ok_or(Sw::REF_DATA_NOT_FOUND)?;
                Retrieval { ef, what: Retrieved::Object, offset, remaining: len }
            };
            self.uicc.channel_mut(channel).transfer = Some(Transfer::Retrieve(retrieval));
        } else {
            let c = self.uicc.channel(channel);
            let ef = match &c.transfer {
                Some(Transfer::Retrieve(r)) if Some(r.ef) == c.ef => r.ef,
                _ => return Err(Sw::CONDITIONS_NOT_SATISFIED), // no RETRIEVE DATA in progress
            };
            if !cmd.data.is_empty() {
                return Err(Sw::WRONG_LENGTH); // the next block is asked for without data (11.3.1): the transfer stays
            }
            if let Err(sw) = self.check_access(ef, Access::Read) {
                self.uicc.channel_mut(channel).transfer = None; // the access condition is not met any more
                return Err(sw);
            }
            if self.deactivated(ef) {
                self.uicc.channel_mut(channel).transfer = None; // deactivated meanwhile
                return Err(Sw::FILE_INVALIDATED);
            }
        }
        let Some(Transfer::Retrieve(r)) = &self.uicc.channel(channel).transfer else {
            return Err(Sw::CONDITIONS_NOT_SATISFIED);
        };
        let (ef, what, offset) = (r.ef, r.what, r.offset);
        let count = r.remaining.min(block);
        let content = self.fs.content(ef);
        let data = match what {
            Retrieved::TagList => {
                let mut list: Vec<u8> = tag_list(content).skip(offset).take(count).collect();
                list.resize(count, 0); // (a list that shrank meanwhile)
                list
            }
            Retrieved::Object => {
                let size = self.fs.node(ef).filter(|n| n.typ == FileType::BerTlv).map(|n| n.size as usize);
                match (size, content.get(offset..offset + count)) {
                    (Some(size), Some(bytes)) if offset + count <= size => bytes.to_vec(),
                    _ => {
                        self.uicc.channel_mut(channel).transfer = None; // the file changed meanwhile
                        return Err(Sw::CONDITIONS_NOT_SATISFIED);
                    }
                }
            }
        };
        let c = self.uicc.channel_mut(channel);
        if let Some(Transfer::Retrieve(r)) = &mut c.transfer {
            r.offset += count;
            r.remaining -= count;
            if r.remaining != 0 {
                return Ok(Response { data, sw: Sw::MORE_DATA });
            }
        }
        c.transfer = None;
        Ok(Response::ok(data))
    }

    /// SET DATA (TS 102 221 11.3.2): the first block (P2 '80': tag, length
    /// and the start of the value; the tag alone or length 0 deletes the
    /// data object) or the next one (P2 '00': more of the value).  Over
    /// several blocks the new data object is staged and written once
    /// complete; the old one with its tag is deleted at the first block (a
    /// transfer that is not completed leaves no data object).
    pub(super) fn set_data(&mut self, channel: ChannelId, cmd: &Command<'_>) -> CmdResult {
        if cmd.p1 != P1 || !matches!(cmd.p2, P2_FIRST_BLOCK | P2_NEXT_BLOCK) {
            return Err(Sw::INCORRECT_P1P2);
        }
        if cmd.p2 == P2_NEXT_BLOCK {
            self.set_data_next(channel, cmd.data)
        } else {
            self.set_data_first(channel, cmd.data)
        }
    }

    fn set_data_first(&mut self, channel: ChannelId, d: &[u8]) -> CmdResult {
        self.uicc.channel_mut(channel).transfer = None; // a SET DATA in progress on this channel ends here
        let ef = self.bertlv_file(channel, Access::Update)?;
        let tag = ObjectTag::parse(d).filter(|&t| t != ObjectTag::TAG_LIST).ok_or(Sw::WRONG_DATA)?;
        let content = self.fs.content(ef);
        let size = content.len();
        let existing = find(content, tag);
        let tag_len = tag.len();
        // the tag alone, or a length of 0 (in any form: '00', '81 00', ...) and no value
        let deletes = d.len() == tag_len || parse_length(&d[tag_len..]) == Some((0, d.len() - tag_len));
        if deletes {
            let (offset, len) = existing.ok_or(Sw::REF_DATA_NOT_FOUND)?;
            remove(self.fs.content_mut(ef), offset, len);
            self.object_changed(ef, channel);
            self.object_updated(ef, tag, 0, true);
            return Ok(Response::ok(Vec::new()));
        }
        // the header: tag and length; the value may continue in the next blocks
        let (value_len, length_len) = parse_length(&d[tag_len..]).ok_or(Sw::WRONG_DATA)?;
        let header_len = tag_len + length_len;
        let present = d.len() - header_len;
        if present > value_len {
            return Err(Sw::WRONG_DATA);
        }
        if used_len(content) - existing.map_or(0, |e| e.1) + header_len + value_len > size {
            return Err(Sw::NOT_ENOUGH_MEMORY);
        }
        // over several blocks: the memory to stage it in first, so that a refusal
        // leaves the old data object as it was
        let staging = if present == value_len {
            None
        } else {
            let mut bytes = Vec::new();
            bytes.try_reserve_exact(header_len + value_len).map_err(|_| Sw::MEMORY_PROBLEM)?;
            bytes.extend_from_slice(d);
            bytes.resize(header_len + value_len, 0);
            Some(bytes)
        };
        if let Some((offset, len)) = existing {
            remove(self.fs.content_mut(ef), offset, len);
            self.object_changed(ef, channel);
            if staging.is_some() {
                self.object_updated(ef, tag, 0, true); // the old one is gone now, whether or not the new one completes
            }
        }
        let Some(bytes) = staging else {
            // in one block
            let content = self.fs.content_mut(ef);
            let used = used_len(content);
            content[used..used + d.len()].copy_from_slice(d);
            self.object_changed(ef, channel);
            self.object_updated(ef, tag, value_len, false);
            return Ok(Response::ok(Vec::new()));
        };
        let staged = StagedObject { ef, tag, value_len, bytes, remaining: value_len - present };
        self.uicc.channel_mut(channel).transfer = Some(Transfer::Set(staged));
        Ok(Response::ok(Vec::new()))
    }

    fn set_data_next(&mut self, channel: ChannelId, d: &[u8]) -> CmdResult {
        let c = self.uicc.channel(channel);
        let ef = match &c.transfer {
            Some(Transfer::Set(s)) if Some(s.ef) == c.ef => s.ef,
            _ => return Err(Sw::CONDITIONS_NOT_SATISFIED), // no SET DATA in progress
        };
        if let Err(sw) = self.check_access(ef, Access::Update) {
            self.uicc.channel_mut(channel).transfer = None;
            return Err(sw);
        }
        if self.deactivated(ef) {
            self.uicc.channel_mut(channel).transfer = None; // deactivated meanwhile
            return Err(Sw::FILE_INVALIDATED);
        }
        let c = self.uicc.channel_mut(channel);
        let Some(Transfer::Set(s)) = &mut c.transfer else { return Err(Sw::CONDITIONS_NOT_SATISFIED) };
        if s.remaining > s.bytes.len() {
            return Err(Sw::CONDITIONS_NOT_SATISFIED);
        }
        if d.len() > s.remaining {
            return Err(Sw::WRONG_DATA);
        }
        let at = s.bytes.len() - s.remaining;
        s.bytes[at..at + d.len()].copy_from_slice(d);
        s.remaining -= d.len();
        if s.remaining != 0 {
            return Ok(Response::ok(Vec::new()));
        }
        // complete: written now (the file may have changed meanwhile)
        let Some(Transfer::Set(staged)) = c.transfer.take() else { return Err(Sw::CONDITIONS_NOT_SATISFIED) };
        if self.fs.node(ef).map(|n| n.typ) != Some(FileType::BerTlv) {
            return Err(Sw::CONDITIONS_NOT_SATISFIED);
        }
        let content = self.fs.content_mut(ef);
        // a data object with the tag written meanwhile (on another channel) is
        // replaced, once the new one is known to fit
        let again = find(content, staged.tag);
        if used_len(content) - again.map_or(0, |a| a.1) + staged.bytes.len() > content.len() {
            return Err(Sw::NOT_ENOUGH_MEMORY);
        }
        if let Some((offset, len)) = again {
            remove(content, offset, len);
        }
        let used = used_len(content);
        content[used..used + staged.bytes.len()].copy_from_slice(&staged.bytes);
        self.object_updated(ef, staged.tag, staged.value_len, false);
        self.object_changed(ef, channel);
        Ok(Response::ok(Vec::new()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn data_objects() {
        let content = [0x81, 0x01, 0xAA, 0x9F, 0x7F, 0x00, 0xDF, 0x81, 0x01, 0x81, 0x01, 0xBB, 0xFF, 0xFF];
        let tags: Vec<_> = objects(&content).map(|(o, h)| (o, h.tag.as_bytes().to_vec(), h.total_len())).collect();
        assert_eq!(
            tags,
            [(0, alloc::vec![0x81], 3), (3, alloc::vec![0x9F, 0x7F], 3), (6, alloc::vec![0xDF, 0x81, 0x01], 6)]
        );
        assert_eq!(used_len(&content), 12);
        assert_eq!(tag_list(&content).collect::<Vec<_>>(), [0x5C, 0x06, 0x81, 0x9F, 0x7F, 0xDF, 0x81, 0x01]);
        // a 4-byte tag, a value past the end
        assert!(ObjectTag::parse(&[0x9F, 0x81, 0x82, 0x01]).is_none());
        assert!(ObjectHeader::parse(&[0x81, 0x02, 0x00]).is_none());
        assert_eq!(parse_length(&[0x82, 0x01, 0x00]), Some((0x100, 3)));
        assert_eq!(parse_length(&[0x84, 0, 0, 0, 1]), None);
        let mut c = content;
        remove(&mut c, 3, 3);
        assert_eq!(c[..12], [0x81, 0x01, 0xAA, 0xDF, 0x81, 0x01, 0x81, 0x01, 0xBB, 0xFF, 0xFF, 0xFF]);
    }
}

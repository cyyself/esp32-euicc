//! The commands on record EFs (linear fixed and cyclic): READ / UPDATE
//! RECORD (ETSI TS 102 221 11.1.5, 11.1.6), SEARCH RECORD (11.1.7) and
//! INCREASE (11.1.8).

use alloc::vec::Vec;

use super::channel::ChannelId;
use super::command::Command;
use crate::apdu::{CmdResult, Ins, Response, Sw};
use crate::uicc::access::Access;
use crate::uicc::fs::{FileType, Node, NodeId};
use crate::Euicc;

/// P2 b8 to b4 of the record commands: the SFI ('00': the current EF).
const P2_SFI_SHIFT: u8 = 3;
/// P2 b3 to b1 of the record commands: the mode.
const P2_MODE: u8 = 0x07;
/// The SFI '11111' of READ / UPDATE RECORD: the current EF.
const SFI_CURRENT_EF: u8 = 0x1F;
/// The longest record INCREASE handles.
const INCREASE_RECORD_MAX: usize = 255;

/// The mode of READ / UPDATE RECORD (P2 b3 to b1, TS 102 221 Table 11.11).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RecordMode {
    /// '02': the next record
    Next,
    /// '03': the previous record
    Previous,
    /// '04': the record P1 gives ('00': the current one)
    Absolute,
}

impl RecordMode {
    fn from_p2(p2: u8) -> Option<RecordMode> {
        match p2 & P2_MODE {
            0x02 => Some(RecordMode::Next),
            0x03 => Some(RecordMode::Previous),
            0x04 => Some(RecordMode::Absolute),
            _ => None,
        }
    }
}

/// The mode of SEARCH RECORD (P2 b3 to b1, TS 102 221 11.1.7).
mod search {
    /// a simple search forward from the record P1 gives
    pub(super) const SIMPLE_FORWARD: u8 = 0x04;
    /// a simple search backward from the record P1 gives
    pub(super) const SIMPLE_BACKWARD: u8 = 0x05;
    /// an enhanced search: the first data byte tells how
    pub(super) const ENHANCED: u8 = 0x06;

    /// The enhanced search indication (its first data byte), b3 to b1: '4'
    /// forward / '5' backward from P1, '6' forward from the next / '7'
    /// backward from the previous record.
    pub(super) const DIRECTION: u8 = 0x07;
    pub(super) const FORWARD_FROM_P1: u8 = 0x04;
    pub(super) const FORWARD_FROM_NEXT: u8 = 0x06;
    /// b4: the search starts after the first occurrence of the value in the
    /// second byte (else from the offset it gives).
    pub(super) const AFTER_VALUE: u8 = 0x08;
    /// b8 to b5: '0'.
    pub(super) const RFU: u8 = 0xF0;
    /// The search indication, its offset / value byte, then the pattern.
    pub(super) const HEADER_LEN: usize = 2;
}

/// The index in the content of record `number` (1 to the number of records)
/// of a record file: a cyclic file's record 1 is the one written last.
fn record_index(node: &Node, number: usize) -> usize {
    let count = usize::from(node.record_count);
    let n = number - 1;
    if node.typ == FileType::Cyclic {
        (usize::from(node.last_record) + 2 * count - n) % count
    } else {
        n
    }
}

/// `pattern` occurs in `record` from `from` on.
fn contains_from(record: &[u8], from: usize, pattern: &[u8]) -> bool {
    record.get(from..).is_some_and(|tail| pattern.is_empty() || tail.windows(pattern.len()).any(|w| w == pattern))
}

impl Euicc {
    /// The record file a record command addresses (P2 b8 to b4 its SFI):
    /// active, of records, with the access condition `access` met.
    fn record_file(
        &mut self,
        channel: ChannelId,
        sfi: u8,
        not_found: Sw,
        access: Access,
    ) -> Result<(NodeId, Node), Sw> {
        let ef = self.command_ef(channel, sfi).ok_or(not_found)?;
        if self.deactivated(ef) {
            return Err(Sw::FILE_INVALIDATED);
        }
        let node = *self.fs.node(ef).filter(|n| n.typ.has_records()).ok_or(Sw::CMD_INCOMPATIBLE)?;
        self.check_access(ef, access)?;
        Ok((ef, node))
    }

    /// READ RECORD (`update` false) or UPDATE RECORD.
    pub(super) fn record(&mut self, channel: ChannelId, update: bool, cmd: &Command<'_>, omax: usize) -> CmdResult {
        let sfi = cmd.p2 >> P2_SFI_SHIFT;
        let not_found = if sfi != 0 { Sw::FILE_NOT_FOUND } else { Sw::CMD_NOT_ALLOWED_NO_EF };
        let access = if update { Access::Update } else { Access::Read };
        let (ef, node) = self.record_file(channel, if sfi == SFI_CURRENT_EF { 0 } else { sfi }, not_found, access)?;
        if node.record_count == 0 {
            return Err(Sw::RECORD_NOT_FOUND);
        }
        let len = usize::from(node.record_len);
        let count = i32::from(node.record_count);
        let cyclic = node.typ == FileType::Cyclic;
        let mode = RecordMode::from_p2(cmd.p2);

        if update && cyclic {
            // a cyclic file is written as its new record 1, the oldest one replaced;
            // PREVIOUS mode with P1 '00' only (TS 102 221 11.1.6)
            if mode != Some(RecordMode::Previous) || cmd.p1 != 0 {
                return Err(Sw::INCORRECT_P1P2);
            }
            if cmd.data.len() != len {
                return Err(Sw::WRONG_LENGTH);
            }
            let last = (usize::from(node.last_record) + 1) % usize::from(node.record_count);
            self.write_cyclic_record(ef, last, cmd.data);
            self.uicc.channel_mut(channel).record = Some(1);
            self.fs.mark_dirty();
            self.range_updated(ef, 1, node.record_len);
            return Ok(Response::ok(Vec::new()));
        }

        let current = self.uicc.channel(channel).record.map_or(0, i32::from);
        let number = match mode {
            Some(RecordMode::Absolute) => {
                let number = if cmd.p1 != 0 { i32::from(cmd.p1) } else { current };
                if number == 0 {
                    return Err(Sw::RECORD_NOT_FOUND);
                }
                number
            }
            Some(RecordMode::Next) => {
                if cmd.p1 != 0 {
                    return Err(Sw::INCORRECT_P1P2);
                }
                match current + 1 {
                    n if n <= count => n,
                    _ if cyclic => 1,
                    _ => return Err(Sw::RECORD_NOT_FOUND),
                }
            }
            Some(RecordMode::Previous) => {
                if cmd.p1 != 0 {
                    return Err(Sw::INCORRECT_P1P2);
                }
                match if current != 0 { current - 1 } else { count } {
                    n if n >= 1 => n,
                    _ if cyclic => count,
                    _ => return Err(Sw::RECORD_NOT_FOUND),
                }
            }
            None => return Err(Sw::INCORRECT_P1P2),
        };
        if number > count {
            return Err(Sw::RECORD_NOT_FOUND);
        }
        let number = number as usize; // 1 ..= count
        let at = record_index(&node, number) * len;
        let data = if update {
            if cmd.data.len() != len {
                return Err(Sw::WRONG_LENGTH);
            }
            let record = self.fs.content_mut(ef).get_mut(at..at + len).ok_or(Sw::UNKNOWN)?;
            record.copy_from_slice(cmd.data);
            self.fs.mark_dirty();
            self.range_updated(ef, number as u16, node.record_len);
            Vec::new()
        } else {
            if len > omax {
                return Err(Sw::WRONG_LENGTH);
            }
            self.fs.content(ef).get(at..at + len).ok_or(Sw::UNKNOWN)?.to_vec()
        };
        if mode != Some(RecordMode::Absolute) {
            // absolute / current: the record pointer stays (as a commercial UICC)
            self.uicc.channel_mut(channel).record = Some(number as u16);
        }
        Ok(Response::ok(data))
    }

    /// A cyclic file's record `index` (in its content) is the new last one,
    /// also for the links to it (they share its records).
    fn write_cyclic_record(&mut self, ef: NodeId, index: usize, record: &[u8]) {
        let Some(&file) = self.fs.node(ef) else { return };
        let shares = |n: &Node| n.typ == FileType::Cyclic && n.offset == file.offset && n.size == file.size;
        for n in self.fs.nodes.iter_mut().filter(|n| shares(n)) {
            n.last_record = index as u8; // as stored: a cyclic file has at most 254 records
        }
        let len = record.len();
        if let Some(r) = self.fs.content_mut(ef).get_mut(index * len..(index + 1) * len) {
            r.copy_from_slice(record);
        }
    }

    /// SEARCH RECORD (TS 102 221 11.1.7), simple or enhanced: the numbers of
    /// the records the pattern occurs in (at most `omax`); the first becomes
    /// the current record.
    pub(super) fn search_record(&mut self, channel: ChannelId, cmd: &Command<'_>, omax: usize) -> CmdResult {
        let d = cmd.data;
        let (ef, node) = self.record_file(channel, cmd.p2 >> P2_SFI_SHIFT, Sw::CMD_NOT_ALLOWED_NO_EF, Access::Read)?;
        // `step`: an enhanced search from the next / previous record
        let (pattern, offset, forward, after_value, step) = match cmd.p2 & P2_MODE {
            search::SIMPLE_FORWARD | search::SIMPLE_BACKWARD => {
                (d, 0, cmd.p2 & P2_MODE == search::SIMPLE_FORWARD, false, 0)
            }
            search::ENHANCED => {
                if d.len() < search::HEADER_LEN + 1 {
                    return Err(Sw::WRONG_LENGTH);
                }
                let direction = d[0] & search::DIRECTION;
                if direction < search::FORWARD_FROM_P1 || d[0] & search::RFU != 0 {
                    return Err(Sw::WRONG_DATA);
                }
                let forward = direction == search::FORWARD_FROM_P1 || direction == search::FORWARD_FROM_NEXT;
                let step = if direction >= search::FORWARD_FROM_NEXT { 1 } else { 0 };
                (&d[search::HEADER_LEN..], usize::from(d[1]), forward, d[0] & search::AFTER_VALUE != 0, step)
            }
            _ => return Err(Sw::INCORRECT_P1P2),
        };
        let count = i32::from(node.record_count);
        let len = usize::from(node.record_len);
        // P1 '00': from the current record (none: the first, or the last backwards)
        let c = self.uicc.channel(channel);
        let mut start = match (cmd.p1, c.record) {
            (0, Some(current)) if c.ef == Some(ef) => i32::from(current),
            (0, _) if forward => 1 - step,
            (0, _) => count + step,
            (p1, _) => i32::from(p1),
        };
        if step != 0 {
            start += if forward { 1 } else { -1 };
        }
        if start < 1 || start > count {
            return Err(Sw::RECORD_NOT_FOUND);
        }
        let content = self.fs.content(ef);
        let mut found = Vec::new();
        for k in 0..count {
            if found.len() >= omax {
                break;
            }
            let number = if forward { start + k } else { start - k };
            if number < 1 || number > count {
                break;
            }
            let at = record_index(&node, number as usize) * len;
            let Some(record) = content.get(at..at + len) else { break };
            let from = if after_value {
                match record.iter().position(|&b| usize::from(b) == offset) {
                    Some(v) => v + 1,
                    None => continue,
                }
            } else {
                offset
            };
            if contains_from(record, from, pattern) {
                found.push(number as u8); // one byte per record number (at most 254 records)
            }
        }
        let Some(&first) = found.first() else {
            return Ok(Response::status(Sw::EOF_REACHED)); // the record pointer stays
        };
        let c = self.uicc.channel_mut(channel);
        c.ef = Some(ef);
        c.record = (first != 0).then_some(u16::from(first)); // the first record found (as a commercial UICC)
        Ok(Response::ok(found))
    }

    /// INCREASE (TS 102 221 11.1.8) of a cyclic file: its last record plus
    /// the data (right-aligned) becomes the new last record; the new record
    /// and the value added are answered.
    pub(super) fn increase(&mut self, channel: ChannelId, cmd: &Command<'_>, omax: usize) -> CmdResult {
        let d = cmd.data;
        let ef = self.command_ef(channel, cmd.p2 >> P2_SFI_SHIFT).ok_or(Sw::CMD_NOT_ALLOWED_NO_EF)?;
        if self.deactivated(ef) {
            return Err(Sw::FILE_INVALIDATED);
        }
        let node = self.fs.node(ef).copied().unwrap_or_default();
        let len = usize::from(node.record_len);
        if node.typ != FileType::Cyclic
            || d.is_empty()
            || d.len() > len
            || len > INCREASE_RECORD_MAX
            || node.record_count == 0
        {
            return Err(Sw::CMD_INCOMPATIBLE);
        }
        if len + d.len() > omax {
            return Err(Sw::WRONG_LENGTH);
        }
        if self.check_access(ef, Access::Command(Ins::INCREASE)).is_err()
            && self.check_access(ef, Access::Update).is_err()
        {
            return Err(Sw::SECURITY_NOT_SATISFIED);
        }
        let at = usize::from(node.last_record) * len;
        let mut value = self.fs.content(ef).get(at..at + len).ok_or(Sw::UNKNOWN)?.to_vec();
        let mut addend = d.iter().rev();
        let mut carry = 0u16;
        for byte in value.iter_mut().rev() {
            let [high, low] = (u16::from(*byte) + carry + addend.next().map_or(0, |&b| u16::from(b))).to_be_bytes();
            *byte = low;
            carry = u16::from(high);
        }
        if carry != 0 {
            // TS 102 221: INCREASE cannot be performed, the maximum value is reached (the C firmware: 6581)
            return Err(if crate::c_compat() { Sw::MEMORY_PROBLEM } else { Sw::MAX_VALUE_REACHED });
        }
        let last = (usize::from(node.last_record) + 1) % usize::from(node.record_count);
        self.write_cyclic_record(ef, last, &value);
        self.fs.mark_dirty();
        self.range_updated(ef, 1, node.record_len);
        value.extend_from_slice(d);
        self.uicc.channel_mut(channel).record = Some(1);
        Ok(Response::ok(value))
    }
}

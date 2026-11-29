//! The commands on transparent EFs (READ / UPDATE BINARY, ETSI TS 102 221
//! 11.1.3, 11.1.4) and on the life cycle of a file (DEACTIVATE / ACTIVATE
//! FILE, 11.1.14, 11.1.15); the EF a command addresses.

use alloc::vec::Vec;

use super::channel::ChannelId;
use super::command::Command;
use super::select::{SelectBy, SelectControl};
use super::{FileChange, FileUpdate};
use crate::apdu::{CmdResult, Ins, Response, Sw};
use crate::uicc::access::Access;
use crate::uicc::fs::{FileType, LifeCycle, NodeFlags, NodeId};
use crate::Euicc;

/// P1 b8 of READ / UPDATE BINARY: P1 b5 to b1 is an SFI, P2 the offset
/// (else P1 P2 is the offset; TS 102 221 11.1.3.2).
const P1_SFI: u8 = 0x80;
/// P1 b7 b6 with an SFI: '00'.
const P1_SFI_RFU: u8 = 0x60;
/// P1 b5 to b1: the SFI.
const SFI_MASK: u8 = 0x1F;
/// P2 of ACTIVATE / DEACTIVATE FILE.
const P2_FILE_STATE: u8 = 0x00;

/// The length of a short command's data (at most 255 bytes) as a file update reports it.
fn update_len(len: usize) -> u16 {
    u16::try_from(len).unwrap_or(u16::MAX)
}

impl Euicc {
    /// A deactivated file (TS 102 221 9.3) that its special file information
    /// does not declare "readable and updatable when deactivated": it
    /// answers '6283' (selected file invalidated) to everything but SELECT,
    /// ACTIVATE and DEACTIVATE.
    pub(super) fn deactivated(&self, node: NodeId) -> bool {
        !crate::c_compat()
            && self.fs.node(node).is_some_and(|n| n.is_deactivated() && !n.flags.contains(NodeFlags::RW_DEACTIVATED))
    }

    /// The EF a command addresses: the one with short file identifier `sfi`
    /// in the current DF, which becomes the current EF; the current EF for
    /// SFI 0.
    pub(super) fn command_ef(&mut self, channel: ChannelId, sfi: u8) -> Option<NodeId> {
        if sfi == 0 {
            return self.uicc.channel(channel).ef;
        }
        let ef = self.fs.find_child_sfi(self.uicc.channel(channel).df, sfi)?;
        let c = self.uicc.channel_mut(channel);
        c.ef = Some(ef);
        c.record = None;
        Some(ef)
    }

    /// The command changed `length` bytes from `offset` of the file (a
    /// record: its number).
    pub(super) fn range_updated(&mut self, node: NodeId, offset: u16, length: u16) {
        self.uicc.file_update = Some(FileUpdate { node, change: FileChange::Range { offset, length } });
    }

    /// READ BINARY (`update` false) or UPDATE BINARY.
    pub(super) fn binary(&mut self, channel: ChannelId, update: bool, cmd: &Command<'_>, omax: usize) -> CmdResult {
        let (sfi, offset) = if cmd.p1 & P1_SFI != 0 {
            if cmd.p1 & P1_SFI_RFU != 0 {
                return Err(Sw::INCORRECT_P1P2);
            }
            (cmd.p1 & SFI_MASK, u16::from(cmd.p2))
        } else {
            (0, u16::from_be_bytes([cmd.p1, cmd.p2]))
        };
        let Some(ef) = self.command_ef(channel, sfi) else {
            return Err(if sfi != 0 { Sw::FILE_NOT_FOUND } else { Sw::CMD_NOT_ALLOWED_NO_EF });
        };
        if self.deactivated(ef) {
            return Err(Sw::FILE_INVALIDATED);
        }
        let size = match self.fs.node(ef) {
            Some(n) if n.typ == FileType::Transparent => n.size as usize,
            _ => return Err(Sw::CMD_INCOMPATIBLE),
        };
        self.check_access(ef, if update { Access::Update } else { Access::Read })?;
        let at = usize::from(offset);
        if at > size || (at == size && !update) {
            return Err(Sw::WRONG_P1P2);
        }
        if update {
            if at + cmd.data.len() > size {
                return Err(Sw::WRONG_P1P2);
            }
            let target = self.fs.content_mut(ef).get_mut(at..at + cmd.data.len()).ok_or(Sw::UNKNOWN)?;
            target.copy_from_slice(cmd.data);
            self.fs.mark_dirty();
            self.range_updated(ef, offset, update_len(cmd.data.len()));
            return Ok(Response::ok(Vec::new()));
        }
        let count = cmd.le.unwrap_or(0).min(size - at).min(omax);
        let data = self.fs.content(ef).get(at..at + count).ok_or(Sw::UNKNOWN)?;
        Ok(Response::ok(data.to_vec()))
    }

    /// ACTIVATE FILE / DEACTIVATE FILE (TS 102 221 11.1.14, 11.1.15): with
    /// data, the file it names (P1 as for SELECT, by FID or path) is selected
    /// first; without, the current EF.  A command that fails leaves the
    /// selection as it was.
    pub(super) fn file_life_cycle(&mut self, channel: ChannelId, cmd: &Command<'_>) -> CmdResult {
        let activate = cmd.ins == Ins::ACTIVATE_FILE;
        let strict = !crate::c_compat();
        // P2 '00'; P1 '00' without data, the file by FID ('00') or path ('08' / '09') with
        let by = SelectBy::from_p1(cmd.p1);
        let by_fid_or_path = matches!(by, Some(SelectBy::FileId | SelectBy::PathFromMf | SelectBy::PathFromCurrentDf));
        if strict
            && (cmd.p2 != P2_FILE_STATE || !by_fid_or_path || (cmd.data.is_empty() && by != Some(SelectBy::FileId)))
        {
            return Err(Sw::INCORRECT_P1P2);
        }
        let c = self.uicc.channel(channel);
        let saved = (c.df, c.ef, c.record);
        let restore = |e: &mut Euicc| {
            let c = e.uicc.channel_mut(channel);
            (c.df, c.ef, c.record) = saved;
        };
        if !cmd.data.is_empty() && strict {
            if let Err(sw) = self.select_file(channel, cmd.p1, SelectControl::NO_DATA, cmd.data, 0) {
                restore(self);
                return Err(sw);
            }
            if self.uicc.channel(channel).ef.is_none() {
                restore(self);
                return Err(Sw::CMD_INCOMPATIBLE); // a DF: these commands are for EFs
            }
        }
        let ef = self.uicc.channel(channel).ef.ok_or(Sw::CMD_NOT_ALLOWED_NO_EF)?;
        if self.check_access(ef, if activate { Access::Activate } else { Access::Deactivate }).is_err() {
            if strict {
                restore(self);
            }
            return Err(Sw::SECURITY_NOT_SATISFIED);
        }
        if strict && self.fs.node(ef).is_some_and(|n| n.is_terminated()) {
            restore(self);
            return Err(Sw::CONDITIONS_NOT_SATISFIED); // terminated: no way back
        }
        if let Some(n) = self.fs.node_mut(ef) {
            n.life_cycle = if activate { LifeCycle::ACTIVATED } else { LifeCycle::DEACTIVATED };
        }
        if !activate && strict {
            // a RETRIEVE / SET DATA in progress on the file ends
            for (_, c) in self.uicc.channels_mut() {
                if c.transfer.as_ref().is_some_and(|t| t.file() == ef) {
                    c.transfer = None;
                }
            }
        }
        self.fs.mark_dirty();
        Ok(Response::ok(Vec::new()))
    }
}

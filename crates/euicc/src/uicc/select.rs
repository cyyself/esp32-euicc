//! SELECT (ETSI TS 102 221 11.1.1, the file selection of 8.4) of files,
//! ADFs and the native applications, the termination of an application
//! session, and STATUS (11.1.2).

use alloc::vec::Vec;
use core::ops::RangeInclusive;

use super::channel::{App, ChannelId};
use super::command::Command;
use super::{AID_ARAM, AID_ECASD, AID_ISD, AID_ISDR};
use crate::apdu::{CmdResult, Ins, Response, Sw};
use crate::tlv::{self, Tag, TlvBuilder};
use crate::uicc::fs::{self, FileType, NodeId};
use crate::Euicc;

/// The longest AID (ISO/IEC 7816-4 8.2.1.2).
const AID_MAX_LEN: usize = 16;
/// The length of a DF name (an AID, or a part of it) SELECT gives.
pub(super) const DF_NAME_LEN: RangeInclusive<usize> = 1..=AID_MAX_LEN;
/// The shortest partial AID that names an application: its RID.
pub(super) const AID_MIN_LEN: usize = 5;
/// The FID of the current application's ADF (TS 102 221 8.4.1).
const FID_CURRENT_ADF: u16 = 0x7FFF;

/// The tags of the FCI of a native application (ISO/IEC 7816-4 5.3.3,
/// GlobalPlatform Card Specification 11.1.3, GSMA SGP.22 5.7.1).
mod tag {
    use crate::tlv::Tag;
    /// the FCI template
    pub(super) const FCI: Tag = Tag(0x6F);
    /// the proprietary data
    pub(super) const PROPRIETARY: Tag = Tag(0xA5);
    /// the application production life cycle data
    pub(super) const LIFE_CYCLE_DATA: Tag = Tag(0x9F6E);
    /// the maximum length of the data field in a command message
    pub(super) const MAX_COMMAND_DATA: Tag = Tag(0x9F65);
    /// ISDRProprietaryApplicationTemplate
    pub(super) const ISDR_PROPRIETARY: Tag = Tag(0xE0);
    /// its lowestSvn
    pub(super) const LOWEST_SVN: Tag = Tag(0x82);
    /// its euiccConfiguration (BIT STRING)
    pub(super) const EUICC_CONFIGURATION: Tag = Tag(0x03);
}

/// The ISD's application production life cycle data, as commercial cards.
const ISD_LIFE_CYCLE_DATA: [u8; 1] = [0x0F];
/// The maximum length of a command's data the native applications take.
const MAX_COMMAND_DATA: [u8; 1] = [0xFF];
/// euiccConfiguration with enabledProfile(2): 5 unused bits, b6 set.
const CONFIGURATION_PROFILE_ENABLED: [u8; 2] = [0x05, 0x20];
/// euiccConfiguration without a bit set.
const CONFIGURATION_NONE: [u8; 1] = [0x00];

/// P1 of SELECT: how the file is named (TS 102 221 11.1.1.2, Table 11.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum SelectBy {
    /// '00': its file identifier (a DF, an EF or the MF)
    FileId,
    /// '01': a child DF of the current DF by its file identifier
    ChildDf,
    /// '03': the parent DF of the current DF
    ParentDf,
    /// '04': a DF name (an AID)
    DfName,
    /// '08': a path from the MF
    PathFromMf,
    /// '09': a path from the current DF
    PathFromCurrentDf,
}

impl SelectBy {
    pub(super) fn from_p1(p1: u8) -> Option<SelectBy> {
        Some(match p1 {
            0x00 => SelectBy::FileId,
            0x01 => SelectBy::ChildDf,
            0x03 => SelectBy::ParentDf,
            0x04 => SelectBy::DfName,
            0x08 => SelectBy::PathFromMf,
            0x09 => SelectBy::PathFromCurrentDf,
            _ => return None,
        })
    }
}

/// P2 of SELECT (TS 102 221 11.1.1.2, Table 11.2): the response, and the
/// application session control.
#[derive(Clone, Copy, Debug)]
pub(super) struct SelectControl(pub(super) u8);

impl SelectControl {
    /// b4 b3 '11': no data in the response (else the FCP template).
    pub(super) const NO_DATA: u8 = 0x0C;
    /// b7 b6 '10': the termination of the application session.
    const SESSION: u8 = 0x60;
    const TERMINATION: u8 = 0x40;

    /// The FCP (FCI) is wanted.
    fn wants_fcp(self) -> bool {
        self.0 & SelectControl::NO_DATA != SelectControl::NO_DATA
    }

    /// The application session ends.
    pub(super) fn terminates(self) -> bool {
        self.0 & SelectControl::SESSION == SelectControl::TERMINATION
    }

    /// b7 clear: an activation (or the RFU '01').
    fn activates(self) -> bool {
        self.0 & SelectControl::TERMINATION == 0
    }
}

/// P2 of STATUS (TS 102 221 11.1.2): what the response holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum StatusData {
    /// '00': the FCP of the current DF
    Fcp,
    /// '01': the AID of the current application
    Aid,
    /// '0C': no data
    None,
}

impl StatusData {
    pub(super) fn from_p2(p2: u8) -> Option<StatusData> {
        Some(match p2 {
            0x00 => StatusData::Fcp,
            0x01 => StatusData::Aid,
            0x0C => StatusData::None,
            _ => return None,
        })
    }
}

/// P1 of STATUS: no indication of the application's state.
pub(super) const STATUS_NO_INDICATION: u8 = 0x00;

/// `partial` (5 bytes or more) names the application of `aid`.
pub(super) fn names_aid(partial: &[u8], aid: &[u8]) -> bool {
    partial.len() >= AID_MIN_LEN && aid.starts_with(partial)
}

/// The native application SELECT by this AID reaches: the ISD-R (its full
/// AID only, like commercial eUICCs), the ARA-M (partial), the ECASD, the
/// ISD; with its AID.
fn native_application(aid: &[u8]) -> Option<(App, &'static [u8])> {
    if aid == AID_ISDR {
        Some((App::IsdR, &AID_ISDR))
    } else if names_aid(aid, &AID_ARAM) {
        Some((App::AraM, &AID_ARAM))
    } else if aid == AID_ECASD {
        Some((App::Ecasd, &AID_ECASD))
    } else if aid == AID_ISD {
        Some((App::Isd, &AID_ISD))
    } else {
        None
    }
}

/// A TLV whose header and value are written separately: on overflow the
/// header may stay without its value (the FCI of a native application is
/// answered as far as it was built).
fn put_parts(b: &mut TlvBuilder, tag: Tag, value: &[u8]) {
    let mut header = Vec::with_capacity(tag.size() + tlv::len_size(value.len()));
    tag.encode(&mut header);
    tlv::encode_len(&mut header, value.len());
    b.put_raw(&header);
    b.put_raw(value);
}

impl Command<'_> {
    /// An interindustry SELECT by DF name (5 bytes or more) that activates
    /// an application.
    pub(super) fn selects_application(&self) -> bool {
        self.cla.is_interindustry()
            && self.ins == Ins::SELECT
            && SelectBy::from_p1(self.p1) == Some(SelectBy::DfName)
            && self.data.len() >= AID_MIN_LEN
            && SelectControl(self.p2).activates()
    }

    /// An interindustry SELECT by DF name that terminates the application session.
    pub(super) fn terminates_application(&self) -> bool {
        self.cla.is_interindustry()
            && self.ins == Ins::SELECT
            && SelectBy::from_p1(self.p1) == Some(SelectBy::DfName)
            && SelectControl(self.p2).terminates()
    }
}

impl Euicc {
    /// The MF (node 0 of an image without one: the empty file system has none).
    pub(super) fn mf(&self) -> NodeId {
        self.fs.mf().unwrap_or_else(super::channel::image_root)
    }

    /// SELECT on `channel` (P1, P2 and the data of the command): the FCP
    /// (or FCI) unless P2 asks for none, at most `omax` bytes.
    pub(super) fn select_file(&mut self, channel: ChannelId, p1: u8, p2: u8, data: &[u8], omax: usize) -> CmdResult {
        self.uicc.via_df = None;
        let control = SelectControl(p2);
        let df = self.uicc.channel(channel).df;
        let fid = || <[u8; 2]>::try_from(data).map(u16::from_be_bytes).map_err(|_| Sw::WRONG_LENGTH);
        let by = SelectBy::from_p1(p1).ok_or(Sw::INCORRECT_P1P2)?;
        let target = match by {
            SelectBy::FileId if data.is_empty() => Some(self.mf()),
            SelectBy::FileId => self.select_fid(channel, fid()?),
            SelectBy::ChildDf => self.fs.find_child(df, fid()?).filter(|&n| self.fs.is_df(n)),
            SelectBy::ParentDf => self.fs.node(df).and_then(|n| match n.typ {
                FileType::Adf => Some(self.mf()),
                FileType::Mf => None,
                _ => n.parent,
            }),
            SelectBy::DfName => {
                if !DF_NAME_LEN.contains(&data.len()) {
                    return Err(Sw::WRONG_LENGTH);
                }
                if control.terminates() {
                    return self.terminate_application(channel, data);
                }
                if let Some((app, aid)) = native_application(data) {
                    return Ok(self.select_native(channel, app, aid, control, omax));
                }
                self.fs.find_adf(data)
            }
            SelectBy::PathFromMf => self.select_path(channel, self.mf(), data),
            SelectBy::PathFromCurrentDf => self.select_path(channel, df, data),
        };
        let Some((target, node)) = target.and_then(|t| Some((t, *self.fs.node(t)?))) else {
            return Err(Sw::FILE_NOT_FOUND);
        };
        let on_adf = matches!(self.uicc.channel(channel).app, App::Adf(_));
        if node.typ == FileType::Adf && !on_adf && !matches!(by, SelectBy::DfName | SelectBy::FileId) {
            return Err(Sw::FILE_NOT_FOUND);
        }
        self.select_node(channel, target);
        if node.typ == FileType::Mf && by == SelectBy::FileId && !on_adf {
            self.uicc.channel_mut(channel).app = App::None;
        }
        let fcp = if control.wants_fcp() { self.fcp(target, omax) } else { Vec::new() };
        if !crate::c_compat() && node.is_deactivated() {
            // selected, with its FCP (life cycle '04'), and the warning (also for a
            // file still readable and updatable when deactivated)
            return Ok(Response { data: fcp, sw: Sw::FILE_INVALIDATED });
        }
        Ok(Response::ok(fcp))
    }

    /// SELECT by FID (TS 102 221 8.4.1): the MF, the current ADF, the current
    /// DF, a child of the current DF, its parent, or a DF sibling of it.
    fn select_fid(&self, channel: ChannelId, fid: u16) -> Option<NodeId> {
        let c = self.uicc.channel(channel);
        match fid {
            fs::fid::MF => return Some(self.mf()),
            FID_CURRENT_ADF => {
                return match c.app {
                    App::Adf(adf) => Some(adf),
                    _ => None,
                }
            }
            _ => {}
        }
        let df = c.df;
        let node = self.fs.node(df)?;
        if node.typ != FileType::Adf && node.fid == fid {
            return Some(df);
        }
        if let Some(child) = self.fs.find_child(df, fid) {
            return Some(child);
        }
        let parent = if node.typ == FileType::Adf { self.mf() } else { node.parent? };
        if self.fs.node(parent).is_some_and(|p| p.fid == fid && p.typ != FileType::Adf) {
            return Some(parent);
        }
        self.fs.find_child(parent, fid).filter(|&n| self.fs.is_df(n))
    }

    /// SELECT by path from `start` (TS 102 221 8.4.2): FIDs of 2 bytes, the
    /// first may be the MF or the current ADF.  The DF the path went through
    /// last is kept for [`Euicc::select_node`].
    fn select_path(&mut self, channel: ChannelId, start: NodeId, path: &[u8]) -> Option<NodeId> {
        self.uicc.via_df = None;
        if path.is_empty() || path.len() % 2 != 0 {
            return None;
        }
        let mut current = start;
        for (k, fid) in path.chunks_exact(2).map(|f| u16::from_be_bytes([f[0], f[1]])).enumerate() {
            match fid {
                FID_CURRENT_ADF if k == 0 => {
                    let App::Adf(adf) = self.uicc.channel(channel).app else { return None };
                    current = adf;
                }
                fs::fid::MF if k == 0 => current = self.mf(),
                _ => {
                    if !self.fs.is_df(current) {
                        return None;
                    }
                    self.uicc.via_df = Some(current);
                    current = self.fs.find_child(current, fid)?;
                }
            }
        }
        Some(current)
    }

    /// `target` becomes the channel's current DF (an ADF: also its
    /// application) or EF.
    fn select_node(&mut self, channel: ChannelId, target: NodeId) {
        let node = self.fs.node(target).copied();
        if node.is_some_and(|n| n.is_df()) {
            let c = self.uicc.channel_mut(channel);
            c.df = target;
            c.ef = None;
            if node.is_some_and(|n| n.typ == FileType::Adf) {
                if matches!(c.app, App::Adf(adf) if adf != target) {
                    self.adf_session_end(channel); // another application selected on the channel
                }
                self.uicc.channel_mut(channel).app = App::Adf(target);
            }
        } else {
            // the DF the EF was reached through: a DF link stays the current DF (its
            // files are its DF's), so parent / sibling selection and SFIs work from the link
            let via = self.uicc.via_df;
            let df = self.uicc.channel(channel).df;
            if let Some(parent) = node.and_then(|n| n.parent) {
                let new_df = match via {
                    // by path: the DF the path went through (the link, or the DF itself)
                    Some(via) if via != parent && self.fs.df_target(via) == parent => via,
                    Some(_) => parent,
                    None if df != parent && self.fs.df_target(df) == parent => df,
                    None => parent,
                };
                self.uicc.channel_mut(channel).df = new_df;
            }
            self.uicc.channel_mut(channel).ef = Some(target);
        }
        self.uicc.via_df = None;
        self.uicc.channel_mut(channel).record = None;
    }

    /// The application session on the channel ends (TS 102 221 11.1.1.2):
    /// the AID must name the channel's application.
    fn terminate_application(&mut self, channel: ChannelId, aid: &[u8]) -> CmdResult {
        let app = self.uicc.channel(channel).app;
        let own: Option<&[u8]> = match app {
            App::None => Some(&[]), // no application on the channel: nothing to terminate
            App::Adf(adf) => Some(self.fs.node(adf).map_or(&[][..], |n| n.aid())),
            App::IsdR => Some(&AID_ISDR),
            App::Ecasd => Some(&AID_ECASD),
            App::AraM => Some(&AID_ARAM),
            App::Isd => Some(&AID_ISD),
            App::Applet(_) => None,
        };
        if own.is_some_and(|own| !names_aid(aid, own)) && !crate::c_compat() {
            return Err(Sw::FILE_NOT_FOUND);
        }
        if app != App::None {
            self.adf_session_end(channel);
            let mf = self.mf();
            let c = self.uicc.channel_mut(channel);
            c.app = App::None;
            c.df = mf;
            c.ef = None;
        }
        Ok(Response::ok(Vec::new()))
    }

    /// A native application becomes the channel's: its FCI unless P2 asks
    /// for none.
    fn select_native(
        &mut self,
        channel: ChannelId,
        app: App,
        aid: &[u8],
        control: SelectControl,
        omax: usize,
    ) -> Response {
        self.adf_session_end(channel); // the ADF's session ends with another application
        let c = self.uicc.channel_mut(channel);
        c.app = app;
        c.aram_rules = None; // the ARA-M selected again: a new transfer of its rules
        if app == App::IsdR {
            self.uicc.stores[channel.interface.index()].reset_channel(channel); // a command collected there ends
        }
        Response::ok(if control.wants_fcp() { self.native_fci(aid, omax) } else { Vec::new() })
    }

    /// The FCI of a native application: its AID and proprietary data, for
    /// the ISD-R its ISDRProprietaryApplicationTemplate (SGP.22 5.7.1:
    /// lowestSvn, euiccConfiguration); what of it fits in `omax` bytes.
    fn native_fci(&self, aid: &[u8], omax: usize) -> Vec<u8> {
        let mut b = TlvBuilder::new(omax);
        let fci = b.open(tag::FCI);
        put_parts(&mut b, fs::tag::DF_NAME, aid);
        let proprietary = b.open(tag::PROPRIETARY);
        if aid == AID_ISD {
            put_parts(&mut b, tag::LIFE_CYCLE_DATA, &ISD_LIFE_CYCLE_DATA);
        }
        put_parts(&mut b, tag::MAX_COMMAND_DATA, &MAX_COMMAND_DATA);
        b.close(proprietary);
        if aid == AID_ISDR {
            let isdr = b.open(tag::ISDR_PROPRIETARY);
            put_parts(&mut b, tag::LOWEST_SVN, &crate::es10::SVN);
            let configuration: &[u8] =
                if self.profiles.enabled().is_some() { &CONFIGURATION_PROFILE_ENABLED } else { &CONFIGURATION_NONE };
            put_parts(&mut b, tag::EUICC_CONFIGURATION, configuration);
            b.close(isdr);
        }
        b.close(fci);
        b.into_partial() // what fitted (see put_parts)
    }

    /// STATUS (TS 102 221 11.1.2) of `what`: the FCP of the current DF, or
    /// the AID of the current application ('84' L AID).
    pub(super) fn status(&self, channel: ChannelId, what: Option<StatusData>, omax: usize) -> CmdResult {
        let c = self.uicc.channel(channel);
        match what {
            Some(StatusData::Fcp) => Ok(Response::ok(self.fcp(c.df, omax))),
            Some(StatusData::Aid) => {
                if omax < 2 + AID_MAX_LEN {
                    return Err(Sw::UNKNOWN); // no room for the AID
                }
                let aid = match c.app {
                    App::Adf(adf) => self.fs.node(adf).map_or(&[][..], |n| n.aid()),
                    App::IsdR => &AID_ISDR[..],
                    _ => return Err(Sw::INCORRECT_P1P2), // no current application
                };
                Ok(Response::ok(tlv::tlv(fs::tag::DF_NAME, aid)))
            }
            Some(StatusData::None) => Ok(Response::ok(Vec::new())),
            None => Err(Sw::INCORRECT_P1P2),
        }
    }
}

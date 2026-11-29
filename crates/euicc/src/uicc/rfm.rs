//! The private channel of an interface: the file commands of RFM scripts
//! (ETSI TS 102 226) and of the FileViews of Java Card applets (ETSI TS 102
//! 241 uicc.access) run there, with a file selection of their own.

use core::ops::RangeInclusive;

use super::channel::{App, Channel, ChannelId};
use crate::apdu::{Response, Sw};
use crate::uicc::fs::NodeId;
use crate::Euicc;

/// The short file identifiers (TS 102 221 8.4.2).
const SFI_RANGE: RangeInclusive<u8> = 1..=30;

/// Who runs commands on the private channel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum PrivateUse {
    /// an RFM script: its file updates are remote ones (EVENT_REMOTE_FILE_UPDATE)
    RfmScript,
    /// an applet's FileView: its own updates are no file update events
    FileView,
}

/// The file context of a FileView (uicc.access.FileView): the application
/// whose files it sees and its own selection there.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct FileViewContext {
    /// the ADF (None: the UICC's files under the MF)
    pub(crate) adf: Option<NodeId>,
    pub(crate) df: NodeId,
    pub(crate) ef: Option<NodeId>,
    /// the current record (1-based)
    pub(crate) record: Option<u16>,
}

impl Euicc {
    /// An RFM script starts, on the private channel, with the ADF of
    /// `adf_aid` selected (none: the MF); its commands go to
    /// [`Euicc::process_command`] until [`Euicc::rfm_end`].
    pub(crate) fn rfm_begin(&mut self, adf_aid: &[u8]) {
        let mf = self.mf();
        let adf = self.fs.find_adf(adf_aid);
        let private = ChannelId::private(self.uicc.interface);
        let channel = self.uicc.channel_mut(private);
        *channel = Channel::opened(adf.unwrap_or(mf));
        channel.app = adf.map_or(App::None, App::Adf);
        self.uicc.private = Some(PrivateUse::RfmScript);
        self.set_rfm_pin_session(true);
    }

    /// The RFM script ends.
    pub(crate) fn rfm_end(&mut self) {
        self.set_rfm_pin_session(false);
        self.uicc.private = None;
        let private = ChannelId::private(self.uicc.interface);
        let channel = self.uicc.channel_mut(private);
        channel.transfer = None; // a SET DATA in several blocks must complete within the script
        channel.open = false;
        self.jc_tk_remote_done(); // EVENT_REMOTE_FILE_UPDATE for the files the script updated
    }

    /// A FileView's context at the root of an application: the ADF `adf`,
    /// or the MF.
    #[cfg_attr(not(javacard), allow(dead_code))] // used by the Java Card runtime
    pub(crate) fn file_view_context(&self, adf: Option<NodeId>) -> FileViewContext {
        FileViewContext { adf, df: adf.unwrap_or_else(|| self.mf()), ef: None, record: None }
    }

    /// One command in a FileView's context `ctx` (which it updates), on the
    /// private channel as RFM scripts: its response, at most `max` bytes.
    #[cfg_attr(not(javacard), allow(dead_code))] // used by the Java Card runtime
    pub(crate) fn file_view_command(&mut self, ctx: &mut FileViewContext, capdu: &[u8], max: usize) -> Response {
        let private = ChannelId::private(self.uicc.interface);
        let view = Channel {
            app: ctx.adf.map_or(App::None, App::Adf),
            ef: ctx.ef,
            record: ctx.record,
            ..Channel::opened(ctx.df)
        };
        let saved = core::mem::replace(self.uicc.channel_mut(private), view);
        // an applet's own updates are no file update events
        let saved_use = self.uicc.private.replace(PrivateUse::FileView);
        let response = self.process_command(capdu, max);
        let channel = core::mem::replace(self.uicc.channel_mut(private), saved);
        self.uicc.private = saved_use;
        (ctx.df, ctx.ef, ctx.record) = (channel.df, channel.ef, channel.record);
        response
    }

    /// Select the EF with short file identifier `sfi` in the current DF of `ctx`.
    #[cfg_attr(not(javacard), allow(dead_code))] // used by the Java Card runtime
    pub(crate) fn file_view_select_sfi(&self, ctx: &mut FileViewContext, sfi: u8) -> Result<(), Sw> {
        if !SFI_RANGE.contains(&sfi) {
            return Err(Sw::INCORRECT_P1P2);
        }
        ctx.ef = Some(self.fs.find_child_sfi(ctx.df, sfi).ok_or(Sw::FILE_NOT_FOUND)?);
        ctx.record = None;
        Ok(())
    }
}

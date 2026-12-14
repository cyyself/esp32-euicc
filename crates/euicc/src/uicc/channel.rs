//! Logical channels (ETSI TS 102 221 8.6, MANAGE CHANNEL 11.1.17): each
//! interface has its own, each with the application selected on it and its
//! file selection; and a private channel of the interface for RFM scripts
//! and FileViews ([`super::rfm`]).

use alloc::vec::Vec;

use super::aram::RulesTransfer;
use super::bertlv::Transfer;
use super::command::{Cla, Command};
use super::State;
use crate::apdu::{CmdResult, Response, Sw};
use crate::javacard::AppletId;
use crate::transport::Interface;
use crate::uicc::fs::NodeId;
use crate::Euicc;

/// Basic + 7 logical channels (as advertised in the ATR).
const EUICC_MAX_CHANNELS: usize = 8;

/// The channels of an interface: its logical channels and the private one.
const CHANNELS_PER_INTERFACE: usize = EUICC_MAX_CHANNELS + 1;

/// P1 of MANAGE CHANNEL: open a channel.
const P1_OPEN: u8 = 0x00;
/// P1 of MANAGE CHANNEL: close the channel P2 names.
const P1_CLOSE: u8 = 0x80;
/// P2 of MANAGE CHANNEL (open): the card chooses the channel number.
const P2_ANY_CHANNEL: u8 = 0x00;

/// The first node of a file system image: the MF of every image the card
/// makes.  A channel's current DF after a reset, also in an image presented
/// later.
pub(super) fn image_root() -> NodeId {
    NodeId::from_index(0u16)
}

/// The application selected on a channel.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum App {
    /// none: the UICC's files under the MF
    #[default]
    None,
    /// an ADF of the profile (a USIM, an ISIM, ...)
    Adf(NodeId),
    /// the ISD-R (GSMA SGP.22): ES10 by STORE DATA
    IsdR,
    /// the ECASD (GSMA SGP.22)
    Ecasd,
    /// the ARA-M (GlobalPlatform Secure Element Access Control)
    AraM,
    /// the ISD (the GlobalPlatform card manager)
    Isd,
    /// a Java Card applet of the profile
    Applet(AppletId),
}

impl App {
    /// The file system answers the file commands: no application, or an ADF.
    pub(super) fn has_files(self) -> bool {
        matches!(self, App::None | App::Adf(_))
    }
}

/// A channel: open or not, the application selected on it, its current
/// DF, EF and record, a BER-TLV transfer in progress.
#[derive(Debug)]
pub(super) struct Channel {
    pub(super) open: bool,
    pub(super) app: App,
    /// the current DF (a node the file system may not have, before one is
    /// presented)
    pub(super) df: NodeId,
    pub(super) ef: Option<NodeId>,
    /// the current record (1-based)
    pub(super) record: Option<u16>,
    /// RETRIEVE / SET DATA over several blocks
    pub(super) transfer: Option<Transfer>,
    /// an applet's select() refused the last SELECT on this channel: the
    /// proprietary commands answer '6999' until the next SELECT (as the
    /// commercial reference card)
    pub(super) select_refused: bool,
    /// the ARA-M rules still to send (GET DATA [Next])
    pub(super) aram_rules: Option<RulesTransfer>,
}

impl Channel {
    /// A closed channel at `df` with nothing else selected.
    pub(super) fn new(df: NodeId) -> Channel {
        Channel {
            open: false,
            app: App::None,
            df,
            ef: None,
            record: None,
            transfer: None,
            select_refused: false,
            aram_rules: None,
        }
    }

    /// An open channel at `df` with no application.
    pub(super) fn opened(df: NodeId) -> Channel {
        Channel { open: true, ..Channel::new(df) }
    }
}

impl Default for Channel {
    fn default() -> Channel {
        Channel::new(image_root())
    }
}

/// A channel of an interface: one of its logical channels, or its private
/// channel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct ChannelId {
    pub(super) interface: Interface,
    /// the logical channel number; [`ChannelId::PRIVATE`] for the private channel
    index: usize,
}

impl ChannelId {
    const PRIVATE: usize = EUICC_MAX_CHANNELS;

    /// Logical channel `number` of the interface; None if the card has no
    /// such channel.
    pub(super) fn logical(interface: Interface, number: usize) -> Option<ChannelId> {
        (number < EUICC_MAX_CHANNELS).then_some(ChannelId { interface, index: number })
    }

    /// The private channel of the interface.
    pub(super) fn private(interface: Interface) -> ChannelId {
        ChannelId { interface, index: ChannelId::PRIVATE }
    }

    /// The basic channel (0) of the interface.
    fn basic(interface: Interface) -> ChannelId {
        ChannelId { interface, index: 0 }
    }

    fn is_basic(self) -> bool {
        self.index == 0
    }

    /// The logical channels of the interface, the basic one first.
    pub(super) fn all_logical(interface: Interface) -> impl Iterator<Item = ChannelId> {
        (0..EUICC_MAX_CHANNELS).map(move |index| ChannelId { interface, index })
    }

    /// Every channel of the interface: the logical ones, then the private one.
    fn all(interface: Interface) -> impl Iterator<Item = ChannelId> {
        (0..CHANNELS_PER_INTERFACE).map(move |index| ChannelId { interface, index })
    }

    /// The channel number (as an applet selected on it sees it).
    pub(super) fn number(self) -> u8 {
        self.index as u8
    }
}

/// The channels of every interface.
#[derive(Debug, Default)]
pub(super) struct Channels([[Channel; CHANNELS_PER_INTERFACE]; Interface::ALL.len()]);

impl State {
    pub(super) fn channel(&self, id: ChannelId) -> &Channel {
        &self.channels.0[id.interface.index()][id.index]
    }

    pub(super) fn channel_mut(&mut self, id: ChannelId) -> &mut Channel {
        &mut self.channels.0[id.interface.index()][id.index]
    }

    /// Every channel (logical and private) of every interface.
    pub(super) fn channels_mut(&mut self) -> impl Iterator<Item = (ChannelId, &mut Channel)> {
        Interface::ALL.into_iter().zip(self.channels.0.iter_mut()).flat_map(|(interface, channels)| {
            channels.iter_mut().enumerate().map(move |(index, channel)| (ChannelId { interface, index }, channel))
        })
    }
}

impl Euicc {
    /// The logical channels of the current interface are reset: only the
    /// basic channel is open, at the MF; the applets selected on them are
    /// released.
    pub(crate) fn reset_channels(&mut self) {
        let interface = self.uicc.interface;
        for id in ChannelId::all(interface) {
            let channel = self.uicc.channel(id);
            if let (true, App::Applet(applet)) = (channel.open, channel.app) {
                self.jc_release(applet);
            }
        }
        for id in ChannelId::all(interface) {
            *self.uicc.channel_mut(id) = Channel::default();
        }
        self.uicc.channel_mut(ChannelId::basic(interface)).open = true;
        self.uicc.stores[interface.index()].reset();
    }

    /// Is a Java Card applet selected on the channel this class names?
    pub(super) fn applet_channel(&self, cla: Cla) -> bool {
        ChannelId::logical(self.uicc.interface, cla.channel()).is_some_and(|id| {
            let channel = self.uicc.channel(id);
            channel.open && matches!(channel.app, App::Applet(_))
        })
    }

    /// MANAGE CHANNEL (TS 102 221 11.1.17) on `channel`: opens a channel (the
    /// number P2 gives, or the first free one, which is answered) or closes
    /// the channel P2 names.
    pub(super) fn manage_channel(&mut self, channel: ChannelId, cmd: &Command<'_>, omax: usize) -> CmdResult {
        let interface = channel.interface;
        if !cmd.data.is_empty() {
            return Err(Sw::WRONG_LENGTH); // case 1 or 2: no command data, nothing opened or closed
        }
        match cmd.p1 {
            P1_OPEN => {
                if cmd.p2 == P2_ANY_CHANNEL && omax < 1 {
                    return Err(Sw::UNKNOWN); // no room for the channel number: none opened
                }
                let new = if cmd.p2 == P2_ANY_CHANNEL {
                    // none left: '6A81', as commercial UICCs
                    ChannelId::all_logical(interface)
                        .skip(1)
                        .find(|&id| !self.uicc.channel(id).open)
                        .ok_or(Sw::FUNC_NOT_SUPPORTED)?
                } else {
                    ChannelId::logical(interface, usize::from(cmd.p2))
                        .filter(|&id| !self.uicc.channel(id).open)
                        .ok_or(Sw::INCORRECT_P1P2)?
                };
                let mf = self.mf();
                let issuing = self.uicc.channel(channel).app;
                self.t0.clear_channel(interface, new.number()); // no answer of an earlier use waits on it
                let opened = self.uicc.channel_mut(new);
                *opened = Channel::opened(mf);
                match issuing {
                    // the new channel inherits the application of the issuing channel
                    App::Adf(adf) if !channel.is_basic() => {
                        opened.app = App::Adf(adf);
                        opened.df = adf;
                    }
                    _ => {}
                }
                let data = if cmd.p2 == P2_ANY_CHANNEL { Vec::from([new.number()]) } else { Vec::new() };
                Ok(Response::ok(data))
            }
            P1_CLOSE => {
                let closed = ChannelId::logical(interface, usize::from(cmd.p2))
                    .filter(|_| cmd.p2 != 0)
                    .ok_or(Sw::INCORRECT_P1P2)?;
                if !self.uicc.channel(closed).open {
                    return Ok(Response::status(Sw::WARNING)); // not open: '6200', as commercial UICCs
                }
                if let App::Applet(applet) = self.uicc.channel(closed).app {
                    self.jc_deselect(applet);
                }
                self.adf_session_end(closed); // closing the channel ends its application session
                let c = self.uicc.channel_mut(closed);
                c.transfer = None;
                c.aram_rules = None;
                c.open = false;
                self.uicc.stores[interface.index()].reset_channel(closed); // and its STORE DATA blocks
                self.t0.clear_channel(interface, closed.number()); // and the answer waiting for GET RESPONSE
                Ok(Response::ok(Vec::new()))
            }
            _ => Err(Sw::INCORRECT_P1P2),
        }
    }
}

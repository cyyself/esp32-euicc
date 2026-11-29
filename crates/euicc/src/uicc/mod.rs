//! The UICC (ETSI TS 102 221, ISO/IEC 7816-4): the command dispatcher of the
//! card with the ISD-R (GSMA SGP.22) and the other native applications, and
//! the file system of the enabled profile.
//!
//! Each interface (the terminal on the SIM contacts, the USB CCID host, BLE)
//! has its own logical channels (`channel`) and STORE DATA reassembly
//! (`isdr`); its private channel runs RFM scripts and the FileViews of Java
//! Card applets (`rfm`).  [`Euicc::process_command`] parses a command and
//! routes it (`dispatch`): to the Java Card applet selected on its channel
//! ([`crate::javacard`]), to the ISD-R (ES10, [`crate::es10`]), or to the
//! card's commands: SELECT and STATUS (`select`), the files (`files`,
//! `records`, `bertlv`), PINs and AUTHENTICATE ([`naa`]), GET IDENTITY
//! ([`suci`]), the toolkit (`proactive`, [`stk`], [`ota`]), with the access
//! conditions of [`access`].  T=0 (61xx / 6Cxx, GET RESPONSE) is
//! [`crate::transport::t0`]'s.

pub(crate) mod access;
pub(crate) mod aram;
pub(crate) mod fs;
pub(crate) mod naa;
pub(crate) mod ota;
pub(crate) mod stk;
pub(crate) mod suci;

mod bertlv;
mod channel;
mod command;
mod dispatch;
mod files;
mod isdr;
mod proactive;
mod records;
mod rfm;
mod select;
#[cfg(test)]
mod tests;

pub(crate) use bertlv::ObjectTag;
#[cfg(any(javacard, test))]
pub(crate) use rfm::FileViewContext;

use crate::javacard::DataFetch;
use crate::transport::Interface;
use crate::uicc::fs::NodeId;
use crate::Euicc;
use channel::{App, ChannelId, Channels};
use isdr::Store;
use proactive::Proactive;
use rfm::PrivateUse;

/// The interfaces: the ISO 7816 terminal, the USB CCID host, BLE.
pub(crate) const EUICC_IFACES: usize = Interface::ALL.len();

/// The ISD-R (GSMA SGP.22 2.2.1).
pub(crate) const AID_ISDR: [u8; 16] =
    [0xA0, 0x00, 0x00, 0x05, 0x59, 0x10, 0x10, 0xFF, 0xFF, 0xFF, 0xFF, 0x89, 0x00, 0x00, 0x01, 0x00];
/// The GlobalPlatform ARA-M (Secure Element Access Control).
pub(crate) const AID_ARAM: [u8; 9] = [0xA0, 0x00, 0x00, 0x01, 0x51, 0x41, 0x43, 0x4C, 0x00];
/// The ECASD (GSMA SGP.22 2.2.2).
pub(crate) const AID_ECASD: [u8; 16] =
    [0xA0, 0x00, 0x00, 0x05, 0x59, 0x10, 0x10, 0xFF, 0xFF, 0xFF, 0xFF, 0x89, 0x00, 0x00, 0x02, 0x00];
/// The GlobalPlatform Issuer Security Domain (card manager): selectable, as
/// on commercial UICCs; card content management is not offered.
pub(crate) const AID_ISD: [u8; 8] = [0xA0, 0x00, 0x00, 0x01, 0x51, 0x00, 0x00, 0x00];

/// What a command changed in a file (for the toolkit's file update events,
/// ETSI TS 102 241 6.x EVENT_EXTERNAL_FILE_UPDATE / EVENT_REMOTE_FILE_UPDATE).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FileChange {
    /// bytes of a transparent file from `offset`, or record `offset` of a
    /// record file
    Range { offset: u16, length: u16 },
    /// a data object of a BER-TLV file: its value length unless deleted
    DataObject { tag: ObjectTag, value_len: u32, deleted: bool },
}

/// A file a command updated.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct FileUpdate {
    pub(crate) node: NodeId,
    pub(crate) change: FileChange,
}

/// The UICC's state: the channels and STORE DATA reassembly of each
/// interface, the user of the private channel, the pending proactive
/// command.
pub(crate) struct State {
    /// the interface the current command arrived on
    pub(crate) interface: Interface,
    /// a TERMINAL PROFILE was received in this card session (the terminal's)
    terminal_profile_received: bool,
    /// set by the T=0 engine while it runs a command whose case is not known
    /// from its header (an applet's): receives the command data on demand
    /// (procedure byte + Lc bytes), as a JCRE does in
    /// APDU.setIncomingAndReceive().  Read by the Java Card runtime only.
    pub(crate) data_fetch: Option<DataFetch>,
    channels: Channels,
    /// who runs commands on the private channel, if anyone
    private: Option<PrivateUse>,
    proactive: Proactive,
    stores: [Store; EUICC_IFACES],
    /// the DF the last path selection went through (a DF link stays the current DF)
    via_df: Option<NodeId>,
    /// the file the current command updated
    file_update: Option<FileUpdate>,
}

impl Default for State {
    fn default() -> State {
        State {
            interface: Interface::Terminal,
            terminal_profile_received: false,
            data_fetch: None,
            channels: Channels::default(),
            private: None,
            proactive: Proactive::default(),
            stores: Default::default(),
            via_df: None,
            file_update: None,
        }
    }
}

impl Euicc {
    /// The interface of the command being processed.
    pub(crate) fn command_interface(&self) -> Interface {
        self.uicc.interface
    }

    /// The file system was replaced (a profile enabled or disabled without a
    /// reset): the open channels and the native applications selected on
    /// them stay, the file selections and the profile's applications go.
    pub(crate) fn file_system_changed(&mut self) {
        self.jc_tk_reset(); // a parked toolkit session belongs to the previous profile's applet
        self.reset_naa_state(); // verified PINs belong to the previous profile
        self.jc_access_reset();
        self.ota_reset();
        let root = channel::image_root();
        for interface in Interface::ALL {
            for id in ChannelId::all_logical(interface) {
                if let App::Applet(applet) = self.uicc.channel(id).app {
                    self.jc_release(applet); // applets belong to the previous profile
                }
                let c = self.uicc.channel_mut(id);
                if matches!(c.app, App::Adf(_) | App::Applet(_)) {
                    c.app = App::None;
                }
                c.df = root;
                c.ef = None;
                c.record = None;
                c.transfer = None; // BER-TLV transfers belong to the previous file system
            }
        }
    }

    /// The card reset of the current interface: its channels, and for the
    /// terminal's the card session (toolkit, proactive command, OTA).
    pub(crate) fn reset_card_session(&mut self) {
        self.reset_channels();
        if self.uicc.interface == Interface::Terminal {
            self.uicc.terminal_profile_received = false;
            self.uicc.proactive.clear();
            self.stk_reset();
            self.jc_card_reset(); // CLEAR_ON_RESET / CLEAR_ON_DESELECT transients
            self.jc_tk_card_session();
            self.jc_access_card_reset();
            self.ota_reset(); // concatenated messages in assembly end with the card session
        }
        self.reset_pin_session();
    }
}

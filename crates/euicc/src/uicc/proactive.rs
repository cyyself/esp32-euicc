//! The proactive command for the terminal (ETSI TS 102 221 7.4.2, TS 102
//! 223 6): the card's (REFRESH, the SIM Toolkit menu's) or a toolkit
//! applet's; '91xx' announces it, FETCH sends it.

use alloc::vec::Vec;
use core::fmt;

use crate::apdu::{CmdResult, Response, Sw};
use crate::transport::Interface;
use crate::{logi, Euicc};

/// REFRESH with qualifier '04', UICC reset (TS 102 223 6.4.7): command
/// details (number 1, REFRESH, UICC reset), device identities (the UICC to
/// the terminal).
pub(super) const REFRESH_UICC_RESET: [u8; 11] = [0xD0, 0x09, 0x81, 0x03, 0x01, 0x01, 0x04, 0x82, 0x02, 0x81, 0x82];
/// The type of command of REFRESH (TS 102 223 9.4).
const TYPE_REFRESH: u8 = 0x01;
/// The longest proactive command: '91xx' announces at most 255 bytes.
const COMMAND_MAX: usize = 255;
/// The length of a proactive command in a second byte (more than 127 bytes).
const LENGTH_ONE_BYTE: u8 = 0x81;
/// The command details: tag, length, number, type, qualifier (TS 102 223 8.6).
const COMMAND_DETAILS_LEN: usize = 5;

/// The proactive command slot.
#[derive(Debug, Default)]
pub(super) struct Proactive {
    /// the pending command (empty: none)
    command: Vec<u8>,
    /// a fetched REFRESH waits for its TERMINAL RESPONSE (or the reset)
    refresh_fetched: bool,
}

impl Proactive {
    /// The card session ends: nothing pending.
    pub(super) fn clear(&mut self) {
        self.command.clear();
        self.refresh_fetched = false;
    }
}

/// A proactive command longer than '91xx' can announce: not queued.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ProactiveTooLong;

impl fmt::Display for ProactiveTooLong {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "proactive command longer than {COMMAND_MAX} bytes")
    }
}

/// The type of command of a proactive command: D0 L ('81' L for more than
/// 127 bytes), then its command details 81 03 number type qualifier.
fn command_type(command: &[u8]) -> Option<u8> {
    let details = if command.get(1) == Some(&LENGTH_ONE_BYTE) { 3 } else { 2 };
    match *command.get(details..details + COMMAND_DETAILS_LEN)? {
        [_tag, _len, _number, kind, _qualifier] => Some(kind),
        _ => None,
    }
}

impl Euicc {
    /// A TERMINAL PROFILE was received in this card session.
    pub(crate) fn terminal_profile_received(&self) -> bool {
        self.uicc.terminal_profile_received
    }

    /// Queue a REFRESH (UICC reset).
    pub(crate) fn request_refresh(&mut self) {
        // the REFRESH replaces whatever was pending: a parked toolkit applet must
        // not resume and overwrite it (its late TERMINAL RESPONSE is then stale)
        self.jc_tk_reset();
        let p = &mut self.uicc.proactive;
        p.command.clear();
        p.command.extend_from_slice(&REFRESH_UICC_RESET);
    }

    /// A proactive command is pending for the terminal.
    pub(crate) fn proactive_pending(&self) -> bool {
        !self.uicc.proactive.command.is_empty() && self.uicc.terminal_profile_received
    }

    /// A fetched REFRESH awaits its TERMINAL RESPONSE.
    pub(crate) fn proactive_refresh_outstanding(&self) -> bool {
        self.uicc.proactive.refresh_fetched
    }

    /// Queue a proactive command (D0 ...) for the terminal, replacing a pending one.
    pub(crate) fn set_proactive_command(&mut self, command: &[u8]) -> Result<(), ProactiveTooLong> {
        if command.len() > COMMAND_MAX {
            return Err(ProactiveTooLong);
        }
        let p = &mut self.uicc.proactive;
        p.command.clear();
        p.command.extend_from_slice(command);
        Ok(())
    }

    /// The type of command of the pending proactive command (TS 102 223 9.4).
    pub(crate) fn proactive_pending_type(&self) -> Option<u8> {
        self.proactive_pending().then(|| command_type(&self.uicc.proactive.command)).flatten()
    }

    /// The status word of a command answered '9000': '91xx' while a proactive
    /// command is pending for the terminal.
    pub(super) fn announce_proactive(&self, sw: Sw) -> Sw {
        if sw.is_ok()
            && self.proactive_pending()
            && self.uicc.private.is_none()
            && self.uicc.interface == Interface::Terminal
        {
            Sw::proactive_pending(u8::try_from(self.uicc.proactive.command.len()).unwrap_or(u8::MAX))
        } else {
            sw
        }
    }

    /// FETCH (TS 102 221 11.2.2): the pending proactive command, for the
    /// terminal on the SIM contacts.
    pub(super) fn fetch(&mut self, omax: usize) -> CmdResult {
        let p = &self.uicc.proactive;
        if self.uicc.interface != Interface::Terminal || p.command.is_empty() {
            return Err(Sw::CONDITIONS_NOT_SATISFIED);
        }
        if p.command.len() > omax {
            return Err(Sw::WRONG_LENGTH);
        }
        let refresh = self.proactive_pending_type() == Some(TYPE_REFRESH);
        let p = &mut self.uicc.proactive;
        p.refresh_fetched = refresh;
        let command = core::mem::take(&mut p.command);
        logi!("proactive command fetched");
        Ok(Response::ok(command))
    }

    /// TERMINAL RESPONSE (TS 102 221 11.2.3), for the terminal on the SIM contacts.
    pub(super) fn terminal_response(&mut self, data: &[u8]) -> CmdResult {
        if self.uicc.interface != Interface::Terminal {
            return Err(Sw::CONDITIONS_NOT_SATISFIED);
        }
        self.uicc.proactive.refresh_fetched = false;
        self.stk_terminal_response(data)
    }
}

//! Command and response APDUs (ISO/IEC 7816-4, ETSI TS 102 221): status
//! words, instruction codes, and the response of a command handler.

use alloc::vec::Vec;
use core::fmt;

/// A status word: SW1 SW2 (ISO/IEC 7816-4 5.6, ETSI TS 102 221 10.2).
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Sw(pub(crate) u16);

impl Sw {
    // normal processing
    pub(crate) const OK: Sw = Sw(0x9000);
    // warnings: the state of the non-volatile memory is unchanged / changed
    pub(crate) const WARNING: Sw = Sw(0x6200);
    pub(crate) const EOF_REACHED: Sw = Sw(0x6282);
    pub(crate) const FILE_INVALIDATED: Sw = Sw(0x6283);
    /// '62F1': more data available (TS 102 221 10.2.1.3, RETRIEVE DATA)
    pub(crate) const MORE_DATA: Sw = Sw(0x62F1);
    // execution errors
    pub(crate) const MEMORY_PROBLEM: Sw = Sw(0x6581);
    // checking errors
    pub(crate) const WRONG_LENGTH: Sw = Sw(0x6700);
    pub(crate) const LOGICAL_CHANNEL_NOT_SUPPORTED: Sw = Sw(0x6881);

    pub(crate) const CMD_INCOMPATIBLE: Sw = Sw(0x6981);
    pub(crate) const SECURITY_NOT_SATISFIED: Sw = Sw(0x6982);
    pub(crate) const AUTH_BLOCKED: Sw = Sw(0x6983);
    pub(crate) const REF_DATA_INVALIDATED: Sw = Sw(0x6984);
    pub(crate) const CONDITIONS_NOT_SATISFIED: Sw = Sw(0x6985);
    pub(crate) const CMD_NOT_ALLOWED_NO_EF: Sw = Sw(0x6986);
    /// '6999': the applet refused its selection (Java Card)
    pub(crate) const APPLET_SELECT_FAILED: Sw = Sw(0x6999);
    pub(crate) const WRONG_DATA: Sw = Sw(0x6A80);
    pub(crate) const FUNC_NOT_SUPPORTED: Sw = Sw(0x6A81);
    pub(crate) const FILE_NOT_FOUND: Sw = Sw(0x6A82);
    pub(crate) const RECORD_NOT_FOUND: Sw = Sw(0x6A83);
    pub(crate) const NOT_ENOUGH_MEMORY: Sw = Sw(0x6A84);
    pub(crate) const INCORRECT_P1P2: Sw = Sw(0x6A86);
    pub(crate) const REF_DATA_NOT_FOUND: Sw = Sw(0x6A88);
    pub(crate) const WRONG_P1P2: Sw = Sw(0x6B00);
    pub(crate) const INS_NOT_SUPPORTED: Sw = Sw(0x6D00);
    pub(crate) const CLA_NOT_SUPPORTED: Sw = Sw(0x6E00);
    pub const UNKNOWN: Sw = Sw(0x6F00);
    // application errors (TS 102 221 10.2.1.5)
    pub(crate) const AUTH_MAC_FAIL: Sw = Sw(0x9862);
    pub(crate) const AUTH_CONTEXT_NOT_SUPPORTED: Sw = Sw(0x9864);
    /// '9850': INCREASE cannot be performed, the maximum value is reached
    pub(crate) const MAX_VALUE_REACHED: Sw = Sw(0x9850);
    /// '9300': SIM Application Toolkit busy
    pub(crate) const TOOLKIT_BUSY: Sw = Sw(0x9300);

    pub(crate) const fn new(sw1: u8, sw2: u8) -> Sw {
        Sw(u16::from_be_bytes([sw1, sw2]))
    }

    pub(crate) const fn sw1(self) -> u8 {
        self.0.to_be_bytes()[0]
    }

    pub(crate) const fn sw2(self) -> u8 {
        self.0.to_be_bytes()[1]
    }

    pub const fn to_bytes(self) -> [u8; 2] {
        self.0.to_be_bytes()
    }

    /// '9000'
    pub(crate) const fn is_ok(self) -> bool {
        self.0 == Sw::OK.0
    }

    /// '62xx' / '63xx': a warning, the command ran (response data may come with it)
    pub(crate) const fn is_warning(self) -> bool {
        matches!(self.sw1(), 0x62 | 0x63)
    }

    /// '91xx': normal ending, a proactive command is pending
    pub(crate) const fn is_proactive_pending(self) -> bool {
        self.sw1() == Sw::proactive_pending(0).sw1()
    }

    /// '61xx': `n` bytes of response data are available (GET RESPONSE)
    pub(crate) const fn bytes_available(n: u8) -> Sw {
        Sw::new(0x61, n)
    }

    /// '6Cxx': wrong Le, `n` bytes are available
    pub(crate) const fn wrong_le(n: u8) -> Sw {
        Sw::new(0x6C, n)
    }

    /// '63Cx': verification failed, `retries` attempts left
    pub(crate) const fn retries_left(retries: u8) -> Sw {
        Sw::new(0x63, 0xC0 | (retries & 0x0F))
    }

    /// '91xx': normal ending, a proactive command of `n` bytes is pending
    pub(crate) const fn proactive_pending(n: u8) -> Sw {
        Sw::new(0x91, n)
    }
}

impl fmt::Debug for Sw {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Sw({:04X})", self.0)
    }
}

impl fmt::Display for Sw {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:04X}", self.0)
    }
}

impl From<Sw> for u16 {
    fn from(sw: Sw) -> u16 {
        sw.0
    }
}

impl From<u16> for Sw {
    fn from(v: u16) -> Sw {
        Sw(v)
    }
}

/// An instruction byte (INS).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub(crate) struct Ins(pub(crate) u8);

impl Ins {
    // ETSI TS 102 221 10.1.2 / ISO/IEC 7816-4
    pub(crate) const DEACTIVATE_FILE: Ins = Ins(0x04);
    pub(crate) const TERMINAL_PROFILE: Ins = Ins(0x10);
    pub(crate) const FETCH: Ins = Ins(0x12);
    pub(crate) const TERMINAL_RESPONSE: Ins = Ins(0x14);
    pub(crate) const VERIFY_PIN: Ins = Ins(0x20);
    pub(crate) const CHANGE_PIN: Ins = Ins(0x24);
    pub(crate) const DISABLE_PIN: Ins = Ins(0x26);
    pub(crate) const ENABLE_PIN: Ins = Ins(0x28);
    pub(crate) const UNBLOCK_PIN: Ins = Ins(0x2C);
    pub(crate) const INCREASE: Ins = Ins(0x32);
    pub(crate) const ACTIVATE_FILE: Ins = Ins(0x44);
    pub(crate) const MANAGE_CHANNEL: Ins = Ins(0x70);
    pub(crate) const MANAGE_SECURE_CHANNEL: Ins = Ins(0x73);
    pub(crate) const TRANSACT_DATA: Ins = Ins(0x75);
    pub(crate) const SUSPEND_UICC: Ins = Ins(0x76);
    pub(crate) const GET_IDENTITY: Ins = Ins(0x78);
    pub(crate) const GET_CHALLENGE: Ins = Ins(0x84);
    pub(crate) const AUTHENTICATE: Ins = Ins(0x88);

    pub(crate) const SEARCH_RECORD: Ins = Ins(0xA2);
    pub(crate) const SELECT: Ins = Ins(0xA4);
    pub(crate) const TERMINAL_CAPABILITY: Ins = Ins(0xAA);
    pub(crate) const READ_BINARY: Ins = Ins(0xB0);
    pub(crate) const READ_RECORD: Ins = Ins(0xB2);
    pub(crate) const GET_RESPONSE: Ins = Ins(0xC0);
    pub(crate) const ENVELOPE: Ins = Ins(0xC2);
    pub(crate) const GET_DATA: Ins = Ins(0xCA);
    pub(crate) const RETRIEVE_DATA: Ins = Ins(0xCB);
    pub(crate) const UPDATE_BINARY: Ins = Ins(0xD6);
    pub(crate) const UPDATE_RECORD: Ins = Ins(0xDC);
    pub(crate) const SET_DATA: Ins = Ins(0xDB);
    pub(crate) const STATUS: Ins = Ins(0xF2);
    // ETSI TS 102 222 (administrative commands)
    pub(crate) const CREATE_FILE: Ins = Ins(0xE0);
    pub(crate) const DELETE_FILE: Ins = Ins(0xE4);
    pub(crate) const RESIZE_FILE: Ins = Ins(0xD4);
    // GlobalPlatform
    pub(crate) const STORE_DATA: Ins = Ins(0xE2);
    pub(crate) const INSTALL: Ins = Ins(0xE6);
    pub(crate) const LOAD: Ins = Ins(0xE8);
    pub(crate) const SET_STATUS: Ins = Ins(0xF0);
}

/// The answer to a command: the response data and the status word (a
/// success or a warning; errors are `Err(Sw)` of a [`CmdResult`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Response {
    pub(crate) data: Vec<u8>,
    pub(crate) sw: Sw,
}

impl Response {
    /// `data` with '9000'
    pub(crate) fn ok(data: Vec<u8>) -> Response {
        Response { data, sw: Sw::OK }
    }

    /// no data, the status word `sw`
    pub(crate) fn status(sw: Sw) -> Response {
        Response { data: Vec::new(), sw }
    }

    /// A response APDU: its data and status word (SW1 SW2, its last two bytes);
    /// None if it is shorter.
    pub fn from_bytes(rapdu: &[u8]) -> Option<Response> {
        let (data, sw) = rapdu.split_at(rapdu.len().checked_sub(2)?);
        Some(Response { data: data.to_vec(), sw: Sw::new(sw[0], sw[1]) })
    }

    /// data followed by the status word (a response APDU)
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut r = Vec::with_capacity(self.data.len() + 2);
        r.extend_from_slice(&self.data);
        r.extend_from_slice(&self.sw.to_bytes());
        r
    }
}

impl From<Sw> for Response {
    fn from(sw: Sw) -> Response {
        Response::status(sw)
    }
}

/// The result of a command handler: the response, or the error status word.
pub(crate) type CmdResult = Result<Response, Sw>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_words() {
        assert_eq!(Sw::new(0x6A, 0x82), Sw::FILE_NOT_FOUND);
        assert_eq!(Sw::retries_left(3), Sw(0x63C3));
        assert_eq!(Sw::bytes_available(0x10).to_bytes(), [0x61, 0x10]);
        assert_eq!(alloc::format!("{}", Sw::OK), "9000");
        assert!(Sw::OK.is_ok() && !Sw::WARNING.is_ok());
        let r: CmdResult = Ok(Response { data: alloc::vec![1, 2], sw: Sw::EOF_REACHED });
        assert_eq!(r.as_ref().unwrap().to_bytes(), [1, 2, 0x62, 0x82]);
    }
}

//! The board's transports of the card's APDUs: ISO/IEC 7816-3 T=0 and T=1 on
//! the SIM contacts ([`t0`], [`t1`]), the USB CCID reader ([`ccid`]), and
//! [`CardPort`], the card as the reader engines (CCID, the BLE protocols of
//! [`crate::ble`]) see it; [`relay`], what the relay (sessions answered by
//! another card) needs of both its ends.

pub mod ccid;
pub mod relay;
pub(crate) mod relayed;
pub mod t0;
pub mod t1;

use alloc::vec::Vec;

use freeeuicc::apdu::Response;
pub use freeeuicc::transport::{apdu, Interface};
use freeeuicc::Euicc;

use crate::board::BoardCard;

/// The card's interface of the USB CCID reader.
pub const USB: Interface = Interface::HostA;
/// The card's interface of the BLE management protocols.
pub const BLE: Interface = Interface::HostB;

/// The historical bytes of the ATR (ISO/IEC 7816-4 8.1.1): category '80'
/// (COMPACT-TLV objects follow), card service data 'E0' (selection by full and
/// partial DF name, BER-TLV objects in EF.DIR), card capabilities 'FE 21 1F',
/// status indicator '9000'.
const HISTORICAL_BYTES: [u8; 10] = [0x80, 0x31, 0xE0, 0x73, 0xFE, 0x21, 0x1F, 0x82, 0x90, 0x00];
/// TS: direct convention (ISO/IEC 7816-3 8).
const TS_DIRECT: u8 = 0x3B;
/// T0: TA1 and TD1 follow; the low nibble is the number of historical bytes.
const T0_TA1_TD1: u8 = 0x90;
/// TD1: TD2 follows, protocol T=0 (the first offered: the protocol without a PPS).
const TD1_TD2_T0: u8 = 0x80;
/// TD2 of the ATR with T=1: TA3, TB3 and TD3 follow, T=1 (TA3 the IFSC, TB3
/// BWI and CWI; no TC3: the LRC).
const TD2_TA3_TB3_TD3_T1: u8 = 0xB1;
/// The last TD: TA and TB follow, T=15 (global interface bytes: the class
/// indicator, the eUICC byte).
const TD_TA_TB_T15: u8 = 0x3F;
/// TB of T=15: b8 'eUICC-related functions supported' (ETSI TS 102 221).
const TB_EUICC: u8 = 0x82;

/// The ATR of the SIM contacts: T=0, T=1 if `t1` (a PPS chooses it), T=15
/// with the class indicator, eUICC functions supported.
pub fn atr(ta1: u8, t1: bool, class_indicator: u8) -> Vec<u8> {
    let mut atr = Vec::with_capacity(11 + HISTORICAL_BYTES.len());
    atr.extend_from_slice(&[TS_DIRECT, T0_TA1_TD1 | HISTORICAL_BYTES.len() as u8, ta1, TD1_TD2_T0]);
    if t1 {
        atr.extend_from_slice(&[TD2_TA3_TB3_TD3_T1, t1::IFSC, t1::TB_BWI_CWI]);
    }
    atr.extend_from_slice(&[TD_TA_TB_T15, class_indicator, TB_EUICC]);
    atr.extend_from_slice(&HISTORICAL_BYTES);
    // TCK: the XOR of T0 to the last historical byte
    let tck = atr[1..].iter().fold(0, |a, b| a ^ b);
    atr.push(tck);
    atr
}

/// The card as the USB CCID reader engine ([`ccid::Ccid`]) sees it: the
/// card's [`USB`] interface (`transceive`, `reset_interface`, `atr`).
///
/// Implemented by the core ([`crate::Euicc`]) for the engine in the card
/// task, and by the host library over its C callbacks. (The BLE engines reach
/// [`BLE`] through [`crate::ble::BleCard`].)
pub trait CardPort {
    /// One command APDU on host interface `iface` with T=0 reader semantics:
    /// '61xx' / '6Cxx' are returned to the caller, who sends GET RESPONSE /
    /// re-issues the command, exactly as through a PC/SC T=0 reader.  The
    /// response APDU (data and SW1 SW2) is at most `max` bytes ('6F00' if it
    /// does not fit); None if the command could not be passed to the card.
    fn transceive(&mut self, iface: Interface, capdu: &[u8], max: usize) -> Option<Vec<u8>>;

    /// "Power on" of a host interface: closes its logical channels and drops
    /// its pending responses.
    fn reset_interface(&mut self, iface: Interface);

    /// The card's answer to reset.
    fn atr(&mut self) -> Vec<u8>;

    /// [`CardPort::reset_interface`] then [`CardPort::atr`]: a new card
    /// session on the interface.  The ATR, None if there is no card.
    fn power_on(&mut self, iface: Interface) -> Option<Vec<u8>> {
        self.reset_interface(iface);
        Some(self.atr())
    }
}

/// The card in the card task, as the CCID engine sees it.
impl CardPort for Euicc {
    fn transceive(&mut self, iface: Interface, capdu: &[u8], max: usize) -> Option<Vec<u8>> {
        Euicc::transceive(self, iface, capdu, max)
    }

    fn reset_interface(&mut self, iface: Interface) {
        Euicc::reset_interface(self, iface)
    }

    fn atr(&mut self) -> Vec<u8> {
        self.host_atr()
    }
}

/// The board's card on the SIM contacts: its terminal interface, as T=0 and
/// T=1 pass the commands.
impl t0::T0Card for Euicc {
    fn command(&mut self, header: &t0::Header, data: Option<&[u8]>, fetch: Option<&mut dyn t0::DataFetch>) -> Response {
        self.transceive_header(Interface::Terminal, header.apdu(), data, fetch)
    }

    fn command_data(&mut self, header: &t0::Header) -> t0::CommandData {
        self.command_case(&header.apdu())
    }

    fn command_t1(&mut self, capdu: &[u8]) -> Response {
        self.process(Interface::Terminal, capdu, t0::RESPONSE_MAX)
    }

    fn atr(&mut self) -> Vec<u8> {
        Euicc::atr(self)
    }

    fn card_reset(&mut self) {
        Euicc::card_reset(self)
    }

    fn ta1(&self) -> u8 {
        self.board_ref().cfg.ta1
    }

    fn offers_t1(&self) -> bool {
        self.board_ref().cfg.t1
    }
}

#[cfg(test)]
mod atr_tests {
    #[test]
    fn atr() {
        // T=0, then T=1 (IFSC 254, BWI 4, CWI 5), then T=15: class B, eUICC
        let with_t1 = "3B9A9680B1FE453F02828031E073FE211F829000C9";
        let t0_only = "3B9A96803F02828031E073FE211F829000C3";
        assert_eq!(hex::encode_upper(super::atr(0x96, true, 0x02)), with_t1);
        assert_eq!(hex::encode_upper(super::atr(0x96, false, 0x02)), t0_only);
    }
}

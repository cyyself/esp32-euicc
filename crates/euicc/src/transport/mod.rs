//! The card's transports: ISO/IEC 7816-3 T=0 and T=1 on the SIM contacts ([`t0`], [`t1`]),
//! the USB CCID reader ([`ccid`]), and [`CardPort`], the card as the reader
//! engines (CCID, the BLE protocols of [`crate::ble`]) see it; [`relay`], what the
//! relay (sessions answered by another card) needs of both its ends.

pub mod ccid;
pub mod relay;
pub mod t0;
pub mod t1;

use alloc::vec::Vec;

/// An interface of the card.  Each has its own logical channels and its own
/// GET RESPONSE state, so a host (a PC over USB, a phone app over BLE) can
/// use the card while a terminal uses it through the SIM contacts.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Interface {
    /// The SIM contacts: the terminal (a phone, a modem).
    Terminal = 0,
    /// The USB CCID reader.
    Usb = 1,
    /// The BLE management protocols.
    Ble = 2,
}

impl Interface {
    /// Every interface, by its index.
    pub(crate) const ALL: [Interface; 3] = [Interface::Terminal, Interface::Usb, Interface::Ble];

    /// The index of the interface's entry in per-interface tables.
    pub(crate) const fn index(self) -> usize {
        self as usize
    }

    /// The interface of a table index (0 the terminal, 1 USB, 2 BLE).
    pub fn from_index(index: usize) -> Option<Interface> {
        Interface::ALL.get(index).copied()
    }

    /// A host management interface (USB, BLE), not the terminal.
    pub(crate) const fn is_host(self) -> bool {
        !matches!(self, Interface::Terminal)
    }
}

/// The card as the USB CCID reader engine ([`ccid::Ccid`]) sees it: the
/// core's [`Interface::Usb`] (`transceive`, `reset_interface`, `atr`).
///
/// Implemented by the core ([`crate::Euicc`]) for the engine in the card
/// task, and by the host library over its C callbacks. (The BLE engines reach
/// [`Interface::Ble`] through [`crate::ble::BleCard`].)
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

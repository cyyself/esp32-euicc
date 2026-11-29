//! STORE DATA to the ISD-R (GlobalPlatform Card Specification 11.11, GSMA
//! SGP.22 5.7): the ES10 commands, in one block or several.

use alloc::vec::Vec;

use super::channel::ChannelId;
use super::command::Command;
use crate::apdu::{CmdResult, Response, Sw};
use crate::Euicc;

/// The longest ES10 command STORE DATA collects.
const EUICC_STORE_BUF_SIZE: usize = 6144;
/// The size of an interface's reassembly buffer kept between commands
/// (every Bound Profile Package segment fits: no new allocation while a
/// profile is installed).
const STORE_INLINE: usize = 2048;
/// A longer command grows the buffer in steps of this many bytes.
const STORE_STEP: usize = 512;
/// P1 b8 of STORE DATA: the last block of the command.
const P1_LAST_BLOCK: u8 = 0x80;

/// The STORE DATA reassembly of an interface.  A command in one block is
/// dispatched from the APDU itself; the blocks of a longer one are collected
/// in a buffer of [`STORE_INLINE`] bytes kept between commands, which a
/// command of up to [`EUICC_STORE_BUF_SIZE`] bytes grows (the growth is
/// freed when it is dispatched).  The blocks are those of one logical
/// channel: another channel's never join them (a new command there takes
/// the buffer over).
#[derive(Debug, Default)]
pub(super) struct Store {
    buf: Vec<u8>,
    /// the number of the block that comes next
    next_block: u16,
    /// the channel of the command being collected
    channel: Option<ChannelId>,
}

impl Store {
    /// The command collected so far is dropped (and the buffer's growth).
    pub(super) fn reset(&mut self) {
        if self.buf.capacity() > STORE_INLINE {
            self.buf = Vec::new();
        }
        self.buf.clear();
        self.next_block = 0;
        self.channel = None;
    }

    /// The command collected on `channel`, if one is, is dropped (the ISD-R
    /// selected again there, the channel closed).
    pub(super) fn reset_channel(&mut self, channel: ChannelId) {
        if self.channel == Some(channel) {
            self.reset();
        }
    }

    /// Room for `more` bytes; false if out of memory.
    fn reserve(&mut self, more: usize) -> bool {
        let need = self.buf.len() + more;
        if need <= self.buf.capacity() {
            return true;
        }
        // the inline size first, beyond it in steps
        let capacity = if need <= STORE_INLINE { STORE_INLINE } else { need.next_multiple_of(STORE_STEP) };
        self.buf.try_reserve_exact(capacity - self.buf.len()).is_ok()
    }
}

impl Euicc {
    /// STORE DATA to the ISD-R on `channel`: P2 the block number, P1 b8 the
    /// last block; the ES10 command is dispatched with its last block.
    pub(super) fn store_data(&mut self, channel: ChannelId, cmd: &Command<'_>, omax: usize) -> CmdResult {
        let interface = self.uicc.interface.index();
        if cmd.data.is_empty() {
            return Err(Sw::WRONG_LENGTH);
        }
        let last = cmd.p1 & P1_LAST_BLOCK != 0;
        let store = &mut self.uicc.stores[interface];
        let own = store.channel == Some(channel);
        if cmd.p2 == 0 && last {
            // the whole command in this block: it ends one collected on this channel
            // (another channel's goes on)
            if own {
                store.reset();
            }
            return self.es10_command(cmd.data, omax);
        }
        if cmd.p2 == 0 {
            // a new command (one collected on another channel gives way: one buffer)
            store.buf.clear();
            store.next_block = 0;
            store.channel = Some(channel);
        } else if !own {
            return Err(Sw::INCORRECT_P1P2); // no command of this channel's: another one's stays
        } else if u16::from(cmd.p2) != store.next_block {
            store.reset();
            return Err(Sw::INCORRECT_P1P2);
        }
        if cmd.data.len() > EUICC_STORE_BUF_SIZE - store.buf.len() || !store.reserve(cmd.data.len()) {
            store.reset();
            return Err(Sw::NOT_ENOUGH_MEMORY);
        }
        store.buf.extend_from_slice(cmd.data);
        store.next_block = u16::from(cmd.p2) + 1;
        if !last {
            return Ok(Response::ok(Vec::new()));
        }
        // dispatched from the buffer, which is kept for the next command if it
        // has the inline size
        let mut command = core::mem::take(&mut store.buf);
        store.next_block = 0;
        store.channel = None;
        let answer = self.es10_command(&command, omax);
        if command.capacity() <= STORE_INLINE {
            command.clear();
            let store = &mut self.uicc.stores[interface];
            if store.buf.capacity() == 0 {
                store.buf = command;
            }
        }
        answer
    }

    /// An ES10 command to the ISD-R: its response (at most `omax` bytes).
    fn es10_command(&mut self, command: &[u8], omax: usize) -> CmdResult {
        self.es10_dispatch(command, omax).map(Response::ok)
    }
}

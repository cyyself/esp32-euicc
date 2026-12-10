//! PINs: the PIN table of a profile, the verification states and the PIN
//! commands VERIFY PIN, CHANGE PIN, DISABLE PIN, ENABLE PIN and UNBLOCK PIN
//! (ETSI TS 102 221 9.5, 11.1.9 - 11.1.13).
//!
//! The PIN table ([`PinTable`]) is the internal file
//! [`FID_INT_PINS`](crate::uicc::fs::FID_INT_PINS) of the MF; it is decoded
//! from and written back to the file content in the C firmware's layout, so
//! the stored images stay byte-identical.

use alloc::vec::Vec;
use core::ops::RangeInclusive;

use crate::apdu::{CmdResult, Ins, Response, Sw};
use crate::layout::{Reader, Writer};
use crate::uicc::fs::{FileType, NodeId, FID_INT_PINS};
use crate::uicc::EUICC_IFACES;
use crate::Euicc;

/// The most PINs (and PUKs) of a PIN table.
pub(crate) const MAX_PIN_ENTRIES: usize = 16;

/// The length of a PIN or PUK value ('FF' padded).
const PIN_LEN: usize = 8;

/// A key reference (TS 102 221 9.5.1, Table 9.3; SAIP PINKeyReferenceValue).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct KeyRef(pub(crate) u8);

impl KeyRef {
    /// b8: a local key reference (of a DF / ADF), else a global one.
    const LOCAL: u8 = 0x80;
    /// The application PINs (global).
    const APPLICATION_PINS: RangeInclusive<u8> = 0x01..=0x08;
    /// The second application PINs (local).
    const LOCAL_PINS: RangeInclusive<u8> = 0x81..=0x88;
    /// The ADM key references, global and local.
    const ADM_GLOBAL: RangeInclusive<u8> = 0x0A..=0x0E;
    const ADM_LOCAL: RangeInclusive<u8> = 0x8A..=0x8E;

    /// A local key reference (its PIN belongs to a DF / ADF).
    pub(crate) fn is_local(self) -> bool {
        self.0 & Self::LOCAL != 0
    }

    /// An ADM key reference: always enabled, never changed or disabled by
    /// the PIN commands.
    fn is_adm(self) -> bool {
        Self::ADM_GLOBAL.contains(&self.0) || Self::ADM_LOCAL.contains(&self.0)
    }

    /// An application PIN ('01' to '08').
    fn is_application_pin(self) -> bool {
        Self::APPLICATION_PINS.contains(&self.0)
    }

    /// The PS_DO order as commercial UICCs present it: the application PINs,
    /// then the local PINs, then the ADM key references.
    fn psdo_rank(self) -> u8 {
        if self.is_application_pin() {
            0
        } else if Self::LOCAL_PINS.contains(&self.0) {
            1
        } else {
            2
        }
    }
}

/// SAIP pinAttributes (PINConfiguration): the PIN's state and what may change it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct PinAttributes(pub(crate) u8);

impl PinAttributes {
    /// The PIN is enabled: its verification is required.
    pub(crate) const ENABLED: u8 = 0x01;
    /// CHANGE PIN is allowed.
    pub(crate) const CHANGE_ALLOWED: u8 = 0x02;
    /// DISABLE PIN / ENABLE PIN are allowed.
    pub(crate) const STATE_CHANGE_ALLOWED: u8 = 0x04;

    fn contains(self, attribute: u8) -> bool {
        self.0 & attribute != 0
    }

    fn set(&mut self, attribute: u8, on: bool) {
        if on {
            self.0 |= attribute;
        } else {
            self.0 &= !attribute;
        }
    }
}

/// A PIN or PUK of the PIN table: 15 bytes as stored.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct PinEntry {
    pub(crate) key: KeyRef,
    /// The value, 'FF' padded.
    pub(crate) value: [u8; PIN_LEN],
    /// A PIN's PUK (stored 0: none).
    pub(crate) puk: Option<KeyRef>,
    pub(crate) attributes: PinAttributes,
    /// The number of attempts (SAIP maxNumOfAttemps).
    pub(crate) max: u8,
    /// The attempts left (SAIP retryNumLeft); 0: blocked.
    pub(crate) left: u8,
    /// The PIN context: the node of the DF / ADF the PIN was defined in.
    pub(crate) context: u16,
}

impl PinEntry {
    /// The size of a stored entry.
    const SIZE: usize = 15;

    /// The stored entry: the key reference, the value, the PUK's key
    /// reference (0: none), the attributes, the attempts and those left, the
    /// context (big-endian).
    fn write(&self, w: &mut Writer) {
        w.u8(self.key.0).bytes(&self.value).u8(self.puk.map_or(0, |k| k.0));
        w.u8(self.attributes.0).u8(self.max).u8(self.left).u16_be(self.context);
    }

    fn read(r: &mut Reader<'_>) -> Option<PinEntry> {
        Some(PinEntry {
            key: KeyRef(r.u8()?),
            value: r.array()?,
            puk: Some(r.u8()?).filter(|&k| k != 0).map(KeyRef),
            attributes: PinAttributes(r.u8()?),
            max: r.u8()?,
            left: r.u8()?,
            context: r.u16_be()?,
        })
    }

    /// The DF / ADF of the PIN context.
    fn context_node(&self) -> NodeId {
        NodeId::from_index(self.context)
    }

    /// The PIN must be verified (an ADM key reference always).
    fn is_enabled(&self) -> bool {
        self.key.is_adm() || self.attributes.contains(PinAttributes::ENABLED)
    }

    fn is_blocked(&self) -> bool {
        self.left == 0
    }

    /// '63Cx' with the attempts left, '6983' when blocked.
    fn retry_status(&self) -> Sw {
        if self.is_blocked() {
            Sw::AUTH_BLOCKED
        } else {
            Sw::retries_left(self.left)
        }
    }

    /// `value` is the PIN's (a comparison that takes the same time whatever
    /// byte differs).
    fn matches(&self, value: &[u8]) -> bool {
        self.value.len() == value.len() && self.value.iter().zip(value).fold(0u8, |d, (x, y)| d | (x ^ y)) == 0
    }
}

/// A PIN or a PUK of the table: its index.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Code {
    Pin(usize),
    Puk(usize),
}

/// The PIN table: the number of PINs and PUKs, two reserved bytes, then
/// [`MAX_PIN_ENTRIES`] PINs and as many PUKs (484 bytes).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct PinTable {
    pub(crate) n_pins: u8,
    pub(crate) n_puks: u8,
    pub(crate) rfu: [u8; 2],
    pub(crate) pins: [PinEntry; MAX_PIN_ENTRIES],
    pub(crate) puks: [PinEntry; MAX_PIN_ENTRIES],
}

impl PinTable {
    /// The size of the stored table.
    pub(crate) const SIZE: usize = 4 + 2 * MAX_PIN_ENTRIES * PinEntry::SIZE;

    /// The stored table: the PINs and PUKs in use, two reserved bytes, the
    /// PIN entries, the PUK entries.
    pub(crate) fn to_bytes(&self) -> [u8; Self::SIZE] {
        let mut w = Writer::with_capacity(Self::SIZE);
        w.u8(self.n_pins).u8(self.n_puks).bytes(&self.rfu);
        for e in self.pins.iter().chain(&self.puks) {
            e.write(&mut w);
        }
        w.into_array()
    }

    /// Writes the table over the first [`SIZE`](Self::SIZE) bytes of `b`.
    fn encode_into(&self, b: &mut [u8]) {
        b[..Self::SIZE].copy_from_slice(&self.to_bytes());
    }

    /// The table from its stored form (at least [`SIZE`](Self::SIZE) bytes).
    fn from_bytes(b: &[u8]) -> Option<PinTable> {
        let mut r = Reader::new(b);
        let mut t = PinTable { n_pins: r.u8()?, n_puks: r.u8()?, rfu: r.array()?, ..Default::default() };
        for e in t.pins.iter_mut().chain(&mut t.puks) {
            *e = PinEntry::read(&mut r)?;
        }
        Some(t)
    }

    /// The PINs in use (a corrupt count is limited to the array).
    fn used_pins(&self) -> &[PinEntry] {
        &self.pins[..(self.n_pins as usize).min(MAX_PIN_ENTRIES)]
    }

    fn used_puks(&self) -> &[PinEntry] {
        &self.puks[..(self.n_puks as usize).min(MAX_PIN_ENTRIES)]
    }

    fn get(&self, code: Code) -> &PinEntry {
        match code {
            Code::Pin(i) => &self.pins[i],
            Code::Puk(i) => &self.puks[i],
        }
    }

    fn get_mut(&mut self, code: Code) -> &mut PinEntry {
        match code {
            Code::Pin(i) => &mut self.pins[i],
            Code::Puk(i) => &mut self.puks[i],
        }
    }

    /// The PIN `key`: a global key reference is unique; a local one belongs
    /// to the DF / ADF of its PIN context, the first of `contexts` (a DF and
    /// its ancestors) that has one.  Else the first definition.
    fn find_pin(&self, key: KeyRef, contexts: impl IntoIterator<Item = NodeId>) -> Option<usize> {
        let pins = self.used_pins();
        let first = || pins.iter().position(|e| e.key == key);
        if !key.is_local() {
            return first();
        }
        contexts
            .into_iter()
            .find_map(|df| pins.iter().position(|e| e.key == key && e.context_node() == df))
            .or_else(first)
    }

    fn find_puk(&self, key: KeyRef) -> Option<usize> {
        self.used_puks().iter().position(|e| e.key == key)
    }
}

/// The PINs verified in a session: a bit per PIN of the table.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct VerifiedPins(u16);

const _: () = assert!(MAX_PIN_ENTRIES <= u16::BITS as usize);

impl VerifiedPins {
    fn contains(self, pin: usize) -> bool {
        self.0 & (1 << pin) != 0
    }

    fn set(&mut self, pin: usize, verified: bool) {
        if verified {
            self.0 |= 1 << pin;
        } else {
            self.0 &= !(1 << pin);
        }
    }
}

/// The PIN verification states: per interface since its reset, and an RFM
/// script's command session (TS 102 226 4: its own context).
#[derive(Debug, Default)]
pub(super) struct Sessions {
    interfaces: [VerifiedPins; EUICC_IFACES],
    rfm: VerifiedPins,
    /// an RFM script's state is in use
    rfm_active: bool,
}

impl Sessions {
    /// Every session ends (the profile changed).
    pub(super) fn reset_all(&mut self) {
        self.interfaces = Default::default();
        self.rfm = VerifiedPins::default();
    }

    /// PIN `pin` is blocked: no session has it verified any longer, so that
    /// unblocking it on one interface does not verify it again on another.
    fn forget(&mut self, pin: usize) {
        for session in self.interfaces.iter_mut().chain(core::iter::once(&mut self.rfm)) {
            session.set(pin, false);
        }
    }
}

/// The PS_DO tag of a PIN status template (TS 102 221 11.1.1.4.10).
const PS_DO: u8 = 0x90;
/// The key reference tag of a PIN status template.
const KEY_REFERENCE: u8 = 0x83;
/// The most key references of a PIN status template.
const PS_DO_MAX_KEYS: usize = 32;

/// The data length of CHANGE PIN and UNBLOCK PIN: the old value (the PUK)
/// and the new one.
const TWO_PINS_LEN: usize = 2 * PIN_LEN;

/// The outcome of an attempt on a PIN or PUK.
enum Attempt {
    Matched,
    /// the value differs: the attempt is spent, answered with this status word
    Mismatch(Sw),
}

impl Euicc {
    /// The PIN table's node.
    fn pin_table_node(&self) -> Option<NodeId> {
        self.fs
            .find(|x| x.typ == FileType::Internal && x.fid == FID_INT_PINS && x.size as usize >= PinTable::SIZE)
            .filter(|&id| self.fs.content(id).len() >= PinTable::SIZE)
    }

    fn load_pin_table(&self) -> Option<(NodeId, PinTable)> {
        let node = self.pin_table_node()?;
        Some((node, PinTable::from_bytes(self.fs.content(node))?))
    }

    fn store_pin_table(&mut self, node: NodeId, table: &PinTable) {
        table.encode_into(self.fs.content_mut(node));
    }

    /// The DF a PIN context inherits from: the parent DF, the MF for an ADF.
    fn parent_df(&self, df: NodeId) -> Option<NodeId> {
        let n = self.fs.node(df)?;
        match n.typ {
            FileType::Mf => None,
            FileType::Adf => self.fs.mf(),
            _ => n.parent,
        }
    }

    /// The PIN `key` in the context of `df` (see [`PinTable::find_pin`]).
    fn find_pin(&self, table: &PinTable, df: Option<NodeId>, key: KeyRef) -> Option<usize> {
        // the hop limit only matters for a parent cycle, which a stored image cannot have
        let contexts = core::iter::successors(df, |&d| self.parent_df(d)).take(self.fs.len() + 1);
        table.find_pin(key, contexts)
    }

    /// The verification states in use: the interface's, or the RFM script's.
    fn pin_session(&self) -> VerifiedPins {
        let s = &self.naa.pins;
        if s.rfm_active {
            s.rfm
        } else {
            s.interfaces[self.command_interface().index()]
        }
    }

    fn pin_session_mut(&mut self) -> &mut VerifiedPins {
        let iface = self.command_interface().index();
        let s = &mut self.naa.pins;
        if s.rfm_active {
            &mut s.rfm
        } else {
            &mut s.interfaces[iface]
        }
    }

    /// The card reset of the current interface: its PINs are no longer verified.
    pub(crate) fn reset_pin_session(&mut self) {
        *self.pin_session_mut() = VerifiedPins::default();
    }

    /// An RFM script starts (`on`) or ends: its own PIN verification state,
    /// in which nothing is verified at the start.
    pub(crate) fn set_rfm_pin_session(&mut self, on: bool) {
        self.naa.pins.rfm_active = on;
        self.naa.pins.rfm = VerifiedPins::default(); // nothing carries over
    }

    /// The PIN is disabled, or verified in the session and not blocked since
    /// (a verification on one interface ends when another one blocks it).
    fn pin_satisfied(&self, table: &PinTable, pin: usize) -> bool {
        let e = &table.pins[pin];
        !e.is_enabled() || (self.pin_session().contains(pin) && !e.is_blocked())
    }

    /// The access condition "key reference `key`" is fulfilled in the
    /// context of `df`: its PIN is verified, or disabled.
    pub(crate) fn key_reference_satisfied(&self, df: Option<NodeId>, key: u8) -> bool {
        let Some((_, table)) = self.load_pin_table() else { return false };
        self.find_pin(&table, df, KeyRef(key)).is_some_and(|pin| self.pin_satisfied(&table, pin))
    }

    /// TS 31.102 7.1.1 / 7.5, TS 31.103 7.1.1: AUTHENTICATE and GET IDENTITY
    /// run only once the application's PIN (the first key reference 01..08 of
    /// the ADF's PS_DO) is verified in this session, or while that PIN is
    /// disabled.  An ADF without an application PIN passes; one naming a PIN
    /// the table lacks does not.
    pub(crate) fn application_pin_satisfied(&self, adf: NodeId) -> bool {
        let Some(n) = self.fs.node(adf) else { return false };
        if n.size == 0 {
            return true;
        }
        let Some(key) = application_pin(self.fs.content(adf)) else { return true };
        // the ADF names a PIN: its state must be known (as key_reference_satisfied)
        let Some((_, table)) = self.load_pin_table() else { return false };
        self.find_pin(&table, Some(adf), key).is_some_and(|pin| self.pin_satisfied(&table, pin))
    }

    /// The PIN status template DO (TS 102 221 11.1.1.4.10, the contents of
    /// 'C6' in an FCP) of a SAIP key reference list, in the context of `df`; empty if
    /// it does not fit in `max` bytes.
    pub(crate) fn pin_status_template(&self, df: NodeId, keys: &[u8], max: usize) -> Vec<u8> {
        let n = keys.len();
        if n > PS_DO_MAX_KEYS {
            return Vec::new();
        }
        let mut sorted: Vec<KeyRef> = Vec::with_capacity(n);
        for rank in 0..3 {
            // stable: the profile's order within a rank
            sorted.extend(keys.iter().map(|&k| KeyRef(k)).filter(|k| k.psdo_rank() == rank));
        }
        let table = self.load_pin_table().map(|(_, t)| t);
        let status_len = if n != 0 { n.div_ceil(8) } else { 1 };
        let need = 2 + status_len + 3 * n;
        if need > max {
            return Vec::new();
        }
        let mut out = Vec::with_capacity(need);
        out.push(PS_DO);
        out.push(status_len as u8);
        out.resize(2 + status_len, 0);
        for (i, &key) in sorted.iter().enumerate() {
            let entry = table.as_ref().and_then(|t| self.find_pin(t, Some(df), key).map(|pin| t.pins[pin]));
            let enabled = match entry {
                Some(e) => e.is_enabled(),
                None => key.is_adm(),
            };
            if enabled {
                out[2 + i / 8] |= 0x80 >> (i % 8);
            }
        }
        for key in &sorted {
            out.extend_from_slice(&[KEY_REFERENCE, 0x01, key.0]);
        }
        out
    }

    /// One attempt on the PIN or PUK `code` of the table (node `node`) with
    /// `value`: Err with '6983' if it is blocked, or '6581' if the spent
    /// attempt could not be stored first ([`Config::pin_counter_first`](crate::Config));
    /// a mismatch answers '6581' as well when its spent attempt could not be stored.
    /// A PIN it leaves blocked is verified in no session.
    fn attempt(&mut self, node: NodeId, table: &mut PinTable, code: Code, value: &[u8]) -> Result<Attempt, Sw> {
        let outcome = self.spend_attempt(node, table, code, value);
        if let Code::Pin(pin) = code {
            if table.pins[pin].is_blocked() && !matches!(outcome, Ok(Attempt::Matched)) {
                self.naa.pins.forget(pin);
            }
        }
        outcome
    }

    /// The attempt of [`Euicc::attempt`].
    fn spend_attempt(&mut self, node: NodeId, table: &mut PinTable, code: Code, value: &[u8]) -> Result<Attempt, Sw> {
        if table.get(code).is_blocked() {
            return Err(Sw::AUTH_BLOCKED);
        }
        if self.cfg.pin_counter_first {
            // the attempt is spent and stored first (a power cut cannot give it back),
            // then compared; a right value restores the counter
            let left = table.get(code).left;
            table.get_mut(code).left = left - 1;
            self.store_pin_table(node, table);
            self.fs.mark_dirty();
            self.flush();
            if self.fs.dirty && self.fs.slot.is_some() {
                // not stored: no comparison, nothing granted, and nothing spent (the
                // counter in RAM back as it was: storage trouble neither blocks the PIN
                // nor ends its verifications)
                table.get_mut(code).left = left;
                self.store_pin_table(node, table);
                return Err(Sw::MEMORY_PROBLEM);
            }
            let e = table.get(code);
            // 63C0: this attempt blocked it
            return Ok(if e.matches(value) { Attempt::Matched } else { Attempt::Mismatch(Sw::retries_left(e.left)) });
        }
        let e = table.get_mut(code);
        if e.matches(value) {
            return Ok(Attempt::Matched);
        }
        e.left -= 1;
        // TS 102 221 10.2.1: the attempt that blocks answers 63C0; 6983 from then on
        let sw = if crate::c_compat() { e.retry_status() } else { Sw::retries_left(e.left) };
        self.store_pin_table(node, table);
        self.fs.mark_dirty();
        self.flush(); // the spent attempt is durable before the terminal hears of it
        if self.fs.dirty && self.fs.slot.is_some() {
            // not stored: the terminal hears no retry count ('6581'); the spent
            // attempt stays in RAM and goes with the next flush
            return Ok(Attempt::Mismatch(Sw::MEMORY_PROBLEM));
        }
        Ok(Attempt::Mismatch(sw))
    }

    /// Verifies PIN `pin` with `value` (TS 102 221 11.1.9): it is then
    /// verified in the session; a wrong value is answered '63Cx'.
    fn check_pin(&mut self, node: NodeId, table: &mut PinTable, pin: usize, value: &[u8]) -> Result<(), Sw> {
        match self.attempt(node, table, Code::Pin(pin), value)? {
            Attempt::Mismatch(sw) => {
                self.pin_session_mut().set(pin, false);
                Err(sw)
            }
            Attempt::Matched => {
                let e = &mut table.pins[pin];
                if self.cfg.pin_counter_first {
                    // the counter restored, written at the next idle tick (a cut before it
                    // leaves one attempt spent)
                    e.left = e.max;
                    self.store_pin_table(node, table);
                    self.fs.mark_dirty_now();
                } else if e.left != e.max {
                    e.left = e.max;
                    self.fs.mark_dirty();
                }
                self.pin_session_mut().set(pin, true);
                Ok(())
            }
        }
    }

    /// VERIFY PIN, CHANGE PIN, DISABLE PIN, ENABLE PIN and UNBLOCK PIN (TS 102
    /// 221 11.1.9 - 11.1.13) of key reference `p2`; `df` is the channel's
    /// current DF / ADF (the context of local PINs).
    pub(crate) fn pin_command(&mut self, df: NodeId, ins: Ins, p2: u8, data: &[u8]) -> CmdResult {
        let (node, mut table) = self.load_pin_table().ok_or(Sw::REF_DATA_NOT_FOUND)?;
        let pin = self.find_pin(&table, Some(df), KeyRef(p2)).ok_or(Sw::REF_DATA_NOT_FOUND)?;
        let result = self.run_pin_command(node, &mut table, pin, ins, KeyRef(p2), data);
        self.store_pin_table(node, &table);
        result.map(|()| Response::status(Sw::OK))
    }

    fn run_pin_command(
        &mut self,
        node: NodeId,
        table: &mut PinTable,
        pin: usize,
        ins: Ins,
        key: KeyRef,
        data: &[u8],
    ) -> Result<(), Sw> {
        let enabled = table.pins[pin].is_enabled();
        match ins {
            Ins::VERIFY_PIN => {
                if data.is_empty() {
                    // the retry counter unless verified in this session (also for a
                    // disabled PIN: its state is in the PS_DO), as commercial UICCs
                    let e = &table.pins[pin];
                    if e.is_blocked() {
                        return Err(Sw::AUTH_BLOCKED);
                    }
                    if self.pin_session().contains(pin) {
                        return Ok(());
                    }
                    return Err(e.retry_status());
                }
                if data.len() != PIN_LEN {
                    return Err(Sw::WRONG_LENGTH);
                }
                // TS 102 221 11.1.9.1.1: verification needs the PIN "not disabled" (and not
                // blocked); Table 10.16 gives VERIFY PIN 6984 for it (the C firmware compared)
                if !enabled && !crate::c_compat() {
                    return Err(if table.pins[pin].is_blocked() { Sw::AUTH_BLOCKED } else { Sw::REF_DATA_INVALIDATED });
                }
                self.check_pin(node, table, pin, &data[..PIN_LEN])
            }
            Ins::CHANGE_PIN => {
                if data.len() != TWO_PINS_LEN {
                    return Err(Sw::WRONG_LENGTH);
                }
                if !enabled && !crate::c_compat() {
                    return Err(Sw::REF_DATA_INVALIDATED); // 11.1.10: "PIN is not disabled" (Table 10.16: 6984)
                }
                if !enabled || !table.pins[pin].attributes.contains(PinAttributes::CHANGE_ALLOWED) || key.is_adm() {
                    return Err(Sw::CONDITIONS_NOT_SATISFIED);
                }
                self.check_pin(node, table, pin, &data[..PIN_LEN])?;
                table.pins[pin].value.copy_from_slice(&data[PIN_LEN..]);
                self.fs.mark_dirty_now(); // acknowledged: stored at the next idle tick
                Ok(())
            }
            Ins::DISABLE_PIN | Ins::ENABLE_PIN => {
                if data.len() != PIN_LEN {
                    return Err(Sw::WRONG_LENGTH);
                }
                if key.is_adm() || !table.pins[pin].attributes.contains(PinAttributes::STATE_CHANGE_ALLOWED) {
                    return Err(Sw::CONDITIONS_NOT_SATISFIED);
                }
                let enable = ins == Ins::ENABLE_PIN;
                if enable == enabled {
                    // 11.1.11 / 11.1.12: not executed when already disabled / enabled;
                    // Table 10.16 lists 6984, not 6985, for these commands
                    return Err(if crate::c_compat() {
                        Sw::CONDITIONS_NOT_SATISFIED
                    } else {
                        Sw::REF_DATA_INVALIDATED
                    });
                }
                self.check_pin(node, table, pin, &data[..PIN_LEN])?;
                table.pins[pin].attributes.set(PinAttributes::ENABLED, enable);
                self.fs.mark_dirty_now();
                Ok(())
            }
            Ins::UNBLOCK_PIN => {
                let puk = table.pins[pin].puk.and_then(|k| table.find_puk(k)).ok_or(Sw::REF_DATA_NOT_FOUND)?;
                if data.is_empty() {
                    return Err(table.puks[puk].retry_status());
                }
                if data.len() != TWO_PINS_LEN {
                    return Err(Sw::WRONG_LENGTH);
                }
                if let Attempt::Mismatch(sw) = self.attempt(node, table, Code::Puk(puk), &data[..PIN_LEN])? {
                    return Err(sw); // the blocking attempt: 63C0 (the C firmware: 6983)
                }
                let p = &mut table.puks[puk];
                p.left = p.max;
                let e = &mut table.pins[pin];
                e.value.copy_from_slice(&data[PIN_LEN..]);
                e.left = e.max;
                if !crate::c_compat() {
                    // 11.1.13.1.1: "After a successful unblocking attempt the PIN is enabled"
                    e.attributes.set(PinAttributes::ENABLED, true);
                }
                self.pin_session_mut().set(pin, true);
                self.fs.mark_dirty_now(); // the new PIN and counters at the next idle tick
                Ok(())
            }
            _ => Err(Sw::INS_NOT_SUPPORTED),
        }
    }
}

/// The application PIN an ADF names: the first key reference '01'-'08' of its
/// PS_DO (90 L <bits>, then 83 01 <ref>, 95 01 <usage> ...), or of its SAIP
/// key reference list.
fn application_pin(c: &[u8]) -> Option<KeyRef> {
    if c.first() != Some(&PS_DO) {
        return c.iter().map(|&k| KeyRef(k)).find(|k| k.is_application_pin());
    }
    let mut o = 2 + c.get(1).copied().unwrap_or(0) as usize;
    while o + 2 <= c.len() {
        let (tag, len) = (c[o], c[o + 1] as usize);
        if tag == KEY_REFERENCE && len == 1 {
            if let Some(&k) = c.get(o + 2).filter(|&&k| KeyRef(k).is_application_pin()) {
                return Some(KeyRef(k));
            }
        }
        o += 2 + len;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pin_table_layout() {
        let mut t = PinTable { n_pins: 2, n_puks: 1, rfu: [0xAA, 0xBB], ..Default::default() };
        t.pins[0] = PinEntry {
            key: KeyRef(0x01),
            value: *b"1234\xff\xff\xff\xff",
            puk: Some(KeyRef(0x01)),
            attributes: PinAttributes(0x06),
            max: 3,
            left: 3,
            context: 0,
        };
        t.pins[15] = PinEntry {
            key: KeyRef(0x81),
            value: [0x11; 8],
            puk: Some(KeyRef(0x81)),
            attributes: PinAttributes(0x07),
            max: 3,
            left: 2,
            context: 0x0123,
        };
        t.puks[0] = PinEntry { key: KeyRef(0x01), value: *b"12345678", max: 10, left: 10, ..Default::default() };
        t.puks[15].key = KeyRef(0x99);
        let b = t.to_bytes();
        assert_eq!(b.len(), 484);
        assert_eq!(&b[..4], &[2, 1, 0xAA, 0xBB]);
        assert_eq!(&b[4..19], &[0x01, b'1', b'2', b'3', b'4', 0xFF, 0xFF, 0xFF, 0xFF, 0x01, 0x06, 3, 3, 0, 0]);
        assert_eq!(
            &b[4 + 15 * 15..4 + 16 * 15],
            &[0x81, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x81, 0x07, 3, 2, 0x01, 0x23]
        );
        assert_eq!(&b[244..259], &[0x01, b'1', b'2', b'3', b'4', b'5', b'6', b'7', b'8', 0, 0, 10, 10, 0, 0]);
        assert_eq!(b[244 + 15 * 15], 0x99);
        assert_eq!(PinTable::from_bytes(&b).unwrap(), t);
        assert_eq!(t.pins[15].context_node(), NodeId::from_index(0x123));
        assert!(PinTable::from_bytes(&b[..483]).is_none());
    }

    #[test]
    fn key_references() {
        assert!(KeyRef(0x81).is_local() && !KeyRef(0x01).is_local());
        assert!(KeyRef(0x0A).is_adm() && KeyRef(0x8E).is_adm() && !KeyRef(0x0F).is_adm() && !KeyRef(0x01).is_adm());
        assert_eq!([0x01, 0x08, 0x81, 0x88, 0x0A, 0x11].map(|k| KeyRef(k).psdo_rank()), [0, 0, 1, 1, 2, 2]);
        // a PS_DO, then a SAIP key reference list
        assert_eq!(application_pin(&[0x90, 0x01, 0x40, 0x83, 0x01, 0x0A, 0x83, 0x01, 0x01]), Some(KeyRef(0x01)));
        assert_eq!(application_pin(&[0x90, 0x01, 0x40, 0x83, 0x01, 0x81]), None);
        assert_eq!(application_pin(&[0x0A, 0x81, 0x02]), Some(KeyRef(0x02)));
        let mut v = VerifiedPins::default();
        v.set(15, true);
        v.set(3, true);
        v.set(3, false);
        assert!(v.contains(15) && !v.contains(3));
    }

    #[test]
    fn pin_lookup() {
        let mut t = PinTable { n_pins: 3, ..Default::default() };
        t.pins[0] = PinEntry { key: KeyRef(0x81), context: 1, ..Default::default() };
        t.pins[1] = PinEntry { key: KeyRef(0x81), context: 5, ..Default::default() };
        t.pins[2] = PinEntry { key: KeyRef(0x01), context: 5, ..Default::default() };
        let ids = |v: &[u16]| v.iter().map(|&i| NodeId::from_index(i)).collect::<Vec<_>>();
        assert_eq!(t.find_pin(KeyRef(0x81), ids(&[7, 5, 1])), Some(1));
        assert_eq!(t.find_pin(KeyRef(0x81), ids(&[7, 1])), Some(0));
        assert_eq!(t.find_pin(KeyRef(0x81), ids(&[7])), Some(0)); // the first definition
        assert_eq!(t.find_pin(KeyRef(0x01), ids(&[1])), Some(2)); // global
        assert_eq!(t.find_pin(KeyRef(0x02), ids(&[5])), None);
        t.n_pins = 1;
        assert_eq!(t.find_pin(KeyRef(0x81), ids(&[5])), Some(0)); // only the entries in use
    }
}

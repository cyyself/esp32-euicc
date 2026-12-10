//! The network access applications, USIM and ISIM: AUTHENTICATE (TS 31.102
//! 7.1.2, TS 31.103 7.1.2) in the GSM, 3G and GBA contexts, the AKA state
//! journal, and the PINs (TS 102 221 11.1.9 - 11.1.13, the `pin` module).
//!
//! The NAA keys (`AkaParams`) and the PIN table (`PinTable`) are
//! internal files of the profile's file system, decoded from and written back
//! to the file contents in the C firmware's layout, so the stored images stay
//! byte-identical.

mod aka;
mod journal;
pub(crate) mod milenage;
mod pin;
pub(crate) mod tuak;

pub(crate) use aka::{AkaParams, Algorithm};
pub(crate) use pin::{KeyRef, PinAttributes, PinEntry, PinTable, MAX_PIN_ENTRIES};

use alloc::vec::Vec;

use crate::apdu::{CmdResult, Response, Sw};
use crate::platform::StorageError;
use crate::rsp::profiles::SlotId;
use crate::uicc::fs::{FileType, Node, NodeId, FID_INT_AKA, FID_INT_AUTHCNT};
use crate::{loge, logw, Euicc};
use aka::{Aka, AkaKeys, Sqn, AMF_LEN};
use journal::AkaJournal;

/// The NAAs' state in RAM: the PIN verification states, the GBA
/// bootstrappings and whether the AKA state changed.
#[derive(Default)]
pub(crate) struct State {
    /// the AUTHENTICATE being answered changed the AKA state: its journal is
    /// written before the answer (if it cannot be, the change is undone)
    journal_dirty: bool,
    /// the last bootstrapping of the USIM and of the ISIM ([`gba_slot`])
    gba: [Option<Bootstrap>; 2],
    pins: pin::Sessions,
}

/// The EFs of a USIM / ISIM ADF the card reads.
pub(super) mod fid {
    /// EF.UST, the USIM Service Table (TS 31.102 4.2.8)
    pub(in crate::uicc) const UST: u16 = 0x6F38;
    /// EF.IST, the ISIM Service Table (TS 31.103 4.2.7)
    pub(super) const IST: u16 = 0x6F07;
    /// EF.GBABP of a USIM (TS 31.102 4.2.79)
    pub(super) const USIM_GBABP: u16 = 0x6FD6;
    /// EF.GBANL of a USIM (TS 31.102 4.2.80)
    pub(super) const USIM_GBANL: u16 = 0x6FDA;
    /// EF.GBABP of an ISIM (TS 31.103 4.2.11)
    pub(super) const ISIM_GBABP: u16 = 0x6FD5;
    /// EF.GBANL of an ISIM (TS 31.103 4.2.12)
    pub(super) const ISIM_GBANL: u16 = 0x6FD7;
}

/// The services of a service table the card checks.
mod service {
    /// USIM n°27: GSM access (Kc in the 3G answer)
    pub(super) const GSM_ACCESS: usize = 27;
    /// USIM n°38: GSM security context (the GSM context of AUTHENTICATE)
    pub(super) const GSM_SECURITY_CONTEXT: usize = 38;
    /// USIM n°68: GBA
    pub(super) const USIM_GBA: usize = 68;
    /// ISIM n°2: GBA
    pub(super) const ISIM_GBA: usize = 2;
}

/// A service table: EF.UST of a USIM (TS 31.102 4.2.8), EF.IST of an ISIM
/// (TS 31.103 4.2.7).
#[derive(Clone, Copy)]
pub(super) struct ServiceTable<'a>(pub(super) &'a [u8]);

impl ServiceTable<'_> {
    /// Service n° `n` (from 1) is available: bit (n - 1) % 8 of byte (n - 1) / 8.
    pub(super) fn has(self, n: usize) -> bool {
        self.0.get((n - 1) / 8).is_some_and(|&b| (b >> ((n - 1) % 8)) & 1 != 0)
    }
}

/// The RID of 3GPP (TS 101 220 Annex E): the AIDs of the USIM and the ISIM
/// start with it.
const RID_3GPP: [u8; 5] = [0xA0, 0x00, 0x00, 0x00, 0x87];
/// The application code of a 3GPP AID: its bytes 6 and 7 (TS 101 220 Annex E).
const APP_CODE: core::ops::Range<usize> = 5..7;
/// The application code of a USIM.
const USIM_APP_CODE: [u8; 2] = [0x10, 0x02];
/// The application code of an ISIM.
const ISIM_APP_CODE: [u8; 2] = [0x10, 0x04];

/// A 3GPP NAA: a USIM or an ISIM.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Naa {
    Usim,
    Isim,
}

impl Naa {
    /// The NAA an ADF is, by the 3GPP RID and the application code of its
    /// AID; None for another application (a 3GPP2 CSIM has the code of a
    /// USIM under its own RID).
    fn of(adf: &Node) -> Option<Naa> {
        let aid = adf.aid.get(..usize::from(adf.aid_len))?;
        if !aid.starts_with(&RID_3GPP) {
            return None;
        }
        match aid.get(APP_CODE)? {
            code if code == USIM_APP_CODE => Some(Naa::Usim),
            code if code == ISIM_APP_CODE => Some(Naa::Isim),
            _ => None,
        }
    }
}

/// The authentication context of AUTHENTICATE: P2 b3..b1 (TS 31.102 7.1.2.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AuthContext {
    /// RAND -> SRES, Kc
    Gsm,
    /// RAND, AUTN -> RES, CK, IK (Kc), or the AUTS (also EPS and 5G AKA)
    ThreeG,
    /// GBA bootstrapping and NAF derivation (TS 31.102 7.1.2.4)
    Gba,
}

/// The authentication context bits of P2.
const P2_CONTEXT: u8 = 0x07;

impl AuthContext {
    /// The context of P2; None for the ones the card does not support (VGCS /
    /// VBS, MBMS, local key establishment, RFU).
    fn from_p2(p2: u8) -> Option<AuthContext> {
        match p2 & P2_CONTEXT {
            0 => Some(AuthContext::Gsm),
            1 => Some(AuthContext::ThreeG),
            4 => Some(AuthContext::Gba),
            _ => None,
        }
    }
}

/// The tags of the AUTHENTICATE data (TS 31.102 7.1.2.1, 7.1.2.4).
mod tag {
    /// 'DB': successful authentication
    pub(super) const SUCCESS: u8 = 0xDB;
    /// 'DC': synchronisation failure, the AUTS follows
    pub(super) const SYNC_FAILURE: u8 = 0xDC;
    /// 'DD': GBA, bootstrapping mode
    pub(super) const GBA_BOOTSTRAPPING: u8 = 0xDD;
    /// 'DE': GBA, NAF derivation mode
    pub(super) const GBA_NAF_DERIVATION: u8 = 0xDE;
    /// The NAF_ID of an EF.GBANL record (TS 31.102 4.2.80).
    pub(super) const GBANL_NAF_ID: u8 = 0x80;
    /// The B-TID of an EF.GBANL record.
    pub(super) const GBANL_B_TID: u8 = 0x81;
}

/// The length of RAND.
const RAND_LEN: usize = 16;
/// The length of an AUTN of MAC length `mac_len`: SQN xor AK, AMF, MAC-A.
fn autn_len(mac_len: usize) -> usize {
    Sqn::LEN + AMF_LEN + mac_len
}
/// The AMF* of the resynchronisation (TS 33.102 6.3.3: a dummy value of zeros).
const AMF_RESYNCHRONISATION: [u8; AMF_LEN] = [0; AMF_LEN];

/// SAIP authCounterMax: the internal file
/// [`FID_INT_AUTHCNT`] of the MF, the maximum (3 bytes) then the count of
/// AUTHENTICATE commands (3 bytes, big-endian).
struct AuthCounter;

impl AuthCounter {
    /// The size of the file.
    const SIZE: usize = 6;
    /// The position of the count, the part the AKA state journal keeps.
    const COUNT_OFFSET: usize = 3;
    const COUNT_LEN: usize = 3;
}

/// A big-endian 24-bit value.
fn be24(b: &[u8]) -> u32 {
    b.iter().fold(0u32, |v, &x| v << 8 | u32::from(x))
}

/// The last GBA bootstrapping of a NAA (TS 33.220 4.5.2): Ks = CK || IK and
/// its RAND, kept in RAM (after a restart the terminal bootstraps again);
/// wiped when dropped (each copy).
#[derive(Clone)]
struct Bootstrap {
    adf: NodeId,
    /// the profile slot of the file system it was bootstrapped in
    slot: Option<SlotId>,
    ks: [u8; 64],
    ks_len: usize,
    rand: [u8; RAND_LEN],
}

impl Bootstrap {
    fn ks(&self) -> &[u8] {
        &self.ks[..self.ks_len]
    }
}

impl Drop for Bootstrap {
    fn drop(&mut self) {
        self.ks.fill(0);
        core::hint::black_box(&mut self.ks);
    }
}

/// The bootstrapping slot of a NAA: 1 for an ISIM, else 0 (a USIM).
fn gba_slot(adf: &Node) -> usize {
    usize::from(Naa::of(adf) == Some(Naa::Isim))
}

/// The GBA EFs of a NAA: EF.GBABP and EF.GBANL (if it has one).
struct GbaFiles {
    bootstrapping: NodeId,
    naf_list: Option<NodeId>,
}

/// The filler of unused bytes and records of an EF.
const UNUSED: u8 = 0xFF;
/// The least EF.GBABP the card writes: the RAND, an empty B-TID and key lifetime.
const GBABP_MIN: usize = 20;
/// The length of Ks_ext_NAF.
const KS_NAF_LEN: usize = 32;

/// The KDF of TS 33.220 Annex B: HMAC-SHA-256(Ks, FC || P0 || L0 || ...),
/// over "gba-me" / "gba-u", RAND, IMPI and NAF_Id.
fn gba_kdf(ks: &[u8], p0: &[u8], rand: &[u8; RAND_LEN], impi: &[u8], naf: &[u8]) -> [u8; 32] {
    /// FC of the Ks_NAF derivation
    const FC: u8 = 0x01;
    let mut s = Vec::with_capacity(1 + 2 * 4 + p0.len() + RAND_LEN + impi.len() + naf.len());
    s.push(FC);
    for par in [p0, &rand[..], impi, naf] {
        s.extend_from_slice(par);
        s.extend_from_slice(&(par.len() as u16).to_be_bytes());
    }
    crate::crypto::hmac_sha256(ks, &s, &[])
}

/// What an AUTHENTICATE may change in RAM, as it was before: the AKA
/// parameters (the accepted SQNs), the authCounterMax count, for the GBA
/// context the bootstrapping and EF.GBABP / EF.GBANL, and whether the file
/// system has changes to write.  Put back when the AKA journal cannot be
/// stored.
struct AuthSnapshot {
    files: Vec<(NodeId, Vec<u8>)>,
    /// the GBA bootstrapping slot and its bootstrapping
    gba: Option<(usize, Option<Bootstrap>)>,
    dirty: bool,
    dirty_ms: u32,
}

/// The outcome of an AKA (TS 33.102 6.3.3).
enum AkaOutcome {
    Authenticated(AkaKeys),
    /// the SQN is not fresh: the 'DC' AUTS TLV
    SyncFailure(Vec<u8>),
}

impl Euicc {
    /// The AKA parameters of the ADF (its last ones among its children; else
    /// the first in the file system).
    fn aka_node(&self, adf: NodeId) -> Option<NodeId> {
        let is_aka = |x: &Node| x.typ == FileType::Internal && x.fid == FID_INT_AKA;
        self.fs
            .iter()
            .filter(|(_, x)| x.parent == Some(adf) && is_aka(x))
            .map(|(id, _)| id)
            .last()
            .or_else(|| self.fs.find(is_aka))
            .filter(|&id| self.fs[id].size as usize >= AkaParams::SIZE && self.fs.content(id).len() >= AkaParams::SIZE)
    }

    /// The ADF's child EF `fid`.
    fn adf_child(&self, adf: NodeId, fid: u16) -> Option<NodeId> {
        self.fs.find_child(adf, fid).filter(|&f| !self.fs.is_df(f))
    }

    /// GSM access (EF.UST service n°27; an ADF without EF.UST has it).
    fn has_gsm_access(&self, adf: NodeId) -> bool {
        match self.fs.find_child(adf, fid::UST) {
            None => true,
            Some(ust) => ServiceTable(self.fs.content(ust)).has(service::GSM_ACCESS),
        }
    }

    /// The GSM security context (TS 31.102 7.1.2.1): a USIM whose EF.UST
    /// has service n°38.  A USIM without EF.UST has none, another NAA never
    /// (TS 31.103 7.1.2 defines no GSM context for an ISIM).
    fn has_gsm_security_context(&self, adf: NodeId) -> bool {
        if self.fs.node(adf).and_then(Naa::of) != Some(Naa::Usim) {
            return false;
        }
        let ust = self.fs.find_child(adf, fid::UST);
        ust.is_some_and(|ust| ServiceTable(self.fs.content(ust)).has(service::GSM_SECURITY_CONTEXT))
    }

    /// AUTHENTICATE (INS 88, TS 31.102 7.1.2 / TS 31.103 7.1.2) for the ADF
    /// `adf`: P2 names the context; the answer is at most `omax` bytes.
    pub(crate) fn authenticate(&mut self, adf: NodeId, p2: u8, data: &[u8], omax: usize) -> CmdResult {
        let before = self.auth_snapshot(adf, p2);
        let result = self.run_authenticate(adf, p2, data, omax);
        // durable before the answer: if it is not, no answer ('6581'), so that a
        // power loss cannot make the SQN acceptable again; and no change in RAM
        // either (the network had no answer: the same challenge may come again)
        if self.naa.journal_dirty && self.write_aka_journal().is_err() {
            self.restore_auth_snapshot(before);
            return Err(Sw::MEMORY_PROBLEM);
        }
        result
    }

    /// The state an AUTHENTICATE of context `p2` on `adf` may change.
    fn auth_snapshot(&self, adf: NodeId, p2: u8) -> AuthSnapshot {
        let mut nodes: Vec<NodeId> = self.aka_node(adf).into_iter().chain(self.auth_counter_node()).collect();
        let mut gba = None;
        if AuthContext::from_p2(p2) == Some(AuthContext::Gba) {
            if let Some(files) = self.gba_files(adf) {
                nodes.push(files.bootstrapping);
                nodes.extend(files.naf_list);
                let slot = gba_slot(&self.fs[adf]);
                gba = Some((slot, self.naa.gba[slot].clone()));
            }
        }
        let files = nodes.into_iter().map(|id| (id, self.fs.content(id).to_vec())).collect();
        AuthSnapshot { files, gba, dirty: self.fs.dirty, dirty_ms: self.fs.dirty_ms }
    }

    /// The state before the AUTHENTICATE, back in RAM: that is the stored one.
    fn restore_auth_snapshot(&mut self, before: AuthSnapshot) {
        for (id, content) in &before.files {
            let c = self.fs.content_mut(*id);
            if c.len() == content.len() {
                c.copy_from_slice(content);
            }
        }
        if let Some((slot, bootstrap)) = before.gba {
            self.naa.gba[slot] = bootstrap;
        }
        self.fs.dirty = before.dirty;
        self.fs.dirty_ms = before.dirty_ms;
        self.naa.journal_dirty = false;
    }

    fn run_authenticate(&mut self, adf: NodeId, p2: u8, data: &[u8], omax: usize) -> CmdResult {
        let node = self.aka_node(adf).ok_or(Sw::CONDITIONS_NOT_SATISFIED)?;
        let params = AkaParams::from_bytes(self.fs.content(node)).ok_or(Sw::CONDITIONS_NOT_SATISFIED)?;
        let aka = params.aka().ok_or(Sw::CONDITIONS_NOT_SATISFIED)?;
        let context = AuthContext::from_p2(p2).ok_or(Sw::INCORRECT_P1P2)?;
        if omax < aka.answer_max(context) {
            return Err(Sw::WRONG_LENGTH); // no room for this context's answer: nothing done
        }
        if context != AuthContext::Gba && (data.len() < 1 + RAND_LEN || data[0] as usize != RAND_LEN) {
            return Err(Sw::WRONG_DATA);
        }
        if context == AuthContext::Gsm && !self.has_gsm_security_context(adf) && !crate::c_compat() {
            // the C firmware answered it in any ADF (the recorded fuzz vectors)
            return Err(Sw::AUTH_CONTEXT_NOT_SUPPORTED);
        }
        self.count_authentication()?;
        let rand: [u8; RAND_LEN] = match context {
            AuthContext::Gba => return self.gba(adf, node, &aka, data),
            _ => data[1..1 + RAND_LEN].try_into().expect("checked length"),
        };
        if context == AuthContext::Gsm {
            // SRES / Kc derived from the 3G values (TS 33.102 6.8.1.2)
            let keys = aka.f2345(&rand);
            let mut r = Vec::with_capacity(aka.answer_max(context));
            r.push(AkaKeys::SRES_LEN as u8);
            r.extend_from_slice(&keys.sres());
            r.push(AkaKeys::KC_LEN as u8);
            r.extend_from_slice(&keys.kc());
            return Ok(Response::ok(r));
        }

        // 3G: L RAND L AUTN (SQN xor AK || AMF || MAC-A)
        let autn = autn_len(aka.mac_len());
        if data.len() < 2 + RAND_LEN + autn || data[1 + RAND_LEN] as usize != autn {
            return Err(Sw::WRONG_DATA);
        }
        let keys = match self.run_aka(node, &aka, &rand, &data[2 + RAND_LEN..])? {
            AkaOutcome::Authenticated(keys) => keys,
            AkaOutcome::SyncFailure(auts) => return Ok(Response::ok(auts)),
        };
        let mut r = Vec::with_capacity(aka.answer_max(context));
        r.push(tag::SUCCESS);
        for v in [keys.res(), keys.ck(), keys.ik()] {
            r.push(v.len() as u8);
            r.extend_from_slice(v);
        }
        let usim = self.fs.node(adf).and_then(Naa::of) == Some(Naa::Usim);
        if self.has_gsm_access(adf) && usim {
            r.push(AkaKeys::KC_LEN as u8);
            r.extend_from_slice(&keys.kc());
        }
        Ok(Response::ok(r))
    }

    /// SAIP authCounterMax: counts the AUTHENTICATE; once the count reached
    /// the maximum, AUTHENTICATE fails with '6F00'.
    fn count_authentication(&mut self) -> Result<(), Sw> {
        let Some(counter) = self.auth_counter_node() else { return Ok(()) };
        let Some(c) = self.fs.content_mut(counter).get_mut(..AuthCounter::SIZE) else { return Ok(()) };
        let (max, count) = c.split_at_mut(AuthCounter::COUNT_OFFSET);
        let n = be24(count);
        if n >= be24(max) {
            return Err(Sw::UNKNOWN);
        }
        count.copy_from_slice(&(n + 1).to_be_bytes()[1..]);
        self.fs.mark_dirty();
        self.naa.journal_dirty = true;
        Ok(())
    }

    /// The authCounterMax file of the profile, if it has one.
    fn auth_counter_node(&self) -> Option<NodeId> {
        self.fs
            .find(|x| x.typ == FileType::Internal && x.fid == FID_INT_AUTHCNT && x.size as usize >= AuthCounter::SIZE)
    }

    /// The AKA of RAND and AUTN (TS 33.102 6.3.3) with the parameters of node
    /// `node`: the keys, or the AUTS of a synchronisation failure; '9862' for
    /// a MAC failure.  An accepted SQN is stored.
    fn run_aka(&mut self, node: NodeId, aka: &Aka<'_>, rand: &[u8; RAND_LEN], autn: &[u8]) -> Result<AkaOutcome, Sw> {
        let ml = aka.mac_len();
        let amf: [u8; AMF_LEN] = [autn[Sqn::LEN], autn[Sqn::LEN + 1]];
        let keys = aka.f2345(rand);
        let sqn: [u8; Sqn::LEN] = core::array::from_fn(|i| autn[i] ^ keys.ak()[i]);
        let mac = aka.f1(rand, &sqn, &amf);
        let mac_offset = Sqn::LEN + AMF_LEN;
        if mac[..ml] != autn[mac_offset..mac_offset + ml] {
            logw!("AUTHENTICATE: MAC failure");
            return Err(Sw::AUTH_MAC_FAIL);
        }
        if aka.algorithm() == Algorithm::Test {
            return Ok(AkaOutcome::Authenticated(keys)); // no SQN with the test algorithm
        }
        let sqn = Sqn::from_bytes(&sqn);
        if !aka.params().is_fresh(sqn) {
            // AUTS = SQN_MS xor AK* || MAC-S (TS 33.102 6.3.5)
            let sqn_ms = aka.params().highest_sqn().to_bytes();
            let ak_s = aka.f5_star(rand);
            let mac_s = aka.f1_star(rand, &sqn_ms, &AMF_RESYNCHRONISATION);
            let mut auts = Vec::with_capacity(aka.auts_len());
            auts.push(tag::SYNC_FAILURE);
            auts.push((Sqn::LEN + ml) as u8);
            auts.extend(sqn_ms.iter().zip(&ak_s).map(|(s, a)| s ^ a));
            auts.extend_from_slice(&mac_s[..ml]);
            logw!("AUTHENTICATE: SQN not fresh, sync failure");
            return Ok(AkaOutcome::SyncFailure(auts));
        }
        let o = AkaParams::OFF_SQN + Sqn::LEN * sqn.ind();
        self.fs.content_mut(node)[o..o + Sqn::LEN].copy_from_slice(&sqn.to_bytes());
        self.fs.mark_dirty();
        self.naa.journal_dirty = true;
        Ok(AkaOutcome::Authenticated(keys))
    }

    // ------------------------------------------- GBA_U (TS 31.102 / 31.103 7.1.2.4)

    /// The GBA files of a NAA with the GBA service (USIM: UST n°68, ISIM: IST n°2).
    fn gba_files(&self, adf: NodeId) -> Option<GbaFiles> {
        let (table, n, bootstrapping, naf_list) = match Naa::of(self.fs.node(adf)?)? {
            Naa::Usim => (fid::UST, service::USIM_GBA, fid::USIM_GBABP, fid::USIM_GBANL),
            Naa::Isim => (fid::IST, service::ISIM_GBA, fid::ISIM_GBABP, fid::ISIM_GBANL),
        };
        let table = self.adf_child(adf, table)?;
        if !ServiceTable(self.fs.content(table)).has(n) {
            return None;
        }
        Some(GbaFiles { bootstrapping: self.adf_child(adf, bootstrapping)?, naf_list: self.adf_child(adf, naf_list) })
    }

    /// AUTHENTICATE in the GBA context: bootstrapping or NAF derivation.
    fn gba(&mut self, adf: NodeId, aka_node: NodeId, aka: &Aka<'_>, data: &[u8]) -> CmdResult {
        let files = self.gba_files(adf).ok_or(Sw::AUTH_CONTEXT_NOT_SUPPORTED)?; // '9864': no GBA service in this NAA
        let slot = gba_slot(&self.fs[adf]);
        match data.first() {
            Some(&tag::GBA_BOOTSTRAPPING) => self.gba_bootstrapping(adf, slot, &files, aka_node, aka, data),
            Some(&tag::GBA_NAF_DERIVATION) => self.gba_naf_derivation(adf, slot, &files, data),
            _ => Err(Sw::WRONG_DATA),
        }
    }

    /// Bootstrapping: DD L RAND L AUTN -> DB L RES (CK and IK stay in the card as Ks).
    fn gba_bootstrapping(
        &mut self,
        adf: NodeId,
        slot: usize,
        files: &GbaFiles,
        aka_node: NodeId,
        aka: &Aka<'_>,
        data: &[u8],
    ) -> CmdResult {
        let autn = autn_len(aka.mac_len());
        if data.len() < 3 + RAND_LEN + autn || data[1] as usize != RAND_LEN || data[2 + RAND_LEN] as usize != autn {
            return Err(Sw::WRONG_DATA);
        }
        let rand: [u8; RAND_LEN] = data[2..2 + RAND_LEN].try_into().expect("checked length");
        let keys = match self.run_aka(aka_node, aka, &rand, &data[3 + RAND_LEN..])? {
            AkaOutcome::Authenticated(keys) => keys,
            AkaOutcome::SyncFailure(auts) => return Ok(Response::ok(auts)),
        };
        let mut b = Bootstrap { adf, slot: self.fs.slot, ks: [0; 64], ks_len: keys.ck().len() + keys.ik().len(), rand };
        b.ks[..keys.ck().len()].copy_from_slice(keys.ck());
        b.ks[keys.ck().len()..b.ks_len].copy_from_slice(keys.ik());
        self.naa.gba[slot] = Some(b);
        // EF.GBABP: RAND; the terminal writes the B-TID and the key lifetime
        let bp = files.bootstrapping;
        if self.fs[bp].size as usize >= GBABP_MIN {
            let c = self.fs.content_mut(bp);
            if c.len() >= GBABP_MIN {
                c.fill(UNUSED);
                c[0] = RAND_LEN as u8;
                c[1..1 + RAND_LEN].copy_from_slice(&rand);
                c[1 + RAND_LEN] = 0; // no B-TID
                c[2 + RAND_LEN] = 0; // no key lifetime
            }
            self.fs.mark_dirty();
        }
        let mut r = Vec::with_capacity(2 + keys.res().len());
        r.push(tag::SUCCESS);
        r.push(keys.res().len() as u8);
        r.extend_from_slice(keys.res());
        Ok(Response::ok(r))
    }

    /// NAF derivation: DE L NAF_Id L IMPI -> DB 20 Ks_ext_NAF; NAF_Id and B-TID into EF.GBANL.
    fn gba_naf_derivation(&mut self, adf: NodeId, slot: usize, files: &GbaFiles, data: &[u8]) -> CmdResult {
        let len = data.len();
        if len < 3 || 2 + data[1] as usize + 1 > len {
            return Err(Sw::WRONG_DATA);
        }
        let naf_len = data[1] as usize;
        let naf = &data[2..2 + naf_len];
        let impi_len = data[2 + naf_len] as usize;
        if 3 + naf_len + impi_len != len || naf_len == 0 || impi_len == 0 {
            return Err(Sw::WRONG_DATA);
        }
        let impi = &data[3 + naf_len..];
        let fs_slot = self.fs.slot;
        // no bootstrapping (in this profile): the terminal bootstraps first
        let b = self.naa.gba[slot]
            .as_ref()
            .filter(|b| b.adf == adf && b.slot == fs_slot)
            .ok_or(Sw::CONDITIONS_NOT_SATISFIED)?;
        let mut ext = gba_kdf(b.ks(), b"gba-me", &b.rand, impi, naf);
        let mut int = gba_kdf(b.ks(), b"gba-u", &b.rand, impi, naf);
        int.fill(0); // Ks_int_NAF: for applets of a GBA-U API (none)
        core::hint::black_box(&mut int);
        self.gba_store_naf(files, naf);
        let mut r = Vec::with_capacity(2 + KS_NAF_LEN);
        r.push(tag::SUCCESS);
        r.push(KS_NAF_LEN as u8);
        r.extend_from_slice(&ext);
        ext.fill(0);
        core::hint::black_box(&mut ext);
        Ok(Response::ok(r))
    }

    /// EF.GBANL: NAF_ID and the B-TID of EF.GBABP into the record of this
    /// NAF_ID, else into the first free one.
    fn gba_store_naf(&mut self, files: &GbaFiles, naf: &[u8]) {
        let Some(nl) = files.naf_list else { return };
        let bp = files.bootstrapping;
        // EF.GBABP: L RAND L B-TID ...
        let gbp = self.fs.content(bp);
        let gl = gbp.len().min(self.fs[bp].size as usize);
        let mut tid: &[u8] = &[];
        if gl >= 2 {
            let rand_len = gbp[0] as usize;
            if rand_len <= RAND_LEN && 1 + rand_len < gl && 2 + rand_len + gbp[1 + rand_len] as usize <= gl {
                tid = &gbp[2 + rand_len..2 + rand_len + gbp[1 + rand_len] as usize];
            }
        }
        let tid = tid.to_vec();
        let naf_len = naf.len();
        let list = self.fs[nl];
        let rl = list.record_len as usize;
        let records = self.fs.content(nl);
        let record = |i: usize| records.get(i * rl..(i + 1) * rl).unwrap_or(&[]);
        let this_naf = |r: &[u8]| {
            r.len() >= 2
                && r[0] == tag::GBANL_NAF_ID
                && r[1] as usize == naf_len
                && 2 + naf_len <= rl
                && r[2..2 + naf_len] == *naf
        };
        let pick = (0..list.record_count as usize)
            .find(|&i| this_naf(record(i)))
            .or_else(|| (0..list.record_count as usize).find(|&i| record(i).first() == Some(&UNUSED)));
        let Some(pick) = pick.filter(|_| 4 + naf_len + tid.len() <= rl) else { return };
        if let Some(r) = self.fs.content_mut(nl).get_mut(pick * rl..(pick + 1) * rl) {
            r.fill(UNUSED);
            r[0] = tag::GBANL_NAF_ID;
            r[1] = naf_len as u8;
            r[2..2 + naf_len].copy_from_slice(naf);
            r[2 + naf_len] = tag::GBANL_B_TID;
            r[3 + naf_len] = tid.len() as u8;
            r[4 + naf_len..4 + naf_len + tid.len()].copy_from_slice(&tid);
        }
        self.fs.mark_dirty();
    }

    // ------------------------------------------- the AKA state journal

    /// Stores the AKA state journal of the file system (none for one in RAM only).
    fn write_aka_journal(&mut self) -> Result<(), StorageError> {
        if let Some(slot) = self.fs.slot {
            AkaJournal::of(&self.fs).store(slot).inspect_err(|_| loge!("AKA state of slot {} not stored", slot))?;
        }
        self.naa.journal_dirty = false;
        Ok(())
    }

    /// Applies the AKA state journal of `slot` (if one is stored) over the
    /// file system just loaded for it: the SQNs accepted since its image was
    /// written.
    pub(crate) fn restore_aka_journal(&mut self, slot: SlotId) {
        if let Some(j) = AkaJournal::load(slot) {
            j.apply_to(&mut self.fs);
        }
    }

    /// Erases the AKA state journal of `slot`.
    pub(crate) fn erase_aka_journal(&mut self, slot: SlotId) {
        AkaJournal::erase(slot);
    }

    /// The file system changed: the PIN verification states and the GBA keys
    /// belong to the previous profile.
    pub(crate) fn reset_naa_state(&mut self) {
        self.naa.pins.reset_all();
        // Ks belongs to the profile it was bootstrapped in
        self.naa.gba = Default::default();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn contexts_and_services() {
        assert_eq!(
            [0x00, 0x81, 0x84, 0x02, 0x03, 0x05, 0x06].map(AuthContext::from_p2),
            [Some(AuthContext::Gsm), Some(AuthContext::ThreeG), Some(AuthContext::Gba), None, None, None, None]
        );
        let ust = ServiceTable(&[0x00, 0x00, 0x00, 0x04]);
        assert!(ust.has(service::GSM_ACCESS) && !ust.has(26) && !ust.has(service::USIM_GBA));
        assert!(ServiceTable(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x18]).has(124));
        assert!(!ServiceTable(&[0xFF]).has(124));
        assert_eq!(autn_len(8), 16);
    }

    /// review: a NAA is a USIM or an ISIM by the 3GPP RID and its application
    /// code; a 3GPP2 CSIM (A0000003431002: the code of a USIM) is neither, and
    /// its EF 6F38 (EF.ESN_MEID_ME) no service table: no GSM context, no Kc in
    /// the 3G answer, no GBA (before, all three with the USIM's key)
    #[test]
    fn naa_needs_the_3gpp_rid() {
        use crate::uicc::fs::{Builder, LifeCycle};
        crate::platform::testing::init();
        let node = |typ, fid, parent, size, aid: &[u8]| {
            let mut n = Node { typ, fid, parent, size, life_cycle: LifeCycle::ACTIVATED, ..Node::default() };
            n.aid[..aid.len()].copy_from_slice(aid);
            n.aid_len = aid.len() as u8;
            n
        };
        let usim_aid = [0xA0, 0x00, 0x00, 0x00, 0x87, 0x10, 0x02, 0xFF, 0x49];
        let csim_aid = [0xA0, 0x00, 0x00, 0x03, 0x43, 0x10, 0x02, 0xFF, 0x49];
        let mut b = Builder::new().unwrap();
        let mf = b.add(&node(FileType::Mf, 0x3F00, None, 0, &[]), 0).unwrap();
        let usim = b.add(&node(FileType::Adf, 0x7FF0, Some(mf), 0, &usim_aid), 0).unwrap();
        let csim = b.add(&node(FileType::Adf, 0x7FF2, Some(mf), 0, &csim_aid), 0).unwrap();
        for adf in [usim, csim] {
            // every service (6F38 of the CSIM: an ESN / MEID of all ones)
            b.add(&node(FileType::Transparent, fid::UST, Some(adf), 16, &[]), 0xFF).unwrap();
            b.add(&node(FileType::Transparent, fid::USIM_GBABP, Some(adf), 32, &[]), 0xFF).unwrap();
        }
        let aka = b.add(&node(FileType::Internal, FID_INT_AKA, Some(usim), AkaParams::SIZE as u32, &[]), 0).unwrap();
        let mut p = AkaParams::default();
        milenage::default_constants(&mut p);
        p.algo = Algorithm::Milenage as u8;
        p.klen = 16;
        b.content_mut(aka).copy_from_slice(&p.to_bytes());
        let mut e = Euicc::default();
        e.fs.activate(b.finish().unwrap(), None);
        let gsm = [&[RAND_LEN as u8][..], &[0x5A; RAND_LEN]].concat();
        assert!(e.authenticate(usim, 0x80, &gsm, 256).is_ok());
        assert_eq!(e.authenticate(csim, 0x80, &gsm, 256), Err(Sw::AUTH_CONTEXT_NOT_SUPPORTED));
        assert!(e.gba_files(usim).is_some());
        assert!(e.gba_files(csim).is_none());
        assert_eq!(e.authenticate(csim, 0x84, &[tag::GBA_BOOTSTRAPPING], 256), Err(Sw::AUTH_CONTEXT_NOT_SUPPORTED));
    }
}

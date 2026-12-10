//! The AKA of a NAA (3GPP TS 33.102 6.3): its stored parameters, the
//! algorithm they name (MILENAGE, TUAK or the USIM test algorithm), the
//! outputs of the authentication functions and the sequence number checks.

use crate::layout::{Reader, Writer};
use crate::uicc::naa::{milenage, tuak};

/// The AKA algorithm of a NAA: the SAIP `algorithmID` (AlgoParameter).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Algorithm {
    /// MILENAGE, 3GPP TS 35.206
    Milenage = 1,
    /// TUAK, 3GPP TS 35.231
    Tuak = 2,
    /// The USIM test algorithm, 3GPP TS 34.108 8.1.2.
    Test = 3,
}

impl Algorithm {
    fn from_u8(id: u8) -> Option<Algorithm> {
        match id {
            1 => Some(Algorithm::Milenage),
            2 => Some(Algorithm::Tuak),
            3 => Some(Algorithm::Test),
            _ => None,
        }
    }
}

/// The bits of the SAIP sqnOptions (PE-AKAParameter), [`AkaParams::sqn_opts`].
mod sqn_option {
    /// The SQN is not concealed: AK and AK* are zero.
    pub(super) const AK_NOT_USED: u8 = 0x01;
    /// SEQ does not wrap around once it reached its maximum.
    pub(super) const NO_WRAP_AROUND: u8 = 0x02;
    /// No check of the SQN delta (TS 33.102 Annex C.2).
    pub(super) const NO_DELTA_CHECK: u8 = 0x04;
    /// No check of the SQN age limit (TS 33.102 Annex C.2).
    pub(super) const NO_AGE_CHECK: u8 = 0x08;
}

/// The key length of MILENAGE, and the shorter one of TUAK.
const KEY_128: u8 = 16;
/// The longer key of TUAK.
const KEY_256: u8 = 32;
/// The MAC length of MILENAGE and the test algorithm.
const MAC_LEN: usize = 8;
/// The RES length of MILENAGE.
const MILENAGE_RES_LEN: usize = 8;
/// The RES length of the test algorithm (XDOUT).
const TEST_RES_LEN: usize = 16;
/// The CK / IK length of MILENAGE and the test algorithm.
const KEY_LEN: usize = 16;
/// The length of an AMF.
pub(super) const AMF_LEN: usize = 2;

/// The AKA parameters of a USIM / ISIM: the content of its internal file
/// [`FID_INT_AKA`](crate::uicc::fs::FID_INT_AKA).
///
/// [`to_bytes`](Self::to_bytes) / [`from_bytes`](Self::from_bytes) keep the
/// stored layout of the C firmware ([`AkaParams::SIZE`] bytes at fixed
/// offsets, no padding), so the stored profiles stay valid.  The fields are
/// the stored bytes; the methods interpret them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct AkaParams {
    /// The SAIP algorithmID ([`Algorithm`]; another value: no AUTHENTICATE).
    pub(crate) algo: u8,
    /// The SAIP algorithmOptions (TUAK: the RES, MAC and CK / IK sizes).
    pub(crate) opts: u8,
    /// The key length: 16 or 32.
    pub(crate) klen: u8,
    /// The SAIP sqnOptions.
    pub(crate) sqn_opts: u8,
    pub(crate) k: [u8; 32],
    /// MILENAGE OPc (16 bytes) or TUAK TOPc (32 bytes).
    pub(crate) opc: [u8; 32],
    /// MILENAGE r1..r5
    pub(crate) r: [u8; 5],
    /// MILENAGE c1..c5
    pub(crate) c: [[u8; 16]; 5],
    pub(crate) sqn_delta: [u8; 6],
    pub(crate) sqn_age: [u8; 6],
    /// The highest accepted SQN per IND (SEQ || IND as received).
    pub(crate) sqn: [[u8; Sqn::LEN]; Sqn::IND_COUNT],
    /// TUAK: the Keccak iterations (0 = 1).
    pub(crate) keccak: u8,
    pub(crate) rfu: [u8; 2],
}

impl AkaParams {
    /// The size of the stored parameters (the C firmware's struct: 360).
    pub(crate) const SIZE: usize = Self::OFF_SQN + Self::SQN_SIZE + 1 + 2;
    /// The offset of the accepted SQNs (after algo, opts, klen, sqn_opts, K,
    /// OPc, r, c, sqn_delta and sqn_age), the range the AKA state journal
    /// rewrites.
    pub(super) const OFF_SQN: usize = 4 + 32 + 32 + 5 + 5 * 16 + 6 + 6;
    /// The length of the accepted SQNs.
    pub(super) const SQN_SIZE: usize = Sqn::LEN * Sqn::IND_COUNT;

    /// The stored parameters: algo, opts, klen, sqn_opts, K, OPc, r1..r5,
    /// c1..c5, sqn_delta, sqn_age, the accepted SQNs, the Keccak iterations,
    /// rfu[2].
    pub(crate) fn to_bytes(&self) -> [u8; Self::SIZE] {
        let mut w = Writer::with_capacity(Self::SIZE);
        w.u8(self.algo).u8(self.opts).u8(self.klen).u8(self.sqn_opts);
        w.bytes(&self.k).bytes(&self.opc).bytes(&self.r);
        for c in &self.c {
            w.bytes(c);
        }
        w.bytes(&self.sqn_delta).bytes(&self.sqn_age);
        for sqn in &self.sqn {
            w.bytes(sqn);
        }
        w.u8(self.keccak).bytes(&self.rfu);
        w.into_array()
    }

    /// The parameters from their stored form (at least [`SIZE`](Self::SIZE) bytes).
    pub(crate) fn from_bytes(b: &[u8]) -> Option<AkaParams> {
        let mut r = Reader::new(b);
        let mut p = AkaParams {
            algo: r.u8()?,
            opts: r.u8()?,
            klen: r.u8()?,
            sqn_opts: r.u8()?,
            k: r.array()?,
            opc: r.array()?,
            r: r.array()?,
            ..Default::default()
        };
        for c in &mut p.c {
            *c = r.array()?;
        }
        p.sqn_delta = r.array()?;
        p.sqn_age = r.array()?;
        for sqn in &mut p.sqn {
            *sqn = r.array()?;
        }
        p.keccak = r.u8()?;
        p.rfu = r.array()?;
        Some(p)
    }

    /// The algorithm the parameters name, if the card knows it.
    pub(crate) fn algorithm(&self) -> Option<Algorithm> {
        Algorithm::from_u8(self.algo)
    }

    /// MILENAGE: K (the first 16 bytes).
    pub(super) fn k16(&self) -> &[u8; 16] {
        self.k.first_chunk().expect("K has 32 bytes")
    }

    /// MILENAGE: OPc (the first 16 bytes).
    pub(super) fn opc16(&self) -> &[u8; 16] {
        self.opc.first_chunk().expect("OPc has 32 bytes")
    }

    fn sqn_option(&self, option: u8) -> bool {
        self.sqn_opts & option != 0
    }

    /// The accepted SQN of IND `ind`.
    fn accepted_sqn(&self, ind: usize) -> Sqn {
        self.sqn.get(ind).map_or(Sqn::default(), Sqn::from_bytes)
    }

    /// SQN_MS: the highest accepted SQN (sent back for the resynchronisation).
    pub(super) fn highest_sqn(&self) -> Sqn {
        self.sqn.iter().map(Sqn::from_bytes).max().unwrap_or_default()
    }

    /// The SQN of an AUTN is fresh (TS 33.102 Annex C.2, with the SAIP
    /// sqnOptions): SEQ is above the one accepted for its IND, within the
    /// delta of the highest SEQ and not beyond the age limit.
    pub(super) fn is_fresh(&self, sqn: Sqn) -> bool {
        let stored = self.accepted_sqn(sqn.ind()).seq();
        let seq_ms = self.highest_sqn().seq();
        let (delta, age) = (be48(&self.sqn_delta), be48(&self.sqn_age));
        if !self.sqn_option(sqn_option::NO_WRAP_AROUND) && stored == Sqn::SEQ_MAX {
            return true; // wrap around allowed
        }
        if sqn.seq() <= stored {
            return false; // also SEQ 0: never fresh, so it cannot be replayed
        }
        if !self.sqn_option(sqn_option::NO_DELTA_CHECK) && sqn.seq() > seq_ms.wrapping_add(delta) {
            return false; // SQN delta (also from the initial array)
        }
        if !self.sqn_option(sqn_option::NO_AGE_CHECK) && sqn.seq() < seq_ms && seq_ms - sqn.seq() > age {
            return false; // SQN age limit
        }
        true
    }

    /// The AKA functions of these parameters, if the card runs their
    /// algorithm with them (MILENAGE: a 16-byte key; TUAK: a 16- or 32-byte
    /// key and valid RES / MAC sizes).
    pub(super) fn aka(&self) -> Option<Aka<'_>> {
        let algorithm = self.algorithm()?;
        let runs = match algorithm {
            Algorithm::Milenage => self.klen == KEY_128,
            Algorithm::Tuak => {
                (self.klen == KEY_128 || self.klen == KEY_256)
                    && tuak::res_len(self).is_some()
                    && tuak::mac_len(self).is_some()
            }
            Algorithm::Test => true,
        };
        runs.then_some(Aka { params: self, algorithm })
    }
}

/// A big-endian 48-bit value.
fn be48(b: &[u8; 6]) -> u64 {
    b.iter().fold(0u64, |v, &x| v << 8 | u64::from(x))
}

/// A sequence number SQN = SEQ || IND (48 bits; TS 33.102 Annex C.1.1,
/// C.3.2): IND (5 bits) selects the array entry of the accepted SQNs.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Sqn(u64);

impl Sqn {
    /// The length of an SQN.
    pub(super) const LEN: usize = 6;
    const IND_BITS: u32 = 5;
    /// The number of IND values: the entries of the array of accepted SQNs.
    pub(super) const IND_COUNT: usize = 1 << Self::IND_BITS;
    /// The largest SEQ (43 bits).
    const SEQ_MAX: u64 = (1 << (48 - Self::IND_BITS)) - 1;

    pub(super) fn from_bytes(b: &[u8; Self::LEN]) -> Sqn {
        Sqn(be48(b))
    }

    pub(super) fn to_bytes(self) -> [u8; Self::LEN] {
        let b = self.0.to_be_bytes();
        let mut out = [0u8; Self::LEN];
        out.copy_from_slice(&b[b.len() - Self::LEN..]);
        out
    }

    pub(super) fn seq(self) -> u64 {
        self.0 >> Self::IND_BITS
    }

    pub(super) fn ind(self) -> usize {
        (self.0 & (Self::IND_COUNT as u64 - 1)) as usize
    }
}

/// The outputs of f2..f5 for a RAND: RES, CK, IK and AK.  They are wiped when
/// dropped (the keys do not stay in RAM).
#[derive(Default)]
pub(super) struct AkaKeys {
    res: [u8; 32],
    ck: [u8; 32],
    ik: [u8; 32],
    ak: [u8; Sqn::LEN],
    res_len: usize,
    key_len: usize,
}

impl AkaKeys {
    /// The length of SRES (GSM).
    pub(super) const SRES_LEN: usize = 4;
    /// The length of Kc (GSM).
    pub(super) const KC_LEN: usize = 8;

    pub(super) fn res(&self) -> &[u8] {
        &self.res[..self.res_len]
    }

    pub(super) fn ck(&self) -> &[u8] {
        &self.ck[..self.key_len]
    }

    pub(super) fn ik(&self) -> &[u8] {
        &self.ik[..self.key_len]
    }

    pub(super) fn ak(&self) -> &[u8; Sqn::LEN] {
        &self.ak
    }

    /// SRES from RES: the conversion function c2 (TS 33.102 6.8.1.2), the
    /// XOR of the 4-byte words of RES.
    pub(super) fn sres(&self) -> [u8; Self::SRES_LEN] {
        let mut sres = [0u8; Self::SRES_LEN];
        for word in self.res().chunks(Self::SRES_LEN) {
            for (s, r) in sres.iter_mut().zip(word) {
                *s ^= r;
            }
        }
        sres
    }

    /// Kc from CK and IK: the conversion function c3 (TS 33.102 6.8.1.2),
    /// the XOR of the 8-byte halves of the first 16 bytes of CK and IK.
    pub(super) fn kc(&self) -> [u8; Self::KC_LEN] {
        core::array::from_fn(|i| self.ck[i] ^ self.ck[i + 8] ^ self.ik[i] ^ self.ik[i + 8])
    }
}

impl Drop for AkaKeys {
    fn drop(&mut self) {
        self.res.fill(0);
        self.ck.fill(0);
        self.ik.fill(0);
        self.ak.fill(0);
        core::hint::black_box(self);
    }
}

/// A MAC of f1 / f1*: the first [`Aka::mac_len`] bytes.
pub(super) type Mac = [u8; 32];

/// The AKA functions of a NAA: its algorithm with its parameters.
pub(super) struct Aka<'a> {
    params: &'a AkaParams,
    algorithm: Algorithm,
}

impl Aka<'_> {
    pub(super) fn params(&self) -> &AkaParams {
        self.params
    }

    pub(super) fn algorithm(&self) -> Algorithm {
        self.algorithm
    }

    /// The length of MAC-A / MAC-S.
    pub(super) fn mac_len(&self) -> usize {
        match self.algorithm {
            Algorithm::Tuak => tuak::mac_len(self.params).unwrap_or(0),
            _ => MAC_LEN,
        }
    }

    fn res_len(&self) -> usize {
        match self.algorithm {
            Algorithm::Tuak => tuak::res_len(self.params).unwrap_or(0),
            Algorithm::Milenage => MILENAGE_RES_LEN,
            Algorithm::Test => TEST_RES_LEN,
        }
    }

    fn key_len(&self) -> usize {
        match self.algorithm {
            Algorithm::Tuak => tuak::ck_ik_len(self.params),
            _ => KEY_LEN,
        }
    }

    /// The length of the AUTS of a synchronisation failure: 'DC', its
    /// length, SQN_MS xor AK*, MAC-S.
    pub(super) fn auts_len(&self) -> usize {
        2 + Sqn::LEN + self.mac_len()
    }

    /// The longest answer of an authentication context.
    pub(super) fn answer_max(&self, context: super::AuthContext) -> usize {
        use super::AuthContext;
        let (res, key) = (self.res_len(), self.key_len());
        match context {
            // SRES and Kc, each with its length
            AuthContext::Gsm => 1 + AkaKeys::SRES_LEN + 1 + AkaKeys::KC_LEN,
            // 'DB' RES (or the AUTS), or Ks_ext_NAF (34 bytes)
            AuthContext::Gba => (2 + res).max(2 + super::KS_NAF_LEN).max(self.auts_len()),
            // 'DB' RES, CK, IK, Kc (each with its length), or the AUTS
            AuthContext::ThreeG => (2 + res + 1 + key + 1 + key + 1 + AkaKeys::KC_LEN).max(self.auts_len()),
        }
    }

    /// The USIM test algorithm's XDOUT = K xor RAND (TS 34.108 8.1.2).
    fn xdout(&self, rand: &[u8; 16]) -> [u8; 16] {
        core::array::from_fn(|i| self.params.k[i] ^ rand[i])
    }

    /// f2 (RES), f3 (CK), f4 (IK) and f5 (AK).
    pub(super) fn f2345(&self, rand: &[u8; 16]) -> AkaKeys {
        let mut o = AkaKeys { key_len: KEY_LEN, ..AkaKeys::default() };
        match self.algorithm {
            Algorithm::Milenage => {
                let m = milenage::f2345(self.params, rand);
                o.res[..MILENAGE_RES_LEN].copy_from_slice(&m.res);
                o.ck[..KEY_LEN].copy_from_slice(&m.ck);
                o.ik[..KEY_LEN].copy_from_slice(&m.ik);
                o.ak = m.ak;
                o.res_len = MILENAGE_RES_LEN;
            }
            Algorithm::Tuak => {
                let t = tuak::f2345(self.params, rand);
                o.res = t.res;
                o.ck = t.ck;
                o.ik = t.ik;
                o.ak = t.ak;
                o.res_len = self.res_len();
                o.key_len = self.key_len();
            }
            Algorithm::Test => {
                // TS 34.108 8.1.2: RES = XDOUT, CK and IK XDOUT rotated, AK = XDOUT[24..71]
                let x = self.xdout(rand);
                o.res[..TEST_RES_LEN].copy_from_slice(&x);
                o.res_len = TEST_RES_LEN;
                for i in 0..KEY_LEN {
                    o.ck[i] = x[(i + 1) % 16];
                    o.ik[i] = x[(i + 2) % 16];
                }
                o.ak.copy_from_slice(&x[3..3 + Sqn::LEN]);
                return o; // the test algorithm ignores the sqnOptions
            }
        }
        if self.params.sqn_option(sqn_option::AK_NOT_USED) {
            o.ak = [0; Sqn::LEN];
        }
        o
    }

    /// f1: MAC-A
    pub(super) fn f1(&self, rand: &[u8; 16], sqn: &[u8; Sqn::LEN], amf: &[u8; AMF_LEN]) -> Mac {
        self.mac(rand, sqn, amf, false)
    }

    /// f1*: MAC-S
    pub(super) fn f1_star(&self, rand: &[u8; 16], sqn: &[u8; Sqn::LEN], amf: &[u8; AMF_LEN]) -> Mac {
        self.mac(rand, sqn, amf, true)
    }

    fn mac(&self, rand: &[u8; 16], sqn: &[u8; Sqn::LEN], amf: &[u8; AMF_LEN], star: bool) -> Mac {
        let mut mac = [0u8; 32];
        match self.algorithm {
            Algorithm::Milenage => {
                let (mac_a, mac_s) = milenage::f1(self.params, rand, sqn, amf);
                mac[..MAC_LEN].copy_from_slice(if star { &mac_s } else { &mac_a });
            }
            Algorithm::Tuak => mac = tuak::f1(self.params, rand, sqn, amf, star),
            Algorithm::Test => {
                // XDOUT xor SQN || AMF (TS 34.108 8.1.2), for f1 and f1*
                let x = self.xdout(rand);
                for (i, (m, input)) in mac.iter_mut().zip(sqn.iter().chain(amf)).enumerate() {
                    *m = x[i] ^ input;
                }
            }
        }
        mac
    }

    /// f5*: AK for the resynchronisation
    pub(super) fn f5_star(&self, rand: &[u8; 16]) -> [u8; Sqn::LEN] {
        if self.params.sqn_option(sqn_option::AK_NOT_USED) {
            return [0; Sqn::LEN];
        }
        match self.algorithm {
            Algorithm::Tuak => tuak::f5_star(self.params, rand),
            _ => milenage::f2345(self.params, rand).ak_s,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::uicc::naa::AuthContext;
    use alloc::vec::Vec;

    fn sqn(seq: u64, ind: u64) -> Sqn {
        Sqn(seq << Sqn::IND_BITS | ind)
    }

    #[test]
    fn sqn_freshness() {
        let mut p = AkaParams { algo: Algorithm::Milenage as u8, klen: 16, ..Default::default() };
        p.sqn_delta = [0, 0, 0x10, 0, 0, 0];
        p.sqn_age = [0, 0, 0x10, 0, 0, 0];
        assert!(!p.is_fresh(Sqn(0))); // SEQ 0 never
        assert!(p.is_fresh(sqn(0x20, 3)));
        p.sqn[3] = sqn(0x20, 3).to_bytes();
        assert!(!p.is_fresh(sqn(0x20, 3)));
        assert_eq!(p.highest_sqn(), sqn(0x20, 3));
        assert!(p.is_fresh(sqn(0x20, 4))); // another IND
        assert!(!p.is_fresh(sqn(0x20 + 0x10_0000_0001, 4))); // beyond the delta
        p.sqn_opts = sqn_option::NO_DELTA_CHECK;
        assert!(p.is_fresh(sqn(0x20 + 0x10_0000_0001, 4)));
        p.sqn_opts = 0;
        p.sqn[3] = sqn(Sqn::SEQ_MAX, 3).to_bytes();
        assert_eq!(Sqn::SEQ_MAX, 0x07FF_FFFF_FFFF);
        assert!(p.is_fresh(sqn(1, 3))); // wrap around
        p.sqn_opts = sqn_option::NO_WRAP_AROUND;
        assert!(!p.is_fresh(sqn(1, 3)));
        assert_eq!(Sqn::from_bytes(&[1, 2, 3, 4, 5, 0x26]).ind(), 6);
        assert_eq!(sqn(0x20, 3).to_bytes(), [0, 0, 0, 0, 0x04, 0x03]);
    }

    #[test]
    fn answer_sizes() {
        let p = AkaParams { algo: Algorithm::Milenage as u8, klen: 16, ..Default::default() };
        let aka = p.aka().unwrap();
        assert_eq!(aka.answer_max(AuthContext::Gsm), 14);
        assert_eq!(aka.answer_max(AuthContext::ThreeG), 2 + 8 + 1 + 16 + 1 + 16 + 9);
        assert_eq!(aka.answer_max(AuthContext::Gba), 34);
        let t = AkaParams { algo: Algorithm::Tuak as u8, klen: 32, opts: 0x03 | 2 << 3 | 0x40, ..Default::default() };
        assert_eq!(t.aka().unwrap().answer_max(AuthContext::ThreeG), 2 + 32 + 1 + 32 + 1 + 32 + 9);
        assert_eq!(t.aka().unwrap().answer_max(AuthContext::Gba), 2 + 6 + 32); // the AUTS is longer
        let t8 = AkaParams { algo: Algorithm::Tuak as u8, klen: 16, opts: 0x00, ..Default::default() };
        assert_eq!(t8.aka().unwrap().answer_max(AuthContext::Gba), 34);
        assert_eq!(t8.aka().unwrap().answer_max(AuthContext::ThreeG), 2 + 4 + 1 + 16 + 1 + 16 + 9);
        // the parameters the card does not run
        assert!(AkaParams { algo: Algorithm::Milenage as u8, klen: 32, ..Default::default() }.aka().is_none());
        assert!(AkaParams { algo: Algorithm::Tuak as u8, klen: 16, opts: 0x07, ..Default::default() }.aka().is_none());
        assert!(AkaParams { algo: 4, klen: 16, ..Default::default() }.aka().is_none());
    }

    #[test]
    fn test_algorithm() {
        // TS 34.108 8.1.2, as rsp_e2e.py's reference
        let mut p = AkaParams { algo: Algorithm::Test as u8, ..Default::default() };
        p.k[..16].copy_from_slice(&(0u8..16).collect::<Vec<_>>());
        let rand = [0x5Au8; 16];
        let aka = p.aka().unwrap();
        let o = aka.f2345(&rand);
        let x: Vec<u8> = (0u8..16).map(|i| i ^ 0x5A).collect();
        assert_eq!(o.res(), &x[..]);
        assert_eq!(o.ck()[0], x[1]);
        assert_eq!(o.ik()[15], x[1]);
        assert_eq!(o.ak(), &x[3..9]);
        let mac = aka.f1(&rand, &[1, 2, 3, 4, 5, 6], &[0x80, 0]);
        assert_eq!(&mac[..8], &[x[0] ^ 1, x[1] ^ 2, x[2] ^ 3, x[3] ^ 4, x[4] ^ 5, x[5] ^ 6, x[6] ^ 0x80, x[7]]);
        assert_eq!(mac[8..], [0; 24]);
    }

    #[test]
    fn gsm_conversion() {
        let mut keys = AkaKeys { res_len: 8, key_len: 16, ..AkaKeys::default() };
        keys.res[..8].copy_from_slice(&[1, 2, 3, 4, 0x10, 0x20, 0x30, 0x40]);
        keys.ck[..16].copy_from_slice(&[1; 16]);
        keys.ik[..16].copy_from_slice(&[2, 2, 2, 2, 2, 2, 2, 2, 4, 4, 4, 4, 4, 4, 4, 4]);
        assert_eq!(keys.sres(), [0x11, 0x22, 0x33, 0x44]);
        assert_eq!(keys.kc(), [6; 8]);
        keys.res_len = 4; // TUAK: a 4-byte RES is SRES
        assert_eq!(keys.sres(), [1, 2, 3, 4]);
    }

    #[test]
    fn aka_params_layout() {
        let mut p = AkaParams {
            algo: Algorithm::Tuak as u8,
            opts: 0x49,
            klen: 32,
            sqn_opts: 6,
            keccak: 3,
            rfu: [0xAA, 0xBB],
            ..Default::default()
        };
        for i in 0..32 {
            p.k[i] = i as u8;
            p.opc[i] = 0x80 | i as u8;
            p.sqn[i] = [i as u8; 6];
        }
        milenage::default_constants(&mut p);
        p.sqn_delta = [1, 2, 3, 4, 5, 6];
        p.sqn_age = [7, 8, 9, 10, 11, 12];
        let b = p.to_bytes();
        // the offsets of the stored layout (those of the C firmware's struct, checked with its compiler)
        assert_eq!(&b[..4], &[2, 0x49, 32, 6]);
        assert_eq!(b[4 + 31], 31);
        assert_eq!(b[36], 0x80);
        assert_eq!(&b[68..73], &[0x40, 0x00, 0x20, 0x40, 0x60]);
        assert_eq!(b[73 + 16 + 15], 1);
        assert_eq!(b[73 + 64 + 15], 8);
        assert_eq!(&b[153..159], &[1, 2, 3, 4, 5, 6]);
        assert_eq!(&b[159..165], &[7, 8, 9, 10, 11, 12]);
        assert_eq!(&b[165 + 6 * 31..165 + 6 * 32], &[31; 6]);
        assert_eq!(&b[357..], &[3, 0xAA, 0xBB]);
        assert_eq!(AkaParams::from_bytes(&b).unwrap(), p);
        assert!(AkaParams::from_bytes(&b[..359]).is_none());
        assert_eq!((AkaParams::SIZE, AkaParams::OFF_SQN), (360, 165), "the C layout");
    }
}

//! TUAK (3GPP TS 35.231): the Keccak-based 3GPP authentication and key
//! generation functions f1, f1*, f2, f3, f4, f5 and f5*.
//!
//! Each function runs Keccak-f[1600] (n iterations, SAIP numberOfKeccak) over
//! IN = TOPc || INSTANCE || "TUAK1.0" || RAND || AMF || SQN || K || padding,
//! every field pushed with its bytes reversed (TS 35.231 6.1, 6.2), the
//! padding being '1F' .. '80' (Sakura "1111" + pad10*1 at rate 1088).
//! Parameters ([`AkaParams`]): k / klen (16 or 32), opc = TOPc (32 bytes),
//! opts = SAIP algorithmOptions (RES, MAC, CK/IK sizes), keccak = iterations.
//!
//! The permutation is the `keccak` crate's.

use crate::uicc::naa::AkaParams;

/// The Keccak state: 1600 bits.
type State = [u8; 200];

// The fields of IN (TS 35.231 6.2): their offsets in the state.
const TOPC_OFFSET: usize = 0;
const INSTANCE_OFFSET: usize = 32;
const ALGONAME_OFFSET: usize = 33;
const RAND_OFFSET: usize = 40;
const AMF_OFFSET: usize = 56;
const SQN_OFFSET: usize = 58;
const KEY_OFFSET: usize = 64;
/// The padding: the Sakura suffix "1111" with the first bit of pad10*1 ...
const PADDING_START_OFFSET: usize = 96;
const PADDING_START: u8 = 0x1F;
/// ... and the last bit of pad10*1 at the rate of 1088 bits.
const PADDING_END_OFFSET: usize = 135;
const PADDING_END: u8 = 0x80;
/// ALGONAME (TS 35.231 6.2)
const ALGONAME: &[u8; 7] = b"TUAK1.0";

// The outputs: their offsets in the state after the permutations.
const MAC_RES_OFFSET: usize = 0;
const CK_OFFSET: usize = 32;
const IK_OFFSET: usize = 64;
const AK_OFFSET: usize = 96;

/// The bits of INSTANCE (TS 35.231 6.2).
mod instance {
    /// a 256-bit K
    pub(super) const KEY_256: u8 = 0x01;
    /// f2..f5: 256-bit CK and IK
    pub(super) const CK_IK_256: u8 = 0x06;
    /// f2..f5 and f5* (else f1, f1* or TOPc)
    pub(super) const F2345: u8 = 0x40;
    /// f1* and f5*
    pub(super) const STAR: u8 = 0x80;
}

// The SAIP algorithmOptions of TUAK: b3..b1 the RES size, b6..b4 the MAC
// size, b7 the CK / IK size.
/// A size field.
const OPTION_SIZE_MASK: u8 = 0x07;
/// The position of the MAC size.
const OPTION_MAC_SHIFT: u8 = 3;
/// 256-bit CK and IK.
const OPTION_CK_IK_256: u8 = 0x40;

/// The longest key.
const KEY_MAX: usize = 32;

/// Keccak-f[1600] on a 200-byte state (lanes little-endian, TS 35.232 5.2)
fn keccak_f1600(s: &mut State) {
    let mut a = [0u64; 25];
    for (lane, b) in a.iter_mut().zip(s.chunks_exact(8)) {
        *lane = u64::from_le_bytes(b.try_into().expect("8-byte chunks"));
    }
    keccak::Keccak::new().with_f1600(|f| f(&mut a));
    for (b, lane) in s.chunks_exact_mut(8).zip(&a) {
        b.copy_from_slice(&lane.to_le_bytes());
    }
    a.fill(0);
}

/// `d` into the state at `off`, its bytes reversed
fn push(s: &mut State, off: usize, d: &[u8]) {
    for (to, &b) in s[off..off + d.len()].iter_mut().rev().zip(d) {
        *to = b;
    }
}

/// `out.len()` bytes of the state from `off`, reversed
fn pull(out: &mut [u8], s: &State, off: usize) {
    let n = out.len();
    for (o, &b) in out.iter_mut().zip(s[off..off + n].iter().rev()) {
        *o = b;
    }
}

/// The permutations of IN.  `k` is used up to 32 bytes (the NAA checks it is
/// 16 or 32 before running the algorithm).
fn core(
    top: &[u8; 32],
    instance: u8,
    rand: Option<&[u8; 16]>,
    amf: Option<&[u8; 2]>,
    sqn: Option<&[u8; 6]>,
    k: &[u8],
    iterations: u32,
) -> State {
    let k = &k[..k.len().min(KEY_MAX)];
    let mut s = [0u8; 200];
    push(&mut s, TOPC_OFFSET, top);
    s[INSTANCE_OFFSET] = instance | if k.len() == KEY_MAX { instance::KEY_256 } else { 0 };
    push(&mut s, ALGONAME_OFFSET, ALGONAME);
    if let Some(rand) = rand {
        push(&mut s, RAND_OFFSET, rand);
    }
    if let Some(amf) = amf {
        push(&mut s, AMF_OFFSET, amf);
    }
    if let Some(sqn) = sqn {
        push(&mut s, SQN_OFFSET, sqn);
    }
    push(&mut s, KEY_OFFSET, k);
    s[PADDING_START_OFFSET] = PADDING_START;
    s[PADDING_END_OFFSET] = PADDING_END;
    for _ in 0..iterations.max(1) {
        keccak_f1600(&mut s);
    }
    s
}

/// The RES length from the algorithmOptions: 4, 8, 16 or 32 (None: invalid options).
pub(crate) fn res_len(p: &AkaParams) -> Option<usize> {
    match p.opts & OPTION_SIZE_MASK {
        0 => Some(4),
        1 => Some(8),
        2 => Some(16),
        3 => Some(32),
        _ => None,
    }
}

/// The MAC length from the algorithmOptions: 8, 16 or 32 (None: invalid options).
pub(crate) fn mac_len(p: &AkaParams) -> Option<usize> {
    match (p.opts >> OPTION_MAC_SHIFT) & OPTION_SIZE_MASK {
        0 => Some(8),
        1 => Some(16),
        2 => Some(32),
        _ => None,
    }
}

/// The CK / IK length from the algorithmOptions: 16 or 32.
pub(super) fn ck_ik_len(p: &AkaParams) -> usize {
    if p.opts & OPTION_CK_IK_256 != 0 {
        32
    } else {
        16
    }
}

/// The INSTANCE bits b5..b3 of a MAC or RES of `n` bytes (32-bit RES: none).
fn len_bits(n: usize) -> u8 {
    match n {
        8 => 0x08,
        16 => 0x10,
        32 => 0x20,
        _ => 0x00,
    }
}

/// Wipes the state (`black_box` keeps the compiler from dropping it).
fn wipe(s: &mut State) {
    s.fill(0);
    core::hint::black_box(s);
}

/// TOPc from TOP and K (`k`: 16 or 32 bytes).  Not used by the card (SAIP
/// profiles carry TOPc); for the tests.
#[cfg(test)]
fn topc(top: &[u8; 32], k: &[u8], iterations: u32) -> [u8; 32] {
    let mut s = core(top, 0x00, None, None, None, k, iterations);
    let mut out = [0u8; 32];
    pull(&mut out, &s, MAC_RES_OFFSET);
    wipe(&mut s);
    out
}

fn key(p: &AkaParams) -> &[u8] {
    &p.k[..(p.klen as usize).min(KEY_MAX)]
}

/// f1 (star = false: MAC-A) or f1* (MAC-S): the first [`mac_len`] bytes
/// (none for invalid options; the rest is zero)
pub(super) fn f1(p: &AkaParams, rand: &[u8; 16], sqn: &[u8; 6], amf: &[u8; 2], star: bool) -> [u8; 32] {
    let ml = mac_len(p).unwrap_or(0);
    let inst = (if star { instance::STAR } else { 0x00 }) | len_bits(ml);
    let mut s = core(&p.opc, inst, Some(rand), Some(amf), Some(sqn), key(p), u32::from(p.keccak));
    let mut mac = [0u8; 32];
    pull(&mut mac[..ml], &s, MAC_RES_OFFSET);
    wipe(&mut s);
    mac
}

/// Outputs of f2..f5: RES ([`res_len`] bytes), CK and IK ([`ck_ik_len`] bytes),
/// AK; the rest of each array is zero.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct F2345 {
    pub(super) res: [u8; 32],
    pub(super) ck: [u8; 32],
    pub(super) ik: [u8; 32],
    pub(super) ak: [u8; 6],
}

/// f2 (RES), f3 (CK), f4 (IK) and f5 (AK), from one permutation.
pub(super) fn f2345(p: &AkaParams, rand: &[u8; 16]) -> F2345 {
    let (rl, cl) = (res_len(p).unwrap_or(0), ck_ik_len(p));
    let inst = instance::F2345 | len_bits(rl) | if cl == 32 { instance::CK_IK_256 } else { 0x00 };
    let mut s = core(&p.opc, inst, Some(rand), None, None, key(p), u32::from(p.keccak));
    let mut o = F2345::default();
    pull(&mut o.res[..rl], &s, MAC_RES_OFFSET);
    pull(&mut o.ck[..cl], &s, CK_OFFSET);
    pull(&mut o.ik[..cl], &s, IK_OFFSET);
    pull(&mut o.ak, &s, AK_OFFSET);
    wipe(&mut s);
    o
}

/// f5*: AK for the resynchronisation
pub(super) fn f5_star(p: &AkaParams, rand: &[u8; 16]) -> [u8; 6] {
    let mut s = core(&p.opc, instance::F2345 | instance::STAR, Some(rand), None, None, key(p), u32::from(p.keccak));
    let mut ak_s = [0u8; 6];
    pull(&mut ak_s, &s, AK_OFFSET);
    wipe(&mut s);
    ak_s
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::uicc::naa::Algorithm;
    use alloc::vec::Vec;

    fn hx(s: &str) -> Vec<u8> {
        hex::decode(s).unwrap()
    }

    #[test]
    fn keccak_ts35232() {
        // TS 35.232 test set 2 (as host/tests/rsp_e2e.py): Keccak-f[1600] of 80 00 .. 00
        let mut s = [0u8; 200];
        s[0] = 0x80;
        keccak_f1600(&mut s);
        assert_eq!(hex::encode(&s[..8]), "44e0e58ca968975c");
        // the permutation of the all-zero state (KeccakCodePackage)
        let mut z = [0u8; 200];
        keccak_f1600(&mut z);
        assert_eq!(u64::from_le_bytes(z[..8].try_into().unwrap()), 0xF1258F7940E1DDE7);
    }

    /// TS 35.233 6.3-6.8 test sets expressible in SAIP (one size for CK and IK):
    /// K, RAND, SQN, AMF, TOPc, MAC / RES / CK-IK lengths, iterations, f1, f1*, f2, f3, f4, f5, f5*
    #[allow(clippy::type_complexity)]
    const SETS: &[(&str, &str, &str, &str, &str, usize, usize, usize, u8, [&str; 7])] = &[
        (
            "abababababababababababababababab",
            "42424242424242424242424242424242",
            "111111111111",
            "ffff",
            "bd04d9530e87513c5d837ac2ad954623a8e2330c115305a73eb45d1f40cccbff",
            8,
            4,
            16,
            1,
            [
                "f9a54e6aeaa8618d",
                "e94b4dc6c7297df3",
                "657acd64",
                "d71a1e5c6caffe986a26f783e5c78be1",
                "be849fa2564f869aecee6f62d4337e72",
                "719f1e9b9054",
                "e7af6b3d0e38",
            ],
        ),
        (
            "fffefdfcfbfaf9f8f7f6f5f4f3f2f1f0efeeedecebeae9e8e7e6e5e4e3e2e1e0",
            "0123456789abcdef0123456789abcdef",
            "0123456789ab",
            "abcd",
            "305425427e18c503c8a4b294ea72c95d0c36c6c6b29d0c65de5974d5977f8524",
            16,
            8,
            16,
            1,
            [
                "c0b8c2d4148ec7aa5f1d78a97e4d1d58",
                "ef81af7290f7842c6ceafa537fa0745b",
                "e9d749dc4eea0035",
                "a4cb6f6529ab17f8337f27baa8234d47",
                "2274155ccf4199d5e2abcbf621907f90",
                "480a9345cc1e",
                "f84eb338848c",
            ],
        ),
        (
            "b8da837a50652d6ac7c97da14f6acc61",
            "6887e55425a966bd86c9661a5fa72be8",
            "0dea2ee2c5af",
            "df1e",
            "2bc16eb657a68e1f446f08f57c0efb1d493527a2e652ce281eb6ca0e4487760a",
            16,
            16,
            16,
            1,
            [
                "749214087958dd8f58bfcdf869d8ae3f",
                "619e865afe80e382aee13063f9dfb56d",
                "4041ce438e3e38e8aa96562eed83ac43",
                "3e3bc01bea0cd914c4c2c83ce2d92757",
                "666a8e6f577b1aa77b7fd53cebb8a3d6",
                "1f880d005119",
                "45e617d77fe5",
            ],
        ),
        (
            "1574ca56881d05c189c82880f789c9cd4244955f4426aa2b69c29f15770e5aa5",
            "c570aac68cde651fb1e3088322498bef",
            "c89bb71f3a41",
            "297d",
            "b04a66f26c62fcd6c82de22a179ab65506ecf47f56245cd149966cfa9cec7a51",
            32,
            32,
            32,
            2,
            [
                "90d2289ed1ca1c3dbc2247bb480d431ac71d2e4a7677f6e997cfddb0cbad88b7",
                "427355dbac30e825063aba61b556e87583abac638e3ab01c4c884ad9d458dc2f",
                "d67e6e64590d22eecba7324afa4af4460c93f01b24506d6e12047d789a94c867",
                "ede57edfc57cdffe1aae75066a1b7479bbc3837438e88d37a801cccc9f972b89",
                "48ed9299126e5057402fe01f9201cf25249f9c5c0ed2afcf084755daff1d3999",
                "6aae8d18c448",
                "8c5f33b61f4e",
            ],
        ),
    ];

    fn params(k: &[u8], topc: &[u8], ml: usize, rl: usize, kl: usize, it: u8) -> AkaParams {
        let opts = match rl {
            4 => 0,
            8 => 1,
            16 => 2,
            _ => 3,
        } | (match ml {
            8 => 0,
            16 => 1,
            _ => 2,
        }) << 3
            | if kl == 32 { 0x40 } else { 0 };
        let mut p =
            AkaParams { algo: Algorithm::Tuak as u8, opts, klen: k.len() as u8, keccak: it, ..Default::default() };
        p.k[..k.len()].copy_from_slice(k);
        p.opc.copy_from_slice(topc);
        p
    }

    #[test]
    fn ts35233_test_sets() {
        for &(k, rand, sqn, amf, tpc, ml, rl, kl, it, ref exp) in SETS {
            let (k, tpc) = (hx(k), hx(tpc));
            let p = params(&k, &tpc, ml, rl, kl, it);
            assert_eq!((mac_len(&p), res_len(&p), ck_ik_len(&p)), (Some(ml), Some(rl), kl));
            let rand: [u8; 16] = hx(rand).try_into().unwrap();
            let sqn: [u8; 6] = hx(sqn).try_into().unwrap();
            let amf: [u8; 2] = hx(amf).try_into().unwrap();
            assert_eq!(hex::encode(&f1(&p, &rand, &sqn, &amf, false)[..ml]), exp[0]);
            assert_eq!(hex::encode(&f1(&p, &rand, &sqn, &amf, true)[..ml]), exp[1]);
            let o = f2345(&p, &rand);
            assert_eq!(hex::encode(&o.res[..rl]), exp[2]);
            assert_eq!(hex::encode(&o.ck[..kl]), exp[3]);
            assert_eq!(hex::encode(&o.ik[..kl]), exp[4]);
            assert_eq!(hex::encode(o.ak), exp[5]);
            assert_eq!(hex::encode(f5_star(&p, &rand)), exp[6]);
        }
        // TS 35.233 6.3: TOPc from TOP
        let top: [u8; 32] = [0x55; 32];
        assert_eq!(hex::encode(topc(&top, &hx(SETS[0].0), 1)), SETS[0].4);
    }

    #[test]
    fn option_lengths() {
        let mut p = AkaParams::default();
        for opts in 0..=255u8 {
            p.opts = opts;
            assert_eq!(
                res_len(&p),
                [Some(4), Some(8), Some(16), Some(32), None, None, None, None][(opts & 7) as usize]
            );
            assert_eq!(
                mac_len(&p),
                [Some(8), Some(16), Some(32), None, None, None, None, None][((opts >> 3) & 7) as usize]
            );
            assert_eq!(ck_ik_len(&p), if opts & 0x40 != 0 { 32 } else { 16 });
        }
        // invalid sizes and key lengths do not panic
        p.opts = 0x3F;
        p.klen = 255;
        let r = f2345(&p, &[0; 16]);
        assert_eq!(r.res, [0; 32]);
        assert_eq!(f1(&p, &[0; 16], &[0; 6], &[0; 2], false), [0; 32]);
    }

    /// Outputs of the C firmware's TUAK (TOPc, f1, f2345, f5*) for random
    /// parameters (testdata/tuak/random.txt, made with the C library by
    /// testdata/gen_c_vectors.py).
    #[test]
    fn differential_c() {
        let txt = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/tuak/random.txt"));
        let mut n = 0;
        for line in txt.lines().filter(|l| !l.is_empty() && !l.starts_with('#')) {
            // opts klen keccak K TOP TOPc RAND SQN AMF f1 f1* res ck ik ak ak* ("-": empty)
            let f: Vec<&str> = line.split(' ').map(|x| if x == "-" { "" } else { x }).collect();
            let num = |i: usize| u8::from_str_radix(f[i], 16).unwrap();
            let mut p = AkaParams {
                algo: Algorithm::Tuak as u8,
                opts: num(0),
                klen: num(1),
                keccak: num(2),
                ..Default::default()
            };
            let k = hx(f[3]);
            p.k[..k.len()].copy_from_slice(&k);
            let top: [u8; 32] = hx(f[4]).try_into().unwrap();
            let tpc = topc(&top, &k[..p.klen as usize], u32::from(p.keccak));
            assert_eq!(hex::encode(tpc), f[5], "{line}");
            p.opc = tpc;
            let rand: [u8; 16] = hx(f[6]).try_into().unwrap();
            let sqn: [u8; 6] = hx(f[7]).try_into().unwrap();
            let amf: [u8; 2] = hx(f[8]).try_into().unwrap();
            let (ml, rl, cl) = (mac_len(&p).unwrap_or(0), res_len(&p).unwrap_or(0), ck_ik_len(&p));
            assert_eq!(hex::encode(&f1(&p, &rand, &sqn, &amf, false)[..ml]), f[9], "{line}");
            assert_eq!(hex::encode(&f1(&p, &rand, &sqn, &amf, true)[..ml]), f[10], "{line}");
            let o = f2345(&p, &rand);
            assert_eq!(hex::encode(&o.res[..rl]), f[11], "{line}");
            assert_eq!(hex::encode(&o.ck[..cl]), f[12], "{line}");
            assert_eq!(hex::encode(&o.ik[..cl]), f[13], "{line}");
            assert_eq!(hex::encode(o.ak), f[14], "{line}");
            assert_eq!(hex::encode(f5_star(&p, &rand)), f[15], "{line}");
            n += 1;
        }
        assert!(n >= 50);
    }
}

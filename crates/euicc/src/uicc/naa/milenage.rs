//! MILENAGE, the algorithm set of 3GPP TS 35.206 (with configurable r / c
//! constants), over the [`AkaParams`] of a NAA.

use crate::crypto::aes_ecb_encrypt;
use crate::uicc::naa::AkaParams;

/// A 128-bit block.
type Block = [u8; 16];

/// The rotation constants r1..r5 of TS 35.206 4.1 (in bits).
const DEFAULT_R: [u8; 5] = [64, 0, 32, 64, 96];
/// The last byte of the XOR constants c1..c5 of TS 35.206 4.1 (the other bytes are zero).
const DEFAULT_C: [u8; 5] = [0, 1, 2, 4, 8];

// The functions of OUT1..OUT5: the index of their r / c constants.
const OUT1: usize = 0;
const OUT2: usize = 1;
const OUT3: usize = 2;
const OUT4: usize = 3;
const OUT5: usize = 4;

/// The length of a MAC (f1, f1*).
const MAC_LEN: usize = 8;

fn xor(a: &Block, b: &Block) -> Block {
    core::array::from_fn(|i| a[i] ^ b[i])
}

/// Cyclic left rotation by `r` bits (mod 128).
fn rot128(inp: &Block, r: u8) -> Block {
    u128::from_be_bytes(*inp).rotate_left(u32::from(r & 127)).to_be_bytes()
}

fn enc(p: &AkaParams, inp: &Block) -> Block {
    aes_ecb_encrypt(p.k16(), inp)
}

/// Sets the TS 35.206 constants r1..r5 = 64, 0, 32, 64, 96 and c1..c5 = 0, 1, 2, 4, 8.
pub(crate) fn default_constants(p: &mut AkaParams) {
    p.r = DEFAULT_R;
    for (c, last) in p.c.iter_mut().zip(DEFAULT_C) {
        *c = [0; 16];
        c[15] = last;
    }
}

/// OPc = OP xor E[OP]K (TS 35.206 4.1).  Not used by the card (SAIP profiles
/// carry OPc); for the tests.
#[cfg(test)]
fn opc(k: &Block, op: &Block) -> Block {
    xor(&aes_ecb_encrypt(k, op), op)
}

/// TEMP = E[RAND xor OPc]K
fn temp_val(p: &AkaParams, rand: &Block) -> Block {
    enc(p, &xor(rand, p.opc16()))
}

/// OUTk = E[rot(TEMP xor OPc, rk) xor ck]K xor OPc, for f2..f5* (k > 1).
fn out(p: &AkaParams, temp: &Block, k: usize) -> Block {
    let opc = p.opc16();
    xor(&enc(p, &xor(&rot128(&xor(temp, opc), p.r[k]), &p.c[k])), opc)
}

/// f1 and f1*: (MAC-A, MAC-S)
pub(crate) fn f1(p: &AkaParams, rand: &Block, sqn: &[u8; 6], amf: &[u8; 2]) -> ([u8; MAC_LEN], [u8; MAC_LEN]) {
    let temp = temp_val(p, rand);
    // IN1 = SQN || AMF || SQN || AMF
    let mut in1 = [0u8; 16];
    in1[..6].copy_from_slice(sqn);
    in1[6..8].copy_from_slice(amf);
    in1[8..14].copy_from_slice(sqn);
    in1[14..].copy_from_slice(amf);
    let opc = p.opc16();
    // OUT1 = E[TEMP xor rot(IN1 xor OPc, r1) xor c1]K xor OPc
    let y = xor(&xor(&rot128(&xor(&in1, opc), p.r[OUT1]), &temp), &p.c[OUT1]);
    let out1 = xor(&enc(p, &y), opc);
    let (mac_a, mac_s) = out1.split_at(MAC_LEN);
    (mac_a.try_into().expect("8 bytes"), mac_s.try_into().expect("8 bytes"))
}

/// Outputs of f2, f3, f4, f5 and f5*.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct F2345 {
    pub(crate) res: [u8; 8],
    pub(crate) ck: [u8; 16],
    pub(crate) ik: [u8; 16],
    pub(crate) ak: [u8; 6],
    pub(crate) ak_s: [u8; 6],
}

/// f2 (RES), f3 (CK), f4 (IK), f5 (AK) and f5* (AK for the resynchronisation).
pub(crate) fn f2345(p: &AkaParams, rand: &Block) -> F2345 {
    let temp = temp_val(p, rand);
    let out2 = out(p, &temp, OUT2);
    let mut o = F2345 { ck: out(p, &temp, OUT3), ik: out(p, &temp, OUT4), ..F2345::default() };
    o.res.copy_from_slice(&out2[8..]);
    o.ak.copy_from_slice(&out2[..6]);
    o.ak_s.copy_from_slice(&out(p, &temp, OUT5)[..6]);
    o
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

    fn h<const N: usize>(s: &str) -> [u8; N] {
        hex::decode(s).unwrap().try_into().unwrap()
    }

    /// 3GPP TS 35.208 4.3 test sets 1..6, two lines each:
    /// K RAND SQN AMF OP OPc / f1 f1* f2 f5 f3 f4 f5*
    const SETS: &str = "
        465b5ce8b199b49faa5f0a2ee238a6bc 23553cbe9637a89d218ae64dae47bf35 ff9bb4d0b607 b9b9 cdc202d5123e20f62b6d676ac72cb318 cd63cb71954a9f4e48a5994e37a02baf
          4a9ffac354dfafb3 01cfaf9ec4e871e9 a54211d5e3ba50bf aa689c648370 b40ba9a3c58b2a05bbf0d987b21bf8cb f769bcd751044604127672711c6d3441 451e8beca43b
        0396eb317b6d1c36f19c1c84cd6ffd16 c00d603103dcee52c4478119494202e8 fd8eef40df7d af17 ff53bade17df5d4e793073ce9d7579fa 53c15671c60a4b731c55b4a441c0bde2
          5df5b31807e258b0 a8c016e51ef4a343 d3a628ed988620f0 c47783995f72 58c433ff7a7082acd424220f2b67c556 21a8c1f929702adb3e738488b9f5c5da 30f1197061c1
        fec86ba6eb707ed08905757b1bb44b8f 9f7c8d021accf4db213ccff0c7f71a6a 9d0277595ffc 725c dbc59adcb6f9a0ef735477b7fadf8374 1006020f0a478bf6b699f15c062e42b3
          9cabc3e99baf7281 95814ba2b3044324 8011c48c0c214ed2 33484dc2136b 5dbdbb2954e8f3cde665b046179a5098 59a92d3b476a0443487055cf88b2307b deacdd848cc6
        9e5944aea94b81165c82fbf9f32db751 ce83dbc54ac0274a157c17f80d017bd6 0b604a81eca8 9e09 223014c5806694c007ca1eeef57f004f a64a507ae1a2a98bb88eb4210135dc87
          74a58220cba84c49 ac2cc74a96871837 f365cd683cd92e96 f0b9c08ad02e e203edb3971574f5a94b0d61b816345d 0c4524adeac041c4dd830d20854fc46b 6085a86c6f63
        4ab1deb05ca6ceb051fc98e77d026a84 74b0cd6031a1c8339b2b6ce2b8c4a186 e880a1b580b6 9f07 2d16c5cd1fdf6b22383584e3bef2a8d8 dcf07cbd51855290b92a07a9891e523e
          49e785dd12626ef2 9e85790336bb3fa2 5860fc1bce351e7e 31e11a609118 7657766b373d1c2138f307e3de9242f9 1c42e960d89b8fa99f2744e0708ccb53 fe2555e54aa9
        6c38a116ac280c454f59332ee35c8c4f ee6466bc96202c5a557abbeff8babf63 414b98222181 4464 1ba00a1a7c6700ac8c3ff3e96ad08725 3803ef5363b947c6aaa225e58fae3934
          078adfb488241a57 80246b8d0186bcf1 16c8233f05a0ac28 45b0f69ab06c 3f8c7587fe8e4b233af676aede30ba3b a7466cc1e6b2a1337d49d3b66e95d7b4 1f53cd2b1113
    ";

    #[test]
    fn ts35208_test_sets() {
        let f: Vec<&str> = SETS.split_whitespace().collect();
        assert_eq!(f.len(), 6 * 13);
        for s in f.chunks(13) {
            let k: [u8; 16] = h(s[0]);
            let rand: [u8; 16] = h(s[1]);
            let mut p = AkaParams { klen: 16, ..Default::default() };
            p.k[..16].copy_from_slice(&k);
            let oc = opc(&k, &h(s[4]));
            assert_eq!(oc, h::<16>(s[5]));
            p.opc[..16].copy_from_slice(&oc);
            default_constants(&mut p);
            let (mac_a, mac_s) = f1(&p, &rand, &h(s[2]), &h(s[3]));
            assert_eq!(mac_a, h::<8>(s[6]));
            assert_eq!(mac_s, h::<8>(s[7]));
            let o = f2345(&p, &rand);
            assert_eq!(o.res, h::<8>(s[8]));
            assert_eq!(o.ak, h::<6>(s[9]));
            assert_eq!(o.ck, h::<16>(s[10]));
            assert_eq!(o.ik, h::<16>(s[11]));
            assert_eq!(o.ak_s, h::<6>(s[12]));
        }
    }

    #[test]
    fn rotation() {
        let x: [u8; 16] = core::array::from_fn(|i| (i as u8).wrapping_mul(37).wrapping_add(1));
        let v = u128::from_be_bytes(x);
        for r in [0u8, 1, 7, 8, 9, 63, 64, 100, 127, 128, 200] {
            assert_eq!(u128::from_be_bytes(rot128(&x, r)), v.rotate_left(u32::from(r & 127)), "r={r}");
        }
    }

    /// Outputs of the C firmware's MILENAGE (f1, f2345) for random K, OPc,
    /// RAND, SQN, AMF and r/c constants (testdata/milenage/random.txt, made
    /// with the C library by testdata/gen_c_vectors.py).
    #[test]
    fn differential_c() {
        let txt = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/milenage/random.txt"));
        let mut n = 0;
        for line in txt.lines().filter(|l| !l.is_empty() && !l.starts_with('#')) {
            let f: Vec<Vec<u8>> = line.split(' ').map(|x| hex::decode(x).unwrap()).collect();
            let mut p = AkaParams { klen: 16, ..Default::default() };
            p.k[..16].copy_from_slice(&f[0]);
            p.opc[..16].copy_from_slice(&f[1]);
            p.r.copy_from_slice(&f[2]);
            for i in 0..5 {
                p.c[i].copy_from_slice(&f[3][16 * i..16 * (i + 1)]);
            }
            let rand: [u8; 16] = f[4].clone().try_into().unwrap();
            let (a, s) = f1(&p, &rand, &f[5].clone().try_into().unwrap(), &f[6].clone().try_into().unwrap());
            assert_eq!((&a[..], &s[..]), (&f[7][..], &f[8][..]), "{line}");
            let o = f2345(&p, &rand);
            assert_eq!(
                (&o.res[..], &o.ck[..], &o.ik[..], &o.ak[..], &o.ak_s[..]),
                (&f[9][..], &f[10][..], &f[11][..], &f[12][..], &f[13][..]),
                "{line}"
            );
            n += 1;
        }
        assert!(n >= 50);
    }
}

//! The dummy profile: the profile package the card presents while no profile
//! is enabled (the board menu on), so that a phone finds a USIM, sends its
//! TERMINAL PROFILE and offers the menu (switch profile, Bluetooth).  It is
//! freeEUICC's fallback profile ([`freeeuicc::extension::FallbackProfile`]):
//! the package of `dummy_upp.rs` (tools/gen_dummy_profile.py) with the
//! board's ICCID and IMSI written into it.

use alloc::string::String;
use alloc::vec::Vec;

use freeeuicc::extension::{FallbackProfile, FileContent};

use super::dummy_upp::DUMMY_UPP;
use super::Board;
use crate::crypto;
use crate::platform::board;

/// EF.ICCID (TS 102 221 13.2), EF.DIR (13.1); EF.IMSI and EF.ACC of the USIM
/// (TS 31.102 4.2.2, 4.2.15).
const EF_ICCID: u16 = 0x2FE2;
const EF_DIR: u16 = 0x2F00;
const EF_IMSI: u16 = 0x6F07;
const EF_ACC: u16 = 0x6F78;
/// the USIM's AID (RID A000000087, application code 1002)
const USIM_AID: [u8; 7] = [0xA0, 0x00, 0x00, 0x00, 0x87, 0x10, 0x02];
/// EF.IMSI: its length octet (8: 15 digits) and the first digit's low nibble:
/// odd parity, type IMSI
const IMSI_LEN: u8 = 8;
const IMSI_ODD_TYPE: u8 = 0x9;
/// a BCD nibble of no digit
const BCD_FILLER: u8 = 0xF;
/// The package's EF.DIR: 4 records of 33 bytes, the USIM's first (its ISIM and
/// CSIM records came from the template, without their applications: a phone
/// selecting that ISIM would get '6A82'), and the USIM's record.
const DIR_RECORDS: usize = 4;
const DIR_RECORD_LEN: usize = 33;
const DIR_USIM: [u8; 22] = [
    0x61, 0x14, 0x4F, 0x0C, 0xA0, 0x00, 0x00, 0x00, 0x87, 0x10, 0x02, 0xFF, 0x49, 0xFF, 0x05, 0x89, 0x50, 0x04, b'U',
    b'S', b'I', b'M',
];

/// The dummy profile's ICCID (19 digits) and IMSI (15 digits), fixed per
/// board: digits from HMAC-SHA256 keyed with the MAC.  ICCID 89999, 13 digits
/// and the Luhn digit; IMSI 001 01 (the test PLMN, which phones treat as a
/// public network, unlike MCC 999) and 10 digits.  No network has its key: a
/// test network rejects it as an unknown subscriber.
pub(crate) fn dummy_ids() -> (String, String) {
    const LABEL: &[u8] = b"esp32-euicc dummy profile ICCID/IMSI";
    const ICCID_PREFIX: &[u8; 5] = b"89999";
    const IMSI_PLMN: &[u8; 5] = b"00101";
    let mut device = board().device_id();
    let h = crypto::hmac_sha256(&device.mac, LABEL, &[]);
    let mut a = u64::from_be_bytes(h[..8].try_into().unwrap_or_default());
    let mut b = u64::from_be_bytes(h[8..16].try_into().unwrap_or_default());
    let mut iccid = [0u8; 19];
    iccid[..ICCID_PREFIX.len()].copy_from_slice(ICCID_PREFIX);
    for d in iccid[ICCID_PREFIX.len()..18].iter_mut() {
        *d = b'0' + (a % 10) as u8;
        a /= 10;
    }
    iccid[18] = luhn_digit(&iccid[..18]);
    let mut imsi = [0u8; 15];
    imsi[..IMSI_PLMN.len()].copy_from_slice(IMSI_PLMN);
    for d in imsi[IMSI_PLMN.len()..].iter_mut() {
        *d = b'0' + (b % 10) as u8;
        b /= 10;
    }
    if let Some(uid) = device.unique_id.as_mut() {
        uid.fill(0);
    }
    core::hint::black_box(&mut device);
    // digits only: valid UTF-8
    (iccid.iter().map(|&c| c as char).collect(), imsi.iter().map(|&c| c as char).collect())
}

/// The Luhn check digit of a digit string (ISO/IEC 7812-1): every second
/// digit from the right doubled.
fn luhn_digit(digits: &[u8]) -> u8 {
    let mut sum = 0u32;
    for (i, &c) in digits.iter().rev().enumerate() {
        let d = u32::from(c - b'0');
        sum += if i % 2 == 0 { (2 * d) / 10 + (2 * d) % 10 } else { d };
    }
    b'0' + ((10 - sum % 10) % 10) as u8
}

/// The dummy profile's files personalized with the board's ICCID and IMSI.
fn files() -> Vec<FileContent> {
    let (iccid, imsi) = dummy_ids();
    let (iccid, imsi) = (iccid.as_bytes(), imsi.as_bytes());
    let digit = |c: u8| c - b'0';
    let usim = Some(USIM_AID.to_vec());
    // EF.ICCID: BCD, swapped nibbles, F padded
    let iccid_bcd: Vec<u8> = iccid
        .chunks(2)
        .map(|p| {
            let hi = p.get(1).map_or(BCD_FILLER, |&c| digit(c));
            hi << 4 | digit(p[0])
        })
        .collect();
    let mut imsi_ef = Vec::from([IMSI_LEN, digit(imsi[0]) << 4 | IMSI_ODD_TYPE]);
    for i in 1..usize::from(IMSI_LEN) {
        imsi_ef.push(digit(imsi[2 * i]) << 4 | digit(imsi[2 * i - 1]));
    }
    // EF.ACC: the access class is the last IMSI digit
    let acc: u16 = 1 << digit(imsi[imsi.len() - 1]);
    let mut files = Vec::from([
        FileContent { adf: None, fid: EF_ICCID, content: iccid_bcd },
        FileContent { adf: usim.clone(), fid: EF_IMSI, content: imsi_ef },
        FileContent { adf: usim, fid: EF_ACC, content: acc.to_be_bytes().to_vec() },
    ]);
    // EF.DIR: only the USIM is there (the C firmware's recorded vectors kept the
    // template's records)
    if !freeeuicc::c_compat() {
        let mut dir = alloc::vec![0xFF; DIR_RECORDS * DIR_RECORD_LEN];
        dir[..DIR_USIM.len()].copy_from_slice(&DIR_USIM);
        files.push(FileContent { adf: None, fid: EF_DIR, content: dir });
    }
    files
}

impl Board {
    /// The fallback profile of the card: the dummy profile while it is wanted
    /// ([`Board::dummy_profile_wanted`]), else none.
    pub(crate) fn fallback_profile(&self) -> Option<FallbackProfile> {
        self.dummy_profile_wanted().then(|| FallbackProfile { package: DUMMY_UPP[..].into(), files: files() })
    }
}

//! GET IDENTITY (3GPP TS 31.102 7.5): SUCI calculation by the USIM.
//!
//! The "default USIM NAA SUCI calculation system application" of SAIP Annex
//! E: available when services n°124 and n°125 are in EF.UST.  Parameters:
//!   - DF.SAIP (5FD0) / EF.SUCI_Calc_Info_USIM (4F01): protection scheme
//!     list (A0: scheme id, key index pairs, highest priority first) and the
//!     home network public keys (A1: 80 identifier, 81 key);
//!   - DF.5GS (5FC0) / EF.Routing_Indicator (4F0A);
//!   - EF.IMSI and EF.AD (length of the MNC).
//!
//! The SUCI is coded as TS 24.501 9.11.3.4 from octet 4 (SUPI format / type
//! of identity), inside the SUCI TLV data object 'A1'.  Schemes: null,
//! profile A (X25519) and profile B (P-256), TS 33.501 Annex C.

use alloc::vec::Vec;

use crate::apdu::{CmdResult, Response, Sw};
use crate::uicc::fs::{FileType, NodeId};
use crate::uicc::naa::{fid::UST, ServiceTable};
use crate::{crypto, Euicc};

/// The EFs and DFs of the SUCI calculation.
mod fid {
    /// EF.IMSI (TS 31.102 4.2.2)
    pub(super) const IMSI: u16 = 0x6F07;
    /// EF.AD, administrative data (TS 31.102 4.2.18)
    pub(super) const AD: u16 = 0x6FAD;
    /// DF.SAIP (SAIP Annex E)
    pub(super) const DF_SAIP: u16 = 0x5FD0;
    /// EF.SUCI_Calc_Info_USIM in DF.SAIP
    pub(super) const SUCI_CALC_INFO: u16 = 0x4F01;
    /// DF.5GS (TS 31.102 4.4.11)
    pub(super) const DF_5GS: u16 = 0x5FC0;
    /// EF.Routing_Indicator in DF.5GS (TS 31.102 4.4.11.11)
    pub(super) const ROUTING_INDICATOR: u16 = 0x4F0A;
}

/// The EF.UST services of the SUCI calculation (TS 31.102 4.2.8).
mod service {
    /// n°124: subscription identifier privacy support
    pub(super) const SUBSCRIPTION_PRIVACY: usize = 124;
    /// n°125: SUCI calculation by the USIM
    pub(super) const SUCI_BY_USIM: usize = 125;
    /// n°130: a SUPI that is no IMSI (NAI)
    pub(super) const NON_IMSI_SUPI: usize = 130;
}

/// The AID prefix of a USIM (TS 31.102 Annex A: 3GPP RID, application code '1002').
const USIM_AID: [u8; 7] = [0xA0, 0x00, 0x00, 0x00, 0x87, 0x10, 0x02];
/// GET IDENTITY P2: the SUCI context (TS 31.102 7.5.1).
const CONTEXT_SUCI: u8 = 0x01;
/// The SUCI TLV data object of the answer.
const SUCI_TAG: u8 = 0xA1;
/// The longest SUCI (the scheme output is limited to the rest).
const SUCI_MAX: usize = 96;
/// TS 24.501 9.11.3.4 octet 4: SUPI format IMSI, type of identity SUCI.
const SUPI_IMSI_TYPE_SUCI: u8 = 0x01;
/// The filler of a BCD digit.
const BCD_FILLER: u8 = 0x0F;
/// The MSIN of the scheme input: at most 8 bytes of BCD.
const MSIN_MAX: usize = 8;

/// '6985': the parameters of the calculation are missing or malformed
/// (SAIP Annex E, 12.2).
const NO_SUCI: Sw = Sw::CONDITIONS_NOT_SATISFIED;

/// A SUCI protection scheme (TS 33.501 Annex C).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Scheme {
    Null = 0,
    /// ECIES profile A: X25519
    ProfileA = 1,
    /// ECIES profile B: P-256
    ProfileB = 2,
}

impl Scheme {
    fn from_u8(id: u8) -> Option<Scheme> {
        match id {
            0 => Some(Scheme::Null),
            1 => Some(Scheme::ProfileA),
            2 => Some(Scheme::ProfileB),
            _ => None,
        }
    }

    /// Its ECIES profile (none for the null scheme).
    fn ecies_profile(self) -> Option<crypto::EciesProfile> {
        match self {
            Scheme::Null => None,
            Scheme::ProfileA => Some(crypto::EciesProfile::A),
            Scheme::ProfileB => Some(crypto::EciesProfile::B),
        }
    }

    /// The length of its home network public key: X25519, P-256 uncompressed (SAIP 12.2).
    fn key_len(self) -> usize {
        match self {
            Scheme::Null => 0,
            Scheme::ProfileA => 32,
            Scheme::ProfileB => 65,
        }
    }
}

/// The data objects of EF.SUCI_Calc_Info_USIM.
#[derive(Debug, Default, PartialEq, Eq)]
struct CalcInfo<'a> {
    /// 'A0': the protection scheme list (scheme id, key index pairs)
    schemes: Option<&'a [u8]>,
    /// 'A1': the home network public key list
    keys: Option<&'a [u8]>,
}

impl<'a> CalcInfo<'a> {
    const SCHEMES: u8 = 0xA0;
    const KEYS: u8 = 0xA1;
    /// The end of the data objects: what follows is padding, or what a
    /// shorter UPDATE BINARY left of the previous contents.
    const END: u8 = 0xFF;

    /// The data objects of the EF; an error if the framing is broken (not
    /// "absent": SAIP 12.2).
    fn parse(p: &'a [u8]) -> Result<CalcInfo<'a>, Sw> {
        let len = p.len();
        let mut o = 0;
        let mut info = CalcInfo::default();
        while o < len && p[o] != Self::END {
            // a BER length: short, or '81' / '82' and one / two bytes
            let (tag, h, l) = match p.get(o + 1).copied().ok_or(NO_SUCI)? {
                l @ 0..=0x7F => (p[o], 2, l as usize),
                0x81 => (p[o], 3, *p.get(o + 2).ok_or(NO_SUCI)? as usize),
                // a key list over 255 bytes (e.g. four Profile B keys: 4 x 70 = 280)
                0x82 => {
                    let l = p.get(o + 2..o + 4).ok_or(NO_SUCI)?;
                    (p[o], 4, (l[0] as usize) << 8 | l[1] as usize)
                }
                _ => return Err(NO_SUCI),
            };
            let v = p.get(o + h..o + h + l).ok_or(NO_SUCI)?;
            match tag {
                Self::SCHEMES if info.schemes.is_none() => info.schemes = Some(v),
                Self::KEYS if info.keys.is_none() => info.keys = Some(v),
                _ => {}
            }
            o += h + l;
        }
        Ok(info)
    }
}

/// The identifier ('80', one byte) and the key ('81') of a home network
/// public key list entry.
const KEY_ID: u8 = 0x80;
const KEY: u8 = 0x81;

/// Home network public key `index` (from 1) of the key list: its identifier
/// and its key, None if the list has fewer; an error if the list is malformed
/// (every identifier is followed by its key).
fn home_network_key(keys: &[u8], index: usize) -> Result<Option<(u8, &[u8])>, Sw> {
    let kl = keys.len();
    let (mut o, mut n) = (0usize, 0usize);
    let mut prev = KEY;
    let (mut id, mut key) = (None, None);
    while o < kl {
        // a BER length: short, or '81' and one byte
        let (h, l) = match *keys.get(o + 1).ok_or(NO_SUCI)? {
            0x81 if o + 3 <= kl => (3, keys[o + 2] as usize),
            l @ 0..=0x7F => (2, l as usize),
            _ => return Err(NO_SUCI),
        };
        let v = keys.get(o + h..o + h + l).ok_or(NO_SUCI)?;
        let t = keys[o];
        if (t != KEY_ID && t != KEY) || t == prev || (t == KEY_ID && l != 1) || (t == KEY && l == 0) {
            return Err(NO_SUCI);
        }
        if t == KEY_ID {
            n += 1;
            if n == index {
                id = Some(v[0]);
            }
        } else if n == index {
            key = Some(v);
        }
        prev = t;
        o += h + l;
    }
    if prev != KEY {
        return Err(NO_SUCI); // an identifier without its key
    }
    Ok(id.zip(key))
}

/// The IMSI digits of EF.IMSI (None if it holds no valid IMSI).
fn imsi_digits(ef: &[u8]) -> Option<Vec<u8>> {
    /// b3..b1 of the first byte: the type of identity ...
    const TYPE_MASK: u8 = 0x07;
    /// ... IMSI
    const IMSI_TYPE: u8 = 0x01;
    /// b4 of the first byte: an odd number of digits
    const ODD: u8 = 0x08;
    let n = *ef.first()? as usize;
    let first = *ef.get(1)?;
    if !(1..=8).contains(&n) || ef.len() < n + 1 || first & TYPE_MASK != IMSI_TYPE {
        return None;
    }
    let mut digits = Vec::with_capacity(2 * n);
    digits.push(first >> 4);
    for &b in &ef[2..=n] {
        digits.push(b & 0x0F);
        digits.push(b >> 4);
    }
    if first & ODD == 0 {
        digits.pop(); // an even number of digits: the last nibble is the 'F' filler
    }
    digits.iter().all(|&d| d <= 9).then_some(digits)
}

/// EF.Routing_Indicator: 1 to 4 decimal digits, 'F' fillers after them (TS 31.102 4.4.11.11)
fn is_routing_indicator(ri: &[u8; 2]) -> bool {
    let d = [ri[0] & 0x0F, ri[0] >> 4, ri[1] & 0x0F, ri[1] >> 4];
    let mut filler = false;
    for &x in &d {
        if x == BCD_FILLER {
            filler = true;
        } else if x > 9 || filler {
            return false;
        }
    }
    d[0] != BCD_FILLER
}

impl Euicc {
    /// The content of the EF `fid` of DF `parent` (None if absent or deactivated).
    fn ef_content(&self, parent: Option<NodeId>, fid: u16) -> Option<&[u8]> {
        let f = self.fs.find_child(parent?, fid)?;
        if self.fs.is_df(f) || self.fs[f].is_deactivated() {
            return None;
        }
        Some(self.fs.content(f))
    }

    /// The answer of a SUCI calculator applet registered for the USIM (TS
    /// 31.130 uicc.usim.suci); None if none is registered.
    fn applet_suci(&mut self, usim_aid: &[u8], omax: usize) -> Option<CmdResult> {
        // Err: it cannot run now, or it gave no valid SUCI
        self.jc_suci_get(usim_aid, omax).transpose().map(|r| r.map(Response::ok))
    }

    /// GET IDENTITY (INS 78, TS 31.102 7.5) on the USIM `adf`: the SUCI.
    pub(crate) fn get_identity(&mut self, adf: NodeId, p1: u8, p2: u8, lc: usize, omax: usize) -> CmdResult {
        let usim = self.fs.node(adf).copied().ok_or(Sw::INS_NOT_SUPPORTED)?;
        if usim.typ != FileType::Adf || !usim.aid_starts_with(&USIM_AID) {
            return Err(Sw::INS_NOT_SUPPORTED); // a USIM command
        }
        if p1 != 0x00 {
            return Err(Sw::INCORRECT_P1P2);
        }
        if p2 != CONTEXT_SUCI {
            return Err(Sw::INCORRECT_P1P2); // SUCI 5G NSWO and RFU contexts
        }
        if lc != 0 {
            return Err(Sw::WRONG_LENGTH);
        }

        let ust = self.ef_content(Some(adf), UST).map(<[u8]>::to_vec).ok_or(NO_SUCI)?;
        let ust = ServiceTable(&ust);
        if !ust.has(service::SUBSCRIPTION_PRIVACY) || !ust.has(service::SUCI_BY_USIM) {
            return Err(NO_SUCI);
        }
        // an applet registered on the SUCI interface (TS 31.130 uicc.usim.suci) first;
        // when it cannot answer, no identity (never the USIM's own, possibly null-scheme, one)
        if let Some(answer) = self.applet_suci(usim.aid(), omax) {
            return answer;
        }
        if ust.has(service::NON_IMSI_SUPI) {
            return Err(NO_SUCI); // non-IMSI SUPI (NAI): not supported
        }
        let suci = self.calculate_suci(adf)?;
        if suci.len() + 2 > omax {
            return Err(Sw::WRONG_LENGTH);
        }
        let mut r = Vec::with_capacity(suci.len() + 2);
        r.push(SUCI_TAG);
        r.push(suci.len() as u8);
        r.extend_from_slice(&suci);
        Ok(Response::ok(r))
    }

    /// The SUCI of the USIM `adf` (TS 24.501 9.11.3.4 from octet 4).
    fn calculate_suci(&self, adf: NodeId) -> Result<Vec<u8>, Sw> {
        /// EF.AD byte 4, b4..b1: the length of the MNC
        const AD_MNC_LENGTH: usize = 3;
        let saip = self.fs.find_child(adf, fid::DF_SAIP);
        let df_5gs = self.fs.find_child(adf, fid::DF_5GS);
        let imsi = self.ef_content(Some(adf), fid::IMSI).and_then(imsi_digits);
        // SAIP Annex E: the parameters are in these EFs; without them, no calculation
        let ad = self.ef_content(Some(adf), fid::AD).ok_or(NO_SUCI)?;
        let ri = self.ef_content(df_5gs, fid::ROUTING_INDICATOR).ok_or(NO_SUCI)?;
        let calc = self.ef_content(saip, fid::SUCI_CALC_INFO).ok_or(NO_SUCI)?;
        let mnc_len = ad.get(AD_MNC_LENGTH).map_or(0, |&b| (b & 0x0F) as usize);
        let ri: &[u8; 2] = ri.first_chunk().ok_or(NO_SUCI)?;
        if !(2..=3).contains(&mnc_len) || !is_routing_indicator(ri) {
            return Err(NO_SUCI);
        }
        // MCC, MNC and at least one digit of MSIN
        let digits = imsi.filter(|d| d.len() > 3 + mnc_len).ok_or(NO_SUCI)?;

        // the protection scheme: the first one of the list this USIM supports
        let info = CalcInfo::parse(calc)?;
        let schemes = info.schemes.filter(|s| s.len() % 2 == 0).ok_or(NO_SUCI)?;
        let (mut scheme, index) = schemes.chunks(2).find_map(|s| Scheme::from_u8(s[0]).map(|scheme| (scheme, s[1] as usize))).ok_or(NO_SUCI)?; // no supported scheme
                                                                                                                                               // its home network public key: entry `index` of the key list
        let key = match info.keys {
            Some(keys) if scheme != Scheme::Null && index > 0 => home_network_key(keys, index)?,
            _ => None,
        };
        match key {
            None => scheme = Scheme::Null,                                      // no key entry for the scheme: null scheme (SAIP 12.2)
            Some((_, k)) if k.len() != scheme.key_len() => return Err(NO_SUCI), // B: uncompressed (SAIP 12.2)
            Some(_) => {}
        }

        // SUPI format IMSI / type SUCI, MCC / MNC, routing indicator, scheme, key id, scheme output
        let d = &digits;
        let mut suci = Vec::with_capacity(SUCI_MAX);
        suci.push(SUPI_IMSI_TYPE_SUCI);
        suci.push(d[1] << 4 | d[0]);
        suci.push((if mnc_len == 3 { d[5] } else { BCD_FILLER }) << 4 | d[2]);
        suci.push(d[4] << 4 | d[3]);
        suci.extend_from_slice(ri);
        suci.push(scheme as u8);
        suci.push(match (scheme, key) {
            (Scheme::Null, _) | (_, None) => 0x00,
            (_, Some((id, _))) => id,
        });
        // the scheme input: the MSIN in BCD, 'F' filler
        let msin_digits = &d[3 + mnc_len..];
        let mut msin = [0xFFu8; MSIN_MAX];
        for (i, &digit) in msin_digits.iter().enumerate() {
            let b = &mut msin[i / 2];
            *b = if i % 2 != 0 { (*b & 0x0F) | digit << 4 } else { BCD_FILLER << 4 | digit };
        }
        let msin_len = msin_digits.len().div_ceil(2);
        let output = match (scheme, key) {
            (Scheme::Null, _) | (_, None) => Ok(msin[..msin_len].to_vec()),
            (_, Some((_, k))) => scheme
                .ecies_profile()
                .and_then(|profile| crypto::suci_ecies(profile, k, &msin[..msin_len]))
                .filter(|so| so.len() <= SUCI_MAX - suci.len())
                .ok_or(NO_SUCI), // key not correctly formatted
        };
        msin.fill(0);
        core::hint::black_box(&mut msin);
        suci.extend_from_slice(&output?);
        Ok(suci)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn helpers() {
        // 001 01 0123456789: 15 digits (odd)
        let d = imsi_digits(&[0x08, 0x09, 0x10, 0x10, 0x10, 0x32, 0x54, 0x76, 0x98]).unwrap();
        assert_eq!(d, [0, 0, 1, 0, 1, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9]);
        assert_eq!(imsi_digits(&[0x08, 0x01, 0x10, 0x10, 0x10, 0x32, 0x54, 0x76, 0xF8]).map(|d| d.len()), Some(14));
        assert_eq!(imsi_digits(&[0x08, 0x09, 0x10, 0x10, 0x10, 0x32, 0x54, 0x76, 0xFA]), None);
        assert_eq!(imsi_digits(&[0x09, 0x09]), None);
        assert!(is_routing_indicator(&[0x10, 0x32]));
        assert!(is_routing_indicator(&[0xF0, 0xFF]));
        assert!(!is_routing_indicator(&[0xFF, 0xFF]));
        assert!(!is_routing_indicator(&[0xF0, 0xF1]));
        assert!(!is_routing_indicator(&[0x1A, 0xFF]));
        assert_eq!(CalcInfo::parse(&[0xA0, 0x02, 0x01, 0x01, 0xA1, 0x00, 0xFF]), Ok(CalcInfo { schemes: Some(&[1u8, 1][..]), keys: Some(&[][..]) }));
        assert_eq!(CalcInfo::parse(&[0xA0, 0x82, 0x01, 0x01]), Err(NO_SUCI));
        // a two-byte length (a key list over 255 bytes)
        let mut big = std::vec![0xA1, 0x82, 0x01, 0x18];
        big.extend(core::iter::repeat_n(0x5A, 0x118));
        big.push(0xFF);
        assert_eq!(CalcInfo::parse(&big).map(|c| (c.schemes.is_none(), c.keys.map(|v| v.len()))), Ok((true, Some(0x118))));
        assert_eq!(CalcInfo::parse(&[0xA0, 0x05, 0x01]), Err(NO_SUCI));
        assert_eq!(CalcInfo::parse(&[0xFF, 0xA0]), Ok(CalcInfo::default()));
        assert!(ServiceTable(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x18]).has(service::SUBSCRIPTION_PRIVACY));
        assert!(!ServiceTable(&[0xFF]).has(service::SUBSCRIPTION_PRIVACY));
    }

    #[test]
    fn key_list() {
        let keys = [0x80, 0x01, 0x07, 0x81, 0x02, 0xAA, 0xBB, 0x80, 0x01, 0x09, 0x81, 0x01, 0xCC];
        assert_eq!(home_network_key(&keys, 1), Ok(Some((7, &[0xAA, 0xBB][..]))));
        assert_eq!(home_network_key(&keys, 2), Ok(Some((9, &[0xCC][..]))));
        assert_eq!(home_network_key(&keys, 3), Ok(None));
        assert_eq!(home_network_key(&keys[..10], 1), Err(NO_SUCI)); // an identifier without its key
        assert_eq!(home_network_key(&[0x81, 0x01, 0xAA], 1), Err(NO_SUCI)); // a key first
        assert_eq!(home_network_key(&[0x80, 0x02, 0x01, 0x02, 0x81, 0x01, 0xAA], 1), Err(NO_SUCI));
        assert_eq!(home_network_key(&[0x80, 0x01, 0x01, 0x81, 0x81, 0x01, 0xAA], 1), Ok(Some((1, &[0xAA][..]))));
        assert_eq!(home_network_key(&[0x80, 0x01, 0x01, 0x81, 0x81], 1), Err(NO_SUCI));
    }
}

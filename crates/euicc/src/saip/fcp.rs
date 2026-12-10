//! A file's FCP as a profile package gives it (SAIP 8.3.2, the `Fcp` of a
//! File or of a GenericFileManagement createFCP; TS 102 222 6.3), and the
//! initial content of an EF.

use crate::tlv::{Tag, Tlv};
use crate::uicc::fs::{tag, ArrRef, LifeCycle};

/// Special file information (TS 102 222 6.3), b7: readable and updatable when
/// deactivated.
pub(super) const SPECIAL_RW_DEACTIVATED: u8 = 0x40;

/// The FCP of a file in a package.
#[derive(Clone, Copy, Default)]
pub(super) struct Fcp<'a> {
    /// the file descriptor (1 to 4 bytes)
    pub(super) descriptor: Option<&'a [u8]>,
    pub(super) fid: Option<u16>,
    /// the AID of an ADF (at most 16 bytes)
    pub(super) aid: Option<&'a [u8]>,
    pub(super) life_cycle: LifeCycle,
    /// the security attributes (1 to 3 bytes)
    pub(super) arr: Option<ArrRef>,
    pub(super) size: Option<u32>,
    /// a PIN status template, or a list of key references
    pub(super) pin_status: Option<&'a [u8]>,
    /// the short file identifier (0: none)
    pub(super) sfi: Option<u8>,
    /// the content's fill or repeat pattern
    pub(super) fill: Option<InitialContent<'a>>,
    /// the path of the file this one is a link to
    pub(super) link: Option<&'a [u8]>,
    /// the special file information (0: none)
    pub(super) special: u8,
}

/// An FCP that the SAIP `Fcp` (8.3.2) does not allow: a field of a size
/// outside its constraint, a field given twice, or a truncated data object.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct InvalidFcp;

impl core::fmt::Display for InvalidFcp {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("invalid FCP")
    }
}

/// The fields of the SAIP `Fcp`, each at most once in an FCP.
const FIELDS: [Tag; 10] = [
    tag::FILE_DESCRIPTOR,
    tag::FILE_ID,
    tag::DF_NAME,
    tag::LIFE_CYCLE,
    tag::SECURITY_ATTRIBUTES,
    tag::FILE_SIZE,
    tag::PIN_STATUS,
    tag::SFI,
    tag::PROPRIETARY,
    tag::LINK_PATH,
];

/// The sizes the SAIP `Fcp` allows: fileDescriptor SIZE(2..4), fileID SIZE(2),
/// dfName an ApplicationIdentifier SIZE(5..16), lcsi SIZE(1),
/// securityAttributesReferenced SIZE(1..3), shortEFID SIZE(0..1).
const DESCRIPTOR_SIZES: core::ops::RangeInclusive<usize> = 2..=4;
pub(super) const AID_SIZES: core::ops::RangeInclusive<usize> = 5..=16;
const ARR_SIZES: core::ops::RangeInclusive<usize> = 1..=3;
const SFI_SIZE_MAX: usize = 1;
/// efFileSize: on the minimum number of octets, so a size of the 4 bytes
/// of a `u32` at most.
const FILE_SIZE_SIZES: core::ops::RangeInclusive<usize> = 1..=4;

impl<'a> Fcp<'a> {
    /// The FCP `f`: its fields, the defaults for those not given.  An FCP
    /// the SAIP `Fcp` does not allow is an error, except for the C vectors
    /// ([`crate::c_compat`]): the C core read such a field leniently (a
    /// field of a wrong size ignored, or its first bytes used; the last of
    /// two fields; the fields before a truncated one).
    pub(super) fn parse(f: &Tlv<'a>) -> Result<Fcp<'a>, InvalidFcp> {
        let mut o = Fcp { life_cycle: LifeCycle::ACTIVATED, ..Fcp::default() };
        let mut valid = true;
        let mut seen = 0u16; // a bit per field of FIELDS
        let mut fields = f.children();
        for t in fields.by_ref() {
            if let Some(i) = FIELDS.iter().position(|&x| x == t.tag) {
                valid &= seen & (1 << i) == 0;
                seen |= 1 << i;
            }
            let n = t.len();
            match t.tag {
                tag::FILE_DESCRIPTOR => {
                    valid &= DESCRIPTOR_SIZES.contains(&n);
                    o.descriptor = (1..=4).contains(&n).then_some(t.val);
                }
                tag::FILE_ID => match *t.val {
                    [hi, lo] => o.fid = Some(u16::from_be_bytes([hi, lo])),
                    _ => valid = false,
                },
                tag::DF_NAME => {
                    valid &= AID_SIZES.contains(&n);
                    if n <= *AID_SIZES.end() {
                        o.aid = Some(t.val);
                    }
                }
                tag::LIFE_CYCLE => match *t.val {
                    [lcsi] => o.life_cycle = LifeCycle(lcsi),
                    _ => valid = false,
                },
                tag::SECURITY_ATTRIBUTES => {
                    valid &= ARR_SIZES.contains(&n);
                    if ARR_SIZES.contains(&n) {
                        o.arr = ArrRef::from_bytes(t.val);
                    }
                }
                tag::FILE_SIZE => {
                    valid &= FILE_SIZE_SIZES.contains(&n);
                    o.size = Some(t.val.iter().take(4).fold(0u32, |v, &b| v << 8 | u32::from(b)));
                }
                tag::PIN_STATUS => o.pin_status = Some(t.val),
                tag::SFI => {
                    valid &= n <= SFI_SIZE_MAX;
                    o.sfi = Some(t.val.first().map_or(0, |&b| b >> 3));
                }
                tag::PROPRIETARY => {
                    if let Some(p) = t.find(tag::SPECIAL_FILE_INFO).filter(|p| p.len() == 1) {
                        o.special = p.val[0];
                    }
                    if let Some(p) = t.find(tag::FILL_PATTERN).filter(|p| !p.is_empty()) {
                        o.fill = Some(InitialContent::Fill(p.val));
                    } else if let Some(p) = t.find(tag::REPEAT_PATTERN).filter(|p| !p.is_empty()) {
                        o.fill = Some(InitialContent::Repeat(p.val));
                    }
                }
                tag::LINK_PATH => o.link = Some(t.val),
                _ => {}
            }
        }
        valid &= !fields.failed();
        if valid || !super::strict() {
            Ok(o)
        } else {
            Err(InvalidFcp)
        }
    }
}

/// The longest prefix or suffix of a default value.
const PATTERN_MAX: usize = 64;

/// The bytes of a hex string, up to the first character that is no hex
/// digit (or [`PATTERN_MAX`] bytes).
#[derive(Clone, Copy, Debug)]
pub(super) struct HexBytes {
    bytes: [u8; PATTERN_MAX],
    len: usize,
}

impl HexBytes {
    pub(super) fn parse(s: &[u8]) -> HexBytes {
        let digit = |c: u8| (c as char).to_digit(16).map(|d| d as u8);
        let mut h = HexBytes { bytes: [0; PATTERN_MAX], len: 0 };
        for (pair, b) in s.chunks_exact(2).zip(h.bytes.iter_mut()) {
            let (Some(hi), Some(lo)) = (digit(pair[0]), digit(pair[1])) else { break };
            *b = hi << 4 | lo;
            h.len += 1;
        }
        h
    }

    pub(super) fn as_slice(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

/// The default value of a template's file (SAIP 9): "FF...FF" (a byte to the
/// end), "07FF...FF" (a prefix, then its last byte to the end), "0102...0304"
/// (a prefix, its last byte, a suffix), or a plain value (then 'FF'), with
/// `repeat` a pattern repeated over the file.
#[derive(Clone, Copy, Debug)]
pub(super) struct DefaultValue {
    prefix: HexBytes,
    /// after "...": the bytes at the end
    suffix: Option<HexBytes>,
    repeat: bool,
}

impl DefaultValue {
    const ELLIPSIS: &'static [u8] = b"...";

    pub(super) fn parse(pattern: &str, repeat: bool) -> DefaultValue {
        let p = pattern.as_bytes();
        match p.windows(Self::ELLIPSIS.len()).position(|w| w == Self::ELLIPSIS) {
            Some(d) => DefaultValue {
                prefix: HexBytes::parse(&p[..d]),
                suffix: Some(HexBytes::parse(&p[d + Self::ELLIPSIS.len()..])),
                repeat,
            },
            None => DefaultValue { prefix: HexBytes::parse(p), suffix: None, repeat },
        }
    }

    /// Byte `i` of content of `len` bytes.
    fn byte(&self, i: usize, len: usize) -> u8 {
        const UNSET: u8 = 0xFF;
        let pre = self.prefix.as_slice();
        let Some(&filler) = pre.last() else { return UNSET };
        match (self.suffix, pre.get(i)) {
            (None, _) if self.repeat => pre[i % pre.len()],
            (_, Some(&b)) => b,
            (None, None) => UNSET,
            (Some(suf), None) => {
                let suf = suf.as_slice();
                let fill_end = len.saturating_sub(suf.len());
                if i < fill_end {
                    filler
                } else {
                    suf.get(i - pre.len().max(fill_end)).copied().unwrap_or(UNSET)
                }
            }
        }
    }
}

/// The initial content of an EF (or of each record).
#[derive(Clone, Copy, Debug)]
pub(super) enum InitialContent<'a> {
    /// a fill pattern (TS 102 222 6.3): the bytes, then the last one to the end
    Fill(&'a [u8]),
    /// a repeat pattern: the bytes repeated
    Repeat(&'a [u8]),
    /// a template's default value
    Default(DefaultValue),
}

impl InitialContent<'_> {
    /// Byte `i` of content of `len` bytes.
    fn byte(&self, i: usize, len: usize) -> u8 {
        // (a package's patterns are not empty)
        let b = match self {
            InitialContent::Fill(p) => p.get(i).or(p.last()),
            InitialContent::Repeat(p) => p.get(i % p.len().max(1)),
            InitialContent::Default(v) => return v.byte(i, len),
        };
        b.copied().unwrap_or(0xFF)
    }

    /// Write the content over `content`.
    pub(super) fn fill(&self, content: &mut [u8]) {
        let len = content.len();
        for (i, b) in content.iter_mut().enumerate() {
            *b = self.byte(i, len);
        }
    }
}

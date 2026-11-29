//! Minimal BER-TLV parser and DER builder (ITU-T X.690).
//!
//! A [`Tag`] is its identifier octets as one number (`Tag(0xBF20)`,
//! `Tag(0x5F37)`, `Tag(0x80)`); lengths up to 3 bytes (16 MB).

use alloc::vec::Vec;
use core::fmt;

/// A BER-TLV tag: its identifier octets (at most 4) as one big-endian number.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct Tag(pub(crate) u32);

impl Tag {
    /// The number of identifier octets.
    pub(crate) const fn size(self) -> usize {
        match self.0 {
            0..=0xFF => 1,
            0x100..=0xFFFF => 2,
            0x1_0000..=0xFF_FFFF => 3,
            _ => 4,
        }
    }

    /// Append the identifier octets to `out`.
    pub(crate) fn encode(self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.0.to_be_bytes()[4 - self.size()..]);
    }
}

impl fmt::Debug for Tag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Tag({:#X})", self.0)
    }
}

/// The identifier octets in hex, as the specifications write tags (`{:04X}`: "BF20").
impl fmt::UpperHex for Tag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::UpperHex::fmt(&self.0, f)
    }
}

/// A TLV that does not parse (a truncated header or value, a tag or length
/// longer than this parser takes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Malformed;

impl fmt::Display for Malformed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("malformed TLV")
    }
}

/// The output of a [`TlvBuilder`] would have exceeded its capacity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Overflow;

impl fmt::Display for Overflow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TLV output exceeds its capacity")
    }
}

/// A parsed TLV: `raw` is the whole TLV (tag, length, value), `val` its value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Tlv<'a> {
    pub(crate) tag: Tag,
    pub(crate) val: &'a [u8],
    pub(crate) raw: &'a [u8],
}

/// Parse only the tag and length (the value may be incomplete, streaming):
/// (tag, value length, header length).
pub(crate) fn parse_header(buf: &[u8]) -> Option<(Tag, usize, usize)> {
    if buf.len() < 2 {
        return None;
    }
    /// b5 to b1 of the first identifier octet all set: the tag number follows
    const TAG_NUMBER_FOLLOWS: u32 = 0x1F;
    /// b8 of a subsequent identifier octet: another one follows; b7 to b1:
    /// the tag number
    const TAG_MORE: u8 = 0x80;
    const TAG_NUMBER_BITS: u8 = 0x7F;
    let mut off = 0;
    let mut t = u32::from(buf[off]);
    off += 1;
    if t & TAG_NUMBER_FOLLOWS == TAG_NUMBER_FOLLOWS {
        let mut n = 0;
        loop {
            n += 1;
            if off >= buf.len() || n > 3 {
                return None;
            }
            if n == 1 && buf[off] & TAG_NUMBER_BITS == 0 {
                return None; // X.690 8.1.2.4.2 c): no leading zero bits of the tag number
            }
            t = (t << 8) | u32::from(buf[off]);
            off += 1;
            if buf[off - 1] & TAG_MORE == 0 {
                break;
            }
        }
    }
    if off >= buf.len() {
        return None;
    }
    let l0 = buf[off];
    off += 1;
    let l = if l0 < 0x80 {
        usize::from(l0)
    } else {
        let n = usize::from(l0 & 0x7F);
        if n == 0 || n > 3 || off + n > buf.len() {
            return None;
        }
        let mut l = 0usize;
        for _ in 0..n {
            l = (l << 8) | usize::from(buf[off]);
            off += 1;
        }
        l
    };
    Some((Tag(t), l, off))
}

impl<'a> Tlv<'a> {
    /// Parse the TLV at the start of `buf` (it may be followed by more data).
    pub(crate) fn parse(buf: &'a [u8]) -> Option<Tlv<'a>> {
        let (tag, vlen, h) = parse_header(buf)?;
        if h + vlen > buf.len() {
            return None;
        }
        Some(Tlv { tag, val: &buf[h..h + vlen], raw: &buf[..h + vlen] })
    }

    /// Parse `buf`, which must be exactly one TLV.
    pub(crate) fn parse_exact(buf: &'a [u8]) -> Option<Tlv<'a>> {
        Tlv::parse(buf).filter(|t| t.raw.len() == buf.len())
    }

    pub(crate) fn len(&self) -> usize {
        self.val.len()
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.val.is_empty()
    }


    pub(crate) fn children(&self) -> TlvIter<'a> {
        TlvIter::new(self.val)
    }

    /// First child with `tag` (non-recursive); a malformed child ends the search.
    pub(crate) fn find(&self, tag: Tag) -> Option<Tlv<'a>> {
        find(self.val, tag)
    }

    /// The value as an unsigned big-endian integer (at most 4 significant bytes).
    pub(crate) fn uint(&self) -> Option<u32> {
        let v = self.val;
        if v.is_empty() || v.len() > 5 || (v.len() == 5 && v[0] != 0) {
            return None;
        }
        Some(v.iter().fold(0u32, |r, &b| (r << 8) | u32::from(b)))
    }

    /// A DER BIT STRING value as a mask, bit 0 = the first named bit (None:
    /// no BIT STRING, see [`get_bits`]).
    pub(crate) fn bits(&self) -> Option<u32> {
        get_bits(self.val)
    }
}

/// Iterator over consecutive TLVs.  A malformed TLV ends the iteration with
/// `failed()` set.
#[derive(Clone)]
pub(crate) struct TlvIter<'a> {
    rest: &'a [u8],
    failed: bool,
}

impl<'a> TlvIter<'a> {
    pub(crate) fn new(buf: &'a [u8]) -> Self {
        TlvIter { rest: buf, failed: false }
    }

    pub(crate) fn failed(&self) -> bool {
        self.failed
    }


    /// The next TLV: Ok(Some) a TLV, Ok(None) the end, Err a malformed TLV
    /// (which ends the iteration).
    pub(crate) fn next_tlv(&mut self) -> Result<Option<Tlv<'a>>, Malformed> {
        if self.rest.is_empty() {
            return Ok(None);
        }
        match Tlv::parse(self.rest) {
            Some(t) => {
                self.rest = &self.rest[t.raw.len()..];
                Ok(Some(t))
            }
            None => {
                self.failed = true;
                Err(Malformed)
            }
        }
    }
}

impl<'a> Iterator for TlvIter<'a> {
    type Item = Tlv<'a>;
    fn next(&mut self) -> Option<Tlv<'a>> {
        if self.failed {
            return None;
        }
        self.next_tlv().ok().flatten()
    }
}

/// First TLV with `tag` among the consecutive TLVs of `buf`.
pub(crate) fn find(buf: &[u8], tag: Tag) -> Option<Tlv<'_>> {
    TlvIter::new(buf).find(|t| t.tag == tag)
}

/// All TLVs of `buf` parse and fill it exactly.
pub(crate) fn well_formed(buf: &[u8]) -> bool {
    let mut it = TlvIter::new(buf);
    while let Ok(Some(_)) = it.next_tlv() {}
    !it.failed()
}


/// Append the length octets of `len` (definite form, at most 3 length bytes:
/// longer lengths are cut to 24 bits).
pub(crate) fn encode_len(out: &mut Vec<u8>, len: usize) {
    let [.., b2, b1, b0] = (len as u32).to_be_bytes();
    match len_size(len) {
        1 => out.push(b0),
        2 => out.extend_from_slice(&[0x81, b0]),
        3 => out.extend_from_slice(&[0x82, b1, b0]),
        _ => out.extend_from_slice(&[0x83, b2, b1, b0]),
    }
}

pub(crate) fn len_size(len: usize) -> usize {
    match len {
        0..=0x7F => 1,
        0x80..=0xFF => 2,
        0x100..=0xFFFF => 3,
        _ => 4,
    }
}

/// tag || length || value
pub(crate) fn tlv(tag: Tag, val: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(tag.size() + len_size(val.len()) + val.len());
    tag.encode(&mut v);
    encode_len(&mut v, val.len());
    v.extend_from_slice(val);
    v
}

/// Decode a DER BIT STRING value (the number of unused bits in its last
/// byte, then the bits) into a mask of its first 32 bits, bit 0 = the first
/// named bit.  None if it is no BIT STRING: no count, a count above 7 or
/// one without a byte to hold the unused bits (X.690 8.6.2), unused bits
/// that are not zero (DER, 11.2.1).
pub(crate) fn get_bits(v: &[u8]) -> Option<u32> {
    /// the most unused bits of the last byte
    const UNUSED_MAX: u8 = 7;
    let (&unused, bytes) = v.split_first()?;
    let padding = match bytes.last() {
        None if unused == 0 => 0, // the empty BIT STRING
        Some(&last) if unused <= UNUSED_MAX => last & ((1u8 << unused) - 1),
        _ => return None,
    };
    if padding != 0 {
        return None;
    }
    let bits = bytes.len() * 8 - usize::from(unused);
    Some((0..bits.min(32)).filter(|&i| bytes[i / 8] & (0x80 >> (i % 8)) != 0).fold(0u32, |m, i| m | 1 << i))
}

/// The length byte of a constructed TLV that [`TlvBuilder::open`] began, for
/// [`TlvBuilder::close`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use = "a constructed TLV is closed with its mark"]
pub(crate) struct Mark(usize);

/// DER builder with a capacity limit: an operation that would exceed it is
/// dropped, and so is every later one (the output stays what fitted before,
/// which some answers use, see [`into_partial`](Self::into_partial)).
#[derive(Debug, Clone)]
pub(crate) struct TlvBuilder {
    buf: Vec<u8>,
    capacity: usize,
    overflowed: bool,
}

impl TlvBuilder {
    /// A builder of at most `capacity` bytes.
    pub(crate) fn new(capacity: usize) -> Self {
        TlvBuilder { buf: Vec::new(), capacity, overflowed: false }
    }

    /// The bytes written.
    pub(crate) fn len(&self) -> usize {
        self.buf.len()
    }

    /// The capacity the builder was made with.
    pub(crate) fn capacity(&self) -> usize {
        self.capacity
    }

    /// The bytes written so far.
    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.buf
    }

    /// Err if an operation was dropped for the capacity.
    pub(crate) fn check(&self) -> Result<(), Overflow> {
        if self.overflowed {
            Err(Overflow)
        } else {
            Ok(())
        }
    }

    /// The output, Err if an operation was dropped for the capacity.
    pub(crate) fn finish(self) -> Result<Vec<u8>, Overflow> {
        self.check()?;
        Ok(self.buf)
    }

    /// What was written, also after an overflow (the part that fitted).
    pub(crate) fn into_partial(self) -> Vec<u8> {
        self.buf
    }

    /// Drop the output after its first `len` bytes.
    pub(crate) fn truncate(&mut self, len: usize) {
        self.buf.truncate(len);
    }

    /// `n` more bytes fit; else the builder has overflowed.
    fn reserve(&mut self, n: usize) -> Result<(), Overflow> {
        if self.overflowed || self.buf.len() + n > self.capacity {
            self.overflowed = true;
            return Err(Overflow);
        }
        Ok(())
    }

    /// Open a constructed TLV; pass the mark to [`close`](Self::close).
    pub(crate) fn open(&mut self, tag: Tag) -> Mark {
        if self.reserve(tag.size() + 1).is_err() {
            return Mark(0); // never closed: the builder has overflowed
        }
        tag.encode(&mut self.buf);
        let mark = self.buf.len();
        self.buf.push(0);
        Mark(mark)
    }

    /// Close the constructed TLV of `mark`: its length becomes that of what
    /// was written since it was opened.  A mark that [`truncate`](Self::truncate)
    /// cut away closes nothing (the output is then incomplete: an overflow).
    pub(crate) fn close(&mut self, mark: Mark) {
        if self.overflowed {
            return;
        }
        let Mark(mark) = mark;
        let Some(content) = self.buf.len().checked_sub(mark + 1) else {
            self.overflowed = true;
            return;
        };
        let ll = len_size(content);
        if ll > 1 {
            if self.reserve(ll - 1).is_err() {
                return;
            }
            let mut lb = Vec::with_capacity(4);
            encode_len(&mut lb, content);
            self.buf.splice(mark..mark + 1, lb);
        } else {
            self.buf[mark] = content as u8; // below 0x80: one length byte
        }
    }

    /// Bytes as they are (an encoded TLV, or a part of one).
    pub(crate) fn put_raw(&mut self, data: &[u8]) {
        if self.reserve(data.len()).is_ok() {
            self.buf.extend_from_slice(data);
        }
    }

    /// The TLV `tag` with value `val`.
    pub(crate) fn put(&mut self, tag: Tag, val: &[u8]) {
        let h = tag.size() + len_size(val.len());
        if self.reserve(h + val.len()).is_err() {
            return;
        }
        tag.encode(&mut self.buf);
        encode_len(&mut self.buf, val.len());
        self.buf.extend_from_slice(val);
    }

    /// DER INTEGER (non-negative), minimal encoding.
    pub(crate) fn put_uint(&mut self, tag: Tag, v: u32) {
        let [b3, b2, b1, b0] = v.to_be_bytes();
        let tmp = [0, b3, b2, b1, b0];
        let mut n = 1;
        while n < 4 && tmp[n] == 0 {
            n += 1;
        }
        if tmp[n] & 0x80 != 0 {
            n -= 1;
        }
        self.put(tag, &tmp[n..]);
    }

    /// The TLV `tag` with the bytes of `s`.
    pub(crate) fn put_str(&mut self, tag: Tag, s: &str) {
        self.put(tag, s.as_bytes())
    }


    /// DER BIT STRING from a mask (bit 0 = the first named bit), trailing zero bits trimmed.
    pub(crate) fn put_bits(&mut self, tag: Tag, mask: u32, nbits: u32) {
        let mut tmp = [0u8; 5];
        let mut last = None;
        for i in 0..nbits.min(32) {
            if mask & (1 << i) != 0 {
                tmp[1 + (i / 8) as usize] |= 0x80 >> (i % 8);
                last = Some(i);
            }
        }
        let Some(last) = last else {
            self.put(tag, &[0]);
            return;
        };
        let nbytes = (last / 8 + 1) as usize;
        tmp[0] = (7 - (last % 8)) as u8;
        self.put(tag, &tmp[..1 + nbytes]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_and_find() {
        let b = [0xBF, 0x20, 0x05, 0x80, 0x01, 0x07, 0x81, 0x00];
        let t = Tlv::parse_exact(&b).unwrap();
        assert_eq!(t.tag, Tag(0xBF20));
        assert_eq!(t.len(), 5);
        assert_eq!(t.find(Tag(0x80)).unwrap().val, &[7]);
        assert_eq!(t.find(Tag(0x81)).unwrap().len(), 0);
        assert!(t.find(Tag(0x82)).is_none());
        assert_eq!(t.find(Tag(0x80)).unwrap().uint(), Some(7));
        assert!(Tlv::parse(&[0x80, 0x82, 0x01]).is_none());
        assert!(Tlv::parse(&[0x1F, 0x81, 0x82, 0x83, 0x00]).is_none()); // tag longer than 3 bytes
        assert_eq!(parse_header(&[0x30, 0x82, 0x01, 0x00]), Some((Tag(0x30), 256, 4)));
        assert!(!well_formed(&[0x80, 0x01]));
    }

    #[test]
    fn builder() {
        let mut b = TlvBuilder::new(1000);
        let m = b.open(Tag(0xBF2D));
        let big = [0xAAu8; 200];
        b.put(Tag(0x5A), &big);
        b.put_uint(Tag(0x80), 0x80);
        b.put_uint(Tag(0x81), 0);
        b.put_bits(Tag(0x82), 0b101, 8);
        b.close(m);
        let out = b.finish().unwrap();
        let t = Tlv::parse_exact(&out).unwrap();
        assert_eq!(t.tag, Tag(0xBF2D));
        assert_eq!(&out[2..4], &[0x81, 0xD6]);
        assert_eq!(t.find(Tag(0x80)).unwrap().val, &[0x00, 0x80]);
        assert_eq!(t.find(Tag(0x81)).unwrap().val, &[0x00]);
        assert_eq!(t.find(Tag(0x82)).unwrap().val, &[0x05, 0xA0]);
        assert_eq!(t.find(Tag(0x82)).unwrap().bits(), Some(0b101));
        let mut small = TlvBuilder::new(3);
        small.put(Tag(0x80), &[1, 2]);
        assert_eq!(small.finish(), Err(Overflow));
    }

    /// review: X.690 rules the parser had not applied, a stale mark
    #[test]
    fn review_strictness() {
        // the unused bits of a BIT STRING are no bits of its value (8.6.2)
        assert_eq!(get_bits(&[7, 0x80]), Some(0x01));
        assert_eq!(get_bits(&[0, 0x81]), Some(0x81));
        assert_eq!(get_bits(&[6, 0xC0]), Some(0x03));
        assert_eq!(get_bits(&[0]), Some(0), "the empty BIT STRING");
        // review: what is no BIT STRING is not the empty set of bits: unused bits
        // that are not zero (DER 11.2.1), a count above 7, a count without a byte,
        // no count
        for bad in [&[7, 0x81][..], &[6, 0xFF], &[8, 0xFF], &[8, 0x00], &[1], &[]] {
            assert_eq!(get_bits(bad), None, "{bad:02X?}");
        }
        // no leading zero bits in a high tag number (8.1.2.4.2 c)
        assert!(!well_formed(&[0x1F, 0x80, 0x1F, 0x00]));
        assert!(!well_formed(&[0x9F, 0x00, 0x00]));
        assert_eq!(parse_header(&[0xBF, 0x81, 0x20, 0x00]), Some((Tag(0xBF8120), 0, 4)));
        // a mark truncated away: no panic, the output is incomplete
        let mut b = TlvBuilder::new(16);
        let m = b.open(Tag(0x30));
        b.truncate(0);
        b.close(m);
        assert_eq!(b.finish(), Err(Overflow));
    }
}

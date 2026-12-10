//! The texts of the card's proactive commands and of the terminal's
//! answers: the GSM default alphabet (3GPP TS 23.038), UCS-2, the alpha
//! identifier coding (ETSI TS 102 221 annex A) and text strings (TS 102 223
//! 8.15).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

/// Data coding schemes of a text string (TS 102 223 8.15, TS 23.038 4).
const DCS_ALPHABET: u8 = 0x0C;
const DCS_GSM_PACKED: u8 = 0x00;
const DCS_8BIT: u8 = 0x04;
const DCS_UCS2: u8 = 0x08;

/// The first byte of an alpha identifier in UCS-2 (TS 102 221 annex A.1).
pub(super) const ALPHA_UCS2: u8 = 0x80;
/// ... in UCS-2 characters of one page: '81', the number of characters, the
/// page (A.2), the characters of one byte each.
const ALPHA_UCS2_PAGE: u8 = 0x81;
/// ... '82', the number of characters, the base of two bytes (A.3), the
/// characters.
const ALPHA_UCS2_BASE: u8 = 0x82;

/// A DISPLAY TEXT / GET INPUT text in the GSM alphabet: at most this many
/// bytes, so that the command header still fits in 252 bytes.
const TEXT_8BIT_MAX: usize = 200;
/// ... in UCS-2: at most this many characters.
const TEXT_UCS2_MAX: usize = 115;

/// The GSM 7-bit escape to the extension table (TS 23.038 6.2.1.1).
const GSM_ESCAPE: u32 = 0x1B;
/// The septet the spare bits of a packed text hold when they could be one
/// more character (TS 23.038 6.1.2.3.1): CR.
const GSM_CR: u32 = 0x0D;

/// A character that is the same in ASCII and in the GSM default alphabet.
pub(super) fn gsm_safe(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'\n' || ((b' '..=b'?').contains(&c) && c != b'$')
}

fn all_gsm_safe(s: &[u8]) -> bool {
    s.iter().all(|&c| gsm_safe(c))
}

/// A text up to its first NUL (the settings it shows are C strings in storage).
pub(super) fn until_nul(s: &[u8]) -> &[u8] {
    &s[..s.iter().position(|&c| c == 0).unwrap_or(s.len())]
}

/// UTF-8 as UCS-2 code units: characters beyond the Basic Multilingual Plane,
/// stray and truncated sequences become '?' (the continuation bytes are not
/// checked).
pub(super) fn ucs2(s: &[u8]) -> Ucs2<'_> {
    Ucs2 { rest: s }
}

/// The iterator of [`ucs2`].
pub(super) struct Ucs2<'a> {
    rest: &'a [u8],
}

impl Iterator for Ucs2<'_> {
    type Item = u16;

    fn next(&mut self) -> Option<u16> {
        let s = self.rest;
        let &c = s.first()?;
        let continuation = |i: usize| u16::from(s[i] & 0x3F);
        let (unit, len) = if c < 0x80 {
            (u16::from(c), 1)
        } else if c & 0xE0 == 0xC0 && s.len() > 1 {
            (u16::from(c & 0x1F) << 6 | continuation(1), 2)
        } else if c & 0xF0 == 0xE0 && s.len() > 2 {
            (u16::from(c & 0x0F) << 12 | continuation(1) << 6 | continuation(2), 3)
        } else if c & 0xF8 == 0xF0 {
            (u16::from(b'?'), 4)
        } else {
            (u16::from(b'?'), 1)
        };
        self.rest = s.get(len..).unwrap_or(&[]);
        Some(unit)
    }
}

/// At most `max_chars` characters of `s` in UCS-2, big endian.
fn ucs2_bytes(s: &[u8], max_chars: usize, out: &mut Vec<u8>) {
    out.extend(ucs2(s).take(max_chars).flat_map(u16::to_be_bytes));
}

/// An alpha identifier or item text (TS 102 221 annex A): the characters
/// the GSM default alphabet shares with ASCII, others as '?' (one per UTF-8
/// sequence), or '80' + UCS-2 when that is needed and the terminal displays
/// it (`ucs2_display`); at most `max_chars` characters.
pub(super) fn alpha(s: &[u8], max_chars: usize, ucs2_display: bool) -> Vec<u8> {
    let mut out = Vec::new();
    if all_gsm_safe(s) || !ucs2_display {
        let mut i = 0;
        while i < s.len() && out.len() < max_chars {
            let mut c = s[i];
            if c >= 0x80 {
                while s.get(i + 1).is_some_and(|&n| n & 0xC0 == 0x80) {
                    i += 1;
                }
                c = b'?';
            }
            out.push(if gsm_safe(c) && c != b'\n' { c } else { b'?' });
            i += 1;
        }
        return out;
    }
    out.push(ALPHA_UCS2);
    ucs2_bytes(s, max_chars, &mut out);
    out
}

/// An alpha identifier (TS 102 221 annex A) shortened to at most `max`
/// bytes, as it was coded, still a valid one: whole UCS-2 characters ('80'),
/// the number of characters of '81' and '82' with them, no GSM escape
/// without the character it introduces.
pub(super) fn shorten_alpha(text: &[u8], max: usize) -> Vec<u8> {
    if text.len() <= max {
        return text.to_vec();
    }
    /// where '81' and '82' have the number of characters
    const COUNT_AT: usize = 1;
    let header = match text.first() {
        Some(&ALPHA_UCS2) => return text[..1 + ((max.max(1) - 1) & !1)].to_vec(),
        Some(&ALPHA_UCS2_PAGE) => 3,
        Some(&ALPHA_UCS2_BASE) => 4,
        _ => 0,
    };
    if max < header {
        return Vec::new();
    }
    let mut out = text[..max].to_vec();
    if out.len() > header && out.last() == Some(&(GSM_ESCAPE as u8)) {
        out.pop(); // the escape without its character
    }
    if header != 0 {
        out[COUNT_AT] = (out.len() - header) as u8;
    }
    out
}

/// A text string (TS 102 223 8.15): its data coding scheme and the text, in
/// the GSM alphabet (8 bit, every other byte as '?') or in UCS-2 when that is
/// needed and the terminal displays it.
pub(super) fn text_string(s: &[u8], ucs2_display: bool) -> Vec<u8> {
    let mut t = Vec::with_capacity(1 + 2 * TEXT_UCS2_MAX);
    if all_gsm_safe(s) || !ucs2_display {
        t.push(DCS_8BIT);
        let s = &s[..s.len().min(TEXT_8BIT_MAX)];
        t.extend(s.iter().map(|&c| if gsm_safe(c) { c } else { b'?' }));
    } else {
        t.push(DCS_UCS2);
        ucs2_bytes(s, TEXT_UCS2_MAX, &mut t);
    }
    t
}

/// The printable ASCII a terminal's text string (TS 102 223 8.15, the
/// answer to GET INPUT) holds, at most `max_chars` characters, spaces only if
/// `spaces`; None if it holds anything else (a character ASCII lacks, a broken
/// coding).
pub(super) fn decode_text(t: &[u8], max_chars: usize, spaces: bool) -> Option<String> {
    let lowest = if spaces { 0x20 } else { 0x21 };
    let (&dcs, v) = t.split_first()?;
    let mut out = String::new();
    let mut push = |c: u8| {
        if out.len() >= max_chars {
            return None;
        }
        out.push(char::from(c));
        Some(())
    };
    if dcs & DCS_ALPHABET == DCS_UCS2 {
        if v.len() % 2 != 0 {
            return None; // an incomplete character
        }
        for unit in v.chunks_exact(2) {
            match unit {
                [0, c @ 0x20..=0x7E] if *c >= lowest => push(*c)?,
                _ => return None,
            }
        }
        return Some(out);
    }
    // GSM septets, packed or one per byte
    let packed = dcs & DCS_ALPHABET == DCS_GSM_PACKED;
    let chars = if packed { v.len() * 8 / 7 } else { v.len() };
    let mut escaped = false;
    for i in 0..chars {
        let c = if packed {
            let bit = i * 7;
            let (byte, shift) = (bit / 8, bit % 8);
            let mut c = u32::from(v[byte]) >> shift;
            if shift > 1 {
                if let Some(&next) = v.get(byte + 1) {
                    c |= u32::from(next) << (8 - shift);
                }
            }
            let c = c & 0x7F;
            if i == chars - 1 && (v.len() * 8) % 7 == 0 && c == GSM_CR {
                break; // 7 spare bits: CR padding; a 0x00 there is a real '@'
            }
            c
        } else {
            u32::from(v[i] & 0x7F)
        };
        if !escaped && c == GSM_ESCAPE {
            escaped = true;
            continue;
        }
        let a = gsm_to_ascii(c, escaped);
        escaped = false;
        match a {
            Some(a) if a >= lowest => push(a)?,
            _ => return None,
        }
    }
    if escaped {
        return None;
    }
    Some(out)
}

/// The ASCII character of a GSM 7-bit default alphabet character (TS 23.038
/// 6.2.1), of the extension table after an escape; None if ASCII has none.
fn gsm_to_ascii(c: u32, escaped: bool) -> Option<u8> {
    if escaped {
        return match c {
            0x14 => Some(b'^'),
            0x28 => Some(b'{'),
            0x29 => Some(b'}'),
            0x2F => Some(b'\\'),
            0x3C => Some(b'['),
            0x3D => Some(b'~'),
            0x3E => Some(b']'),
            0x40 => Some(b'|'),
            _ => None,
        };
    }
    match c {
        0x00 => Some(b'@'),
        0x02 => Some(b'$'),
        0x11 => Some(b'_'),
        0x24 => None, // currency sign
        0x20..=0x3F | 0x41..=0x5A | 0x61..=0x7A => Some(c as u8),
        _ => None, // 0x40: inverted exclamation mark
    }
}

/// Shortens `s` to at most `max` bytes, on a character boundary.
pub(super) fn truncate(s: &mut String, max: usize) {
    if s.len() > max {
        let mut k = max;
        while !s.is_char_boundary(k) {
            k -= 1;
        }
        s.truncate(k);
    }
}

/// A transmit power: "-12 dBm", "0 dBm", "+9 dBm".
pub(super) struct Dbm(pub(super) i32);

impl fmt::Display for Dbm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.0 != 0 {
            write!(f, "{:+} dBm", self.0)
        } else {
            f.write_str("0 dBm")
        }
    }
}

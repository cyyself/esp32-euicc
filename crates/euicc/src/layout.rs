//! The fixed binary layouts of the stored records, field by field: a
//! [`Reader`] takes the fields in order, a [`Writer`] appends them.  Numbers
//! are little-endian (the layout of the C firmware's structs on the ESP32-S3
//! and x86-64, which the stored data keeps) unless a field says big-endian.

use alloc::vec::Vec;

/// Reads the fields of a record in order; every read is None past the end.
#[derive(Clone, Debug)]
pub(crate) struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    pub(crate) fn new(bytes: &'a [u8]) -> Reader<'a> {
        Reader { rest: bytes }
    }

    /// The next `n` bytes.
    pub(crate) fn bytes(&mut self, n: usize) -> Option<&'a [u8]> {
        let (taken, rest) = self.rest.split_at_checked(n)?;
        self.rest = rest;
        Some(taken)
    }

    /// The next `N` bytes, as an array.
    pub(crate) fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        let (taken, rest) = self.rest.split_first_chunk::<N>()?;
        self.rest = rest;
        Some(*taken)
    }

    pub(crate) fn u8(&mut self) -> Option<u8> {
        let (&b, rest) = self.rest.split_first()?;
        self.rest = rest;
        Some(b)
    }

    pub(crate) fn u16(&mut self) -> Option<u16> {
        self.array().map(u16::from_le_bytes)
    }

    pub(crate) fn u16_be(&mut self) -> Option<u16> {
        self.array().map(u16::from_be_bytes)
    }

    pub(crate) fn i16(&mut self) -> Option<i16> {
        self.array().map(i16::from_le_bytes)
    }

    pub(crate) fn u32(&mut self) -> Option<u32> {
        self.array().map(u32::from_le_bytes)
    }

    /// What is left.
    pub(crate) fn rest(self) -> &'a [u8] {
        self.rest
    }
}

/// Appends the fields of a record.
#[derive(Clone, Debug, Default)]
pub(crate) struct Writer {
    buf: Vec<u8>,
}

impl Writer {
    pub(crate) fn with_capacity(n: usize) -> Writer {
        Writer { buf: Vec::with_capacity(n) }
    }

    /// A writer with room for `n` bytes, None if the memory is not there.
    pub(crate) fn try_with_capacity(n: usize) -> Option<Writer> {
        let mut buf = Vec::new();
        buf.try_reserve_exact(n).ok()?;
        Some(Writer { buf })
    }

    pub(crate) fn bytes(&mut self, b: &[u8]) -> &mut Writer {
        self.buf.extend_from_slice(b);
        self
    }

    pub(crate) fn u8(&mut self, v: u8) -> &mut Writer {
        self.buf.push(v);
        self
    }

    pub(crate) fn u16(&mut self, v: u16) -> &mut Writer {
        self.bytes(&v.to_le_bytes())
    }

    pub(crate) fn u16_be(&mut self, v: u16) -> &mut Writer {
        self.bytes(&v.to_be_bytes())
    }

    pub(crate) fn i16(&mut self, v: i16) -> &mut Writer {
        self.bytes(&v.to_le_bytes())
    }

    pub(crate) fn u32(&mut self, v: u32) -> &mut Writer {
        self.bytes(&v.to_le_bytes())
    }

    pub(crate) fn into_vec(self) -> Vec<u8> {
        self.buf
    }

    /// The record as an array of its fixed size `N`, which the fields fill
    /// exactly (else a bug of the layout, which its tests catch: a panic).
    pub(crate) fn into_array<const N: usize>(self) -> [u8; N] {
        let mut record = [0u8; N];
        record.copy_from_slice(&self.buf);
        record
    }
}

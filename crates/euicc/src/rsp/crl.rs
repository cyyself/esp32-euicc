//! ES10b.LoadCRL (SGP.22 v2 5.7.12) and certificate revocation checks.
//!
//! A CRL (RFC 5280 CertificateList) issued by one of the eUICC's CIs is
//! verified with that CI's key (authorityKeyIdentifier = CI SKI) and its
//! revoked serial numbers are stored per CI, with its cRLNumber:
//!   - a full CRL replaces the stored one unless that one is fresher
//!     (fresherCrlAlreadyLoaded);
//!   - a partitioned CRL (RSP extensions id-rsp-totalPartialCrlNumber /
//!     id-rsp-partialCrlNumber, under id-rspExt 2.23.146.1.2.0) is collected
//!     part by part; the response lists the missing parts.  A newer
//!     partitioned CRL is staged: until all its parts are there, the previous
//!     CRL stays in force as well;
//!   - a delta CRL (deltaCRLIndicator) needs its complete base CRL
//!     (baseCrlMissing) and adds entries, or removes those with reason
//!     removeFromCRL.
//!
//! A CRL with a critical extension this code does not know is refused
//! (invalidCRLFormat).  AuthenticateServer and PrepareDownload refuse a revoked
//! SM-DP+ / SM-DS certificate (invalidCertificate).
//!
//! Stored as "crl": the image of the C firmware's `crl_store_t` ("CRL2",
//! [`IMAGE_SIZE`] bytes, little-endian, with its padding; stale entry slots
//! beyond the count included, as the C code wrote them).  The "CRL1" layout
//! of earlier firmware is converted when it is loaded.

use alloc::boxed::Box;
use core::cmp::Ordering;
use core::fmt;

use crate::crypto;
use crate::es10::{finish_response, Es10Result};
use crate::layout::{Reader, Writer};
use crate::platform::{plat, storage_get};
use crate::rsp::cert::{self, Cert};
use crate::rsp::der;
use crate::rsp::identity::Identity;
use crate::rsp::tag;
use crate::tlv::{Tag, Tlv, TlvBuilder, TlvIter};
use crate::{logi, logw, Euicc};

const KEY: &str = "crl";
/// "CRL2", little-endian
const MAGIC: u32 = 0x324C_5243;
/// "CRL1": the layout of earlier firmware
const MAGIC_V1: u32 = 0x314C_5243;
/// CIs with a CRL
const MAX_CIS: usize = 2;
/// revoked serial numbers stored, of all CIs
const MAX_ENTRIES: usize = 64;
/// longest serial number (and cRLNumber) stored: RFC 5280 4.1.2.2
const SERIAL_MAX: usize = 20;
/// most parts of a partitioned CRL (a bit each in [`PartSet`])
const MAX_PARTS: u32 = 32;
/// subjectKeyIdentifier of a CI (SHA-1)
const SKI_LEN: usize = 20;

/// the stored image's size (the C firmware's `crl_store_t`)
const IMAGE_SIZE: usize = 1640;
/// the size of a "CRL1" image (`crl1_store_t`)
const IMAGE_V1_SIZE: usize = 1512;

/// The padding of the C firmware's `crl_ci_t` after the SKI (x86-64 and
/// ESP32-S3: its versions are 4-aligned).
const CI_PADDING: usize = 3;

/// Object identifiers (content octets) of the CRL extensions.
mod oid {
    /// id-ce-cRLNumber 2.5.29.20
    pub(super) const CRL_NUMBER: &[u8] = &[0x55, 0x1D, 0x14];
    /// id-ce-deltaCRLIndicator 2.5.29.27
    pub(super) const DELTA_CRL_INDICATOR: &[u8] = &[0x55, 0x1D, 0x1B];
    /// id-ce-cRLReasons 2.5.29.21
    pub(super) const CRL_REASON: &[u8] = &[0x55, 0x1D, 0x15];
    /// id-rspExt = {id-rsp cert-objects(2) 0}: 2.23.146.1.2.0;
    /// .2 id-rsp-totalPartialCrlNumber
    pub(super) const TOTAL_PARTIAL_CRL_NUMBER: &[u8] = &[0x67, 0x81, 0x12, 0x01, 0x02, 0x00, 0x02];
    /// .3 id-rsp-partialCrlNumber
    pub(super) const PARTIAL_CRL_NUMBER: &[u8] = &[0x67, 0x81, 0x12, 0x01, 0x02, 0x00, 0x03];
}

/// LoadCRLRequest `crl [0]`: the CertificateList, implicitly tagged (an
/// untagged SEQUENCE is taken too)
const TAG_REQUEST_CRL: Tag = Tag(0xA0);
/// TBSCertList `crlExtensions [0] EXPLICIT Extensions`
const TAG_CRL_EXTENSIONS: Tag = Tag(0xA0);
/// AuthorityKeyIdentifier `keyIdentifier [0]`
const TAG_KEY_IDENTIFIER: Tag = Tag(0x80);
/// CRLReason removeFromCRL (RFC 5280 5.3.1)
const REASON_REMOVE_FROM_CRL: u8 = 8;
/// DER BOOLEAN TRUE
const DER_TRUE: u8 = 0xFF;
/// DER BOOLEAN FALSE
const DER_FALSE: u8 = 0x00;

/// LoadCRLResponse: loadCRLResponseOk [0] with missingParts [0], or
/// loadCRLResponseError [1]
const TAG_RESPONSE_OK: Tag = Tag(0xA0);
const TAG_MISSING_PARTS: Tag = Tag(0xA0);
const TAG_RESPONSE_ERROR: Tag = Tag(0x81);
/// a missing part: SEQUENCE { number [0] INTEGER } (automatic tags)
const TAG_PART_NUMBER: Tag = Tag(0x80);

/// Why a CRL was not loaded: loadCRLResponseError (SGP.22 v2 5.7.12).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum LoadCrlError {
    InvalidSignature = 1,
    InvalidCrlFormat = 2,
    NotEnoughMemorySpace = 3,
    VerificationKeyNotFound = 4,
    FresherCrlAlreadyLoaded = 5,
    BaseCrlMissing = 6,
}

impl fmt::Display for LoadCrlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            LoadCrlError::InvalidSignature => "invalidSignature",
            LoadCrlError::InvalidCrlFormat => "invalidCRLFormat",
            LoadCrlError::NotEnoughMemorySpace => "notEnoughMemorySpace",
            LoadCrlError::VerificationKeyNotFound => "verificationKeyNotFound",
            LoadCrlError::FresherCrlAlreadyLoaded => "fresherCrlAlreadyLoaded",
            LoadCrlError::BaseCrlMissing => "baseCrlMissing",
        })
    }
}

use LoadCrlError::*;

/// Parts of a partitioned CRL: bit p-1 for part p (1 ..= [`MAX_PARTS`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct PartSet(u32);

impl PartSet {
    /// parts 1 ..= total (none for total 0, all 32 beyond)
    fn first(total: u8) -> PartSet {
        if total == 0 {
            return PartSet(0);
        }
        PartSet(1u64.checked_shl(u32::from(total)).map_or(u64::MAX, |v| v - 1) as u32)
    }

    fn with(self, part: u32) -> PartSet {
        PartSet(self.0 | 1 << (part - 1))
    }

    fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// the part numbers, ascending
    fn numbers(self) -> impl Iterator<Item = u32> {
        (1..=MAX_PARTS).filter(move |p| self.0 & (1 << (p - 1)) != 0)
    }
}

/// An INTEGER's content without leading zero octets.
fn strip_leading_zeros(mut v: &[u8]) -> &[u8] {
    while v.len() > 1 && v[0] == 0x00 {
        v = &v[1..];
    }
    v
}

/// Two INTEGER contents (non-negative) compared by value.
fn compare_uint(a: &[u8], b: &[u8]) -> Ordering {
    let (a, b) = (strip_leading_zeros(a), strip_leading_zeros(b));
    a.len().cmp(&b.len()).then_with(|| a.cmp(b))
}

/// One CRL of a CI: its number, its partitioning and the parts
/// loaded.  The flag bytes are kept as stored (non-zero is set).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Version {
    used: u8,
    number_len: u8,
    /// parts in total, 0 = not partitioned
    total_parts: u8,
    /// a delta CRL (on its base) since this code marks them: the reserved
    /// octet of the C firmware, which left it zero
    delta: u8,
    parts: PartSet,
    number: [u8; SERIAL_MAX],
}

impl Version {
    /// a complete CRL with this (normalized) number; its parts follow
    fn new(number: &[u8], total_parts: u8) -> Version {
        let mut v = Version { used: 1, total_parts, ..Default::default() };
        v.set_number(number);
        v
    }

    /// a delta CRL with this (normalized) number; its parts follow
    fn new_delta(number: &[u8], total_parts: u8) -> Version {
        Version { delta: 1, ..Version::new(number, total_parts) }
    }

    fn is_delta(&self) -> bool {
        self.delta != 0
    }

    /// The stored version (`crl_ver_t`): used, the number's length, the parts
    /// in total, delta, the parts loaded, the number.
    fn write(&self, w: &mut Writer) {
        w.u8(self.used).u8(self.number_len).u8(self.total_parts).u8(self.delta).u32(self.parts.0).bytes(&self.number);
    }

    fn read(r: &mut Reader<'_>) -> Option<Version> {
        Some(Version {
            used: r.u8()?,
            number_len: r.u8()?,
            total_parts: r.u8()?,
            delta: r.u8()?,
            parts: PartSet(r.u32()?),
            number: r.array()?,
        })
    }

    fn is_used(&self) -> bool {
        self.used != 0
    }

    /// the cRLNumber (its length is at most SERIAL_MAX once loaded)
    fn number(&self) -> &[u8] {
        &self.number[..(self.number_len as usize).min(SERIAL_MAX)]
    }

    /// a new number; the octets beyond it stay as they are
    fn set_number(&mut self, number: &[u8]) {
        self.number[..number.len()].copy_from_slice(number);
        self.number_len = number.len() as u8;
    }

    /// a stored value this code cannot have written
    fn is_damaged(&self) -> bool {
        self.number_len as usize > SERIAL_MAX || u32::from(self.total_parts) > MAX_PARTS
    }

    fn is_complete(&self) -> bool {
        self.is_used() && (self.total_parts == 0 || self.parts == PartSet::first(self.total_parts))
    }

    fn missing_parts(&self) -> PartSet {
        PartSet(!self.parts.0 & PartSet::first(self.total_parts).0)
    }
}

/// A CI with its CRL in force and the newer partitioned CRL
/// being collected.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct CiRecord {
    used: u8,
    ski: [u8; SKI_LEN],
    in_force: Version,
    pending: Version,
}

impl CiRecord {
    fn is_used(&self) -> bool {
        self.used != 0
    }

    /// the CRL whose parts are collected: the pending one if any
    fn collecting(&self) -> &Version {
        if self.pending.is_used() {
            &self.pending
        } else {
            &self.in_force
        }
    }
}

/// Which CRL of its CI a revoked serial number comes from (an entry's
/// `pend` byte).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
enum Generation {
    InForce = 0,
    Pending = 1,
}

/// A revoked serial number.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Entry {
    ci: u8,
    len: u8,
    pend: u8,
    serial: [u8; SERIAL_MAX],
}

impl Entry {
    /// a revoked serial number over the entry there was (the octets of its
    /// serial beyond the new one stay, as the C firmware stored them)
    fn overwrite(&mut self, ci: usize, serial: &[u8], generation: Generation) {
        self.ci = ci as u8;
        self.len = serial.len() as u8;
        self.pend = generation as u8;
        self.serial[..serial.len()].copy_from_slice(serial);
    }

    fn serial(&self) -> &[u8] {
        &self.serial[..(self.len as usize).min(SERIAL_MAX)]
    }

    /// of the CI `ci`, of the CRL `generation` (None: either)
    fn is_of(&self, ci: usize, generation: Option<Generation>) -> bool {
        self.ci as usize == ci && generation.is_none_or(|g| self.pend == g as u8)
    }
}

/// What is stored (see the module doc for the image).
#[derive(Clone, Debug, PartialEq, Eq)]
struct Image {
    /// entries in use (at most MAX_ENTRIES once loaded)
    n: u16,
    rfu: u16,
    cis: [CiRecord; MAX_CIS],
    entries: [Entry; MAX_ENTRIES],
}

impl Default for Image {
    fn default() -> Self {
        Image { n: 0, rfu: 0, cis: [CiRecord::default(); MAX_CIS], entries: [Entry::default(); MAX_ENTRIES] }
    }
}

impl Image {
    /// The stored image (`crl_store_t`): the magic, the entries in use, rfu,
    /// the CIs (used, SKI, padding, the CRL in force, the pending one), the
    /// entries (CI, the serial's length, its generation, the serial).
    fn encode(&self) -> alloc::vec::Vec<u8> {
        let mut w = Writer::with_capacity(IMAGE_SIZE);
        w.u32(MAGIC).u16(self.n).u16(self.rfu);
        for c in &self.cis {
            w.u8(c.used).bytes(&c.ski).bytes(&[0; CI_PADDING]);
            c.in_force.write(&mut w);
            c.pending.write(&mut w);
        }
        for e in &self.entries {
            w.u8(e.ci).u8(e.len).u8(e.pend).bytes(&e.serial);
        }
        w.into_vec()
    }

    /// A "CRL2" image of [`IMAGE_SIZE`] bytes with at most [`MAX_ENTRIES`] entries.
    fn decode(b: &[u8]) -> Option<Image> {
        let mut r = Reader::new(b);
        if b.len() != IMAGE_SIZE || r.u32()? != MAGIC {
            return None;
        }
        let mut im = Image { n: r.u16()?, rfu: r.u16()?, ..Image::default() };
        if usize::from(im.n) > MAX_ENTRIES {
            return None;
        }
        for c in &mut im.cis {
            c.used = r.u8()?;
            c.ski = r.array()?;
            r.bytes(CI_PADDING)?;
            c.in_force = Version::read(&mut r)?;
            c.pending = Version::read(&mut r)?;
        }
        for e in &mut im.entries {
            *e = Entry { ci: r.u8()?, len: r.u8()?, pend: r.u8()?, serial: r.array()? };
        }
        Some(im)
    }

    /// The "CRL1" image of earlier firmware (one CRL per CI, no staging),
    /// converted and stored again.  Its revocations are kept: an upgrade must
    /// not accept certificates revoked before it.
    /// (The "CRL1" layout, `crl1_store_t`: the magic, the entries in use,
    /// rfu, the CIs (used, the number's length, the parts in total, rfu, the
    /// parts loaded, SKI, number), the entries (CI, the serial's length, the
    /// serial).)
    fn migrate(raw: &[u8]) -> Option<Image> {
        let mut r = Reader::new(raw);
        if raw.len() != IMAGE_V1_SIZE || r.u32()? != MAGIC_V1 {
            return None;
        }
        let old_n = usize::from(r.u16()?);
        if old_n > MAX_ENTRIES {
            return None;
        }
        r.u16()?; // rfu
        let mut im = Image::default();
        for c in &mut im.cis {
            let (used, number_len, total_parts, _rfu) = (r.u8()?, usize::from(r.u8()?), r.u8()?, r.u8()?);
            let parts = PartSet(r.u32()?);
            let (ski, number): ([u8; SKI_LEN], [u8; SERIAL_MAX]) = (r.array()?, r.array()?);
            if used == 0 {
                continue;
            }
            c.used = 1;
            c.ski = ski;
            if number_len > SERIAL_MAX || u32::from(total_parts) > MAX_PARTS {
                continue; // its version is unreadable: its revocations are kept all the same
            }
            let mut v = Version::new(&number[..number_len], total_parts);
            v.parts = parts;
            c.in_force = v;
        }
        for _ in 0..old_n {
            let (ci, len, serial): (_, _, [u8; SERIAL_MAX]) = (usize::from(r.u8()?), usize::from(r.u8()?), r.array()?);
            if ci >= MAX_CIS || len > SERIAL_MAX || !im.cis[ci].is_used() {
                continue;
            }
            im.add(ci, &serial[..len], Generation::InForce);
        }
        let _ = plat().storage_write(KEY, &im.encode());
        logi!("CRL: {} revoked certificate(s) kept from the earlier layout", im.n);
        Some(im)
    }

    fn len(&self) -> usize {
        (self.n as usize).min(MAX_ENTRIES)
    }

    /// add an entry (the caller checked there is room)
    fn push(&mut self, e: Entry) {
        self.entries[self.len()] = e;
        self.n += 1;
    }

    /// add a revoked serial number in the next entry slot (the caller checked
    /// there is room)
    fn add(&mut self, ci: usize, serial: &[u8], generation: Generation) {
        let n = self.len();
        self.entries[n].overwrite(ci, serial, generation);
        self.n += 1;
    }

    /// remove an entry: the last one takes its place (its old slot stays as it was)
    fn remove(&mut self, i: usize) {
        self.n -= 1;
        self.entries[i] = self.entries[self.n as usize];
    }

    fn find_entry(&self, ci: usize, generation: Option<Generation>, serial: &[u8]) -> Option<usize> {
        self.entries[..self.len()]
            .iter()
            .position(|e| e.is_of(ci, generation) && compare_uint(e.serial(), serial).is_eq())
    }

    /// drop the entries of a CI: those of one CRL or (None) all
    fn drop_entries(&mut self, ci: usize, generation: Option<Generation>) {
        let mut i = 0;
        while i < self.len() {
            if self.entries[i].is_of(ci, generation) {
                self.remove(i);
            } else {
                i += 1;
            }
        }
    }

    /// the pending CRL of a CI is complete: in force instead of the old one
    fn promote_pending(&mut self, ci: usize) {
        self.drop_entries(ci, Some(Generation::InForce));
        let n = self.len();
        for e in self.entries[..n].iter_mut().filter(|e| e.ci as usize == ci) {
            e.pend = Generation::InForce as u8;
        }
        self.cis[ci].in_force = self.cis[ci].pending;
        self.cis[ci].pending = Version::default();
    }

    /// Add the CRL's entries (or with removeFromCRL, remove them) to one
    /// generation of a CI's.
    fn apply(&mut self, ci: usize, generation: Generation, crl: &CertificateList<'_>) -> Result<(), LoadCrlError> {
        for revoked in crl.revoked_certificates() {
            let RevokedCertificate { serial, remove } = revoked?;
            let i = self.find_entry(ci, Some(generation), serial);
            if remove {
                if let Some(i) = i {
                    self.remove(i);
                }
            } else if i.is_none() {
                if self.len() >= MAX_ENTRIES {
                    return Err(NotEnoughMemorySpace);
                }
                self.add(ci, serial, generation);
            }
        }
        Ok(())
    }

    /// The entries of a CI in force are copied as those of its pending CRL.
    fn copy_in_force_to_pending(&mut self, ci: usize) -> Result<(), LoadCrlError> {
        for i in 0..self.len() {
            let e = self.entries[i];
            if e.is_of(ci, Some(Generation::InForce)) {
                if self.len() >= MAX_ENTRIES {
                    return Err(NotEnoughMemorySpace);
                }
                self.push(Entry { pend: Generation::Pending as u8, ..e });
            }
        }
        Ok(())
    }

    /// The image as [`CrlStore::load`] keeps it: a damaged entry goes alone
    /// (the other revocations stay in force); of a damaged version record the
    /// CI and its entries stay, the version is forgotten (the next CRL of that
    /// CI is taken as the first).
    fn drop_damaged(&mut self) {
        let mut i = 0;
        while i < self.len() {
            let e = &self.entries[i];
            if e.ci as usize >= MAX_CIS || e.len as usize > SERIAL_MAX {
                self.remove(i);
            } else {
                i += 1;
            }
        }
        for c in self.cis.iter_mut() {
            for v in [&mut c.in_force, &mut c.pending] {
                if v.is_damaged() {
                    *v = Version::default();
                }
            }
        }
    }
}

fn next<'a>(it: &mut TlvIter<'a>) -> Option<Tlv<'a>> {
    it.next_tlv().ok().flatten()
}

/// The next TLV of a list that must be well formed to its end.
fn next_strict<'a>(it: &mut TlvIter<'a>) -> Result<Option<Tlv<'a>>, LoadCrlError> {
    it.next_tlv().map_err(|_| InvalidCrlFormat)
}

/// One extension: its OID, critical flag and the extnValue's content TLV.
fn extension<'a>(ext: &Tlv<'a>) -> Result<(Tlv<'a>, bool, Tlv<'a>), LoadCrlError> {
    let mut xi = ext.children();
    if ext.tag != der::SEQUENCE {
        return Err(InvalidCrlFormat);
    }
    let oid = next(&mut xi).filter(|o| o.tag == der::OBJECT_IDENTIFIER).ok_or(InvalidCrlFormat)?;
    let mut value = next(&mut xi).ok_or(InvalidCrlFormat)?;
    let mut critical = false;
    if value.tag == der::BOOLEAN {
        if value.len() != 1 || (value.val[0] != DER_FALSE && value.val[0] != DER_TRUE) {
            return Err(InvalidCrlFormat);
        }
        critical = value.val[0] == DER_TRUE;
        value = next(&mut xi).ok_or(InvalidCrlFormat)?;
    }
    // extnValue: exactly one TLV
    if value.tag != der::OCTET_STRING {
        return Err(InvalidCrlFormat);
    }
    let inner = Tlv::parse(value.val).filter(|i| i.raw.len() == value.len()).ok_or(InvalidCrlFormat)?;
    if !matches!(xi.next_tlv(), Ok(None)) {
        return Err(InvalidCrlFormat);
    }
    Ok((oid, critical, inner))
}

/// A partition number (1 ..= MAX_PARTS) of the RSP CRL extensions.
fn part_number(t: &Tlv<'_>) -> Result<u32, LoadCrlError> {
    Some(t)
        .filter(|t| t.tag == der::INTEGER)
        .and_then(|t| t.uint())
        .filter(|v| (1..=MAX_PARTS).contains(v))
        .ok_or(InvalidCrlFormat)
}

/// A parsed CertificateList (RFC 5280 5.1) with the extensions of SGP.22.
struct CertificateList<'a> {
    tbs: Tlv<'a>,
    signature: &'a [u8],
    revoked: Option<Tlv<'a>>,
    /// the issuing CI's subjectKeyIdentifier
    authority_key_id: &'a [u8],
    /// cRLNumber
    number: &'a [u8],
    /// a delta CRL's BaseCRLNumber
    base: Option<&'a [u8]>,
    /// parts in total (0: not partitioned) and this part's number
    total_parts: u32,
    part: u32,
}

/// One revokedCertificates entry: its serial number (normalized) and
/// whether it is to be removed (removeFromCRL).
struct RevokedCertificate<'a> {
    serial: &'a [u8],
    remove: bool,
}

/// The position of a TBSCertList field after the optional version
/// (RFC 5280 5.1): signature, issuer, thisUpdate, [nextUpdate].
const TBS_SIGNATURE: usize = 0;
const TBS_ISSUER: usize = 1;
const TBS_THIS_UPDATE: usize = 2;
const TBS_NEXT_UPDATE: usize = 3;

fn is_time(tag: Tag) -> bool {
    tag == der::UTC_TIME || tag == der::GENERALIZED_TIME
}

impl<'a> CertificateList<'a> {
    fn parse(input: &'a [u8]) -> Result<CertificateList<'a>, LoadCrlError> {
        let outer =
            Tlv::parse(input).filter(|o| o.tag == der::SEQUENCE || o.tag == TAG_REQUEST_CRL).ok_or(InvalidCrlFormat)?;
        let mut it = outer.children();
        let tbs = next(&mut it).filter(|t| t.tag == der::SEQUENCE).ok_or(InvalidCrlFormat)?;
        next(&mut it).filter(|t| t.tag == der::SEQUENCE).ok_or(InvalidCrlFormat)?; // signatureAlgorithm
        let signature = next(&mut it)
            .filter(|t| t.tag == der::BIT_STRING && t.len() >= 2 && t.val[0] == 0)
            .ok_or(InvalidCrlFormat)?;
        if !matches!(it.next_tlv(), Ok(None)) {
            return Err(InvalidCrlFormat);
        }
        let mut revoked = None;
        let mut authority_key_id = None;
        let mut number = None;
        let mut base = None;
        let (mut total_parts, mut part) = (0, 0);
        // TBSCertList: [version] signature issuer thisUpdate [nextUpdate]
        // [revokedCertificates] [0] crlExtensions
        let mut it = tbs.children();
        let mut position = 0;
        let mut extensions = false;
        let complete = loop {
            let t = match it.next_tlv() {
                Ok(Some(t)) => t,
                Ok(None) => break true,
                Err(_) => break false,
            };
            if position == 0 && t.tag == der::INTEGER {
                continue; // version
            }
            match position {
                TBS_SIGNATURE | TBS_ISSUER if t.tag != der::SEQUENCE => return Err(InvalidCrlFormat),
                TBS_THIS_UPDATE if !is_time(t.tag) => return Err(InvalidCrlFormat),
                TBS_SIGNATURE..=TBS_THIS_UPDATE => {}
                _ if t.tag == der::SEQUENCE && revoked.is_none() && !extensions => revoked = Some(t),
                _ if t.tag == TAG_CRL_EXTENSIONS && !extensions => {
                    let seq = Tlv::parse(t.val).filter(|s| s.tag == der::SEQUENCE).ok_or(InvalidCrlFormat)?;
                    let mut ei = seq.children();
                    while let Some(ext) = next_strict(&mut ei)? {
                        let (ext_oid, critical, value) = extension(&ext)?;
                        match ext_oid.val {
                            oid::CRL_NUMBER => {
                                if value.tag != der::INTEGER || value.is_empty() || value.len() > SERIAL_MAX + 1 {
                                    return Err(InvalidCrlFormat);
                                }
                                number = Some(value.val);
                            }
                            oid::DELTA_CRL_INDICATOR => {
                                if value.tag != der::INTEGER || value.is_empty() {
                                    return Err(InvalidCrlFormat);
                                }
                                base = Some(value.val);
                            }
                            cert::oid::AUTHORITY_KEY_ID => {
                                let key_id =
                                    (value.tag == der::SEQUENCE).then(|| value.find(TAG_KEY_IDENTIFIER)).flatten();
                                match key_id {
                                    Some(k) if k.len() == SKI_LEN => authority_key_id = Some(k.val),
                                    _ => return Err(InvalidCrlFormat),
                                }
                            }
                            oid::TOTAL_PARTIAL_CRL_NUMBER => total_parts = part_number(&value)?,
                            oid::PARTIAL_CRL_NUMBER => part = part_number(&value)?,
                            // e.g. issuingDistributionPoint: a scope this code cannot honour
                            _ if critical => return Err(InvalidCrlFormat),
                            _ => {}
                        }
                    }
                    extensions = true;
                }
                TBS_NEXT_UPDATE if is_time(t.tag) => {}
                _ => return Err(InvalidCrlFormat),
            }
            position += 1;
        };
        let (Some(authority_key_id), Some(number)) = (authority_key_id, number) else {
            return Err(InvalidCrlFormat);
        };
        if !complete
            || position <= TBS_THIS_UPDATE
            || !extensions
            || ((total_parts == 0) != (part == 0))
            || part > total_parts
        {
            return Err(InvalidCrlFormat);
        }
        Ok(CertificateList {
            tbs,
            signature: &signature.val[1..],
            revoked,
            authority_key_id,
            number,
            base,
            total_parts,
            part,
        })
    }

    /// The revokedCertificates entries; an error ends the list.
    fn revoked_certificates(&self) -> impl Iterator<Item = Result<RevokedCertificate<'a>, LoadCrlError>> + '_ {
        let mut it = self.revoked.map(|r| r.children());
        let mut failed = false;
        core::iter::from_fn(move || {
            if failed {
                return None;
            }
            let r = match next_strict(it.as_mut()?) {
                Ok(Some(rc)) => self.revoked_certificate(&rc),
                Ok(None) => return None,
                Err(e) => Err(e),
            };
            failed = r.is_err();
            Some(r)
        })
    }

    fn revoked_certificate(&self, rc: &Tlv<'a>) -> Result<RevokedCertificate<'a>, LoadCrlError> {
        if rc.tag != der::SEQUENCE {
            return Err(InvalidCrlFormat);
        }
        let mut ri = rc.children();
        let serial = next(&mut ri).filter(|s| s.tag == der::INTEGER && !s.is_empty()).ok_or(InvalidCrlFormat)?;
        next(&mut ri).ok_or(InvalidCrlFormat)?; // revocationDate
        let mut remove = false;
        if let Some(exts) = next_strict(&mut ri)? {
            // crlEntryExtensions, and nothing after them
            if exts.tag != der::SEQUENCE || !matches!(ri.next_tlv(), Ok(None)) {
                return Err(InvalidCrlFormat);
            }
            let mut ei = exts.children();
            while let Some(ext) = next_strict(&mut ei)? {
                let (ext_oid, critical, value) = extension(&ext)?;
                if ext_oid.val == oid::CRL_REASON {
                    if value.tag != der::ENUMERATED || value.len() != 1 {
                        return Err(InvalidCrlFormat);
                    }
                    remove = value.val[0] == REASON_REMOVE_FROM_CRL;
                    // RFC 5280 5.3.1: "may only appear in delta CRLs" (the C core
                    // took it in a complete CRL as nothing to remove)
                    if remove && self.base.is_none() && !crate::c_compat() {
                        return Err(InvalidCrlFormat);
                    }
                } else if critical {
                    return Err(InvalidCrlFormat);
                }
            }
        }
        let serial = strip_leading_zeros(serial.val);
        if serial.len() > SERIAL_MAX {
            return Err(InvalidCrlFormat);
        }
        Ok(RevokedCertificate { serial, remove })
    }
}

/// The revoked certificates of the CIs' CRLs, as stored ("crl").
#[derive(Default)]
pub(crate) struct CrlStore {
    image: Image,
}

impl CrlStore {
    /// The stored CRLs (a "CRL1" image is converted), or none.
    pub(crate) fn load(&mut self) {
        let raw = storage_get(KEY).unwrap_or_default();
        self.image = Image::decode(&raw).or_else(|| Image::migrate(&raw)).unwrap_or_default();
        self.image.drop_damaged();
    }

    /// Forget every CRL (factory reset).
    pub(crate) fn erase(&mut self) {
        self.image = Image::default();
        let _ = plat().storage_erase(KEY);
    }

    /// The certificate is revoked by the CRL in force of its CI or by a part
    /// of the one being collected.
    pub(crate) fn is_revoked(&self, c: &Cert<'_>) -> bool {
        let (Some(aki), Some(serial)) = (c.authority_key_id(), c.serial_number()) else { return false };
        if aki.len() != SKI_LEN {
            return false;
        }
        self.image
            .cis
            .iter()
            .position(|r| r.is_used() && r.ski == aki)
            .is_some_and(|ci| self.image.find_entry(ci, None, serial).is_some())
    }

    /// Verify a CRL with the key of its CI and store it: the parts still
    /// missing of a partitioned CRL.
    fn load_crl(&mut self, der: &[u8], identity: &Identity) -> Result<PartSet, LoadCrlError> {
        let crl = CertificateList::parse(der)?;
        let aki = crl.authority_key_id;
        let cred = identity.find_by_ci_ski(aki).ok_or(VerificationKeyNotFound)?;
        let ci_cert = Cert::parse(&identity.credentials()[cred].ci_cert).map_err(|_| VerificationKeyNotFound)?;
        let valid = ci_cert
            .curve()
            .is_some_and(|curve| crypto::ecdsa_verify_der(curve, ci_cert.public_key(), crl.tbs.raw, crl.signature));
        if !valid {
            return Err(InvalidSignature);
        }
        let number = strip_leading_zeros(crl.number);
        if number.len() > SERIAL_MAX {
            return Err(InvalidCrlFormat);
        }

        // the new state, committed only if complete
        let mut next = Box::new(self.image.clone());
        let ci = match next.cis.iter().rposition(|r| r.is_used() && r.ski == aki) {
            Some(ci) => ci,
            None => {
                let ci = next.cis.iter().position(|r| !r.is_used()).ok_or(NotEnoughMemorySpace)?;
                next.cis[ci] = CiRecord { used: 1, ..Default::default() };
                next.cis[ci].ski.copy_from_slice(aki);
                ci
            }
        };
        let total = crl.total_parts as u8;
        let CiRecord { in_force, pending, .. } = next.cis[ci];
        let vs_in_force = if in_force.is_used() { compare_uint(in_force.number(), number) } else { Ordering::Less };
        let pending_is_newer = pending.is_used() && compare_uint(pending.number(), number).is_gt();
        // a complete CRL and a delta CRL may have the same number (RFC 5280 5.2.4):
        // their parts are those of different CRLs
        let is_delta = crl.base.is_some();
        let pending_is_other = |v: &Version| {
            !v.is_used()
                || !compare_uint(v.number(), number).is_eq()
                || v.total_parts != total
                || v.is_delta() != is_delta
        };
        if let Some(base) = crl.base {
            // delta: on top of a complete base CRL at least as recent as its BaseCRLNumber
            if !in_force.is_complete() || compare_uint(in_force.number(), base).is_lt() {
                return Err(BaseCrlMissing);
            }
            if vs_in_force.is_gt() {
                return Err(FresherCrlAlreadyLoaded);
            }
            if crl.total_parts > 1 && !crate::c_compat() {
                // a partitioned delta (SGP.22 5.7.12: missingParts until all are there):
                // its parts go to a copy of the CRL in force, in force once complete (the
                // C core applied each part at once and reported none missing)
                if pending_is_newer {
                    return Err(FresherCrlAlreadyLoaded);
                }
                if vs_in_force.is_eq() && in_force.total_parts == total && in_force.is_delta() {
                    // a part of the delta in force (all of it is there): in place
                    next.cis[ci].in_force.parts = next.cis[ci].in_force.parts.with(crl.part);
                    next.apply(ci, Generation::InForce, &crl)?;
                } else if pending_is_other(&pending) {
                    next.drop_entries(ci, Some(Generation::Pending));
                    next.copy_in_force_to_pending(ci)?;
                    next.cis[ci].pending = Version::new_delta(number, total);
                }
                if next.cis[ci].pending.is_used() {
                    next.cis[ci].pending.parts = next.cis[ci].pending.parts.with(crl.part);
                    next.apply(ci, Generation::Pending, &crl)?;
                    if next.cis[ci].pending.is_complete() {
                        next.promote_pending(ci);
                    }
                }
                return self.commit(next, ci);
            }
            next.apply(ci, Generation::InForce, &crl)?;
            if crate::c_compat() {
                next.cis[ci].in_force.set_number(number); // its partitioning and kind kept
            } else {
                next.cis[ci].in_force = Version::new_delta(number, 0); // one CRL now, complete
            }
            if pending.is_used() && compare_uint(pending.number(), number).is_le() {
                // the delta supersedes the partitioned CRL being collected
                next.drop_entries(ci, Some(Generation::Pending));
                next.cis[ci].pending = Version::default();
            }
        } else if vs_in_force.is_gt() || pending_is_newer {
            return Err(FresherCrlAlreadyLoaded);
        } else if crl.total_parts == 0 {
            // a full CRL: in force at once
            next.drop_entries(ci, None);
            next.cis[ci].pending = Version::default();
            next.cis[ci].in_force = Version::new(number, 0);
            next.apply(ci, Generation::InForce, &crl)?;
        } else if !in_force.is_used() || (vs_in_force.is_eq() && in_force.total_parts == total && !in_force.is_delta())
        {
            // the first CRL, or more parts of the one in force: collected in place
            if !in_force.is_used() {
                next.cis[ci].in_force = Version::new(number, total);
            }
            next.cis[ci].in_force.parts = next.cis[ci].in_force.parts.with(crl.part);
            next.apply(ci, Generation::InForce, &crl)?;
        } else {
            // a newer partitioned CRL: staged until complete, the old one stays in force
            if pending_is_other(&pending) {
                next.drop_entries(ci, Some(Generation::Pending));
                next.cis[ci].pending = Version::new(number, total);
            }
            next.cis[ci].pending.parts = next.cis[ci].pending.parts.with(crl.part);
            next.apply(ci, Generation::Pending, &crl)?;
            if next.cis[ci].pending.is_complete() {
                next.promote_pending(ci);
            }
        }
        self.commit(next, ci)
    }

    /// Store the new image and keep it: the parts the CI's CRL still misses.
    fn commit(&mut self, mut next: Box<Image>, ci: usize) -> Result<PartSet, LoadCrlError> {
        plat().storage_write(KEY, &next.encode()).map_err(|_| NotEnoughMemorySpace)?;
        core::mem::swap(&mut self.image, &mut *next);
        Ok(self.image.cis[ci].collecting().missing_parts())
    }
}

impl Euicc {
    /// ES10b.LoadCRL (BF35, SGP.22 v2 5.7.12): `req` is the command TLV.
    pub(crate) fn load_crl(&mut self, req: &Tlv<'_>, max: usize) -> Es10Result {
        let r = match req.children().next_tlv() {
            Ok(Some(crl)) => self.crl.load_crl(crl.raw, &self.identity),
            _ => Err(InvalidCrlFormat),
        };
        let mut b = TlvBuilder::new(max);
        let m = b.open(tag::LOAD_CRL);
        match r {
            Ok(missing) => {
                let ok = b.open(TAG_RESPONSE_OK);
                if !missing.is_empty() {
                    // missingParts SEQUENCE OF SEQUENCE { number INTEGER } (automatic tags;
                    // the C core wrote the numbers as bare INTEGERs)
                    let mp = b.open(TAG_MISSING_PARTS);
                    for p in missing.numbers() {
                        if crate::c_compat() {
                            b.put_uint(der::INTEGER, p);
                            continue;
                        }
                        let q = b.open(der::SEQUENCE);
                        b.put_uint(TAG_PART_NUMBER, p);
                        b.close(q);
                    }
                    b.close(mp);
                }
                b.close(ok);
                logi!("LoadCRL: {} revoked certificate(s) stored", self.crl.image.n);
            }
            Err(e) => {
                b.put_uint(TAG_RESPONSE_ERROR, e as u32);
                logw!("LoadCRL: error {}", e as u8);
            }
        }
        b.close(m);
        finish_response(b)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rsp::identity::CredentialSet;
    use crate::tlv::Tag;
    use alloc::string::String;
    use alloc::vec::Vec;
    use std::sync::Mutex;

    /// Tests that use the "crl" key of the shared test storage run one at a time.
    static CRL_LOCK: Mutex<()> = Mutex::new(());

    fn td(name: &str) -> Vec<u8> {
        std::fs::read(std::format!("{}/testdata/crl/{}", env!("CARGO_MANIFEST_DIR"), name)).unwrap()
    }

    fn card() -> Euicc {
        crate::platform::testing::init();
        let mut e = Euicc::default();
        e.identity.use_builtin();
        e
    }

    fn load(e: &mut Euicc, req: &[u8]) -> Vec<u8> {
        let t = Tlv::parse(req).unwrap();
        e.load_crl(&t, 16384).unwrap()
    }

    fn revoked(e: &Euicc, d: &[u8]) -> bool {
        e.crl.is_revoked(&Cert::parse(d).unwrap())
    }

    #[test]
    fn integers() {
        use core::cmp::Ordering::*;
        assert_eq!(strip_leading_zeros(&[0, 0, 5]), &[5]);
        assert_eq!(strip_leading_zeros(&[0]), &[0]);
        assert_eq!(strip_leading_zeros(&[]), &[] as &[u8]);
        assert_eq!(compare_uint(&[0, 1, 0], &[0xFF]), Greater);
        assert_eq!(compare_uint(&[0, 0xFF], &[0xFF]), Equal);
        assert_eq!(compare_uint(&[2], &[3]), Less);
        assert_eq!(PartSet::first(0), PartSet(0));
        assert_eq!(PartSet::first(3), PartSet(7));
        assert_eq!(PartSet::first(32), PartSet(u32::MAX));
        assert_eq!(PartSet::first(200), PartSet(u32::MAX));
        assert_eq!(PartSet(0b101).numbers().collect::<Vec<_>>(), [1, 3]);
    }

    #[test]
    fn store_layout() {
        let mut s = Image { n: 2, rfu: 0x1234, ..Default::default() };
        s.cis[1] = CiRecord {
            used: 1,
            ski: [0xAA; 20],
            in_force: Version {
                used: 1,
                number_len: 2,
                total_parts: 3,
                delta: 9,
                parts: PartSet(0x0102_0304),
                number: [7; 20],
            },
            pending: Version { used: 1, number_len: 1, total_parts: 0, delta: 0, parts: PartSet(0), number: [8; 20] },
        };
        s.entries[63] = Entry { ci: 1, len: 3, pend: 1, serial: [5; 20] };
        let b = s.encode();
        assert_eq!(b.len(), IMAGE_SIZE);
        assert_eq!(&b[..8], &[0x43, 0x52, 0x4C, 0x32, 2, 0, 0x34, 0x12]);
        assert_eq!(b[88], 1);
        assert_eq!(&b[89..109], &[0xAA; 20]);
        assert_eq!(&b[109..112], &[0, 0, 0]); // padding
        assert_eq!(&b[112..120], &[1, 2, 3, 9, 4, 3, 2, 1]);
        assert_eq!(b[120], 7);
        assert_eq!(&b[140..143], &[1, 1, 0]);
        assert_eq!(b[148], 8);
        assert_eq!(&b[168 + 63 * 23..168 + 63 * 23 + 4], &[1, 3, 1, 5]);
        assert_eq!(Image::decode(&b), Some(s));
        assert_eq!(Image::decode(&b[1..]), None);
    }

    /// A CRL1 image (earlier firmware) is converted as the C code converts it.
    #[test]
    fn migration_like_c() {
        let _g = CRL_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut e = card();
        let txt = String::from_utf8(td("migrate.txt")).unwrap();
        let mut n = 0;
        for line in txt.lines().filter(|l| !l.is_empty() && !l.starts_with('#')) {
            // CRL1 image, the image the C code wrote ("-": none, nothing kept)
            let (old, new) = line.split_once(' ').unwrap();
            plat().storage_write(KEY, &td(old)).unwrap();
            e.crl.load();
            if new == "-" {
                assert_eq!(storage_get(KEY).unwrap(), td(old), "{old}");
                assert_eq!(e.crl.image, Image::default(), "{old}");
            } else {
                assert_eq!(storage_get(KEY).unwrap(), td(new), "{old}");
                // what the load keeps in memory is the image (its checks find nothing to drop)
                assert_eq!(e.crl.image.encode(), td(new), "{old}");
            }
            n += 1;
        }
        assert!(n >= 3);
        // not a known image: nothing kept (and nothing written)
        plat().storage_write(KEY, &[0x43, 0x52, 0x4C, 0x31, 0, 0]).unwrap();
        e.crl.load();
        assert_eq!(e.crl.image.len(), 0);
        assert_eq!(storage_get(KEY).unwrap().len(), 6);
        plat().storage_erase(KEY).unwrap();
    }

    /// The LoadCRL sequences of testdata/crl/*.txt (CRLs signed with the
    /// SGP.26 CIs or the test PKI of testdata/identity), run through the C
    /// es10_load_crl by testdata/gen_c_vectors.py: after every request the
    /// response, the stored image (SHA-256) and the revocation state of a set
    /// of certificates are those of the C code.
    fn run(name: &str) {
        let _c = crate::CCompat::on(); // replays the C core's vectors
        let txt = String::from_utf8(td(name)).unwrap();
        crate::platform::testing::init();
        let mut e = Euicc::default();
        let mut certs: Vec<Vec<u8>> = Vec::new();
        let mut steps = 0;
        for line in txt.lines().filter(|l| !l.is_empty() && !l.starts_with('#')) {
            let f: Vec<&str> = line.split(' ').collect();
            match f[0] {
                // identity: builtin, or sets (CI certificate files) for the CI lookup
                "identity" => {
                    if f[1] == "builtin" {
                        e.identity.use_builtin();
                    } else {
                        let sets = f[1..]
                            .iter()
                            .map(|n| {
                                let d = std::fs::read(std::format!(
                                    "{}/testdata/identity/{}",
                                    env!("CARGO_MANIFEST_DIR"),
                                    n
                                ))
                                .unwrap();
                                let c = Cert::parse(&d).unwrap();
                                let (curve, ski) =
                                    (c.curve().unwrap(), c.subject_key_id().unwrap().try_into().unwrap());
                                CredentialSet::new(curve, d.clone(), ski, Vec::new(), Vec::new(), [0; 32])
                            })
                            .collect();
                        e.identity.set_credentials(sets);
                    }
                }
                // the stored image before the load: a file or none
                "image" => {
                    if f[1] == "-" {
                        plat().storage_erase(KEY).unwrap();
                    } else {
                        plat().storage_write(KEY, &td(f[1])).unwrap();
                    }
                    e.crl.load();
                }
                "certs" => certs = f[1..].iter().map(|n| td(n)).collect(),
                "check" => {
                    let mask: String = certs.iter().map(|d| if revoked(&e, d) { '1' } else { '0' }).collect();
                    assert_eq!(mask, f[1], "{name}: {line}");
                }
                // request-file response-hex store-sha256 revoked-mask
                "load" => {
                    let rsp = load(&mut e, &td(f[1]));
                    assert_eq!(hex::encode(&rsp), f[2], "{name}: {line}");
                    let img = storage_get(KEY).map(|i| hex::encode(crypto::sha256(&i)));
                    assert_eq!(img.as_deref().unwrap_or("-"), f[3], "{name}: {line}");
                    let mask: String = certs.iter().map(|d| if revoked(&e, d) { '1' } else { '0' }).collect();
                    assert_eq!(mask, f[4], "{name}: {line}");
                    steps += 1;
                }
                "final" => assert_eq!(storage_get(KEY).unwrap(), td(f[1]), "{name}"),
                op => panic!("{op}"),
            }
        }
        assert!(steps >= 5, "{name}");
    }

    /// RFC 5280 5.3.1: removeFromCRL "may only appear in delta CRLs": a complete CRL
    /// with it is refused (invalidCRLFormat); the C core took it
    #[test]
    fn remove_from_crl_only_in_deltas() {
        let _g = CRL_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut e = card();
        plat().storage_erase(KEY).unwrap();
        e.crl.load();
        assert_eq!(hex::encode(load(&mut e, &td("fmt_76.der"))), "bf3503810102");
        let _c = crate::CCompat::on();
        assert_eq!(hex::encode(load(&mut e, &td("fmt_76.der"))), "bf3502a000");
        plat().storage_erase(KEY).unwrap();
    }

    /// a delta CRL in 2 parts (7 on base 6): part 1 reports part 2 missing, and the
    /// delta is in force once both are there (the C core: each part at once, none missing)
    #[test]
    fn partitioned_delta() {
        let _g = CRL_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut e = card();
        let certs: Vec<Vec<u8>> = ["n_128.der", "n_777.der"].iter().map(|n| td(n)).collect();
        let mask = |e: &Euicc| -> String { certs.iter().map(|d| if revoked(e, d) { '1' } else { '0' }).collect() };
        for compat in [false, true] {
            let _c = compat.then(crate::CCompat::on);
            plat().storage_erase(KEY).unwrap();
            e.crl.load();
            assert_eq!(hex::encode(load(&mut e, &td("sgp26_06.der"))), "bf3502a000");
            assert_eq!(mask(&e), "00");
            let r1 = hex::encode(load(&mut e, &td("delta7_p1.der")));
            assert_eq!(r1, if compat { "bf3502a000" } else { "bf3509a007a0053003800102" });
            assert_eq!(mask(&e), "10"); // revoked as soon as a part names it
            assert_eq!(hex::encode(load(&mut e, &td("delta7_p2.der"))), "bf3502a000");
            assert_eq!(mask(&e), "11");
            // a part again, once the delta is in force: nothing missing, nothing changes
            assert_eq!(hex::encode(load(&mut e, &td("delta7_p1.der"))), "bf3502a000");
            assert_eq!(mask(&e), "11");
        }
        plat().storage_erase(KEY).unwrap();
    }

    /// The LoadCRL request of `crl` (a request file) changed by `edit` (on
    /// the TBSCertList's children) and signed again with the SGP.26 test CI
    /// (NIST; its published private key).
    fn resigned(crl: &[u8], edit: impl Fn(Vec<Tlv<'_>>) -> Vec<Vec<u8>>) -> Vec<u8> {
        const SK_CI_NIST: [u8; 32] = [
            0xaa, 0xe5, 0x25, 0x06, 0x06, 0x35, 0xa4, 0xbc, 0x32, 0xe9, 0xc4, 0xb9, 0xb4, 0xdd, 0x00, 0xc9, 0x7a, 0xb7,
            0xbd, 0xb9, 0xc6, 0x22, 0xfd, 0x17, 0x5c, 0xc7, 0x28, 0xa2, 0x93, 0x4d, 0x74, 0x4e,
        ];
        let request = Tlv::parse(crl).unwrap();
        let list = request.children().next().unwrap();
        let mut parts = list.children();
        let (tbs, algorithm) = (parts.next().unwrap(), parts.next().unwrap());
        let tbs = crate::tlv::tlv(der::SEQUENCE, &edit(tbs.children().collect()).concat());
        let rs = crypto::ecdsa_sign(crypto::Curve::NistP256, &SK_CI_NIST, &tbs).unwrap();
        let integer = |v: &[u8]| {
            let v = strip_leading_zeros(v);
            crate::tlv::tlv(der::INTEGER, &[if v[0] & 0x80 != 0 { &[0][..] } else { &[] }, v].concat())
        };
        let signature = crate::tlv::tlv(der::SEQUENCE, &[integer(&rs[..32]), integer(&rs[32..])].concat());
        let bits = crate::tlv::tlv(der::BIT_STRING, &[&[0][..], &signature].concat());
        let list = crate::tlv::tlv(list.tag, &[&tbs[..], algorithm.raw, &bits].concat());
        crate::tlv::tlv(request.tag, &list)
    }

    /// review: a partitioned complete CRL and a partitioned delta CRL with the
    /// same cRLNumber (RFC 5280 5.2.4: issued together) are different CRLs: a
    /// part of the delta does not complete the staged parts of the complete
    /// one (before, it did, and the CRL in force was replaced by the parts
    /// loaded: its revocations were gone)
    #[test]
    fn partitioned_full_and_delta_of_one_number() {
        let _g = CRL_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut e = card();
        let dpauth = td("dpauth_nist.der");
        // part 1 of 2 of the complete CRL 7: delta7_p1 without its deltaCRLIndicator
        let full7_p1 = resigned(&td("delta7_p1.der"), |tbs| {
            tbs.iter()
                .map(|t| match t.tag {
                    Tag(0xA0) => {
                        let extensions = t.children().next().unwrap();
                        let delta =
                            |x: &Tlv<'_>| x.children().next().is_some_and(|o| o.val == oid::DELTA_CRL_INDICATOR);
                        let kept: Vec<u8> =
                            extensions.children().filter(|x| !delta(x)).flat_map(|x| x.raw.to_vec()).collect();
                        crate::tlv::tlv(Tag(0xA0), &crate::tlv::tlv(der::SEQUENCE, &kept))
                    }
                    _ => t.raw.to_vec(),
                })
                .collect()
        });
        for staged_first in [true, false] {
            plat().storage_erase(KEY).unwrap();
            e.crl.load();
            assert_eq!(hex::encode(load(&mut e, &td("sgp26_06.der"))), "bf3502a000");
            assert!(revoked(&e, &dpauth), "revoked by CRL 6");
            let (first, second) =
                if staged_first { (&full7_p1, td("delta7_p2.der")) } else { (&td("delta7_p2.der"), full7_p1.clone()) };
            // the other part of the same number and total, of the other kind: still
            // the other part missing
            let (missing_2, missing_1) = ("bf3509a007a0053003800102", "bf3509a007a0053003800101");
            assert_eq!(hex::encode(load(&mut e, first)), if staged_first { missing_2 } else { missing_1 });
            assert_eq!(hex::encode(load(&mut e, &second)), if staged_first { missing_1 } else { missing_2 });
            assert!(revoked(&e, &dpauth), "CRL 6 still in force (staged_first={staged_first})");
        }
        plat().storage_erase(KEY).unwrap();
    }

    /// missingParts SEQUENCE OF SEQUENCE { number INTEGER } (automatic tags): each
    /// part as 30 03 80 01 nn (the C core wrote bare INTEGERs, 02 01 nn)
    #[test]
    fn missing_parts_encoding() {
        let _g = CRL_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut e = card();
        plat().storage_erase(KEY).unwrap();
        e.crl.load();
        assert_eq!(hex::encode(load(&mut e, &td("sgp26_10.der"))), "bf3509a007a0053003800102");
        plat().storage_erase(KEY).unwrap();
        e.crl.load();
        let _c = crate::CCompat::on();
        assert_eq!(hex::encode(load(&mut e, &td("sgp26_10.der"))), "bf3507a005a003020102");
        plat().storage_erase(KEY).unwrap();
    }

    #[test]
    fn sgp26_ci_sequence_like_c() {
        let _g = CRL_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        run("seq_sgp26.txt");
    }

    #[test]
    fn format_checks_like_c() {
        let _g = CRL_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        run("seq_format.txt");
    }

    #[test]
    fn three_cis_like_c() {
        let _g = CRL_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        run("seq_3ci.txt");
    }

    #[test]
    fn damaged_image_like_c() {
        let _g = CRL_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        run("seq_damaged.txt");
    }

    #[test]
    fn empty_request() {
        let _g = CRL_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut e = card();
        plat().storage_erase(KEY).unwrap();
        e.crl.load();
        // no CRL in the request: invalidCRLFormat
        assert_eq!(load(&mut e, &[0xBF, 0x35, 0x00]), [0xBF, 0x35, 0x03, 0x81, 0x01, 0x02]);
        assert_eq!(load(&mut e, &[0xBF, 0x35, 0x02, 0x30, 0x00]), [0xBF, 0x35, 0x03, 0x81, 0x01, 0x02]);
        assert_eq!(storage_get(KEY), None);
    }
}

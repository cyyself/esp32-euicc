//! Interpreter for the TCA "eUICC Profile Package: Interoperable Format"
//! (SAIP): turns the unprotected profile package into the file system image
//! ([`crate::uicc::fs`]) of the profile.
//!
//! Supported PEs: header, mf/cd/telecom/usim/opt-usim/isim/opt-isim/phonebook/
//! gsm-access/df-5gs/df-saip/... (template based), genericFileManagement,
//! pinCodes, pukCodes, akaParameter, securityDomain (OTA keys), rfm, end.  The
//! application PE is accepted and ignored here (the BPP installation hands
//! the applets to the Java Card runtime).
//!
//! The AKA parameters, the PIN table and the OTA configuration are written
//! into the image as internal files ([`FileType::Internal`]) in their stored
//! layouts: [`AkaParams`], [`PinTable`] and [`ota_config::OtaConfig`].

mod fcp;
mod ota_config;
#[rustfmt::skip] // generated: tools/gen_saip_templates.py
pub(crate) mod templates;
#[cfg(test)]
mod tests;

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::fmt;

use crate::tlv::{self, Tag, Tlv, TlvIter};
use crate::uicc::fs::{
    self, fid, ArrRef, Builder, FileType, Image, Node, NodeFlags, NodeId, FID_INT_AKA, FID_INT_AUTHCNT, FID_INT_OTA,
    FID_INT_PINS,
};
use crate::uicc::naa::{milenage, AkaParams, Algorithm};
use crate::uicc::naa::{tuak, KeyRef, PinAttributes, PinEntry, PinTable, MAX_PIN_ENTRIES};
use crate::{logd, loge, logi, logw};
use fcp::{DefaultValue, Fcp, InitialContent, InvalidFcp, SPECIAL_RW_DEACTIVATED};
pub(crate) use ota_config::OTA_CFG_SIZE;
use ota_config::{OtaConfig, OtaKey, OtaRfm, RFM_MAX_TARS};
use templates::{Template, TemplateBase, TemplateFile, TEMPLATES};
use InstallError::{InsufficientMemory, PeProcessing};

/// The corrected rules (the SFI from the FID, an RFM instance without access
/// domain without file access), see [`crate::c_compat`].
fn sfi_from_fid() -> bool {
    !crate::c_compat()
}

/// The SAIP constraints the C core did not check: a malformed or incomplete
/// PE fails, see [`crate::c_compat`].
fn strict() -> bool {
    !crate::c_compat()
}

/// Why an installation failed: the SGP.22 ErrorReason of the
/// ProfileInstallationResult (its value is the code).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum InstallError {
    /// installFailedDueToInsufficientMemoryForProfile
    InsufficientMemory = 10,
    /// installFailedDueToPEProcessingError
    PeProcessing = 12,
    /// installFailedDueToDataMismatch (the ICCID is not the expected one)
    DataMismatch = 13,
}

impl fmt::Display for InstallError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", *self as u8)
    }
}

impl From<InvalidFcp> for InstallError {
    fn from(_: InvalidFcp) -> Self {
        PeProcessing
    }
}

/// The tags of the ProfileElement CHOICE (SAIP 8.1).
mod pe {
    use crate::tlv::Tag;
    pub(super) const HEADER: Tag = Tag(0xA0);
    pub(super) const GENERIC_FILE_MANAGEMENT: Tag = Tag(0xA1);
    pub(super) const PIN_CODES: Tag = Tag(0xA2);
    pub(super) const PUK_CODES: Tag = Tag(0xA3);
    pub(super) const AKA_PARAMETER: Tag = Tag(0xA4);
    pub(super) const CDMA_PARAMETER: Tag = Tag(0xA5);
    pub(super) const SECURITY_DOMAIN: Tag = Tag(0xA6);
    pub(super) const RFM: Tag = Tag(0xA7);
    pub(super) const APPLICATION: Tag = Tag(0xA8);
    pub(super) const NON_STANDARD: Tag = Tag(0xA9);
    pub(super) const END: Tag = Tag(0xAA);
    /// the template based PEs (mf [16] to ...): one-byte and two-byte tags
    pub(super) const TEMPLATES: [core::ops::RangeInclusive<Tag>; 2] =
        [Tag(0xB0)..=Tag(0xBF), Tag(0xBF1F)..=Tag(0xBF30)];
    /// PEHeader, the first element of every PE: { mandated NULL, identification }
    pub(super) const PE_HEADER: Tag = Tag(0xA0);
    /// PEHeader.mandated
    pub(super) const MANDATED: Tag = Tag(0x80);
}

/// The tags inside the PEs (SAIP 8.x, PE_Definitions ASN.1).
mod tag {
    use crate::tlv::Tag;
    // a template PE: templateID, then its files [n]
    pub(super) const TEMPLATE_ID: Tag = Tag(0x81);
    // File (SAIP 8.3.1): its elements
    pub(super) const DO_NOT_CREATE: Tag = Tag(0x80);
    pub(super) const FILE_DESCRIPTION: Tag = Tag(0xA1);
    pub(super) const FILL_FILE_OFFSET: Tag = Tag(0x82);
    pub(super) const FILL_FILE_CONTENT: Tag = Tag(0x83);
    // PE-GenericFileManagement: fileManagementCMD { filePath, createFCP, fillFileOffset, fillFileContent }
    pub(super) const FILE_MANAGEMENT_CMD: Tag = Tag(0xA1);
    pub(super) const GFM_FILE_PATH: Tag = Tag(0x80);
    pub(super) const GFM_CREATE_FCP: Tag = Tag(0x62);
    pub(super) const GFM_FILL_FILE_OFFSET: Tag = Tag(0x02);
    pub(super) const GFM_FILL_FILE_CONTENT: Tag = Tag(0x81);
    // PE-PINCodes / PE-PUKCodes: the codes, pinconfig (a filePath instead: shared PINs)
    pub(super) const CODES: Tag = Tag(0xA1);
    pub(super) const PIN_CONFIG: Tag = Tag(0xA0);
    // PINConfiguration / PUKConfiguration
    pub(super) const KEY_REFERENCE: Tag = Tag(0x80);
    pub(super) const VALUE: Tag = Tag(0x81);
    pub(super) const UNBLOCKING_PIN_REFERENCE: Tag = Tag(0x82);
    pub(super) const PIN_ATTRIBUTES: Tag = Tag(0x83);
    pub(super) const PIN_RETRIES: Tag = Tag(0x84);
    pub(super) const PUK_RETRIES: Tag = Tag(0x82);
    // PE-AKAParameter: algoConfiguration { mappingParameter | algoParameter }, sqnOptions, sqnDelta, sqnAgeLimit, sqnInit
    pub(super) const ALGO_CONFIGURATION: Tag = Tag(0xA1);
    pub(super) const MAPPING_PARAMETER: Tag = Tag(0xA0);
    pub(super) const MAPPING_SOURCE: Tag = Tag(0x81);
    pub(super) const ALGO_PARAMETER: Tag = Tag(0xA1);
    pub(super) const SQN_OPTIONS: Tag = Tag(0x82);
    pub(super) const SQN_DELTA: Tag = Tag(0x83);
    pub(super) const SQN_AGE_LIMIT: Tag = Tag(0x84);
    pub(super) const SQN_INIT: Tag = Tag(0xA5);
    // AlgoParameter
    pub(super) const ALGORITHM_ID: Tag = Tag(0x80);
    pub(super) const ALGORITHM_OPTIONS: Tag = Tag(0x81);
    pub(super) const KEY: Tag = Tag(0x82);
    pub(super) const OPC: Tag = Tag(0x83);
    pub(super) const ROTATION_CONSTANTS: Tag = Tag(0x84);
    pub(super) const XORING_CONSTANTS: Tag = Tag(0x85);
    pub(super) const AUTH_COUNTER_MAX: Tag = Tag(0x86);
    pub(super) const NUMBER_OF_KECCAK: Tag = Tag(0x87);
    // PE-SecurityDomain: keyList { KeyObject { keyIdentifier, keyVersionNumber, keyCompontents { { keyType, keyData } } } }
    pub(super) const KEY_LIST: Tag = Tag(0xA2);
    pub(super) const KEY_IDENTIFIER: Tag = Tag(0x82);
    pub(super) const KEY_VERSION: Tag = Tag(0x83);
    pub(super) const SEQUENCE: Tag = Tag(0x30);
    pub(super) const KEY_TYPE: Tag = Tag(0x80);
    pub(super) const KEY_DATA: Tag = Tag(0x86);
    // PE-RFM: instanceAID, tarList, minimumSecurityLevel, uiccAccessDomain, uiccAdminAccessDomain, adfRFMAccess { adfAID }
    pub(super) const INSTANCE_AID: Tag = Tag(0x4F);
    pub(super) const TAR_LIST: Tag = Tag(0xA0);
    pub(super) const MINIMUM_SECURITY_LEVEL: Tag = Tag(0x81);
    pub(super) const ACCESS_DOMAIN: Tag = Tag(0x04);
    pub(super) const ADF_RFM_ACCESS: Tag = Tag(0x30);
    pub(super) const ADF_AID: Tag = Tag(0x80);
    // ProfileHeader
    pub(super) const MAJOR_VERSION: Tag = Tag(0x80);
    pub(super) const MINOR_VERSION: Tag = Tag(0x81);
    pub(super) const ICCID: Tag = Tag(0x83);
}

/// The profile package versions supported: SAIP 1.x to 3.x.
const VERSIONS: core::ops::RangeInclusive<u32> = 1..=3;
/// The AIDs (RID + application code) of the NAAs whose ADFs are template bases.
const AID_USIM: [u8; 7] = [0xA0, 0x00, 0x00, 0x00, 0x87, 0x10, 0x02];
const AID_ISIM: [u8; 7] = [0xA0, 0x00, 0x00, 0x00, 0x87, 0x10, 0x04];
const AID_CSIM: [u8; 7] = [0xA0, 0x00, 0x00, 0x03, 0x43, 0x10, 0x02];
/// TS 102 221: records of 1 to 255 bytes, at most 254 of them.
const MAX_RECORD_LEN: u16 = 255;
const MAX_RECORDS: u16 = 254;
/// SAIP defaults: pinAttributes, maxNumOfAttemps-retryNumLeft of a PIN (3 / 3) and a PUK (10 / 10).
const PIN_ATTRIBUTES_DEFAULT: PinAttributes =
    PinAttributes(PinAttributes::ENABLED | PinAttributes::CHANGE_ALLOWED | PinAttributes::STATE_CHANGE_ALLOWED);
const PIN_RETRIES_DEFAULT: u8 = 0x33;
const PUK_RETRIES_DEFAULT: u8 = 0xAA;
/// The PIN context of a PIN defined before any DF: an index no node has.
const NO_PIN_CONTEXT: u16 = u16::MAX;
/// AKA defaults: sqnOptions, sqnDelta and sqnAgeLimit (2^28).
const SQN_OPTIONS_DEFAULT: u8 = 0x02;
const SQN_DELTA_DEFAULT: [u8; 6] = [0x00, 0x00, 0x10, 0x00, 0x00, 0x00];
/// A sequence number: SEQ (43 bits) || IND (5 bits, an index of the SQN array).
const SQN_IND_BITS: u32 = 5;
const SQN_SEQ_MASK: u64 = (1 << 43) - 1;
const SQN_LEN: usize = 6;
/// The length of the content of FID_INT_AUTHCNT: max || count, 3 bytes each.
const AUTH_COUNTER_SIZE: u32 = 6;
const AUTH_COUNTER_MAX_LEN: usize = 3;
/// SCP80 key sets use KVN 01 to 0F; KIc (1), KID (2) and DEK (3).
const OTA_KVNS: core::ops::RangeInclusive<u8> = 0x01..=0x0F;
const OTA_KEY_IDS: core::ops::RangeInclusive<u8> = 1..=3;
/// The minimum security level of an RFM instance without one: a cryptographic checksum (SPI 1).
const RFM_MSL_DEFAULT: u8 = 0x02;
/// Access Domain Parameters (TS 102 226 8.2.1.3.2.5): full access, none, the
/// Access Domain Data (3 bytes after the ADP).
const ADP_FULL: u8 = 0x00;
const ADP_NONE: u8 = 0xFF;
const ADP_DATA: u8 = 0x02;
/// The default TAR of an RFM instance: bytes 13 to 15 of its AID (TS 102 226).
const INSTANCE_AID_TAR: core::ops::Range<usize> = 12..15;
/// The RFM instances' Access Domain Data.
const ADD_LEN: usize = 3;
/// File content not given: 'FF' bytes.
const UNSET: u8 = 0xFF;
/// The ICCID: 10 bytes (TS 102 221 13.2).
const ICCID_LEN: usize = 10;
/// The AKA key K: 128 or 256 bits.
const KEY_LENGTHS: [usize; 2] = [16, 32];
/// A TAR (TS 101 220): 3 bytes.
const TAR_LEN: usize = 3;
/// SFIs are 1 to 30 (TS 102 221 8.3); a FID's 5 low bits give one.
const SFIS: core::ops::RangeInclusive<u8> = 1..=30;
const SFI_OF_FID: u16 = 0x1F;

/// The context-specific tag of a PE's field number `n`.
fn field_tag(n: u8) -> Tag {
    const CONTEXT_CONSTRUCTED: u32 = 0xA0;
    /// tag numbers from 31 on: '1F' in the first byte, the number in the next
    const LONG_FORM: u32 = 0xBF00;
    const LONG_FORM_FIRST: u8 = 31;
    Tag(if n < LONG_FORM_FIRST { CONTEXT_CONSTRUCTED } else { LONG_FORM } + u32::from(n))
}

fn find_template(oid: &Tlv<'_>) -> Option<&'static Template> {
    TEMPLATES.iter().find(|t| t.oid == oid.val)
}

/// PEHeader.mandated (the first element of a PE: A0 { 80 mandated NULL, 81 id })
fn pe_mandated(pe: &Tlv<'_>) -> bool {
    pe.find(pe::PE_HEADER).and_then(|h| h.find(pe::MANDATED)).is_some()
}

/// The expected image size: TS.48 packages grow about 2.6 to 2.7 times (the
/// template files); a little more is reserved (a growth costs a copy), the
/// rest returned at the end.
fn image_hint(upp_len: usize) -> usize {
    let h = upp_len * 11 / 4 + 2048;
    h.min(upp_len + 40 * 1024)
}

/// fillFileOffset: the offset in the file moves on by `t`'s value.
fn skip(offset: usize, t: &Tlv<'_>) -> usize {
    t.uint().map_or(offset, |v| offset.wrapping_add(v as usize))
}

/// The key material (K, OPc) an akaParameter PE passes through while it is
/// installed: its parameters, and the stored form (the parameters of the
/// NAA it maps from, then its own).  Wiped when dropped, so on every exit of
/// [`Installer::aka_parameter`], errors included.  (Their copy in the image
/// is the profile's.)
struct AkaKeyMaterial {
    params: AkaParams,
    stored: [u8; AkaParams::SIZE],
}

impl AkaKeyMaterial {
    fn new() -> Self {
        AkaKeyMaterial { params: AkaParams::default(), stored: [0; AkaParams::SIZE] }
    }

    fn wipe(&mut self) {
        self.params = AkaParams::default();
        self.stored.fill(0);
        core::hint::black_box(self); // keeps the compiler from dropping the writes
    }
}

impl Drop for AkaKeyMaterial {
    fn drop(&mut self) {
        self.wipe();
    }
}

// ------------------------------------------------------------ the installation

/// The installation of one profile package, PE by PE.
pub(crate) struct Installer {
    b: Builder,
    mf: Option<NodeId>,
    /// the last ADF.USIM, ADF.ISIM and ADF.CSIM created: the base DFs of
    /// their templates
    usim: Option<NodeId>,
    isim: Option<NodeId>,
    csim: Option<NodeId>,
    /// the most recently created ADF
    last_naa: Option<NodeId>,
    /// the "PIN Context": the first DF / ADF of the previous template or GFM PE
    pin_ctx: Option<NodeId>,
    have_header: bool,
    iccid: Option<[u8; 10]>,
    pins: PinTable,
    ota: OtaConfig,
    /// PEs processed
    pes: u32,
    /// the End PE was seen
    end: bool,
}

impl Installer {
    /// Start an installation: `iccid` the expected ICCID (EF.ICCID coding),
    /// `upp_len` the package size (for the first allocations).
    pub(crate) fn begin(iccid: Option<&[u8; 10]>, upp_len: usize) -> Result<Box<Installer>, InstallError> {
        let b = Builder::with_size_hint(image_hint(upp_len)).ok_or(InsufficientMemory)?;
        Ok(Box::new(Installer {
            b,
            mf: None,
            usim: None,
            isim: None,
            csim: None,
            last_naa: None,
            pin_ctx: None,
            have_header: false,
            iccid: iccid.copied(),
            pins: PinTable::default(),
            ota: OtaConfig::default(),
            pes: 0,
            end: false,
        }))
    }

    /// The End PE was seen.
    pub(crate) fn ended(&self) -> bool {
        self.end
    }

    /// The node of a filePath (FIDs from the MF, the temporary FIDs of ADFs).
    fn resolve_path(&self, path: &[u8]) -> Option<NodeId> {
        let mut cur = self.mf;
        for (i, f) in path.chunks_exact(2).enumerate() {
            let id = u16::from_be_bytes([f[0], f[1]]);
            if !(id == fid::MF && i == 0) {
                cur = Some(self.b.find_child(cur, id)?);
            }
        }
        cur
    }

    fn base_df(&self, base: TemplateBase) -> Option<NodeId> {
        match base {
            TemplateBase::Mf => self.mf,
            TemplateBase::Usim => self.usim,
            TemplateBase::Isim => self.isim,
            TemplateBase::Csim => self.csim,
        }
    }

    fn note_adf(&mut self, adf: NodeId) {
        let n = &self.b.image()[adf];
        if n.aid_starts_with(&AID_USIM) {
            self.usim = Some(adf);
        } else if n.aid_starts_with(&AID_ISIM) {
            self.isim = Some(adf);
        } else if n.aid_starts_with(&AID_CSIM) {
            self.csim = Some(adf);
        }
        self.last_naa = Some(adf);
    }

    /// fillFileContent: `t`'s value at `offset` of EF `ef` (cut at its end);
    /// the offset after it.
    fn fill(&mut self, ef: NodeId, offset: usize, t: &Tlv<'_>) -> usize {
        let n = self.b.image()[ef];
        if !n.typ.is_ef() {
            return offset;
        }
        let room = (n.size as usize).saturating_sub(offset);
        let len = t.len().min(room);
        if len < t.len() {
            logw!("SAIP: content for {:04X} truncated ({} > {})", n.fid, t.len(), room);
        }
        if len != 0 {
            if let Some(dst) = self.b.content_mut(ef).get_mut(offset..offset + len) {
                dst.copy_from_slice(&t.val[..len]);
            }
        }
        offset.wrapping_add(t.len())
    }

    /// A file's FCP (an invalid one fails the PE).
    fn parse_fcp<'a>(t: &Tlv<'a>) -> Result<Fcp<'a>, InvalidFcp> {
        Fcp::parse(t).inspect_err(|e| logw!("SAIP: {}", e))
    }

    /// The installation's internal file `fid` of DF `parent`: never a file
    /// of the package with the same FID (key material must not go into a
    /// file the terminal can read).
    fn internal_file(&self, parent: Option<NodeId>, fid: u16) -> Option<NodeId> {
        self.b.image().find(|n| n.parent == parent && n.fid == fid && n.typ == FileType::Internal)
    }

    /// The security attributes of a new file: the FCP's (one byte: a record
    /// of the EF.ARR of its level), else the template's record.
    fn security_attributes(fcp: Option<ArrRef>, template_record: Option<u8>, at_mf_level: bool) -> ArrRef {
        let arr = if at_mf_level { fid::ARR_MF } else { fid::ARR_DF };
        match fcp {
            Some(a) => match a.as_bytes() {
                &[record] => ArrRef::new(arr, record),
                _ => a,
            },
            None => template_record.map_or(ArrRef::default(), |r| ArrRef::new(arr, r)),
        }
    }

    /// Create one file: of template file `tf` (none: a GFM createFCP) as
    /// `file` gives it (none: the template's default) in DF `parent` (none:
    /// at the root).  `Ok(None)` if not created.
    fn create_file(
        &mut self,
        tf: Option<&TemplateFile>,
        file: Option<&Tlv<'_>>,
        parent: Option<NodeId>,
        by_default: bool,
        gfm_fcp: Option<&Tlv<'_>>,
    ) -> Result<Option<NodeId>, InstallError> {
        if file.is_none() && !by_default && gfm_fcp.is_none() {
            return Ok(None);
        }
        let mut fcp = None;
        if let Some(file) = file {
            let mut items = file.children();
            for t in items.by_ref() {
                if t.tag == tag::DO_NOT_CREATE {
                    return Ok(None);
                }
                if t.tag == tag::FILE_DESCRIPTION && fcp.is_none() {
                    fcp = Some(Self::parse_fcp(&t)?);
                }
            }
            if items.failed() && strict() {
                logw!("SAIP: malformed File");
                return Err(PeProcessing);
            }
        }
        if let Some(g) = gfm_fcp {
            fcp = Some(Self::parse_fcp(g)?);
        }
        let f = fcp.unwrap_or_default();

        let parent = parent.map(|p| self.b.df_target(p)); // files created in a DF link go to its DF
        let mut n = Node {
            parent,
            life_cycle: if fcp.is_some() { f.life_cycle } else { fs::LifeCycle::ACTIVATED },
            ..Node::default()
        };
        if f.special & SPECIAL_RW_DEACTIVATED != 0 && !crate::c_compat() {
            n.flags.insert(NodeFlags::RW_DEACTIVATED);
        }
        if let Some(tf) = tf {
            n.fid = tf.fid;
            n.typ = tf.typ;
            n.sfi = tf.sfi;
            if tf.typ.has_records() {
                n.record_len = tf.size;
                n.record_count = tf.record_count;
            } else if matches!(tf.typ, FileType::Transparent | FileType::BerTlv) {
                n.size = u32::from(tf.size);
            }
        }
        if let Some(fd) = f.descriptor {
            let typ = FileType::from_descriptor(fd[0]);
            if let Some(t) = typ.filter(|_| !matches!(n.typ, FileType::Mf | FileType::Adf)) {
                n.typ = t;
            }
            n.shareable = fd[0] & fs::descriptor::SHAREABLE != 0;
            if typ.is_some_and(FileType::has_records) {
                match *fd {
                    [_, _, hi, lo] => n.record_len = u16::from_be_bytes([hi, lo]),
                    [_, _, len] => n.record_len = u16::from(len),
                    _ => {}
                }
            }
        }
        if let Some(id) = f.fid {
            n.fid = id;
        }
        if let Some(aid) = f.aid.filter(|_| n.typ == FileType::Adf || tf.is_none()) {
            if tf.is_none() {
                n.typ = FileType::Adf;
            }
            n.aid[..aid.len()].copy_from_slice(aid);
            n.aid_len = aid.len() as u8;
        }
        if let Some(sfi) = f.sfi {
            n.sfi = sfi;
        } else if tf.is_none() && !n.is_df() && f.fid.is_some() && sfi_from_fid() {
            // SAIP 8.3.2 / TS 102 222 6.3: no shortEFID -> the SFI is the 5 low
            // bits of the FID (an empty '88' means none)
            let s = (n.fid & SFI_OF_FID) as u8;
            if SFIS.contains(&s) {
                n.sfi = s;
            }
        }
        if n.typ == FileType::None {
            return Err(PeProcessing);
        }
        let is_df = n.is_df();
        if let (Some(tf), Some(id)) = (tf, f.fid) {
            if let Some(end) = tf.range_end.filter(|&end| id < tf.fid || id > end) {
                logw!("SAIP: FID {:04X} outside template range {:04X}-{:04X}", id, tf.fid, end);
            }
        }
        let link = f.link.filter(|l| l.len() >= 2);

        // a link file: structure and content are those of the target EF
        let mut link_target = None;
        if let Some(path) = link.filter(|_| !is_df) {
            link_target = self.resolve_path(path).filter(|&t| self.b.image()[t].typ.is_ef());
            if link_target.is_none() {
                logw!("SAIP: link target for {:04X} not found", n.fid);
            }
        }

        // a DF link (SAIP 8.3.2): the linked DF's files; its PIN status
        // template is the DF's unless given
        let mut df_link = None;
        if let Some(path) = link.filter(|_| n.typ == FileType::Df) {
            let target = self.resolve_path(path).filter(|&t| {
                let x = &self.b.image()[t];
                x.is_df() && x.typ != FileType::Mf
            });
            let Some(target) = target else {
                logw!("SAIP: DF link target for {:04X} not found", n.fid);
                return Err(PeProcessing);
            };
            df_link = Some(self.b.df_target(target));
        }

        if is_df {
            n.size = f.pin_status.map_or(0, |p| p.len() as u32);
            n.record_len = 0;
            n.record_count = 0;
            if let Some(target) = df_link {
                n.set_link_target(target);
                if f.pin_status.is_none() {
                    n.size = self.b.image()[target].size;
                }
            }
        } else if let Some(target) = link_target {
            let t = self.b.image()[target];
            n.typ = t.typ;
            n.record_len = t.record_len;
            n.record_count = t.record_count;
            n.size = 0; // no content of its own: shared below
        } else {
            if let Some(size) = f.size {
                n.size = size;
            } else if n.typ.has_records() {
                n.size = u32::from(n.record_len) * u32::from(n.record_count);
            }
            if n.typ.has_records() {
                if n.record_len == 0 || n.record_len > MAX_RECORD_LEN {
                    logw!("SAIP: file {:04X} record length {} not supported", n.fid, n.record_len);
                    return Err(PeProcessing);
                }
                let records = n.size / u32::from(n.record_len);
                // the C core narrowed the count to 16 bits before the check (65536
                // records and more wrapped)
                let count = if strict() { records } else { u32::from(records as u16) };
                let Some(count) = u16::try_from(count).ok().filter(|&c| c <= MAX_RECORDS) else {
                    logw!("SAIP: file {:04X} with {} records not supported", n.fid, count);
                    return Err(PeProcessing);
                };
                n.record_count = count;
                n.size = u32::from(n.record_count) * u32::from(n.record_len);
            }
            if n.size == 0 {
                logw!("SAIP: file {:04X} has no size, skipped", n.fid);
                return Ok(None);
            }
        }
        let mf_level = matches!(n.typ, FileType::Mf | FileType::Adf)
            || parent.and_then(|p| self.b.image().node(p)).is_some_and(|p| p.typ == FileType::Mf);
        n.arr = Self::security_attributes(f.arr, tf.map(|t| t.arr), mf_level);

        if n.typ == FileType::Mf && self.mf.is_some() {
            return Ok(self.mf); // the MF exists already
        }

        // replace an existing file with the same FID in the same DF (a file
        // of the package: the installation's internal files stay)
        if !matches!(n.typ, FileType::Mf | FileType::Adf) {
            let old = self.b.image().find(|x| {
                x.parent == parent && x.fid == n.fid && !matches!(x.typ, FileType::None | FileType::Internal)
            });
            if let Some(old) = old {
                self.b.remove(old);
            }
        }

        let id = self.b.add(&n, UNSET).ok_or(PeProcessing)?;
        if is_df {
            match (df_link, f.pin_status) {
                (Some(target), None) if n.size != 0 => {
                    let src: Vec<u8> = self.b.image().content(target).to_vec();
                    let d = self.b.content_mut(id);
                    let k = d.len().min(src.len());
                    d[..k].copy_from_slice(&src[..k]);
                }
                (_, Some(ps)) if n.size != 0 => self.b.content_mut(id).copy_from_slice(ps),
                _ => {}
            }
            match n.typ {
                FileType::Mf => self.mf = Some(id),
                FileType::Adf => self.note_adf(id),
                _ => {}
            }
            return Ok(Some(id));
        }

        if let Some(target) = link_target {
            self.b.link(id, target);
            return Ok(Some(id));
        }

        // the default content
        let init = match (f.fill, tf.and_then(|t| t.default_value.map(|v| (v, t.repeat)))) {
            (Some(fill), _) => Some(fill),
            (None, Some((v, repeat))) => Some(InitialContent::Default(DefaultValue::parse(v, repeat))),
            (None, None) => None,
        };
        if let Some(init) = init {
            let d = self.b.content_mut(id);
            if n.typ.has_records() {
                for r in d.chunks_exact_mut(n.record_len as usize).take(n.record_count as usize) {
                    init.fill(r);
                }
            } else {
                init.fill(d);
            }
        }

        if let Some(file) = file {
            let mut offset = 0usize;
            for t in file.children() {
                match t.tag {
                    tag::FILL_FILE_OFFSET => offset = skip(offset, &t),
                    tag::FILL_FILE_CONTENT => offset = self.fill(id, offset, &t),
                    _ => {}
                }
            }
        }
        Ok(Some(id))
    }

    fn template(&mut self, pe: &Tlv<'_>) -> Result<(), InstallError> {
        let oid = pe.find(tag::TEMPLATE_ID).ok_or(PeProcessing)?;
        let Some(tpl) = find_template(&oid) else {
            // the files are not created: fine for an optional PE only
            let m = pe_mandated(pe);
            logw!(
                "SAIP: unsupported template in PE {:X}{}",
                pe.tag,
                if m { " (mandated: installation fails)" } else { " ignored" }
            );
            return if m { Err(PeProcessing) } else { Ok(()) };
        };
        logd!("SAIP: template {}", tpl.name);
        let base_df = self.base_df(tpl.base);
        if tpl.files.first().is_some_and(|f| f.typ != FileType::Mf) && base_df.is_none() {
            loge!("SAIP: base DF for template {} missing", tpl.name);
            return Err(PeProcessing);
        }
        let mut tpl_base = base_df; // the base DF of the template's own files
                                    // the DFs / ADFs this template created, by their template FID: a parent
                                    // path names them so (DF.PHONEBOOK's files carry 5F3A, though it is
                                    // their base; an IoT ADF.USIM's 7FF1, whatever FID the PE gave the ADF)
        let mut made: Vec<(u16, NodeId)> = Vec::new();
        for (i, tf) in tpl.files.iter().enumerate() {
            let file = pe.find(field_tag(tf.tag_number));
            let first_df = i == 0 && !tpl.optional && tf.typ.is_df();
            let parent = if first_df {
                match tf.typ {
                    FileType::Mf => None,
                    FileType::Adf => self.mf,
                    _ => base_df,
                }
            } else {
                let mut p = tpl_base;
                for &dir in tf.parent_path {
                    let Some(q) = p else { break };
                    p = match made.iter().find(|m| m.0 == dir) {
                        Some(&(_, made_df)) => Some(made_df),
                        None => self.b.find_child(Some(q), dir),
                    };
                }
                if p.is_none() {
                    continue; // an intermediate DF not created
                }
                p
            };
            let by_default = tpl.created_by_default && !tf.content_required;
            if tpl.created_by_default && tf.content_required && file.is_none() {
                logw!("SAIP: {}: required file {:04X} missing", tpl.name, tf.fid);
                // a mandatory component of the PE (the ASN.1 of a template
                // created by default has its content-required files so)
                if strict() {
                    return Err(PeProcessing);
                }
            }
            let id = self.create_file(Some(tf), file.as_ref(), parent, by_default, None)?;
            if let Some(id) = id.filter(|_| tf.typ.is_df()) {
                made.push((tf.fid, id));
            }
            if first_df {
                let id = id.ok_or(PeProcessing)?;
                tpl_base = Some(id);
                self.pin_ctx = Some(id);
            }
        }
        Ok(())
    }

    fn generic_file_management(&mut self, pe: &Tlv<'_>) -> Result<(), InstallError> {
        let cmds = pe.find(tag::FILE_MANAGEMENT_CMD).ok_or(PeProcessing)?;
        let mut cur = self.mf;
        let mut ef = None;
        let mut offset = 0usize;
        let mut df_seen = false;
        // the commands, and the elements of each, all well-formed
        if strict() && !(tlv::well_formed(cmds.val) && cmds.children().all(|fm| tlv::well_formed(fm.val))) {
            loge!("SAIP: GFM command malformed");
            return Err(PeProcessing);
        }
        for fm in cmds.children() {
            for t in fm.children() {
                match t.tag {
                    tag::GFM_FILE_PATH => {
                        cur = self.resolve_path(t.val);
                        if cur.is_none() {
                            loge!("SAIP: GFM path not found");
                            return Err(PeProcessing);
                        }
                        ef = None;
                    }
                    tag::GFM_CREATE_FCP => {
                        let Ok(Some(id)) = self.create_file(None, None, cur, false, Some(&t)) else {
                            loge!("SAIP: GFM createFCP failed");
                            return Err(PeProcessing);
                        };
                        if self.b.image()[id].is_df() {
                            if !df_seen {
                                self.pin_ctx = Some(id);
                            }
                            df_seen = true;
                            cur = Some(id);
                            ef = None;
                        } else {
                            ef = Some(id);
                        }
                        offset = 0;
                    }
                    tag::GFM_FILL_FILE_OFFSET if ef.is_some() => offset = skip(offset, &t),
                    tag::GFM_FILL_FILE_CONTENT => {
                        if let Some(ef) = ef {
                            offset = self.fill(ef, offset, &t);
                        }
                    }
                    _ => {}
                }
            }
        }
        Ok(())
    }

    fn pin_codes(&mut self, pe: &Tlv<'_>, puk: bool) -> Result<(), InstallError> {
        let codes = pe.find(tag::CODES).ok_or(PeProcessing)?;
        let list = if puk {
            codes
        } else {
            match codes.find(tag::PIN_CONFIG) {
                Some(l) => l,
                None => return Ok(()), // a filePath: shared PINs, nothing to do
            }
        };
        let uint = |e: &Tlv<'_>, t: Tag| e.find(t).and_then(|t| t.uint());
        for e in list.children() {
            let mut p = PinEntry::default();
            let Some(v) = uint(&e, tag::KEY_REFERENCE) else { continue };
            p.key = KeyRef(v as u8);
            let Some(t) = e.find(tag::VALUE).filter(|t| t.len() == p.value.len()) else { continue };
            p.value.copy_from_slice(t.val);
            let mut retries = if puk { PUK_RETRIES_DEFAULT } else { PIN_RETRIES_DEFAULT };
            if puk {
                if let Some(v) = uint(&e, tag::PUK_RETRIES) {
                    retries = v as u8;
                }
            } else {
                p.attributes = PIN_ATTRIBUTES_DEFAULT;
                if let Some(v) = uint(&e, tag::UNBLOCKING_PIN_REFERENCE) {
                    p.puk = Some(KeyRef(v as u8));
                }
                if let Some(v) = uint(&e, tag::PIN_ATTRIBUTES) {
                    p.attributes = PinAttributes(v as u8);
                }
                if let Some(v) = uint(&e, tag::PIN_RETRIES) {
                    retries = v as u8;
                }
            }
            // maxNumOfAttemps (high nibble) - retryNumLeft (low nibble)
            p.max = retries >> 4;
            p.left = retries & 0x0F;
            let ctx = self.pin_ctx.or(self.mf).map_or(NO_PIN_CONTEXT, u16::from);
            p.context = ctx;
            let (tab, count) = if puk {
                (&mut self.pins.puks, &mut self.pins.n_puks)
            } else {
                (&mut self.pins.pins, &mut self.pins.n_pins)
            };
            let used = &tab[..*count as usize];
            // the same key reference again: global PINs once, local PINs once per context
            if used.iter().any(|x| x.key == p.key && (!p.key.is_local() || x.context == p.context)) {
                continue;
            }
            if *count as usize >= MAX_PIN_ENTRIES {
                // the profile would lack a credential it defines
                logw!("SAIP: more than {} {}s", MAX_PIN_ENTRIES, if puk { "PUK" } else { "PIN" });
                if strict() {
                    return Err(InsufficientMemory);
                }
                continue;
            }
            tab[*count as usize] = p;
            *count += 1;
        }
        Ok(())
    }

    fn aka_parameter(&mut self, pe: &Tlv<'_>) -> Result<(), InstallError> {
        let Some(naa) = self.last_naa else {
            loge!("SAIP: AKA parameters without NAA");
            return Err(PeProcessing);
        };
        let cfg = pe.find(tag::ALGO_CONFIGURATION).ok_or(PeProcessing)?;
        // every copy of the keys made here is in `keys`: wiped on every exit
        let mut keys = AkaKeyMaterial::new();
        let p = &mut keys.params;
        if let Some(mapping) = cfg.find(tag::MAPPING_PARAMETER) {
            // re-use the keys of another NAA
            let src = mapping.find(tag::MAPPING_SOURCE).ok_or(PeProcessing)?;
            if strict() && !fcp::AID_SIZES.contains(&src.len()) {
                // an ApplicationIdentifier (SIZE(5..16)): an empty one would name every NAA
                loge!("SAIP: AKA mapping source of {} bytes", src.len());
                return Err(PeProcessing);
            }
            let mut found = 0;
            for (adf, n) in self.b.image().iter() {
                if n.typ != FileType::Adf || !n.aid_starts_with(src.val) {
                    continue;
                }
                if let Some(k) = self.internal_file(Some(adf), FID_INT_AKA) {
                    let c = self.b.image().content(k);
                    let l = c.len().min(AkaParams::SIZE);
                    keys.stored[..l].copy_from_slice(&c[..l]);
                    found += 1;
                }
            }
            if found == 0 && strict() {
                // SAIP 8.6: the NAA uses the parameters of the NAA mappingSource names
                loge!("SAIP: AKA mapping source without AKA parameters");
                return Err(PeProcessing);
            }
            if found > 1 && strict() {
                // which NAA's keys: the last one's would be a guess
                loge!("SAIP: AKA mapping source names {} NAAs with AKA parameters", found);
                return Err(PeProcessing);
            }
            *p = AkaParams::from_bytes(&keys.stored).unwrap_or_default();
        } else if let Some(ap) = cfg.find(tag::ALGO_PARAMETER) {
            milenage::default_constants(p);
            p.algo = ap.find(tag::ALGORITHM_ID).and_then(|t| t.uint()).ok_or(PeProcessing)? as u8;
            if let Some(t) = ap.find(tag::ALGORITHM_OPTIONS).filter(|t| t.len() == 1) {
                p.opts = t.val[0];
            }
            let t = ap.find(tag::KEY).filter(|t| KEY_LENGTHS.contains(&t.len())).ok_or(PeProcessing)?;
            p.klen = t.len() as u8;
            p.k[..t.len()].copy_from_slice(t.val);
            if let Some(t) = ap.find(tag::OPC).filter(|t| t.len() <= p.opc.len()) {
                p.opc[..t.len()].copy_from_slice(t.val);
            }
            if let Some(t) = ap.find(tag::ROTATION_CONSTANTS).filter(|t| t.len() == p.r.len()) {
                p.r.copy_from_slice(t.val);
            }
            if let Some(t) = ap.find(tag::XORING_CONSTANTS).filter(|t| t.len() == p.c.len() * 16) {
                for (c, v) in p.c.iter_mut().zip(t.val.chunks_exact(16)) {
                    c.copy_from_slice(v);
                }
            }
            if let Some(v) = ap.find(tag::NUMBER_OF_KECCAK).and_then(|t| t.uint()) {
                p.keccak = v.min(255) as u8;
            }
            if let Some(t) = ap.find(tag::AUTH_COUNTER_MAX).filter(|t| t.len() == AUTH_COUNTER_MAX_LEN) {
                if self.internal_file(self.mf, FID_INT_AUTHCNT).is_none() {
                    // authCounterMax: the AUTHENTICATE commands of all NAAs over the profile's life
                    let cn = Node {
                        typ: FileType::Internal,
                        fid: FID_INT_AUTHCNT,
                        parent: self.mf,
                        size: AUTH_COUNTER_SIZE,
                        ..Node::default()
                    };
                    let ci = self.b.add(&cn, 0).ok_or(InsufficientMemory)?;
                    self.b.content_mut(ci)[..AUTH_COUNTER_MAX_LEN].copy_from_slice(t.val);
                }
            }
        } else {
            return Err(PeProcessing);
        }
        let p = &mut keys.params;
        p.sqn_opts = SQN_OPTIONS_DEFAULT;
        p.sqn_delta = SQN_DELTA_DEFAULT;
        p.sqn_age = SQN_DELTA_DEFAULT;
        if let Some(t) = pe.find(tag::SQN_OPTIONS).filter(|t| t.len() == 1) {
            p.sqn_opts = t.val[0];
        }
        if let Some(t) = pe.find(tag::SQN_DELTA).filter(|t| t.len() == SQN_LEN) {
            p.sqn_delta.copy_from_slice(t.val);
        }
        if let Some(t) = pe.find(tag::SQN_AGE_LIMIT).filter(|t| t.len() == SQN_LEN) {
            p.sqn_age.copy_from_slice(t.val);
        }
        if let Some(t) = pe.find(tag::SQN_INIT) {
            // sqnInit: SEQ values without IND, one per IND; kept as SEQ || IND
            for (ind, s) in TlvIter::new(t.val).take(p.sqn.len()).enumerate() {
                let seq = if s.len() == SQN_LEN {
                    s.val.iter().fold(0u64, |a, &b| a << 8 | u64::from(b)) & SQN_SEQ_MASK
                } else {
                    0
                };
                if seq != 0 {
                    let v = seq << SQN_IND_BITS | ind as u64;
                    p.sqn[ind].copy_from_slice(&v.to_be_bytes()[8 - SQN_LEN..]);
                }
            }
        }
        if p.algorithm().is_none() {
            logw!("SAIP: AKA algorithm {} not supported, AUTHENTICATE will fail", p.algo);
        }
        if p.algorithm() == Some(Algorithm::Tuak) && (tuak::res_len(p).is_none() || tuak::mac_len(p).is_none()) {
            logw!("SAIP: TUAK algorithmOptions {:02X} not supported", p.opts);
        }

        let id = match self.internal_file(Some(naa), FID_INT_AKA) {
            Some(old) => old,
            None => {
                let n = Node {
                    typ: FileType::Internal,
                    fid: FID_INT_AKA,
                    parent: Some(naa),
                    size: AkaParams::SIZE as u32,
                    ..Node::default()
                };
                self.b.add(&n, 0).ok_or(InsufficientMemory)?
            }
        };
        keys.stored = keys.params.to_bytes();
        let d = self.b.content_mut(id);
        let l = d.len().min(AkaParams::SIZE);
        d[..l].copy_from_slice(&keys.stored[..l]);
        Ok(())
    }

    /// securityDomain: the OTA (SCP80) key sets of the key list.
    fn security_domain(&mut self, pe: &Tlv<'_>) -> Result<(), InstallError> {
        let Some(keys) = pe.find(tag::KEY_LIST) else { return Ok(()) };
        let one_byte = |t: Option<Tlv<'_>>| t.filter(|t| t.len() == 1).map(|t| t.val[0]);
        for ko in TlvIter::new(keys.val) {
            if self.ota.key_count as usize >= self.ota.keys.len() {
                break;
            }
            let mut k = OtaKey::default();
            let Some(kid) = one_byte(ko.find(tag::KEY_IDENTIFIER)) else { continue };
            let Some(kvn) = one_byte(ko.find(tag::KEY_VERSION)) else { continue };
            let Some(component) = ko.find(tag::SEQUENCE).and_then(|c| c.find(tag::SEQUENCE)) else { continue };
            let Some(typ) = one_byte(component.find(tag::KEY_TYPE)) else { continue };
            let Some(data) = component.find(tag::KEY_DATA).filter(|t| t.len() <= k.key.len()) else { continue };
            (k.kid, k.kvn, k.typ, k.len) = (kid, kvn, typ, data.len() as u8);
            k.key[..data.len()].copy_from_slice(data.val);
            if OTA_KVNS.contains(&k.kvn) && OTA_KEY_IDS.contains(&k.kid) {
                self.ota.keys[self.ota.key_count as usize] = k;
                self.ota.key_count += 1;
            }
        }
        Ok(())
    }

    /// rfm: the TARs, minimum security level and access domain of an RFM instance.
    fn rfm(&mut self, pe: &Tlv<'_>) -> Result<(), InstallError> {
        if self.ota.rfm_count as usize >= self.ota.rfm.len() {
            return Ok(());
        }
        let mut have_tars = false;
        let mut have_access = false;
        let mut domains = 0u8; // the first OCTET STRING 04 is the UICC access domain
        let mut add = [0u8; ADD_LEN];
        let mut instance: Option<&[u8]> = None;
        let mut r = OtaRfm { msl: RFM_MSL_DEFAULT, ..OtaRfm::default() };
        for (i, t) in pe.children().enumerate() {
            match t.tag {
                pe::PE_HEADER if i == 0 => {}
                tag::INSTANCE_AID if instance.is_none() => instance = Some(t.val),
                tag::TAR_LIST => {
                    for tar in
                        TlvIter::new(t.val).filter(|tar| tar.len() == TAR_LEN).take(RFM_MAX_TARS - r.tar_count as usize)
                    {
                        r.tars[r.tar_count as usize].copy_from_slice(tar.val);
                        r.tar_count += 1;
                    }
                    have_tars = true;
                }
                tag::MINIMUM_SECURITY_LEVEL if t.len() == 1 => r.msl = t.val[0],
                tag::ACCESS_DOMAIN if domains > 0 || t.is_empty() => {
                    // the admin domain (the 2nd 04), or an empty UICC access domain:
                    // no file access below (the C core: an empty one let the admin
                    // domain take its place)
                    if crate::c_compat() && domains == 0 && t.is_empty() {
                        continue;
                    }
                    domains = domains.saturating_add(1);
                }
                tag::ACCESS_DOMAIN => {
                    // uiccAccessDomain: ADP + ADD
                    domains = 1;
                    r.access = t.val[0];
                    if !(r.access == ADP_FULL || r.access == ADP_NONE || (r.access == ADP_DATA && t.len() > ADD_LEN)) {
                        logw!("SAIP: RFM access domain {:02X} not supported", r.access);
                        return Err(PeProcessing); // TS 102 226: an unsupported ADP is refused at installation
                    }
                    if r.access == ADP_DATA {
                        add.copy_from_slice(&t.val[1..1 + ADD_LEN]);
                    }
                    have_access = true;
                }
                tag::ADF_RFM_ACCESS => {
                    if let Some(aid) = t.find(tag::ADF_AID).filter(|a| a.len() <= r.adf_aid.len()) {
                        r.adf_aid[..aid.len()].copy_from_slice(aid.val);
                        r.adf_aid_len = aid.len() as u8;
                    }
                }
                _ => {}
            }
        }
        if !have_access && sfi_from_fid() {
            // uiccAccessDomain is mandatory; missing or empty, the instance gets
            // no file access ('FF'), not the full access of the default '00'
            logw!("SAIP: RFM without a UICC access domain: no file access");
            r.access = ADP_NONE;
        }
        if let Some(instance) = instance.filter(|i| !have_tars && i.len() >= INSTANCE_AID_TAR.end) {
            r.tars[0].copy_from_slice(&instance[INSTANCE_AID_TAR]);
            r.tar_count = 1;
        }
        if r.tar_count != 0 {
            let k = self.ota.rfm_count as usize;
            self.ota.rfm_add[k] = add;
            self.ota.rfm[k] = r;
            self.ota.rfm_count += 1;
        }
        Ok(())
    }

    fn header(&mut self, pe: &Tlv<'_>) -> Result<(), InstallError> {
        let major = pe.find(tag::MAJOR_VERSION).and_then(|t| t.uint()).unwrap_or(0);
        let minor = pe.find(tag::MINOR_VERSION).and_then(|t| t.uint()).unwrap_or(0);
        logi!("SAIP: profile package version {}.{}", major, minor);
        if self.have_header {
            loge!("SAIP: a second ProfileHeader");
            return Err(PeProcessing);
        }
        if !VERSIONS.contains(&major) {
            loge!("SAIP: unsupported profile package version {}", major);
            return Err(PeProcessing);
        }
        let t = pe.find(tag::ICCID).filter(|t| t.len() == ICCID_LEN).ok_or(PeProcessing)?;
        // the header carries the ICCID as a plain BCD string, SGP.22 metadata
        // uses the nibble-swapped EF.ICCID coding
        let iccid: [u8; ICCID_LEN] = core::array::from_fn(|i| t.val[i].rotate_left(4));
        if self.iccid.is_some_and(|ic| ic != iccid) {
            return Err(InstallError::DataMismatch);
        }
        self.have_header = true;
        Ok(())
    }

    /// Process one PE; after an error the installation is to be aborted.
    pub(crate) fn process(&mut self, pe: &Tlv<'_>) -> Result<(), InstallError> {
        if self.end {
            return Ok(()); // after the End PE: ignored
        }
        self.pes += 1;
        let mut r = match pe.tag {
            // a PE is a SEQUENCE: its elements fill it
            _ if strict() && !tlv::well_formed(pe.val) => Err(PeProcessing),
            pe::HEADER => self.header(pe),
            pe::GENERIC_FILE_MANAGEMENT => self.generic_file_management(pe),
            pe::PIN_CODES => self.pin_codes(pe, false),
            pe::PUK_CODES => self.pin_codes(pe, true),
            pe::AKA_PARAMETER => self.aka_parameter(pe),
            pe::SECURITY_DOMAIN => self.security_domain(pe),
            pe::RFM => self.rfm(pe),
            // cdmaParameter: the CSIM files are created, CAVE is not implemented
            // yet; tolerated even if mandated (TS.48 marks it so).  application:
            // installed with the Java Card applets (which honours mandated)
            pe::CDMA_PARAMETER | pe::APPLICATION => {
                logd!("SAIP: PE {:02X} ignored", pe.tag);
                Ok(())
            }
            pe::NON_STANDARD => {
                if pe_mandated(pe) {
                    logw!("SAIP: mandated nonStandard PE not supported");
                    Err(PeProcessing)
                } else {
                    Ok(())
                }
            }
            pe::END => {
                self.end = true;
                Ok(())
            }
            t if pe::TEMPLATES.iter().any(|r| r.contains(&t)) => self.template(pe),
            t if pe_mandated(pe) => {
                logw!("SAIP: unknown mandated PE {:X}", t);
                Err(PeProcessing)
            }
            t => {
                logw!("SAIP: unknown PE {:X} ignored", t);
                Ok(())
            }
        };
        if !self.have_header && pe.tag != pe::HEADER && r.is_ok() {
            r = Err(PeProcessing);
        }
        if r.is_err() && self.b.failed() {
            r = Err(InsufficientMemory); // the file system image could not grow
        }
        if let Err(e) = r {
            loge!("SAIP: PE #{} (tag {:X}) failed: {}", self.pes, pe.tag, e);
        }
        r
    }

    /// Finish the installation: the image.
    pub(crate) fn finish(mut self: Box<Self>) -> Result<Image, InstallError> {
        let Some(mf) = self.mf.filter(|_| !self.b.failed()) else {
            let e = if self.b.failed() { InsufficientMemory } else { PeProcessing };
            loge!("SAIP: incomplete package (mf={})", self.mf.map_or(-1, |mf| i32::from(u16::from(mf))));
            return Err(e);
        };
        if !self.end {
            logw!("SAIP: no end PE");
        }

        let pins = Node {
            typ: FileType::Internal,
            fid: FID_INT_PINS,
            parent: Some(mf),
            size: PinTable::SIZE as u32,
            ..Node::default()
        };
        if let Some(id) = self.b.add(&pins, 0) {
            self.b.content_mut(id).copy_from_slice(&self.pins.to_bytes());
        }

        if self.ota.key_count != 0 || self.ota.rfm_count != 0 {
            let ota = Node {
                typ: FileType::Internal,
                fid: FID_INT_OTA,
                parent: Some(mf),
                size: OTA_CFG_SIZE as u32,
                ..Node::default()
            };
            if let Some(id) = self.b.add(&ota, 0) {
                self.b.content_mut(id).copy_from_slice(&self.ota.encode());
            }
            logi!("SAIP: {} OTA keys, {} RFM instances", self.ota.key_count, self.ota.rfm_count);
        }

        let (pes, files) = (self.pes, self.b.image().len());
        let image = self.b.finish();
        logi!("SAIP: {} PEs, {} files, image {} bytes", pes, files, image.as_ref().map_or(0, Image::image_size));
        image.map_err(|_| InsufficientMemory)
    }
}

/// Parse an unprotected profile package (a sequence of ProfileElements) and
/// build its file system image.  `iccid`: the expected ICCID (EF.ICCID
/// coding), none: any.
pub(crate) fn build_fs(upp: &[u8], iccid: Option<&[u8; 10]>) -> Result<Image, InstallError> {
    let mut c = Installer::begin(iccid, upp.len())?;
    let mut it = TlvIter::new(upp);
    while !c.ended() {
        let Some(pe) = it.next() else { break };
        c.process(&pe)?;
    }
    if it.failed() {
        loge!("SAIP: malformed package");
        return Err(PeProcessing);
    }
    c.finish()
}

/// The installation of the Bound Profile Package being loaded.
#[derive(Default)]
pub(crate) struct State {
    installer: Option<Box<Installer>>,
}

impl State {
    /// Begin an installation (an earlier one is dropped first: its memory
    /// is free for the new one).
    pub(crate) fn begin(&mut self, iccid: Option<&[u8; 10]>, upp_len: usize) -> Result<(), InstallError> {
        self.installer = None;
        self.installer = Some(Installer::begin(iccid, upp_len)?);
        Ok(())
    }

    /// Process a PE of the installation begun.
    pub(crate) fn process(&mut self, pe: &Tlv<'_>) -> Result<(), InstallError> {
        self.installer.as_mut().ok_or(PeProcessing)?.process(pe)
    }

    pub(crate) fn ended(&self) -> bool {
        self.installer.as_ref().is_some_and(|c| c.ended())
    }

    /// The image; the installation is over either way.
    pub(crate) fn finish(&mut self) -> Result<Image, InstallError> {
        self.installer.take().ok_or(PeProcessing)?.finish()
    }

    pub(crate) fn abort(&mut self) {
        self.installer = None;
    }
}

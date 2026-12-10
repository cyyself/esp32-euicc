//! ES10b.LoadBoundProfilePackage (SGP.22 5.7.6; the BSP, SCP03t, in 2.6.4).
//!
//! The LPA sends the package in segments (2.5.5):
//!   1. the BF36 tag and length, and the complete InitialiseSecureChannelRequest (BF23)
//!   2. the complete firstSequenceOf87 (A0): ConfigureISDP
//!   3. the A1 tag and length, then each 88 TLV: StoreMetadata
//!   4. optionally the complete secondSequenceOf87 (A2): ReplaceSessionKeys
//!   5. the A3 tag and length, then each 86 TLV: the profile elements
//!
//! The profile is installed PE by PE as the segments arrive (the installation
//! is [`crate::saip::State`]): only the PE being received is held, never the
//! whole package.  The BSP keys ([`SessionKeys`]) protect the Device Change
//! data too ([`super::dc`]).

use alloc::collections::TryReserveError;
use alloc::vec::Vec;
use core::fmt;

use super::auth::Binding;
use super::{Es10Result, OTPK, POINT_LEN, SIGNATURE_LEN, TRANSACTION_ID};
use crate::apdu::Sw;
use crate::crypto::{self, Curve};
use crate::javacard::ProfileApps;
use crate::platform::plat;
use crate::rsp::notif::{NotificationEvent, SequenceNumber};
use crate::rsp::profiles::{PolicyRules, ProfileClass, SlotId, EUICC_MD_MAX, ICCID_LEN};
use crate::rsp::{der, tag};
use crate::saip::InstallError;
use crate::tlv::{self, Tag, Tlv, TlvBuilder};
use crate::uicc::fs::{self, FileType};
use crate::{loge, logi, logw, Euicc};

/// The largest unprotected profile package.
const EUICC_UPP_MAX: usize = 96 * 1024;
/// The PE buffer at most: the largest package and a segment more.
const PE_BUFFER_MAX: usize = EUICC_UPP_MAX + 1024;
/// The PE buffer at the start: a PE and a segment fit (TS.48: 2.5 KB + 1 KB),
/// so it rarely grows.
const PE_BUFFER_INITIAL: usize = 4096;
/// The PE buffer grows in steps of this.
const PE_BUFFER_STEP: usize = 256;
/// The longest TLV header of a PE (tag and length): a shorter rest may be a
/// header cut short by the end of a segment.
const PE_HEADER_MAX: usize = 8;
/// the plaintext of ConfigureISDP and of ReplaceSessionKeys at most
const CONFIGURE_ISDP_MAX: usize = 256;
const REPLACE_SESSION_KEYS_MAX: usize = 128;

/// an AES block, and an AES-128 key
const BLOCK_LEN: usize = 16;
/// the C-MAC of a protected TLV: its last 8 bytes (2.6.4.4)
pub(super) const MAC_LEN: usize = 8;
/// a protected TLV with ciphertext: one block at least, and the MAC
pub(super) const PROTECTED_MIN: usize = BLOCK_LEN + MAC_LEN;
/// hostId of a ControlRefTemplate: OCTET STRING (SIZE(1..16))
const HOST_ID_MAX: usize = 16;
/// the first byte of the plaintext padding '80 00 .. 00' (ISO/IEC 9797-1 method 2)
const PADDING_START: u8 = 0x80;

/// The BoundProfilePackage [54] tag: its header comes with the
/// InitialiseSecureChannelRequest.
const BOUND_PROFILE_PACKAGE: Tag = Tag(0xBF36);
/// InitialiseSecureChannelRequest [35]
const INITIALISE_SECURE_CHANNEL: Tag = Tag(0xBF23);
/// ConfigureISDPRequest [36], StoreMetadataRequest [37],
/// ReplaceSessionKeysRequest [38]
const CONFIGURE_ISDP_REQUEST: Tag = Tag(0xBF24);
const STORE_METADATA_REQUEST: Tag = Tag(0xBF25);
const REPLACE_SESSION_KEYS_REQUEST: Tag = Tag(0xBF26);
/// the encrypted and MACed TLV of firstSequenceOf87 / secondSequenceOf87
const ENCRYPTED: Tag = Tag(0x87);
/// euiccOtpk [APPLICATION 73] of 65 bytes: its header, as smdpSign covers it
const EUICC_OTPK_HEADER: [u8; 3] = [0x5F, 0x49, 0x41];

/// InitialiseSecureChannelRequest (2.5.3)
mod secure_channel {
    use crate::tlv::Tag;
    /// remoteOpId [2]
    pub(super) const REMOTE_OP_ID: Tag = Tag(0x82);
    /// remoteOpId installBoundProfilePackage
    pub(super) const INSTALL_BOUND_PROFILE_PACKAGE: u32 = 1;
    /// controlRefTemplate [6]
    pub(super) const CONTROL_REF_TEMPLATE: Tag = Tag(0xA6);
}

/// ControlRefTemplate (2.6.4.1): keyType [0], keyLen [1], hostId [4]
mod crt {
    use crate::tlv::Tag;
    pub(super) const KEY_TYPE: Tag = Tag(0x80);
    pub(super) const KEY_LEN: Tag = Tag(0x81);
    pub(super) const HOST_ID: Tag = Tag(0x84);
    /// keyType AES and keyLen 16: AES-128, the only keys of this card
    pub(super) const AES: u8 = 0x88;
    pub(super) const AES_128_LEN: u8 = 0x10;
}

/// ReplaceSessionKeysRequest (2.5.4): initialMacChainingValue [0], ppkEnc [1], ppkCmac [2]
mod replace_keys {
    use crate::tlv::Tag;
    pub(super) const INITIAL_MCV: Tag = Tag(0x80);
    pub(super) const PPK_ENC: Tag = Tag(0x81);
    pub(super) const PPK_CMAC: Tag = Tag(0x82);
}

/// StoreMetadataRequest (5.5.3, 2.4a): the fields the eUICC checks
mod metadata {
    use crate::tlv::Tag;
    /// dpOid [0] of DpProprietaryData (an untagged OBJECT IDENTIFIER is taken too)
    pub(super) const DP_OID: Tag = Tag(0x80);
    pub(super) const DP_OID_MAX: usize = 32;
    /// mccMnc [0] of the profileOwner OperatorId
    pub(super) const MCC_MNC: Tag = Tag(0x80);
    pub(super) const MCC_MNC_LEN: usize = 3;
}

/// ProfileInstallationResult (5.7.6)
mod pir {
    use crate::tlv::Tag;
    /// ProfileInstallationResultData at most
    pub(super) const DATA_MAX: usize = 512;
    /// NotificationMetadata: seqNumber [0], profileManagementOperation [1]
    pub(super) const SEQ_NUMBER: Tag = Tag(0x80);
    pub(super) const OPERATION: Tag = Tag(0x81);
    /// finalResult [2]: successResult [0] or errorResult [1]
    pub(super) const FINAL_RESULT: Tag = Tag(0xA2);
    pub(super) const SUCCESS: Tag = Tag(0xA0);
    pub(super) const ERROR: Tag = Tag(0xA1);
    /// errorResult: bppCommandId [0], errorReason [1]
    pub(super) const BPP_COMMAND_ID: Tag = Tag(0x80);
    pub(super) const ERROR_REASON: Tag = Tag(0x81);
    /// simaResponse: EUICCResponse { peStatus { status ok } }
    pub(super) const SIMA_RESPONSE_OK: [u8; 9] = [0x30, 0x07, 0xA0, 0x05, 0x30, 0x03, 0x80, 0x01, 0x00];
}

/// PE-Application (SAIP 8.9): the profile's Java Card applets
const PE_APPLICATION: Tag = Tag(0xA8);
/// EF.ICCID under the MF (TS 102 221 13.2)
const EF_ICCID: u16 = 0x2FE2;

/// BppCommandId (SGP.22 5.7.6): the command of the package that failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
enum BppCommand {
    InitialiseSecureChannel = 0,
    ConfigureIsdp = 1,
    StoreMetadata = 2,
    ReplaceSessionKeys = 4,
    LoadProfileElements = 5,
}

impl fmt::Display for BppCommand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", *self as u8)
    }
}

/// ErrorReason (SGP.22 5.7.6): why the package was not installed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
enum ErrorReason {
    IncorrectInputValues = 1,
    InvalidSignature = 2,
    InvalidTransactionId = 3,
    UnsupportedCrtValues = 4,
    UnsupportedRemoteOperationType = 5,
    UnsupportedProfileClass = 6,
    Scp03tStructureError = 7,
    Scp03tSecurityError = 8,
    /// installFailedDueToIccidAlreadyExistsOnEuicc
    IccidAlreadyExists = 9,
    /// installFailedDueToInsufficientMemoryForProfile
    InsufficientMemory = 10,
    /// installFailedDueToPEProcessingError
    PeProcessingError = 12,
    /// installFailedDueToDataMismatch
    DataMismatch = 13,
    PprNotAllowed = 15,
}

impl fmt::Display for ErrorReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", *self as u8)
    }
}

impl From<InstallError> for ErrorReason {
    fn from(e: InstallError) -> ErrorReason {
        match e {
            InstallError::InsufficientMemory => ErrorReason::InsufficientMemory,
            InstallError::PeProcessing => ErrorReason::PeProcessingError,
            InstallError::DataMismatch => ErrorReason::DataMismatch,
        }
    }
}

impl From<BspError> for ErrorReason {
    /// A protected TLV refused: its MAC or its format, or no memory for it.
    fn from(e: BspError) -> ErrorReason {
        match e {
            BspError::Mac | BspError::Format => ErrorReason::Scp03tSecurityError,
            BspError::OutOfMemory => ErrorReason::InsufficientMemory,
        }
    }
}

/// A failed command of the package: the errorResult of its
/// ProfileInstallationResult.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct BppError {
    command: BppCommand,
    reason: ErrorReason,
}

/// Why no ProfileInstallationResult could be answered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ResultError {
    /// no RSP session to sign it for
    NoSession,
    /// larger than its builder
    TooLarge,
    SigningFailed,
    /// no room in the response
    NoRoom,
    /// the notification sequence counter could not be stored
    NotStored,
}

impl fmt::Display for ResultError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            ResultError::NoSession => "no RSP session",
            ResultError::TooLarge => "too large",
            ResultError::SigningFailed => "signing failed",
            ResultError::NoRoom => "no room in the response",
            ResultError::NotStored => "sequence number not stored",
        })
    }
}

/// A segment of the package after the first (2.5.5): its tag.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
enum Segment {
    /// firstSequenceOf87: ConfigureISDP
    ConfigureIsdp = 0xA0,
    /// the header of sequenceOf88
    StoreMetadataHeader = 0xA1,
    /// a part of StoreMetadata
    StoreMetadata = 0x88,
    /// secondSequenceOf87: ReplaceSessionKeys
    ReplaceSessionKeys = 0xA2,
    /// the header of sequenceOf86
    ProfileElementsHeader = 0xA3,
    /// a part of the profile elements
    ProfileElements = 0x86,
}

impl Segment {
    const ALL: [Segment; 6] = [
        Segment::ConfigureIsdp,
        Segment::StoreMetadataHeader,
        Segment::StoreMetadata,
        Segment::ReplaceSessionKeys,
        Segment::ProfileElementsHeader,
        Segment::ProfileElements,
    ];

    fn from_tag(tag: Tag) -> Option<Segment> {
        Segment::ALL.into_iter().find(|&s| Tag(s as u32) == tag)
    }

    /// The command that a failure in this segment names.
    fn command(self) -> BppCommand {
        match self {
            Segment::ConfigureIsdp => BppCommand::ConfigureIsdp,
            Segment::StoreMetadataHeader | Segment::StoreMetadata => BppCommand::StoreMetadata,
            Segment::ReplaceSessionKeys => BppCommand::ReplaceSessionKeys,
            Segment::ProfileElementsHeader | Segment::ProfileElements => BppCommand::LoadProfileElements,
        }
    }
}

/// `tag` is that of a segment of a Bound Profile Package.
pub(super) fn is_segment(tag: Tag) -> bool {
    tag == BOUND_PROFILE_PACKAGE || Segment::from_tag(tag).is_some()
}

/// The hostId of a ControlRefTemplate for AES-128 session keys (2.6.4.1);
/// None for other keys, or a hostId not of 1 to 16 bytes.
pub(super) fn aes128_host_id<'a>(template: &Tlv<'a>) -> Option<&'a [u8]> {
    let (key_type, key_len) = (template.find(crt::KEY_TYPE)?, template.find(crt::KEY_LEN)?);
    let host_id = template.find(crt::HOST_ID).filter(|h| (1..=HOST_ID_MAX).contains(&h.len()))?;
    (key_type.val == [crt::AES] && key_len.val == [crt::AES_128_LEN]).then_some(host_id.val)
}

/// Why a protected TLV was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum BspError {
    /// its C-MAC is wrong
    Mac,
    /// its length or its padding is wrong
    Format,
    /// no memory for its plaintext
    OutOfMemory,
}

impl fmt::Display for BspError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            BspError::Mac => "wrong MAC",
            BspError::Format => "wrong length or padding",
            BspError::OutOfMemory => "out of memory",
        })
    }
}

/// The BSP session keys (SGP.22 2.6.4): S-ENC, S-MAC, the MAC chaining
/// value and the counter of the encrypted blocks.  Overwritten when dropped.
#[derive(Clone, Default)]
pub(super) struct SessionKeys {
    enc: [u8; BLOCK_LEN],
    mac: [u8; BLOCK_LEN],
    /// the MAC chaining value
    mcv: [u8; BLOCK_LEN],
    /// the number of the next encrypted TLV (its ICV)
    block: u32,
}

impl Drop for SessionKeys {
    fn drop(&mut self) {
        self.enc.fill(0);
        self.mac.fill(0);
        self.mcv.fill(0);
        core::hint::black_box(self);
    }
}

impl SessionKeys {
    /// ECKA and the X9.63 KDF (2.6.4.2): the initial MCV, S-ENC and S-MAC.
    /// SharedInfo = keyType || keyLen || hostId (LV) || EID (LV).  None: an
    /// invalid peer key, or a hostId longer than 16 bytes.
    pub(super) fn derive(
        curve: Curve,
        secret: &[u8; 32],
        peer_key: &[u8],
        host_id: &[u8],
        eid: &[u8; 16],
    ) -> Option<Self> {
        if host_id.len() > HOST_ID_MAX {
            return None;
        }
        let mut shared = crypto::ecdh(curve, secret, peer_key)?;
        let mut info = [0u8; 2 + 1 + HOST_ID_MAX + 1 + 16];
        let parts: [&[u8]; 5] =
            [&[crt::AES, crt::AES_128_LEN], &[host_id.len() as u8], host_id, &[eid.len() as u8], eid];
        let mut len = 0;
        for part in parts {
            info[len..len + part.len()].copy_from_slice(part);
            len += part.len();
        }
        let mut keys: [u8; 3 * BLOCK_LEN] = crypto::kdf_x963(&shared, &info[..len]);
        let mut k = SessionKeys { enc: [0; BLOCK_LEN], mac: [0; BLOCK_LEN], mcv: [0; BLOCK_LEN], block: 1 };
        for (key, part) in [&mut k.mcv, &mut k.enc, &mut k.mac].into_iter().zip(keys.chunks_exact(BLOCK_LEN)) {
            key.copy_from_slice(part);
        }
        shared.fill(0);
        keys.fill(0);
        core::hint::black_box((&mut shared, &mut keys));
        Some(k)
    }

    /// Check the C-MAC of a protected TLV; the MAC chaining value moves on.
    fn verify(&mut self, segment: &Tlv<'_>) -> Result<(), BspError> {
        if segment.len() < MAC_LEN {
            return Err(BspError::Format);
        }
        let (data, mac) = segment.raw.split_at(segment.raw.len() - MAC_LEN);
        let cmac = crypto::aes_cmac_2(&self.mac, &self.mcv, data);
        if cmac[..MAC_LEN] != *mac {
            return Err(BspError::Mac);
        }
        self.mcv = cmac;
        Ok(())
    }

    /// The plaintext of a protected TLV (its value less the MAC).  The block
    /// counter moves on either way.
    fn decrypt(&mut self, segment: &Tlv<'_>) -> Result<SecretBytes, BspError> {
        let number = self.block;
        self.block = self.block.wrapping_add(1);
        let Some(len) = segment.len().checked_sub(MAC_LEN).filter(|&l| l != 0 && l % BLOCK_LEN == 0) else {
            return Err(BspError::Format);
        };
        let mut counter = [0u8; BLOCK_LEN];
        counter[BLOCK_LEN - 4..].copy_from_slice(&number.to_be_bytes());
        let mut icv = crypto::aes_ecb_encrypt(&self.enc, &counter);
        let mut plain = SecretBytes::default();
        plain.0.try_reserve_exact(len).map_err(|_| BspError::OutOfMemory)?;
        plain.0.extend_from_slice(&segment.val[..len]);
        crypto::aes_cbc_decrypt(&self.enc, &mut icv, &mut plain.0).map_err(|_| BspError::Format)?;
        // the padding '80 00..00' is within the last block: the '80' and at most 15 zeros
        let zeros = plain.0.iter().rev().take(BLOCK_LEN - 1).take_while(|&&b| b == 0).count();
        let end = plain.0.len() - zeros;
        if plain.0[..end].last() != Some(&PADDING_START) {
            return Err(BspError::Format);
        }
        plain.0.truncate(end - 1);
        Ok(plain)
    }

    /// The plaintext of a protected TLV whose C-MAC is right.
    pub(super) fn open(&mut self, segment: &Tlv<'_>) -> Result<SecretBytes, BspError> {
        self.verify(segment)?;
        self.decrypt(segment)
    }

    /// Check a TLV that is MACed only (88): it uses a block number too.
    fn check(&mut self, segment: &Tlv<'_>) -> Result<(), BspError> {
        self.verify(segment)?;
        self.block = self.block.wrapping_add(1);
        Ok(())
    }

    /// ReplaceSessionKeys: the PPK, and the counter from the start.
    fn replace(&mut self, mcv: &[u8], enc: &[u8], mac: &[u8]) {
        self.mcv.copy_from_slice(mcv);
        self.enc.copy_from_slice(enc);
        self.mac.copy_from_slice(mac);
        self.block = 1;
    }
}

/// A buffer of secrets, overwritten when dropped: all of its memory, also
/// what a truncation left beyond its length.  It must not grow beyond its
/// capacity (a reallocation would leave a copy behind): it is reserved
/// first, or grown with [`SecretBytes::try_grow_to`].
#[derive(Default)]
pub(super) struct SecretBytes(pub(super) Vec<u8>);

impl SecretBytes {
    /// Room for `capacity` bytes: a new buffer that the bytes move to, the old
    /// one wiped before it is freed.  At its peak the heap holds both, as with
    /// a reallocation that moves.
    fn try_grow_to(&mut self, capacity: usize) -> Result<(), TryReserveError> {
        if capacity <= self.0.capacity() {
            return Ok(());
        }
        let mut grown = Vec::new();
        grown.try_reserve_exact(capacity)?;
        grown.extend_from_slice(&self.0);
        drop(core::mem::replace(self, SecretBytes(grown))); // wipes the old buffer
        Ok(())
    }

    /// The first `n` bytes dropped and the rest moved to the front; the bytes
    /// beyond the new end that the move left are wiped.
    fn drop_front(&mut self, n: usize) {
        let len = self.0.len();
        self.0.drain(..n.min(len));
        let kept = self.0.len();
        self.0.resize(len, 0); // within the capacity: no reallocation
        self.0.truncate(kept);
    }
}

impl core::ops::Deref for SecretBytes {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl Drop for SecretBytes {
    fn drop(&mut self) {
        self.0.fill(0);
        let capacity = self.0.capacity();
        self.0.resize(capacity, 0); // within the capacity: no reallocation
        core::hint::black_box(&mut self.0);
    }
}

/// Where the package is: which segment comes next.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Step {
    /// no package
    #[default]
    Idle,
    /// InitialiseSecureChannel done: ConfigureISDP next
    SecureChannel,
    /// the ISD-P is created in `slot`: the StoreMetadata header next
    IsdpCreated { slot: SlotId },
    /// StoreMetadata segments: `remaining` bytes of them to come
    StoringMetadata { slot: SlotId, remaining: usize },
    /// the metadata is stored: ReplaceSessionKeys (once) or the profile
    /// elements' header next
    MetadataStored { slot: SlotId, keys_replaced: bool },
    /// profile element segments: `remaining` bytes of them to come
    LoadingElements { slot: SlotId, remaining: usize },
}

impl Step {
    /// The slot of the package's ISD-P.
    fn slot(self) -> Option<SlotId> {
        match self {
            Step::Idle | Step::SecureChannel => None,
            Step::IsdpCreated { slot }
            | Step::StoringMetadata { slot, .. }
            | Step::MetadataStored { slot, .. }
            | Step::LoadingElements { slot, .. } => Some(slot),
        }
    }
}

/// What a segment leaves to do.
enum Progress {
    /// more segments to come: an empty answer asks for them
    More,
    /// the package is complete: the profile in `slot` is installed
    Complete { slot: SlotId },
}

/// The Bound Profile Package being loaded (SGP.22 5.7.6).  The RSP session
/// is [`super::Session`]'s loading state while a package is.
#[derive(Default)]
pub(crate) struct Download {
    step: Step,
    keys: SessionKeys,
    /// the StoreMetadataRequest being received (at most EUICC_MD_MAX bytes)
    metadata: Vec<u8>,
    /// the profile's applets installed so far
    apps: ProfileApps,
    /// a PE-Application was processed: applets to drop on failure
    applets: bool,
    /// the start of the plaintext not installed yet: the PE being received
    /// (its keys and PINs: wiped)
    pe: SecretBytes,
    /// the plaintext of the profile elements so far
    upp_len: usize,
    /// the ICCID of the metadata
    iccid: Option<[u8; ICCID_LEN]>,
}

impl Download {
    /// A package is being loaded.
    pub(crate) fn in_progress(&self) -> bool {
        self.step != Step::Idle
    }
}

/// an MCC/MNC in TS 24.008 coding: decimal digits, a two-digit MNC with 'F'
/// as its third
fn plmn_ok(v: &[u8; metadata::MCC_MNC_LEN]) -> bool {
    let digit = |d: u8| d <= 9;
    let (mcc1, mcc2, mcc3, mnc3, mnc1, mnc2) = (v[0] & 0x0F, v[0] >> 4, v[1] & 0x0F, v[1] >> 4, v[2] & 0x0F, v[2] >> 4);
    digit(mcc1) && digit(mcc2) && digit(mcc3) && digit(mnc1) && digit(mnc2) && (digit(mnc3) || mnc3 == 0x0F)
}

/// The AID of the ISD-P of a slot: A0000005591010FFFFFFFF89000010 00 with
/// 10 + the slot in its 15th byte.
fn isdp_aid(slot: SlotId) -> [u8; 16] {
    const FIRST: [u8; 16] =
        [0xA0, 0x00, 0x00, 0x05, 0x59, 0x10, 0x10, 0xFF, 0xFF, 0xFF, 0xFF, 0x89, 0x00, 0x00, 0x10, 0x00];
    const NUMBER: usize = 14;
    let mut aid = FIRST;
    aid[NUMBER] += u8::from(slot);
    aid
}

impl Euicc {
    /// Drop a package being loaded.
    pub(super) fn bpp_abort(&mut self) {
        if self.download.in_progress() {
            self.bpp_cleanup();
        }
    }

    /// The slot reserved for the package (its ISD-P), if any.
    fn bpp_reserved_slot(&self) -> Option<SlotId> {
        self.download.step.slot().filter(|&s| self.profiles.is_reserved(s))
    }

    /// The applets of a package that is not installed after all are deleted.
    fn drop_partial_apps(&mut self) {
        if self.download.applets {
            if let Some(slot) = self.bpp_reserved_slot() {
                self.jc_delete_slot(Some(slot));
            }
        }
        self.download.applets = false;
    }

    fn bpp_cleanup(&mut self) {
        self.saip.abort();
        self.download.pe = SecretBytes::default();
        self.drop_partial_apps();
        // a slot reserved for this package is released
        if let Some(slot) = self.bpp_reserved_slot() {
            self.profiles.release(slot);
        }
        self.download = Download::default();
    }

    /// The signed ProfileInstallationResult of the session (also kept as a
    /// notification): installed, or the command that failed.  Its sequence
    /// number is `sequence`, else one taken now.
    fn installation_result(
        &mut self,
        max: usize,
        sequence: Option<SequenceNumber>,
        result: Result<(), BppError>,
    ) -> Result<Vec<u8>, ResultError> {
        let credential = self.rsp_session.credential().ok_or(ResultError::NoSession)?;
        let sequence = match sequence {
            Some(sequence) => sequence,
            None => self.profiles.take_sequence_number().map_err(|_| ResultError::NotStored)?,
        };
        let server = self.rsp_session.server().ok_or(ResultError::NoSession)?;

        let mut d = TlvBuilder::new(pir::DATA_MAX);
        let m = d.open(tag::PROFILE_INSTALLATION_RESULT_DATA);
        d.put(TRANSACTION_ID, server.transaction_id());
        let md = d.open(tag::NOTIFICATION_METADATA);
        d.put_uint(pir::SEQ_NUMBER, sequence.0);
        d.put_bits(pir::OPERATION, NotificationEvent::Install.mask(), NotificationEvent::BITS);
        d.put(der::UTF8_STRING, server.address());
        if let Some(iccid) = &self.download.iccid {
            d.put(tag::ICCID, iccid);
        }
        d.close(md);
        if let Some(oid) = server.smdp_oid() {
            d.put(der::OBJECT_IDENTIFIER, oid);
        }
        let fr = d.open(pir::FINAL_RESULT);
        match result {
            Ok(()) => {
                let success = d.open(pir::SUCCESS);
                let aid = self.download.step.slot().map_or(&[][..], |slot| self.profiles.get(slot).aid());
                d.put(tag::ISDP_AID, aid);
                d.put(der::OCTET_STRING, &pir::SIMA_RESPONSE_OK);
                d.close(success);
            }
            Err(error) => {
                let e = d.open(pir::ERROR);
                d.put_uint(pir::BPP_COMMAND_ID, error.command as u32);
                d.put_uint(pir::ERROR_REASON, error.reason as u32);
                d.close(e);
            }
        }
        d.close(fr);
        d.close(m);
        let Ok(data) = d.finish() else {
            loge!("PIR too large");
            return Err(ResultError::TooLarge);
        };
        let Ok(signature) = self.identity.sign(credential, &data) else {
            loge!("PIR: signing failed");
            return Err(ResultError::SigningFailed);
        };

        let mut b = TlvBuilder::new(max);
        let m = b.open(tag::PROFILE_INSTALLATION_RESULT);
        b.put_raw(&data);
        b.put(tag::EUICC_SIGNATURE, &signature);
        b.close(m);
        let result = b.finish().map_err(|_| ResultError::NoRoom)?;
        let _ = self.queue_install_result(&result);
        Ok(result)
    }

    /// The package failed: everything of it dropped, its result answered
    /// (numbered `sequence` if one was taken for it), the session ended.
    fn bpp_fail(&mut self, error: BppError, sequence: Option<SequenceNumber>, max: usize) -> Es10Result {
        logw!("BPP failed: command {} reason {}", error.command, error.reason);
        self.drop_partial_apps();
        // the installation's memory first: signing the result needs heap, and it may
        // be what ran out
        self.saip.abort();
        self.download.pe = SecretBytes::default();
        if let Some(slot) = self.bpp_reserved_slot() {
            self.profiles.release(slot); // the partially created ISD-P
        }
        let result = self.installation_result(max, sequence, Err(error));
        self.bpp_cleanup();
        self.rsp_session_reset();
        // no result to send (signing failed): an empty 9000 would ask for the next segment
        result.map_err(|e| match e {
            ResultError::NoSession => Sw::CONDITIONS_NOT_SATISFIED,
            _ => Sw::NOT_ENOUGH_MEMORY,
        })
    }

    /// ES10b.LoadBoundProfilePackage (SGP.22 5.7.6): one segment of the
    /// package (A1 and A3: their header only).  Empty if more segments are
    /// to come, or the ProfileInstallationResult.
    pub(super) fn load_bound_profile_package(&mut self, data: &[u8], max: usize) -> Es10Result {
        let (tag, len, header_len) = tlv::parse_header(data).ok_or(Sw::WRONG_DATA)?;
        if tag == BOUND_PROFILE_PACKAGE {
            return self.initialise_secure_channel(data, header_len, max);
        }
        if !self.download.in_progress() || !self.rsp_session.is_loading() {
            return Err(Sw::CONDITIONS_NOT_SATISFIED);
        }
        self.rsp_session.segment_received(plat().millis());
        let segment = Segment::from_tag(tag).ok_or(Sw::WRONG_DATA)?;

        // one TLV per segment (A1 and A3: only their header)
        let whole = || Tlv::parse_exact(data).ok_or(ErrorReason::Scp03tStructureError);
        let header_only = header_len == data.len();
        let progress = match segment {
            Segment::ConfigureIsdp => whole().and_then(|t| self.configure_isdp(&t)),
            Segment::StoreMetadataHeader => self.begin_metadata(header_only, len),
            Segment::StoreMetadata => whole().and_then(|t| self.store_metadata(&t)),
            Segment::ReplaceSessionKeys => whole().and_then(|t| self.replace_session_keys(&t)),
            Segment::ProfileElementsHeader => self.begin_profile_elements(header_only, len),
            Segment::ProfileElements => whole().and_then(|t| self.load_profile_elements(&t)),
        };
        match progress {
            Ok(Progress::More) => Ok(Vec::new()),
            Ok(Progress::Complete { slot }) => self.finish_install(slot, max),
            Err(reason) => self.bpp_fail(BppError { command: segment.command(), reason }, None, max),
        }
    }

    /// The first segment: the BF36 header and the InitialiseSecureChannelRequest.
    fn initialise_secure_channel(&mut self, data: &[u8], header_len: usize, max: usize) -> Es10Result {
        // the InitialiseSecureChannel, nothing more
        let isc = data.get(header_len..).and_then(Tlv::parse_exact).filter(|t| t.tag == INITIALISE_SECURE_CHANNEL);
        let isc = isc.ok_or(Sw::WRONG_DATA)?;
        // refused before anything is dropped: a package being installed stays
        let Some(binding) = self.rsp_session.start_loading(plat().millis()) else {
            logw!("BPP without PrepareDownload");
            return Err(Sw::CONDITIONS_NOT_SATISFIED);
        };
        self.bpp_cleanup(); // anything left of an earlier package
        self.download.step = Step::SecureChannel;
        // the binding (with the one-time key) is dropped, and overwritten, at the
        // end: the key is not used again
        match self.open_secure_channel(&isc, &binding) {
            Ok(()) => {
                logi!("BPP: secure channel initialised");
                Ok(Vec::new())
            }
            Err(reason) => self.bpp_fail(BppError { command: BppCommand::InitialiseSecureChannel, reason }, None, max),
        }
    }

    /// InitialiseSecureChannel (2.5.3): the SM-DP+'s signature, then the
    /// session keys.
    fn open_secure_channel(&mut self, isc: &Tlv<'_>, binding: &Binding) -> Result<(), ErrorReason> {
        use secure_channel::*;
        use ErrorReason::*;
        let mut fields = isc.children();
        let mut next = |tag| fields.next().filter(|t| t.tag == tag);
        let (Some(operation), Some(tid), Some(template), Some(otpk), Some(signature)) = (
            next(REMOTE_OP_ID),
            next(TRANSACTION_ID),
            next(CONTROL_REF_TEMPLATE),
            next(OTPK),
            next(tag::EUICC_SIGNATURE),
        ) else {
            return Err(IncorrectInputValues);
        };
        if operation.uint() != Some(INSTALL_BOUND_PROFILE_PACKAGE) {
            return Err(UnsupportedRemoteOperationType);
        }
        if self.rsp_session.server().is_none_or(|s| s.transaction_id() != tid.val) {
            return Err(InvalidTransactionId);
        }
        let host_id = aes128_host_id(&template).ok_or(UnsupportedCrtValues)?;

        // smdpSign covers remoteOpId || transactionId || CRT || smdpOtpk (the first four
        // TLVs of the request) || euiccOtpk
        let signed = isc.val.get(..operation.raw.len() + tid.raw.len() + template.raw.len() + otpk.raw.len());
        let mut euicc_otpk = [0u8; EUICC_OTPK_HEADER.len() + POINT_LEN];
        euicc_otpk[..EUICC_OTPK_HEADER.len()].copy_from_slice(&EUICC_OTPK_HEADER);
        euicc_otpk[EUICC_OTPK_HEADER.len()..].copy_from_slice(&binding.one_time_public);
        let valid = signed.is_some_and(|signed| {
            signature.len() == SIGNATURE_LEN
                && crypto::ecdsa_verify_2(binding.curve, &binding.dppb_key, signed, &euicc_otpk, signature.val)
        });
        if !valid {
            return Err(InvalidSignature);
        }

        // ECKA and the KDF: the initial MCV, S-ENC and S-MAC
        let eid = self.identity.eid();
        let keys = SessionKeys::derive(binding.curve, binding.one_time_secret.secret(), otpk.val, host_id, &eid);
        self.download.keys = keys.ok_or(IncorrectInputValues)?;
        Ok(())
    }

    /// The plaintext of a sequence of 87 TLVs, at most `max` bytes.  It is
    /// overwritten when dropped (that of ReplaceSessionKeys is the PPK).
    fn decrypt_sequence(&mut self, sequence: &Tlv<'_>, max: usize) -> Result<SecretBytes, ErrorReason> {
        use ErrorReason::*;
        let mut plain = SecretBytes::default();
        // all of it at once: it never grows (and moves) after
        plain.0.try_reserve_exact(max).map_err(|_| InsufficientMemory)?;
        let mut segments = sequence.children();
        // a malformed TLV after the segments is a structure error too
        while let Some(s) = segments.next_tlv().map_err(|_| Scp03tStructureError)? {
            // (the plaintext is shorter than the ciphertext)
            if s.tag != ENCRYPTED || s.len() < PROTECTED_MIN || s.len() - MAC_LEN > max - plain.0.len() {
                return Err(Scp03tStructureError);
            }
            let part = self.download.keys.open(&s)?;
            plain.0.extend_from_slice(&part.0);
        }
        Ok(plain)
    }

    /// ConfigureISDP (A0): the ISD-P, in a free slot.
    fn configure_isdp(&mut self, sequence: &Tlv<'_>) -> Result<Progress, ErrorReason> {
        use ErrorReason::*;
        if self.download.step != Step::SecureChannel {
            return Err(Scp03tStructureError);
        }
        let plain = self.decrypt_sequence(sequence, CONFIGURE_ISDP_MAX)?;
        // the request, nothing after it
        let req = Tlv::parse_exact(&plain.0).filter(|t| t.tag == CONFIGURE_ISDP_REQUEST).ok_or(IncorrectInputValues)?;
        // DpProprietaryData ::= SEQUENCE { dpOid OBJECT IDENTIFIER, ... } in the RSP
        // module's AUTOMATIC TAGS: [0] = '80' (an untagged '06' is taken too)
        let dp_oid = req
            .find(tag::DP_PROPRIETARY_DATA)
            .and_then(|d| d.find(metadata::DP_OID).or_else(|| d.find(der::OBJECT_IDENTIFIER)));
        let dp_oid = dp_oid.filter(|o| o.len() <= metadata::DP_OID_MAX).map_or(&[][..], |o| o.val);
        let slot = self.profiles.free_slot().ok_or(InsufficientMemory)?;
        // applets a previous profile of this slot left (a deletion that lost power
        // before it finished) must not become this profile's
        self.jc_delete_slot(Some(slot));
        self.profiles.reserve(slot, &isdp_aid(slot), dp_oid); // under construction
        self.download.step = Step::IsdpCreated { slot };
        logi!("BPP: ISD-P created in slot {}", slot);
        Ok(Progress::More)
    }

    /// The header of the StoreMetadata segments (A1).
    fn begin_metadata(&mut self, header_only: bool, len: usize) -> Result<Progress, ErrorReason> {
        use ErrorReason::*;
        let Step::IsdpCreated { slot } = self.download.step else { return Err(Scp03tStructureError) };
        if !header_only {
            return Err(Scp03tStructureError);
        }
        // room for all of the metadata (shorter than its segments): it never grows after
        let mut metadata = Vec::new();
        metadata.try_reserve_exact(len.min(EUICC_MD_MAX)).map_err(|_| InsufficientMemory)?;
        self.download.metadata = metadata;
        self.download.step = Step::StoringMetadata { slot, remaining: len };
        Ok(Progress::More)
    }

    /// A StoreMetadata segment (88): MACed, not encrypted.
    fn store_metadata(&mut self, segment: &Tlv<'_>) -> Result<Progress, ErrorReason> {
        use ErrorReason::*;
        let Step::StoringMetadata { slot, remaining } = self.download.step else { return Err(Scp03tStructureError) };
        if segment.raw.len() > remaining {
            return Err(Scp03tStructureError);
        }
        self.download.keys.check(segment).map_err(|_| Scp03tSecurityError)?;
        let payload = &segment.val[..segment.len() - MAC_LEN];
        let d = &mut self.download;
        if d.metadata.len() + payload.len() > EUICC_MD_MAX {
            return Err(IncorrectInputValues);
        }
        d.metadata.extend_from_slice(payload);
        let remaining = remaining - segment.raw.len();
        d.step = Step::StoringMetadata { slot, remaining };
        if remaining == 0 {
            return self.finish_metadata(slot);
        }
        Ok(Progress::More)
    }

    /// The whole StoreMetadataRequest arrived: checked and kept with the slot.
    fn finish_metadata(&mut self, slot: SlotId) -> Result<Progress, ErrorReason> {
        let metadata = core::mem::take(&mut self.download.metadata);
        let (iccid, class, rules) = self.check_metadata(&metadata, slot)?;
        self.profiles.set_metadata(slot, metadata, iccid, class, rules);
        self.download.step = Step::MetadataStored { slot, keys_replaced: false };
        logi!("BPP: metadata stored");
        Ok(Progress::More)
    }

    /// The checks of the metadata (SGP.22 5.5.3): the ICCID, the class, the
    /// PPRs and the notification events.
    fn check_metadata(
        &mut self,
        metadata: &[u8],
        slot: SlotId,
    ) -> Result<([u8; ICCID_LEN], ProfileClass, PolicyRules), ErrorReason> {
        use ErrorReason::*;
        // the request, nothing after it
        let md = Tlv::parse_exact(metadata).filter(|t| t.tag == STORE_METADATA_REQUEST).ok_or(IncorrectInputValues)?;
        let iccid: [u8; ICCID_LEN] =
            md.find(tag::ICCID).and_then(|t| t.val.try_into().ok()).ok_or(IncorrectInputValues)?;
        self.download.iccid = Some(iccid);
        if self.profiles.find_by_iccid(&iccid).is_some() {
            return Err(IccidAlreadyExists);
        }
        let class = match md.find(tag::PROFILE_CLASS).map(|t| t.uint()) {
            None => ProfileClass::OPERATIONAL,
            // test(0), provisioning(1), operational(2)
            Some(Some(c)) if c <= u32::from(ProfileClass::OPERATIONAL.value()) => ProfileClass::new(c as u8),
            Some(_) => return Err(UnsupportedProfileClass),
        };
        // PPRs (SGP.22 5.5.1 / 2.9.3.1): with a Profile Owner, allowed by the RAT
        // (PPR1 and PPR2 for any operator), PPR1 only while no Operational
        // Profile is installed
        let ppr = md.find(tag::PROFILE_POLICY_RULES).map_or(Some(0), |t| t.bits()).ok_or(IncorrectInputValues)? as u8;
        if !crate::rsp::notif::notification_configuration_ok(&md) {
            return Err(IncorrectInputValues);
        }
        if ppr & (PolicyRules::PPR1 | PolicyRules::PPR2) != 0 {
            let owner = md.find(tag::PROFILE_OWNER).and_then(|o| o.find(metadata::MCC_MNC));
            if !owner.and_then(|m| m.val.try_into().ok()).is_some_and(|m| plmn_ok(&m)) {
                return Err(PprNotAllowed);
            }
            if ppr & PolicyRules::PPR1 != 0 && self.profiles.operational_installed(Some(slot)) {
                return Err(PprNotAllowed);
            }
        }
        Ok((iccid, class, PolicyRules::from_bits(ppr)))
    }

    /// ReplaceSessionKeys (A2): the session keys become the PPK.
    fn replace_session_keys(&mut self, sequence: &Tlv<'_>) -> Result<Progress, ErrorReason> {
        use ErrorReason::*;
        // once at most, before the profile elements
        let Step::MetadataStored { slot, keys_replaced: false } = self.download.step else {
            return Err(Scp03tStructureError);
        };
        let plain = self.decrypt_sequence(sequence, REPLACE_SESSION_KEYS_MAX)?;
        self.download.step = Step::MetadataStored { slot, keys_replaced: true };
        // the request, nothing after it
        let keys = Tlv::parse_exact(&plain.0).filter(|t| t.tag == REPLACE_SESSION_KEYS_REQUEST).and_then(|req| {
            let key = |tag| req.find(tag).filter(|t| t.len() == BLOCK_LEN).map(|t| t.val);
            Some((key(replace_keys::INITIAL_MCV)?, key(replace_keys::PPK_ENC)?, key(replace_keys::PPK_CMAC)?))
        });
        let (mcv, enc, mac) = keys.ok_or(IncorrectInputValues)?;
        self.download.keys.replace(mcv, enc, mac);
        logi!("BPP: session keys replaced (PPK)");
        Ok(Progress::More)
    }

    /// The header of the profile element segments (A3): the installation begins.
    fn begin_profile_elements(&mut self, header_only: bool, len: usize) -> Result<Progress, ErrorReason> {
        use ErrorReason::*;
        let Step::MetadataStored { slot, .. } = self.download.step else { return Err(Scp03tStructureError) };
        if !header_only {
            return Err(Scp03tStructureError);
        }
        // the plaintext is never longer than the protected segments
        if len == 0 || len > EUICC_UPP_MAX {
            return Err(InsufficientMemory);
        }
        // the PE buffer first, then the image builder
        let mut pe = SecretBytes::default();
        let reserved = pe.try_grow_to(PE_BUFFER_INITIAL).is_ok();
        self.download.pe = pe;
        if !reserved || self.saip.begin(self.download.iccid.as_ref(), len).is_err() {
            return Err(InsufficientMemory);
        }
        let d = &mut self.download;
        d.apps = ProfileApps::default();
        d.applets = false;
        d.pe.0.clear();
        d.upp_len = 0;
        d.step = Step::LoadingElements { slot, remaining: len };
        Ok(Progress::More)
    }

    /// A profile element segment (86): decrypted, and the PEs it completes
    /// installed.
    fn load_profile_elements(&mut self, segment: &Tlv<'_>) -> Result<Progress, ErrorReason> {
        use ErrorReason::*;
        let Step::LoadingElements { slot, remaining } = self.download.step else { return Err(Scp03tStructureError) };
        if segment.raw.len() > remaining || segment.len() < PROTECTED_MIN {
            return Err(Scp03tStructureError);
        }
        // room for this segment's plaintext (never longer than its ciphertext)
        // after the PE so far
        let need = self.download.pe.len() + (segment.len() - MAC_LEN);
        if need > PE_BUFFER_MAX {
            return Err(InsufficientMemory);
        }
        let pe = &mut self.download.pe;
        if need > pe.0.capacity() {
            pe.try_grow_to(need.next_multiple_of(PE_BUFFER_STEP)).map_err(|_| InsufficientMemory)?;
        }
        let plain = self.download.keys.open(segment)?;
        let d = &mut self.download;
        d.pe.0.extend_from_slice(&plain.0); // within the capacity
        d.upp_len += plain.0.len();
        let remaining = remaining - segment.raw.len();
        d.step = Step::LoadingElements { slot, remaining };
        self.install_received_elements(slot)?;
        if remaining == 0 {
            // a PE cut off by the end of the package, or no End PE
            if !self.download.pe.is_empty() || !self.saip.ended() {
                loge!(
                    "SAIP: {}",
                    if self.download.pe.is_empty() { "no End PE" } else { "the package ends inside a PE" }
                );
                return Err(PeProcessingError);
            }
            return Ok(Progress::Complete { slot });
        }
        Ok(Progress::More)
    }

    /// The complete PEs at the start of the PE buffer: installed, then dropped.
    fn install_received_elements(&mut self, slot: SlotId) -> Result<(), ErrorReason> {
        use ErrorReason::*;
        let mut buf = core::mem::take(&mut self.download.pe);
        let mut done = 0;
        let mut result = Ok(());
        while done < buf.len() && !self.saip.ended() {
            let rest = &buf[done..];
            let Some((_, len, header_len)) = tlv::parse_header(rest) else {
                // a header cut short: the rest of it comes with the next segment
                if rest.len() >= PE_HEADER_MAX {
                    result = Err(PeProcessingError);
                }
                break;
            };
            let Some(total) = header_len.checked_add(len).filter(|&n| n <= EUICC_UPP_MAX) else {
                result = Err(InsufficientMemory);
                break;
            };
            if total > rest.len() {
                break; // the rest of this PE comes with the next segments
            }
            result = Tlv::parse(&rest[..total]).ok_or(PeProcessingError).and_then(|pe| self.install_element(&pe, slot));
            if result.is_err() {
                break;
            }
            done += total;
        }
        if result.is_ok() && self.saip.ended() && done < buf.len() {
            loge!("SAIP: data after the End PE");
            result = Err(PeProcessingError); // the End PE is the last one
        }
        buf.drop_front(done);
        self.download.pe = buf;
        result
    }

    /// One PE of the profile installed.
    fn install_element(&mut self, pe: &Tlv<'_>, slot: SlotId) -> Result<(), ErrorReason> {
        self.saip.process(pe)?;
        if pe.tag == PE_APPLICATION {
            // the profile's Java Card applets
            self.download.applets = true;
            let mut apps = core::mem::take(&mut self.download.apps);
            let installed = self.jc_install_profile_app(&mut apps, pe, slot);
            self.download.apps = apps;
            if installed.is_err() {
                return Err(ErrorReason::PeProcessingError);
            }
        }
        Ok(())
    }

    /// The package is complete: the profile is stored and installed, and its
    /// ProfileInstallationResult is the answer.  The result's sequence number
    /// is stored first: a profile is not installed if its result could not
    /// be numbered.
    fn finish_install(&mut self, slot: SlotId, max: usize) -> Es10Result {
        let failed = |reason| BppError { command: BppCommand::LoadProfileElements, reason };
        let Ok(sequence) = self.profiles.take_sequence_number() else {
            return self.bpp_fail(failed(ErrorReason::InsufficientMemory), None, max);
        };
        if let Err(reason) = self.store_profile(slot) {
            return self.bpp_fail(failed(reason), Some(sequence), max);
        }
        let result = self.installation_result(max, Some(sequence), Ok(()));
        logi!("BPP: profile installed in slot {}", slot);
        self.bpp_cleanup();
        self.rsp_session_reset();
        // installed, but without its result an empty 9000 would ask for the next segment
        result.map_err(|_| Sw::NOT_ENOUGH_MEMORY)
    }

    /// The profile's file system, applets and record stored.  The storage
    /// writes in this order: a power loss leaves a slot that is not installed.
    fn store_profile(&mut self, slot: SlotId) -> Result<(), ErrorReason> {
        use ErrorReason::*;
        logi!("BPP: profile package complete ({} bytes), installing", self.download.upp_len);
        self.download.pe = SecretBytes::default(); // before the image is finished: the heap it needs
        let image = self.saip.finish()?;
        // SGP.22 5.5.4: the ICCID of the metadata is the profile's EF.ICCID (2FE2 under
        // the MF), not only its header's
        if let Some(iccid) = self.download.iccid {
            let under_mf = |n: &fs::Node| n.parent.and_then(|p| image.node(p)).is_some_and(|p| p.typ == FileType::Mf);
            let ef = image.find(|n| n.fid == EF_ICCID && n.typ == FileType::Transparent && under_mf(n));
            // EF.ICCID is mandatory (TS 102 221 13.2): 10 bytes, those of the metadata
            if ef.is_none_or(|ef| image.content(ef) != iccid) {
                logw!("BPP: EF.ICCID missing or not the metadata ICCID");
                return Err(DataMismatch);
            }
        }
        if self.download.apps.installed() != 0 {
            logi!("SAIP: {} Java Card applet(s) installed", self.download.apps.installed());
        }
        self.erase_aka_journal(slot); // a previous profile's
        let stored = image.store(slot); // in chunks: no copy of the whole image
        drop(image);
        if stored.is_err() {
            self.jc_delete_slot(Some(slot));
            return Err(InsufficientMemory);
        }
        if self.download.applets {
            // the profile's applets are stored too, now that the image's RAM is free
            // again (a failed save is retried later, but a restart before would lose them)
            if self.jc_save_state().is_err() {
                let _ = fs::erase(slot); // (a slot not installed: its image is not read)
                return Err(InsufficientMemory); // drops the applets
            }
        }
        let credential = self.identity.credential_index(self.rsp_session.credential());
        if self.profiles.install(slot, credential).is_err() {
            // still the installation's slot: the failure rolls it back
            let _ = fs::erase(slot);
            self.jc_delete_slot(Some(slot));
            return Err(InsufficientMemory);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tlv::Tag;

    /// the SM-DP+ side of one 86 segment (MAC over mcv || tag || len || ct)
    fn seg(k: &SessionKeys, block: u32, pt: &[u8]) -> Vec<u8> {
        let mut ctr = [0u8; 16];
        ctr[12..].copy_from_slice(&block.to_be_bytes());
        let mut icv = crypto::aes_ecb_encrypt(&k.enc, &ctr);
        let mut ct = pt.to_vec();
        assert_eq!(crypto::aes_cbc_encrypt(&k.enc, &mut icv, &mut ct), Ok(()));
        let mut raw = std::vec![0x86, (ct.len() + 8) as u8];
        raw.extend_from_slice(&ct);
        let mac = crypto::aes_cmac_2(&k.mac, &k.mcv, &raw);
        raw.extend_from_slice(&mac[..8]);
        raw
    }

    /// review: the sequence number of the ProfileInstallationResult is
    /// stored before the profile is installed: if it cannot be, the package
    /// fails and the profile is not installed (before, it was installed and
    /// the LPA had '6A84' and no result for it)
    #[test]
    fn installed_only_with_a_result() {
        use super::super::tests::{fresh, replay, Recorded, EUICC_RSP_BUF_SIZE};
        let _c = crate::CCompat::on();
        let _g = crate::es10::tests::RSP_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut e = fresh();
        // the last segment of the first package that installs (its result names the ISD-P)
        let last = |r: &Recorded| {
            r.request.first() == Some(&0x86) && r.want.starts_with("bf37") && r.want.contains("a01d4f10")
        };
        let segment = replay(&mut e, "rsp_NIST.txt", last).0.unwrap();
        let iccid = e.download.iccid.unwrap();
        let installed = e.profiles.installed().count();
        {
            let _f = crate::platform::testing::fail_storage_key("st");
            assert_eq!(e.es10_dispatch(&segment.request, EUICC_RSP_BUF_SIZE), Err(Sw::NOT_ENOUGH_MEMORY));
        }
        assert_eq!(e.profiles.find_by_iccid(&iccid), None, "not installed");
        assert_eq!(e.profiles.installed().count(), installed);
        e.rsp_session_reset();
    }

    /// review: the PE buffer holds keys and PINs.  Growing it moves the bytes
    /// to a new buffer (the old one is wiped when dropped); what removing
    /// PEs from its front leaves beyond its end is wiped.
    #[test]
    fn secret_bytes_grow_and_drop_front() {
        let mut b = SecretBytes::default();
        b.try_grow_to(8).unwrap();
        b.0.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
        b.drop_front(3);
        assert_eq!(&b[..], &[4, 5, 6, 7, 8]);
        // the memory up to the old end: the bytes moved, then zeros
        let memory: Vec<u8> = (0..8).map(|i| unsafe { core::ptr::read_volatile(b.0.as_ptr().add(i)) }).collect();
        assert_eq!(memory, [4, 5, 6, 7, 8, 0, 0, 0]);
        b.try_grow_to(64).unwrap();
        assert!(b.0.capacity() >= 64);
        assert_eq!(&b[..], &[4, 5, 6, 7, 8]);
        // room enough already: the same buffer
        let buffer = b.0.as_ptr();
        b.try_grow_to(16).unwrap();
        assert_eq!(b.0.as_ptr(), buffer);
        b.drop_front(10);
        assert!(b.is_empty());
    }

    #[test]
    fn bsp_padding_and_counter() {
        let k0 = SessionKeys { enc: [1; 16], mac: [2; 16], mcv: [3; 16], block: 1 };
        let mut pt = std::vec![0x55u8; 20];
        pt.push(0x80);
        pt.resize(32, 0);
        let s = seg(&k0, 1, &pt);
        let t = Tlv::parse(&s).unwrap();
        let mut k = k0.clone();
        assert_eq!(k.verify(&t), Ok(()));
        assert_ne!(k.mcv, k0.mcv);
        assert_eq!(k.decrypt(&t).unwrap().0, std::vec![0x55u8; 20]);
        assert_eq!(k.block, 2);
        // a second MAC check of the same segment fails: the chaining value moved on
        assert_eq!(k.verify(&t), Err(BspError::Mac));
        // no '80' padding, all zero: rejected, the block number is used anyway
        for bad in [[0x55u8; 32], [0u8; 32]] {
            let mut k = k0.clone();
            let t2 = seg(&k0, 1, &bad);
            assert_eq!(k.decrypt(&Tlv::parse(&t2).unwrap()).err(), Some(BspError::Format));
            assert_eq!(k.block, 2);
        }
        // not a multiple of the block size
        let mut k = k0.clone();
        assert_eq!(
            k.decrypt(&Tlv::parse(&[0x86, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0]).unwrap()).err(),
            Some(BspError::Format)
        );
        assert_eq!(k.block, 2);
        assert_eq!(k.verify(&Tlv::parse(&[0x86, 7, 0, 0, 0, 0, 0, 0, 0]).unwrap()), Err(BspError::Format));
    }

    /// The SM-DP+ side of a protected TLV `tag` of `plain` (padded here),
    /// with the card's keys as they are.
    fn protected(k: &SessionKeys, tag: u8, plain: &[u8]) -> Vec<u8> {
        let mut pt = plain.to_vec();
        pt.push(PADDING_START);
        pt.resize(pt.len().next_multiple_of(BLOCK_LEN), 0);
        let mut raw = seg(k, k.block, &pt);
        raw[0] = tag;
        let mac = crypto::aes_cmac_2(&k.mac, &k.mcv, &raw[..raw.len() - MAC_LEN]);
        let n = raw.len();
        raw[n - MAC_LEN..].copy_from_slice(&mac[..MAC_LEN]);
        raw
    }

    /// `plain` as the one 87 TLV of a sequence `tag` (A0 or A2)
    fn sequence(k: &SessionKeys, tag: u8, plain: &[u8]) -> Vec<u8> {
        let inner = protected(k, ENCRYPTED.0 as u8, plain);
        let mut raw = std::vec![tag, inner.len() as u8];
        raw.extend_from_slice(&inner);
        raw
    }

    /// ConfigureISDP, StoreMetadata and ReplaceSessionKeys are one request
    /// each: data after it is incorrectInputValues
    #[test]
    fn requests_are_one_tlv() {
        let _g = crate::es10::tests::RSP_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut e = crate::es10::tests::fresh();
        let k0 = SessionKeys { enc: [1; 16], mac: [2; 16], mcv: [3; 16], block: 1 };
        let configure = |e: &mut Euicc, plain: &[u8]| {
            e.download.keys = k0.clone();
            e.download.step = Step::SecureChannel;
            let raw = sequence(&k0, Segment::ConfigureIsdp as u8, plain);
            e.configure_isdp(&Tlv::parse_exact(&raw).unwrap()).map(|_| e.download.step)
        };
        assert_eq!(configure(&mut e, &[0xBF, 0x24, 0x00, 0x00, 0x00]).err(), Some(ErrorReason::IncorrectInputValues));
        let Ok(Step::IsdpCreated { slot }) = configure(&mut e, &[0xBF, 0x24, 0x00]) else { panic!("no ISD-P") };

        let iccid = [0x98, 0x10, 0x32, 0x54, 0x76, 0x98, 0x10, 0x32, 0x54, 0xF6];
        let mut metadata = std::vec![0xBF, 0x25, 0x0C, 0x5A, 0x0A];
        metadata.extend_from_slice(&iccid);
        assert_eq!(e.check_metadata(&metadata, slot).map(|r| r.0), Ok(iccid));
        metadata.extend_from_slice(&[0x91, 0x00]);
        assert_eq!(e.check_metadata(&metadata, slot).err(), Some(ErrorReason::IncorrectInputValues));

        let mut replace = std::vec![0xBF, 0x26, 0x36];
        for tag in [replace_keys::INITIAL_MCV, replace_keys::PPK_ENC, replace_keys::PPK_CMAC] {
            replace.extend_from_slice(&[tag.0 as u8, 0x10]);
            replace.extend_from_slice(&[tag.0 as u8; BLOCK_LEN]);
        }
        let replace_keys = |e: &mut Euicc, plain: &[u8]| {
            e.download.keys = k0.clone();
            e.download.step = Step::MetadataStored { slot, keys_replaced: false };
            let raw = sequence(&k0, Segment::ReplaceSessionKeys as u8, plain);
            e.replace_session_keys(&Tlv::parse_exact(&raw).unwrap()).map(|_| e.download.keys.enc)
        };
        let mut trailing = replace.clone();
        trailing.extend_from_slice(&[0x00, 0x00]);
        assert_eq!(replace_keys(&mut e, &trailing).err(), Some(ErrorReason::IncorrectInputValues));
        assert_eq!(replace_keys(&mut e, &replace).ok(), Some([replace_keys::PPK_ENC.0 as u8; BLOCK_LEN]));
        e.rsp_session_reset();
        e.profiles.release(slot);
    }

    /// review: a PPR or notification event BIT STRING that does not decode is
    /// incorrectInputValues (before, '08 FF' gave no PPRs, no events)
    #[test]
    fn metadata_bit_strings() {
        let _g = crate::es10::tests::RSP_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut e = crate::es10::tests::fresh();
        let slot = SlotId::new(0).unwrap();
        let iccid = [0x98, 0x10, 0x32, 0x54, 0x76, 0x98, 0x10, 0x32, 0x54, 0xF6];
        let metadata =
            |extra: &[u8]| tlv::tlv(STORE_METADATA_REQUEST, &[&tlv::tlv(tag::ICCID, &iccid)[..], extra].concat());
        let notification = |events: &[u8]| {
            let entry =
                tlv::tlv(der::SEQUENCE, &[tlv::tlv(Tag(0x80), events), tlv::tlv(Tag(0x81), b"smdp.example")].concat());
            tlv::tlv(tag::NOTIFICATION_CONFIGURATION_INFO, &entry)
        };
        for good in [tlv::tlv(tag::PROFILE_POLICY_RULES, &[0x00]), notification(&[0x06, 0x40])] {
            assert_eq!(e.check_metadata(&metadata(&good), slot).map(|r| r.0), Ok(iccid));
        }
        let ppr = tlv::tlv(tag::PROFILE_POLICY_RULES, &[0x08, 0xFF]);
        for bad in [ppr, notification(&[0x06, 0x41]), notification(&[])] {
            let r = e.check_metadata(&metadata(&bad), slot);
            assert_eq!(r.err(), Some(ErrorReason::IncorrectInputValues), "{}", hex::encode(&bad));
        }
    }

    /// The memory of the package: no room for a plaintext is
    /// installFailedDueToInsufficientMemoryForProfile, not an SCP03t error
    #[test]
    fn bsp_errors() {
        assert_eq!(ErrorReason::from(BspError::OutOfMemory), ErrorReason::InsufficientMemory);
        assert_eq!(ErrorReason::from(BspError::Mac), ErrorReason::Scp03tSecurityError);
        assert_eq!(ErrorReason::from(BspError::Format), ErrorReason::Scp03tSecurityError);
    }

    /// hostId is OCTET STRING (SIZE(1..16)) (2.6.4.1)
    #[test]
    fn host_id_of_crt() {
        let crt = |host_id: &[u8]| {
            let mut raw =
                std::vec![0xA6, (8 + host_id.len()) as u8, 0x80, 0x01, crt::AES, 0x81, 0x01, crt::AES_128_LEN];
            raw.extend_from_slice(&[0x84, host_id.len() as u8]);
            raw.extend_from_slice(host_id);
            raw
        };
        for (host_id, valid) in [(&[][..], false), (b"A", true), (&[0x41; 16], true), (&[0x41; 17], false)] {
            let raw = crt(host_id);
            assert_eq!(aes128_host_id(&Tlv::parse_exact(&raw).unwrap()).is_some(), valid, "{host_id:02X?}");
        }
    }

    #[test]
    fn derive_and_plmn() {
        crate::platform::testing::init(); // the random numbers of the keys
        let (sk, _) = crypto::ec_keygen(Curve::NistP256).unwrap();
        let (_, peer) = crypto::ec_keygen(Curve::NistP256).unwrap();
        assert!(SessionKeys::derive(Curve::NistP256, &sk, &peer, &[0; 16], &[0; 16]).is_some_and(|k| k.block == 1));
        assert!(SessionKeys::derive(Curve::NistP256, &sk, &peer, &[0; 17], &[0; 16]).is_none());
        assert!(SessionKeys::derive(Curve::NistP256, &sk, &[4; 65], b"h", &[0; 16]).is_none());
        assert!(plmn_ok(&[0x00, 0xF1, 0x10]) && plmn_ok(&[0x21, 0x43, 0x65]));
        assert!(!plmn_ok(&[0xAA, 0xF1, 0x10]) && !plmn_ok(&[0x00, 0xE1, 0x10]) && !plmn_ok(&[0x00, 0xF1, 0x1A]));
    }
}

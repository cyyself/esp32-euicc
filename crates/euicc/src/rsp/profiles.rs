//! The installed profiles and ES10c profile management (SGP.22 5.7.15 -
//! 5.7.21): the profile slots, the persistent card state, the activation of
//! the enabled profile's file system (or of the dummy profile, or of the
//! empty MF), and ES10c GetProfilesInfo / EnableProfile / DisableProfile /
//! DeleteProfile / eUICCMemoryReset / SetNickname.
//!
//! Storage (byte-identical to the structs the C firmware wrote as raw bytes,
//! x86-64 / ESP32-S3 layout, little-endian):
//!   "st"         the card state (268 bytes): magic "EST1", next_seq,
//!                enabled, pending, next_isdp, rfu, default_dp[256]
//!   "p<slot>m"   a profile record: the 134 bytes before its metadata, then
//!                md_len bytes of the raw StoreMetadataRequest
//!   "p<slot>F"/"p<slot>A.."/"p<slot>B.."/"p<slot>f"  the file system (fs.rs)
//!   "p<slot>q"   the AKA state journal (naa)

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use crate::apdu::Sw;
use crate::crypto;
use crate::es10::{build_response, finish_response, Es10Result};
use crate::layout::{Reader, Writer};
use crate::platform::{plat, storage_get};
use crate::rsp::dummy_profile::DUMMY_UPP;
use crate::rsp::notif::{NotificationEvent, SequenceNumber};
use crate::rsp::{der, tag};
use crate::tlv::{Tag, Tlv, TlvBuilder};
use crate::transport::Interface;
use crate::uicc::fs::{self, FileType};
use crate::{loge, logi, Euicc};

/// Profile slots of the card
pub const EUICC_MAX_PROFILES: usize = 8;
/// Largest raw StoreMetadataRequest kept with a profile
pub(crate) const EUICC_MD_MAX: usize = 1400;

const STATE_KEY: &str = "st";
/// "EST1", little-endian
const STATE_MAGIC: u32 = 0x4553_5431;
/// the stored state's size (the C firmware's `euicc_state_t`)
const STATE_SIZE: usize = 268;
/// the default SM-DP+ address in the state: NUL-terminated
const DEFAULT_DP_SIZE: usize = 256;
/// A profile record (the C firmware's `profile_t` up to its metadata), see
/// [`Profile::encode`]: its size before the metadata.
const RECORD_HEADER_SIZE: usize = 3 + (1 + AID_MAX) + ICCID_LEN + (1 + NICKNAME_MAX) + (1 + DP_OID_MAX) + 1 + 1 + 2 + 2;
/// the largest profile record (the C firmware's `sizeof(profile_t)`)
const PROFILE_SIZE: usize = RECORD_HEADER_SIZE + EUICC_MD_MAX;
/// the `enabled` byte of the state for no enabled profile (-1)
const NONE_ENABLED: u8 = 0xFF;

/// The `pending` byte of the card state: whether a REFRESH to the enabled
/// profile was requested.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RefreshPending {
    /// none (stored as -2)
    No,
    /// a REFRESH to the enabled profile (stored as 1)
    Yes,
    /// a byte written by neither (0 in the state before it is loaded), kept as stored
    Other(u8),
}

impl RefreshPending {
    const NO: u8 = 0xFE;
    const YES: u8 = 1;

    fn from_byte(b: u8) -> RefreshPending {
        match b {
            Self::NO => RefreshPending::No,
            Self::YES => RefreshPending::Yes,
            other => RefreshPending::Other(other),
        }
    }

    fn to_byte(self) -> u8 {
        match self {
            RefreshPending::No => Self::NO,
            RefreshPending::Yes => Self::YES,
            RefreshPending::Other(b) => b,
        }
    }
}

/// Iccid (SGP.22 2.9.3, 10 BCD octets)
pub(crate) const ICCID_LEN: usize = 10;
/// the ISD-P AID (OctetTo16)
const AID_MAX: usize = 16;
/// profileNickname: UTF8String (SIZE(0..64))
const NICKNAME_MAX: usize = 64;
/// the SM-DP+ OID kept with a profile
const DP_OID_MAX: usize = 32;

/// ProfileInfoListRequest `searchCriteria [0]`, `tagList [APPLICATION 28]`;
/// ProfileInfoListResponse `profileInfoListOk [0]` / `profileInfoListError [1]`
const TAG_SEARCH_CRITERIA: Tag = Tag(0xA0);
const TAG_TAG_LIST: Tag = Tag(0x5C);
const TAG_PROFILE_INFO_LIST_OK: Tag = Tag(0xA0);
const TAG_PROFILE_INFO_LIST_ERROR: Tag = Tag(0x81);
/// profileInfoListError incorrectInputValues
const INCORRECT_INPUT_VALUES: u32 = 1;
/// dpProprietaryData `dpOid [0]` (automatic tags; the C firmware wrote the universal OID tag)
const TAG_DP_OID: Tag = Tag(0x80);
/// EnableProfileRequest / DisableProfileRequest: `profileIdentifier [0]`, `refreshFlag [1]`
const TAG_PROFILE_IDENTIFIER: Tag = Tag(0xA0);
const TAG_REFRESH_FLAG: Tag = Tag(0x81);
/// the result INTEGER [0] of the ES10c responses
const TAG_RESULT: Tag = Tag(0x80);
/// EuiccMemoryResetRequest `resetOptions [2]` BIT STRING
const TAG_RESET_OPTIONS: Tag = Tag(0x82);

/// resetOptions bits (SGP.22 v3.1 5.7.19)
mod reset_option {
    pub(super) const DELETE_OPERATIONAL_PROFILES: u32 = 1 << 0;
    pub(super) const DELETE_FIELD_LOADED_TEST_PROFILES: u32 = 1 << 1;
    pub(super) const RESET_DEFAULT_SMDP_ADDRESS: u32 = 1 << 2;
    pub(super) const DELETE_PROVISIONING_PROFILES: u32 = 1 << 4;
}

/// BER tag octets (ITU-T X.690 8.1.2.4): all tag-number bits set means more
/// octets follow; in those, bit 8 set means another follows.
const TAG_NUMBER_MASK: u8 = 0x1F;
const TAG_MORE_OCTETS: u8 = 0x80;

/// A profile slot: the index of a profile in the table.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct SlotId(u8);

/// A slot number out of range.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct InvalidSlot;

impl SlotId {
    /// Slot `index` (0 .. [`EUICC_MAX_PROFILES`]).
    pub(crate) fn new(index: usize) -> Option<SlotId> {
        (index < EUICC_MAX_PROFILES).then_some(SlotId(index as u8))
    }

    pub(crate) fn index(self) -> usize {
        self.0 as usize
    }

    /// Every slot, in order.
    pub(crate) fn all() -> impl Iterator<Item = SlotId> {
        (0..EUICC_MAX_PROFILES as u8).map(SlotId)
    }
}

impl fmt::Display for SlotId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl From<SlotId> for u8 {
    fn from(s: SlotId) -> u8 {
        s.0
    }
}

impl TryFrom<u8> for SlotId {
    type Error = InvalidSlot;

    fn try_from(slot: u8) -> Result<SlotId, InvalidSlot> {
        SlotId::new(usize::from(slot)).ok_or(InvalidSlot)
    }
}

/// A record stored per profile slot besides its file system.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum SlotRecord {
    /// the profile record ("p<slot>m")
    Metadata = b'm',
    /// the AKA state journal ("p<slot>q")
    AkaJournal = b'q',
}

/// The storage key "p<slot><record>".
pub(crate) fn profile_key(slot: SlotId, record: SlotRecord) -> String {
    let mut k = String::with_capacity(3);
    k.push('p');
    k.push(char::from(b'0' + slot.0));
    k.push(char::from(record as u8));
    k
}

/// Why a profile operation was refused, with the result code of its ES10c
/// response (SGP.22 5.7.16 - 5.7.21).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ProfileError {
    /// iccidOrAidNotFound / iccidNotFound (1)
    NotFound,
    /// profileNotInDisabledState (2)
    NotDisabled,
    /// profileNotInEnabledState (2)
    NotEnabled,
    /// disallowedByPolicy (3)
    DisallowedByPolicy,
    /// nothingToDelete (1): eUICCMemoryReset
    NothingToDelete,
    /// undefinedError (127), e.g. a nickname that is not UTF-8 of at most 64 bytes
    Undefined,
    /// the profile record could not be stored (undefinedError)
    NotStored,
}

impl ProfileError {
    /// The result code of the ES10c response.
    pub(crate) fn code(self) -> u32 {
        match self {
            ProfileError::NotFound | ProfileError::NothingToDelete => 1,
            ProfileError::NotDisabled | ProfileError::NotEnabled => 2,
            ProfileError::DisallowedByPolicy => 3,
            ProfileError::Undefined | ProfileError::NotStored => 127,
        }
    }
}

impl fmt::Display for ProfileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            ProfileError::NotFound => "iccidOrAidNotFound",
            ProfileError::NotDisabled => "profileNotInDisabledState",
            ProfileError::NotEnabled => "profileNotInEnabledState",
            ProfileError::DisallowedByPolicy => "disallowedByPolicy",
            ProfileError::NothingToDelete => "nothingToDelete",
            ProfileError::Undefined => "undefinedError",
            ProfileError::NotStored => "profile not stored",
        })
    }
}

/// What a slot holds (the record's first byte).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(u8)]
enum SlotUse {
    #[default]
    Free = 0,
    Installed = 1,
    /// the ISD-P of a profile being downloaded (never stored)
    Installing = 2,
}

/// profileState (SGP.22 5.7.15)
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(u8)]
enum ProfileState {
    #[default]
    Disabled = 0,
    Enabled = 1,
}

/// ProfileClass (SGP.22 2.9.3): the stored byte, which a damaged record may
/// hold any value in.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct ProfileClass(u8);

impl ProfileClass {
    pub(crate) const TEST: ProfileClass = ProfileClass(0);
    pub(crate) const PROVISIONING: ProfileClass = ProfileClass(1);
    pub(crate) const OPERATIONAL: ProfileClass = ProfileClass(2);

    pub(crate) const fn new(class: u8) -> ProfileClass {
        ProfileClass(class)
    }

    pub(crate) const fn value(self) -> u8 {
        self.0
    }
}

/// PprIds (SGP.22 2.9.3): the Profile Policy Rules of a profile, as a mask
/// (bit n: the BIT STRING's bit n).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct PolicyRules(u8);

impl PolicyRules {
    /// ppr1: disabling the profile is not allowed
    pub(crate) const PPR1: u8 = 1 << 1;
    /// ppr2: deleting the profile is not allowed
    pub(crate) const PPR2: u8 = 1 << 2;

    pub(crate) const fn from_bits(bits: u8) -> PolicyRules {
        PolicyRules(bits)
    }

    pub(crate) fn forbids_disable(self) -> bool {
        self.0 & Self::PPR1 != 0
    }

    pub(crate) fn forbids_delete(self) -> bool {
        self.0 & Self::PPR2 != 0
    }
}

/// A length octet and an N-octet array, as a record stores a variable field:
/// the octets beyond the length are kept as they are.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct StoredBytes<const N: usize> {
    len: u8,
    bytes: [u8; N],
}

impl<const N: usize> Default for StoredBytes<N> {
    fn default() -> Self {
        StoredBytes { len: 0, bytes: [0; N] }
    }
}

impl<const N: usize> StoredBytes<N> {
    /// `v` over the octets there were; None (nothing changed) if it is
    /// longer than N octets
    fn overwrite(&mut self, v: &[u8]) -> Option<()> {
        self.bytes.get_mut(..v.len())?.copy_from_slice(v);
        self.len = v.len() as u8;
        Some(())
    }

    /// `v`, or None if it is longer than N octets
    fn with(v: &[u8]) -> Option<Self> {
        let mut s = Self::default();
        s.overwrite(v)?;
        Some(s)
    }

    /// the value (a stored length beyond the array is cut at N: the C
    /// firmware would read the next fields)
    fn as_slice(&self) -> &[u8] {
        &self.bytes[..(self.len as usize).min(N)]
    }

    fn is_empty(&self) -> bool {
        self.len == 0
    }

    fn write(&self, w: &mut Writer) {
        w.u8(self.len).bytes(&self.bytes);
    }

    fn read(r: &mut Reader<'_>) -> Option<StoredBytes<N>> {
        Some(StoredBytes { len: r.u8()?, bytes: r.array()? })
    }
}

/// One profile slot: an installed profile and its metadata (or a free slot,
/// or the ISD-P of a download).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Profile {
    slot_use: SlotUse,
    state: ProfileState,
    class: ProfileClass,
    aid: StoredBytes<AID_MAX>,
    iccid: [u8; ICCID_LEN],
    nickname: StoredBytes<NICKNAME_MAX>,
    dp_oid: StoredBytes<DP_OID_MAX>,
    policy_rules: PolicyRules,
    /// 1 + the index of the credential set it was installed with, 0 unknown
    credential: u8,
    rfu: [u8; 2],
    /// the raw StoreMetadataRequest (BF25 ...), at most [`EUICC_MD_MAX`] bytes
    metadata: Vec<u8>,
}

impl Profile {
    /// The stored record: slot use, state, class, the ISD-P AID (length, 16
    /// octets), the ICCID, the nickname (length, 64 octets), the dpOid
    /// (length, 32 octets), the PPRs, the credential set, rfu[2], the
    /// metadata length, then the metadata.
    fn encode(&self) -> Vec<u8> {
        let mut w = Writer::with_capacity(RECORD_HEADER_SIZE + self.metadata.len());
        w.u8(self.slot_use as u8).u8(self.state as u8).u8(self.class.0);
        self.aid.write(&mut w);
        w.bytes(&self.iccid);
        self.nickname.write(&mut w);
        self.dp_oid.write(&mut w);
        w.u8(self.policy_rules.0).u8(self.credential).bytes(&self.rfu);
        w.u16(u16::try_from(self.metadata.len()).unwrap_or(u16::MAX)).bytes(&self.metadata);
        w.into_vec()
    }

    /// A stored record of an installed profile.
    fn decode(record: &[u8]) -> Option<Profile> {
        let mut r = Reader::new(record);
        if r.u8()? != SlotUse::Installed as u8 {
            return None;
        }
        let state = if r.u8()? == 0 { ProfileState::Disabled } else { ProfileState::Enabled };
        let class = ProfileClass(r.u8()?);
        let aid = StoredBytes::read(&mut r)?;
        let iccid = r.array()?;
        let nickname = StoredBytes::read(&mut r)?;
        let dp_oid = StoredBytes::read(&mut r)?;
        let policy_rules = PolicyRules(r.u8()?);
        let credential = r.u8()?;
        let rfu = r.array()?;
        let md_len = usize::from(r.u16()?);
        let metadata = r.bytes(md_len).filter(|_| md_len <= EUICC_MD_MAX)?;
        Some(Profile {
            slot_use: SlotUse::Installed,
            state,
            class,
            aid,
            iccid,
            nickname,
            dp_oid,
            policy_rules,
            credential,
            rfu,
            metadata: metadata.to_vec(),
        })
    }

    /// The slot holds an installed profile.
    pub(crate) fn is_installed(&self) -> bool {
        self.slot_use == SlotUse::Installed
    }

    /// The slot holds a profile, installed or being installed.
    fn is_used(&self) -> bool {
        self.slot_use != SlotUse::Free
    }

    pub(crate) fn is_enabled(&self) -> bool {
        self.state == ProfileState::Enabled
    }

    pub(crate) fn iccid(&self) -> &[u8; ICCID_LEN] {
        &self.iccid
    }

    /// The ISD-P AID.
    pub(crate) fn aid(&self) -> &[u8] {
        self.aid.as_slice()
    }

    /// The ISD-P AID is `aid` (its stored length too).
    fn has_aid(&self, aid: &[u8]) -> bool {
        self.aid.len as usize == aid.len() && self.aid() == aid
    }

    pub(crate) fn nickname(&self) -> &[u8] {
        self.nickname.as_slice()
    }

    pub(crate) fn class(&self) -> ProfileClass {
        self.class
    }

    pub(crate) fn policy_rules(&self) -> PolicyRules {
        self.policy_rules
    }

    /// The index of the credential set the profile was installed with.
    pub(crate) fn credential(&self) -> Option<usize> {
        (self.credential as usize).checked_sub(1)
    }

    /// The raw StoreMetadataRequest.
    pub(crate) fn metadata(&self) -> &[u8] {
        &self.metadata
    }

    /// A data object of the StoreMetadataRequest (e.g. [`tag::PROFILE_NAME`]).
    pub(crate) fn metadata_field(&self, tag: Tag) -> Option<Tlv<'_>> {
        Tlv::parse(&self.metadata)?.find(tag)
    }

    /// Tests: an installed profile with this ICCID.
    #[cfg(test)]
    pub(crate) fn installed_for_test(iccid: [u8; ICCID_LEN]) -> Profile {
        Profile { slot_use: SlotUse::Installed, iccid, ..Profile::default() }
    }

    /// Tests: other metadata.
    #[cfg(test)]
    pub(crate) fn set_metadata_for_test(&mut self, metadata: Vec<u8>) {
        self.metadata = metadata;
    }

    /// Tests: a nickname of `bytes` with the stored length `len` (possibly
    /// beyond the array, as in a damaged record).
    #[cfg(test)]
    pub(crate) fn set_nickname_for_test(&mut self, len: u8, bytes: &[u8]) {
        self.nickname.overwrite(bytes).unwrap();
        self.nickname.len = len;
    }

    /// The ProfileInfo (E3) of GetProfilesInfo with the data objects of
    /// `tag_list` (none: all but the icon).
    fn write_info(&self, b: &mut TlvBuilder, tag_list: Option<&Tlv<'_>>) {
        let wanted = |t| tag_requested(tag_list, t);
        let copy_metadata = |b: &mut TlvBuilder, t| {
            if let Some(field) = self.metadata_field(t).filter(|_| wanted(t)) {
                b.put_raw(field.raw);
            }
        };
        let m = b.open(tag::PROFILE_INFO);
        if wanted(tag::ICCID) {
            b.put(tag::ICCID, &self.iccid);
        }
        if wanted(tag::ISDP_AID) {
            b.put(tag::ISDP_AID, self.aid());
        }
        if wanted(tag::PROFILE_STATE) {
            b.put_uint(tag::PROFILE_STATE, self.state as u32);
        }
        if wanted(tag::PROFILE_NICKNAME) {
            b.put(tag::PROFILE_NICKNAME, self.nickname());
        }
        for t in [tag::SERVICE_PROVIDER_NAME, tag::PROFILE_NAME, tag::ICON_TYPE, tag::ICON] {
            copy_metadata(b, t);
        }
        if wanted(tag::PROFILE_CLASS) {
            b.put_uint(tag::PROFILE_CLASS, u32::from(self.class.0));
        }
        copy_metadata(b, tag::NOTIFICATION_CONFIGURATION_INFO);
        copy_metadata(b, tag::PROFILE_OWNER);
        if wanted(tag::DP_PROPRIETARY_DATA) && !self.dp_oid.is_empty() {
            let d = b.open(tag::DP_PROPRIETARY_DATA);
            b.put(if crate::c_compat() { der::OBJECT_IDENTIFIER } else { TAG_DP_OID }, self.dp_oid.as_slice());
            b.close(d);
        }
        copy_metadata(b, tag::PROFILE_POLICY_RULES);
        copy_metadata(b, tag::DEVICE_CHANGE_CONFIGURATION); // v3
        b.close(m);
    }
}

/// The tag is in the tag list (no list: all but the icon, which comes only on
/// request).  A multi-octet tag cut by the end of the list counts as far as
/// it goes.
fn tag_requested(tag_list: Option<&Tlv<'_>>, wanted: Tag) -> bool {
    let Some(list) = tag_list else { return wanted != tag::ICON };
    let mut octets = list.val.iter();
    while let Some(&first) = octets.next() {
        let mut t = u32::from(first);
        if first & TAG_NUMBER_MASK == TAG_NUMBER_MASK {
            for &o in octets.by_ref() {
                t = t << 8 | u32::from(o);
                if o & TAG_MORE_OCTETS == 0 {
                    break;
                }
            }
        }
        if Tag(t) == wanted {
            return true;
        }
    }
    false
}

/// The persistent card state ("st").
#[derive(Clone, Debug, PartialEq, Eq)]
struct CardState {
    /// the next notification sequence number
    next_seq: u32,
    enabled: Option<SlotId>,
    /// a REFRESH was requested to switch to the enabled profile
    pending: RefreshPending,
    /// the ISD-P AID counter of the C firmware (kept as stored)
    next_isdp: u8,
    rfu: u8,
    /// NUL-terminated; the octets after the NUL are kept as they are
    default_dp: [u8; DEFAULT_DP_SIZE],
}

impl Default for CardState {
    /// all zero, as before the table is loaded
    fn default() -> Self {
        CardState {
            next_seq: 0,
            enabled: None,
            pending: RefreshPending::Other(0),
            next_isdp: 0,
            rfu: 0,
            default_dp: [0; DEFAULT_DP_SIZE],
        }
    }
}

impl CardState {
    /// The state of an empty card: no profile, sequence numbers from 1, the
    /// default SM-DP+ address of the configuration.
    fn initial(default_dp: &str) -> CardState {
        let mut s = CardState { next_seq: 1, pending: RefreshPending::No, ..CardState::default() };
        s.reset_default_dp(default_dp);
        s
    }

    /// The stored state: the magic, the next sequence number, the enabled
    /// slot, the pending REFRESH, the ISD-P counter, a reserved byte, the
    /// default SM-DP+ address.
    fn encode(&self) -> [u8; STATE_SIZE] {
        let mut w = Writer::with_capacity(STATE_SIZE);
        w.u32(STATE_MAGIC).u32(self.next_seq);
        w.u8(self.enabled.map_or(NONE_ENABLED, u8::from)).u8(self.pending.to_byte()).u8(self.next_isdp).u8(self.rfu);
        w.bytes(&self.default_dp);
        w.into_array()
    }

    /// A stored state: exactly [`STATE_SIZE`] bytes with the magic.  An
    /// enabled slot out of range reads as none.
    fn decode(b: &[u8]) -> Option<CardState> {
        let mut r = Reader::new(b);
        if b.len() != STATE_SIZE || r.u32()? != STATE_MAGIC {
            return None;
        }
        Some(CardState {
            next_seq: r.u32()?,
            enabled: SlotId::try_from(r.u8()?).ok(),
            pending: RefreshPending::from_byte(r.u8()?),
            next_isdp: r.u8()?,
            rfu: r.u8()?,
            default_dp: r.array()?,
        })
    }

    /// The default SM-DP+ address (up to the NUL).
    fn default_dp(&self) -> &[u8] {
        let n = self.default_dp.iter().position(|&c| c == 0).unwrap_or(DEFAULT_DP_SIZE);
        &self.default_dp[..n]
    }

    /// Back to `initial` (up to its first NUL, at most 255 bytes), the rest zero.
    fn reset_default_dp(&mut self, initial: &str) {
        let dp = initial.as_bytes();
        let n = dp.iter().position(|&c| c == 0).unwrap_or(dp.len()).min(DEFAULT_DP_SIZE - 1);
        self.default_dp.fill(0);
        self.default_dp[..n].copy_from_slice(&dp[..n]);
    }
}

/// The profile slots and the persistent card state.
#[derive(Default)]
pub(crate) struct ProfileTable {
    slots: [Profile; EUICC_MAX_PROFILES],
    state: CardState,
}

impl ProfileTable {
    /// The card state and the installed profiles from storage; an empty card
    /// gets the initial state with `default_dp` as its default SM-DP+ address.
    pub(crate) fn load(&mut self, default_dp: &str) {
        self.slots = Default::default();
        match storage_get(STATE_KEY).as_deref().and_then(CardState::decode) {
            Some(s) => self.state = s,
            None => {
                self.state = CardState::initial(default_dp);
                let _ = self.save_state(); // (logged) stored with the next change
            }
        }
        for slot in SlotId::all() {
            let mut r = storage_get(&profile_key(slot, SlotRecord::Metadata));
            if let Some(v) = r.as_mut() {
                v.truncate(PROFILE_SIZE); // read into a record's size
            }
            self.slots[slot.index()] = r.as_deref().and_then(Profile::decode).unwrap_or_default();
        }
        if self.state.enabled.is_some_and(|e| !self.get(e).is_used()) {
            self.state.enabled = None;
        }
        // the profiles' state as the card state says
        let enabled = self.state.enabled;
        for (slot, p) in SlotId::all().zip(self.slots.iter_mut()) {
            if p.is_used() {
                p.state = if Some(slot) == enabled { ProfileState::Enabled } else { ProfileState::Disabled };
            }
        }
    }

    /// File systems stored by earlier firmware as one blob are rewritten in
    /// chunks (at start-up, while internal RAM still has a block of an
    /// image's size).
    pub(crate) fn convert_storage(&self) {
        for (slot, _) in self.installed() {
            if !fs::stored_legacy(slot) {
                continue;
            }
            if let Ok(im) = fs::read(slot) {
                if im.store(slot).is_ok() {
                    logi!("profile slot {}: file system stored in chunks", slot);
                } else {
                    loge!("profile slot {}: file system not converted (kept as it was)", slot);
                }
            }
        }
    }

    /// Store the card state.
    pub(crate) fn save_state(&self) -> Result<(), ProfileError> {
        plat().storage_write(STATE_KEY, &self.state.encode()).map_err(|_| {
            loge!("failed to save state");
            ProfileError::NotStored
        })
    }

    /// Store the record of `slot`.
    fn save(&self, slot: SlotId) -> Result<(), ProfileError> {
        plat()
            .storage_write(&profile_key(slot, SlotRecord::Metadata), &self.get(slot).encode())
            .map_err(|_| ProfileError::NotStored)
    }

    /// The profile in `slot` (possibly a free slot).
    pub(crate) fn get(&self, slot: SlotId) -> &Profile {
        &self.slots[slot.index()]
    }

    /// The profile in `slot` if one is installed there.
    pub(crate) fn installed_profile(&self, slot: SlotId) -> Option<&Profile> {
        Some(self.get(slot)).filter(|p| p.is_installed())
    }

    /// The installed profiles with their slots.
    pub(crate) fn installed(&self) -> impl Iterator<Item = (SlotId, &Profile)> {
        SlotId::all().zip(self.slots.iter()).filter(|(_, p)| p.is_installed())
    }

    /// Slots with a profile, installed or being installed.
    pub(crate) fn used_count(&self) -> usize {
        self.slots.iter().filter(|p| p.is_used()).count()
    }

    /// Any slot holds a profile (installed or being installed).
    pub(crate) fn any_used(&self) -> bool {
        self.slots.iter().any(Profile::is_used)
    }

    /// A free slot.
    pub(crate) fn free_slot(&self) -> Option<SlotId> {
        SlotId::all().find(|&s| !self.get(s).is_used())
    }

    /// The installed profile of a ProfileIdentifier (an ISD-P AID or an ICCID).
    pub(crate) fn find(&self, id: &Tlv<'_>) -> Option<SlotId> {
        match id.tag {
            tag::ISDP_AID => self.installed().find(|(_, p)| p.has_aid(id.val)).map(|(s, _)| s),
            tag::ICCID if id.len() == ICCID_LEN => self.find_by_iccid(id.val),
            _ => None,
        }
    }

    /// The installed profile with this ICCID.
    pub(crate) fn find_by_iccid(&self, iccid: &[u8]) -> Option<SlotId> {
        self.installed().find(|(_, p)| p.iccid[..] == *iccid).map(|(s, _)| s)
    }

    /// An Operational Profile is installed in a slot other than `except`.
    pub(crate) fn operational_installed(&self, except: Option<SlotId>) -> bool {
        self.installed().any(|(s, p)| Some(s) != except && p.class == ProfileClass::OPERATIONAL)
    }

    /// The slot of the enabled profile.
    pub(crate) fn enabled(&self) -> Option<SlotId> {
        self.state.enabled
    }

    /// The default SM-DP+ address (SGP.22 5.7.3).
    pub(crate) fn default_dp_address(&self) -> &[u8] {
        self.state.default_dp()
    }

    /// Set (and store) the default SM-DP+ address: at most 255 bytes.
    pub(crate) fn set_default_dp_address(&mut self, address: &[u8]) -> Result<(), ProfileError> {
        let dp = &mut self.state.default_dp;
        if address.len() >= dp.len() {
            return Err(ProfileError::Undefined);
        }
        let before = *dp;
        dp[..address.len()].copy_from_slice(address);
        dp[address.len()] = 0;
        // not stored: the old address stays (a restart would bring it back)
        self.save_state().inspect_err(|_| self.state.default_dp = before)
    }

    /// The next notification sequence number (the counter is stored at once).
    /// If the counter cannot be stored, none is taken: after a restart the
    /// number would be given again.
    pub(crate) fn take_sequence_number(&mut self) -> Result<SequenceNumber, ProfileError> {
        let s = self.state.next_seq;
        self.state.next_seq = s.wrapping_add(1);
        self.save_state().inspect_err(|_| self.state.next_seq = s)?;
        Ok(SequenceNumber(s))
    }

    /// The pending REFRESH happened (the card was reset).
    pub(crate) fn clear_refresh_pending(&mut self) {
        self.state.pending = RefreshPending::No;
    }

    /// Make the profile in `slot` the enabled one (None: none), stored: the
    /// records of the profiles it changes, then the card state (which decides
    /// at start-up).  If it cannot be stored, nothing changes.
    fn switch_enabled(&mut self, slot: Option<SlotId>) -> Result<(), ProfileError> {
        let before = self.state.enabled;
        self.mark_enabled(slot);
        let records = [before, slot].into_iter().flatten().try_for_each(|s| self.save(s));
        let stored = records.and_then(|()| self.save_state());
        if stored.is_err() {
            self.mark_enabled(before); // what a restart would bring back
        }
        stored
    }

    /// The profile in `slot` enabled (None: none) in RAM, the one before disabled.
    fn mark_enabled(&mut self, slot: Option<SlotId>) {
        if let Some(current) = self.state.enabled {
            self.slots[current.index()].state = ProfileState::Disabled;
        }
        if let Some(slot) = slot {
            self.slots[slot.index()].state = ProfileState::Enabled;
        }
        self.state.enabled = slot;
    }

    // ----------------------------------------------- a download (ES8+.ConfigureISDP)

    /// Reserve `slot` for a profile being downloaded: its ISD-P.  An SM-DP+
    /// OID longer than a record holds is not kept.
    pub(crate) fn reserve(&mut self, slot: SlotId, aid: &[u8; AID_MAX], dp_oid: &[u8]) {
        self.slots[slot.index()] = Profile {
            slot_use: SlotUse::Installing,
            aid: StoredBytes::with(aid).unwrap_or_default(),
            dp_oid: StoredBytes::with(dp_oid).unwrap_or_default(),
            ..Profile::default()
        };
    }

    /// `slot` holds the ISD-P of a download.
    pub(crate) fn is_reserved(&self, slot: SlotId) -> bool {
        self.get(slot).slot_use == SlotUse::Installing
    }

    /// Free `slot` (a download that failed).
    pub(crate) fn release(&mut self, slot: SlotId) {
        self.slots[slot.index()] = Profile::default();
    }

    /// The metadata of the profile being downloaded into `slot`.
    pub(crate) fn set_metadata(
        &mut self,
        slot: SlotId,
        metadata: Vec<u8>,
        iccid: [u8; ICCID_LEN],
        class: ProfileClass,
        policy_rules: PolicyRules,
    ) {
        let p = &mut self.slots[slot.index()];
        p.metadata = metadata;
        p.iccid = iccid;
        p.class = class;
        p.policy_rules = policy_rules;
    }

    /// The download into `slot` is complete: the profile is installed
    /// (disabled) and stored.  If it cannot be stored, the slot stays the
    /// download's.
    pub(crate) fn install(&mut self, slot: SlotId, credential: usize) -> Result<(), ProfileError> {
        let p = &mut self.slots[slot.index()];
        p.slot_use = SlotUse::Installed;
        p.state = ProfileState::Disabled;
        p.credential = 1 + credential as u8;
        let r = self.save(slot);
        if r.is_err() {
            self.slots[slot.index()].slot_use = SlotUse::Installing;
        }
        r
    }

    /// Tests: an installed profile in `slot` (ICCID, metadata, credential set).
    #[cfg(test)]
    pub(crate) fn insert_for_test(
        &mut self,
        slot: SlotId,
        iccid: [u8; ICCID_LEN],
        metadata: Vec<u8>,
        credential: Option<usize>,
    ) {
        self.slots[slot.index()] = Profile {
            metadata,
            credential: credential.map_or(0, |c| c as u8 + 1),
            ..Profile::installed_for_test(iccid)
        };
    }

    /// Tests: mark `slot` installed (or free) without anything else.
    #[cfg(all(test, javacard))]
    pub(crate) fn set_installed_for_test(&mut self, slot: SlotId, installed: bool) {
        self.slots[slot.index()].slot_use = if installed { SlotUse::Installed } else { SlotUse::Free };
    }

    /// Tests: the enabled slot, as the card state would hold it.
    #[cfg(test)]
    pub(crate) fn set_enabled_for_test(&mut self, slot: Option<SlotId>) {
        self.state.enabled = slot;
    }
}

/// The dummy profile's ICCID (19 digits) and IMSI (15 digits), fixed per
/// board: digits from HMAC-SHA256 keyed with the MAC.  ICCID 89999, 13 digits
/// and the Luhn digit; IMSI 001 01 (the test PLMN, which phones treat as a
/// public network, unlike MCC 999) and 10 digits.  No network has its key: a
/// test network rejects it as an unknown subscriber.
pub(crate) fn dummy_ids() -> (String, String) {
    const LABEL: &[u8] = b"esp32-euicc dummy profile ICCID/IMSI";
    const ICCID_PREFIX: &[u8; 5] = b"89999";
    const IMSI_PLMN: &[u8; 5] = b"00101";
    let mut device = plat().device_id();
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

/// EnableProfile / DisableProfile request: (ProfileIdentifier, refreshFlag).
/// The flag is a BOOLEAN: one content octet.
fn parse_switch_request<'a>(req: &Tlv<'a>) -> Option<(Tlv<'a>, bool)> {
    let id = Tlv::parse(req.find(TAG_PROFILE_IDENTIFIER)?.val)?;
    let refresh = req.find(TAG_REFRESH_FLAG)?;
    match refresh.val {
        [flag] => Some((id, *flag != 0)),
        _ => None,
    }
}

/// The result code of an ES10c response
fn result_code(result: Result<(), ProfileError>) -> u32 {
    result.err().map_or(0, ProfileError::code)
}

/// An ES10c response with its result code: `tag { [0] result }`
fn result_response(max: usize, tag: Tag, result: Result<(), ProfileError>) -> Es10Result {
    build_response(max, tag, |b| b.put_uint(TAG_RESULT, result_code(result)))
}

/// The dummy profile's files personalized with the board's ICCID and IMSI
/// (TS 102 221 13.2 EF.ICCID, 13.1 EF.DIR; TS 31.102 4.2.2 EF.IMSI, 4.2.15 EF.ACC).
mod dummy_files {
    pub(super) const ICCID: u16 = 0x2FE2;
    pub(super) const DIR: u16 = 0x2F00;
    pub(super) const IMSI: u16 = 0x6F07;
    pub(super) const ACC: u16 = 0x6F78;
    /// the USIM's AID (RID A000000087, application code 1002)
    pub(super) const USIM_AID: [u8; 7] = [0xA0, 0x00, 0x00, 0x00, 0x87, 0x10, 0x02];
    /// EF.DIR record: application template `61 L 4F L AID`
    pub(super) const TAG_APPLICATION_TEMPLATE: u8 = 0x61;
    pub(super) const DIR_AID_OFFSET: usize = 4;
    /// EF.IMSI: its length octet (8: 15 digits) and the first digit's low
    /// nibble: odd parity, type IMSI
    pub(super) const IMSI_LEN: u8 = 8;
    pub(super) const IMSI_ODD_TYPE: u8 = 0x9;
    /// a BCD nibble of no digit
    pub(super) const BCD_FILLER: u8 = 0xF;
}

impl Euicc {
    /// The slot's metadata, file system, AKA journal and applets are erased.
    pub(crate) fn erase_profile(&mut self, slot: SlotId) {
        if self.fs.slot == Some(slot) {
            // still presented (REFRESH pending): never write it back, present no profile
            self.fs.dirty = false;
            if self.profiles.state.enabled == Some(slot) {
                self.profiles.state.enabled = None;
            }
            self.profiles.release(slot);
            self.activate_profile_fs();
            self.file_system_changed();
        }
        // the profile's data first, its metadata (which marks the slot used) last: a
        // power loss in between leaves a listed profile to delete again, not a free
        // slot with another profile's data in it
        if fs::erase(slot).is_err() {
            // still stored whole (the slot freed: overwritten by the next profile in it)
            loge!("file system of slot {} not erased", slot);
        }
        self.erase_aka_journal(slot);
        self.jc_delete_slot(Some(slot));
        let _ = plat().storage_erase(&profile_key(slot, SlotRecord::Metadata));
        self.profiles.release(slot);
    }

    /// The dummy profile is presented while no profile is enabled (SIM Toolkit menu on).
    pub(crate) fn dummy_profile_wanted(&self) -> bool {
        self.cfg.dummy_profile && self.stk_enabled()
    }

    /// Write the board's ICCID / IMSI (and EF.ACC) into the dummy's file system.
    fn personalize_dummy(&mut self) {
        use dummy_files::*;
        let (iccid, imsi) = dummy_ids();
        let (iccid, imsi) = (iccid.as_bytes(), imsi.as_bytes());
        let digit = |c: u8| c - b'0';
        let mf = self.fs.find(|x| x.typ == FileType::Mf);
        if let Some(f) =
            mf.and_then(|mf| self.fs.find_child(mf, ICCID)).filter(|&f| self.fs[f].size == ICCID_LEN as u32)
        {
            let p = self.fs.content_mut(f);
            for (i, c) in p.iter_mut().enumerate().take(ICCID_LEN) {
                // BCD, swapped nibbles, F padded
                let hi = if 2 * i + 1 < iccid.len() { digit(iccid[2 * i + 1]) } else { BCD_FILLER };
                *c = hi << 4 | digit(iccid[2 * i]);
            }
        }
        let adf = self.fs.find_adf(&USIM_AID);
        if let Some(f) =
            adf.and_then(|adf| self.fs.find_child(adf, IMSI)).filter(|&f| self.fs[f].size > u32::from(IMSI_LEN))
        {
            let p = self.fs.content_mut(f);
            if p.len() > IMSI_LEN as usize {
                p[0] = IMSI_LEN;
                p[1] = digit(imsi[0]) << 4 | IMSI_ODD_TYPE;
                for i in 1..IMSI_LEN as usize {
                    p[1 + i] = digit(imsi[2 * i]) << 4 | digit(imsi[2 * i - 1]);
                }
            }
        }
        // EF.DIR: only the USIM is there (the template's ISIM / CSIM records were not
        // removed with them: a phone selecting that ISIM gets 6A82)
        let dir = if crate::c_compat() { None } else { mf.and_then(|mf| self.fs.find_child(mf, DIR)) };
        if let Some(d) = dir {
            let record_len = self.fs[d].record_len as usize;
            if record_len > 0 {
                let p = self.fs.content_mut(d);
                for r in p.chunks_mut(record_len) {
                    let aid = DIR_AID_OFFSET..DIR_AID_OFFSET + USIM_AID.len();
                    if r.len() >= aid.end && r[0] == TAG_APPLICATION_TEMPLATE && r[aid] != USIM_AID {
                        r.fill(0xFF); // an unused record
                    }
                }
            }
        }
        // EF.ACC: the access class is the last IMSI digit
        if let Some(f) = adf.and_then(|adf| self.fs.find_child(adf, ACC)).filter(|&f| self.fs[f].size == 2) {
            let acc: u16 = 1 << digit(imsi[imsi.len() - 1]);
            let p = self.fs.content_mut(f);
            if p.len() == 2 {
                p.copy_from_slice(&acc.to_be_bytes());
            }
        }
    }

    /// Activate the file system of the enabled profile (or the dummy
    /// profile, or the empty MF).
    pub(crate) fn activate_profile_fs(&mut self) {
        let enabled = self.profiles.enabled();
        self.fs.dummy = false;
        if !self.fs.nodes.is_empty() && self.fs.dirty {
            self.flush();
        }
        // saved: the old image goes before the new one is read, so that only one is in RAM
        // at a time (a failed load falls back to the dummy below, not to the old profile)
        self.fs.unload();
        if let Some(slot) = enabled {
            match fs::read(slot) {
                Ok(im) => {
                    let len = im.image_size();
                    self.fs.activate(im, Some(slot));
                    self.restore_aka_journal(slot); // the SQNs accepted since the image was written
                    logi!("profile slot {} active (file system {} bytes)", slot, len);
                    self.file_system_changed();
                    return;
                }
                Err(_) => loge!("cannot load file system of profile {}", slot),
            }
        }
        // no profile: the dummy (a USIM, so that phones offer the SIM Toolkit
        // menu), kept in RAM only (without a slot, it is never written back)
        if self.dummy_profile_wanted() {
            if let Ok(im) = crate::saip::build_fs(&DUMMY_UPP, None) {
                self.fs.activate(im, None);
                self.fs.dummy = true;
                self.personalize_dummy();
                self.file_system_changed();
                logi!("no profile enabled: dummy profile presented (SIM Toolkit menu)");
                return;
            }
        }
        if let Ok(im) = self.empty_file_system() {
            self.fs.activate(im, None);
        }
        self.file_system_changed();
        logi!("no profile active");
    }

    /// The menu was turned on/off: present or remove the dummy (REFRESH if a
    /// phone uses the card).
    pub(crate) fn dummy_profile_changed(&mut self) {
        if self.profiles.enabled().is_some() || self.fs.dummy == self.dummy_profile_wanted() {
            return;
        }
        if self.terminal_profile_received() && self.terminal_active() {
            self.request_refresh(); // swapped at the reset (card_reset)
        } else {
            self.activate_profile_fs();
        }
    }

    /// Switch the presented file system now, or via REFRESH at the next reset.
    fn apply_profile_change(&mut self, refresh: bool) {
        let _ = self.profiles.save_state(); // (logged)

        // a switch requested over USB/BLE while a phone uses the card must not
        // change the files under the phone: ask it to reset via REFRESH
        let mut refresh = refresh;
        if self.command_interface() != Interface::Terminal {
            refresh = refresh || self.terminal_active();
        }
        if refresh && self.terminal_profile_received() && self.terminal_active() {
            self.profiles.state.pending = RefreshPending::Yes;
            self.request_refresh();
            logi!("profile change pending, REFRESH requested");
        } else {
            self.activate_profile_fs();
        }
    }

    /// Enable the profile in `slot`, disabling the enabled one (ES10c.EnableProfile).
    pub(crate) fn enable_profile(&mut self, slot: SlotId, refresh: bool) -> Result<(), ProfileError> {
        if self.profiles.get(slot).is_enabled() {
            return Err(ProfileError::NotDisabled);
        }
        let current = self.profiles.enabled();
        if current.is_some_and(|c| self.profiles.get(c).policy_rules().forbids_disable()) {
            return Err(ProfileError::DisallowedByPolicy);
        }
        // stored first: a switch that a restart would undo is refused
        self.profiles.switch_enabled(Some(slot))?;
        if let Some(current) = current {
            let _ = self.notify_profile_event(current, NotificationEvent::Disable, None);
        }
        let _ = self.notify_profile_event(slot, NotificationEvent::Enable, None);
        logi!("profile slot {} enabled", slot);
        self.apply_profile_change(refresh);
        Ok(())
    }

    /// Disable the enabled profile in `slot` (ES10c.DisableProfile).
    pub(crate) fn disable_profile(&mut self, slot: SlotId, refresh: bool) -> Result<(), ProfileError> {
        let p = self.profiles.get(slot);
        if !p.is_enabled() {
            return Err(ProfileError::NotEnabled);
        }
        if p.policy_rules().forbids_disable() {
            return Err(ProfileError::DisallowedByPolicy);
        }
        self.profiles.switch_enabled(None)?;
        let _ = self.notify_profile_event(slot, NotificationEvent::Disable, None);
        logi!("profile slot {} disabled", slot);
        self.apply_profile_change(refresh);
        Ok(())
    }

    /// Delete the disabled profile in `slot` (ES10c.DeleteProfile).
    fn delete_profile(&mut self, slot: SlotId) -> Result<(), ProfileError> {
        let p = self.profiles.get(slot);
        if p.is_enabled() {
            return Err(ProfileError::NotDisabled);
        }
        if p.policy_rules().forbids_delete() {
            return Err(ProfileError::DisallowedByPolicy);
        }
        let _ = self.notify_profile_event(slot, NotificationEvent::Delete, None);
        self.erase_profile(slot);
        logi!("profile slot {} deleted", slot);
        Ok(())
    }

    // ------------------------------------------------------------------ ES10c

    /// ES10c.GetProfilesInfo (BF2D, SGP.22 5.7.15)
    pub(crate) fn get_profiles_info(&self, req: &Tlv<'_>, max: usize) -> Es10Result {
        let tag_list = req.find(TAG_TAG_LIST);
        let mut only: Option<Option<SlotId>> = None; // Some(None): not found, an empty list
        let mut class: Option<u32> = None;
        let mut error = false;
        if let Some(criteria) = req.find(TAG_SEARCH_CRITERIA) {
            match Tlv::parse(criteria.val) {
                None => error = true,
                Some(c) if c.tag == tag::PROFILE_CLASS => match c.uint() {
                    // a class above i32::MAX filters nothing (the C firmware compared it as an int)
                    Some(v) => class = Some(v).filter(|&v| v <= i32::MAX as u32),
                    None => error = true,
                },
                Some(c) => only = Some(self.profiles.find(&c)),
            }
        }
        build_response(max, tag::PROFILE_INFO_LIST, |b| {
            if error {
                b.put_uint(TAG_PROFILE_INFO_LIST_ERROR, INCORRECT_INPUT_VALUES);
                return;
            }
            let l = b.open(TAG_PROFILE_INFO_LIST_OK);
            for (slot, p) in self.profiles.installed() {
                if only.is_some_and(|o| o != Some(slot)) || class.is_some_and(|c| u32::from(p.class.0) != c) {
                    continue;
                }
                p.write_info(b, tag_list.as_ref());
            }
            b.close(l);
        })
    }

    /// ES10c.EnableProfile (BF31, SGP.22 5.7.16): the command of
    /// [`Euicc::enable_profile`]
    pub(crate) fn enable_profile_command(&mut self, req: &Tlv<'_>, max: usize) -> Es10Result {
        let (id, refresh) = parse_switch_request(req).ok_or(Sw::WRONG_DATA)?;
        let r = self.profiles.find(&id).ok_or(ProfileError::NotFound);
        let r = r.and_then(|slot| self.enable_profile(slot, refresh));
        result_response(max, tag::ENABLE_PROFILE, r)
    }

    /// ES10c.DisableProfile (BF32, SGP.22 5.7.17): the command of
    /// [`Euicc::disable_profile`]
    pub(crate) fn disable_profile_command(&mut self, req: &Tlv<'_>, max: usize) -> Es10Result {
        let (id, refresh) = parse_switch_request(req).ok_or(Sw::WRONG_DATA)?;
        let r = self.profiles.find(&id).ok_or(ProfileError::NotFound);
        let r = r.and_then(|slot| self.disable_profile(slot, refresh));
        result_response(max, tag::DISABLE_PROFILE, r)
    }

    /// ES10c.DeleteProfile (BF33, SGP.22 5.7.18): the command of
    /// [`Euicc::delete_profile`]
    pub(crate) fn delete_profile_command(&mut self, req: &Tlv<'_>, max: usize) -> Es10Result {
        let id = Tlv::parse(req.val).ok_or(Sw::WRONG_DATA)?;
        let r = self.profiles.find(&id).ok_or(ProfileError::NotFound);
        let r = r.and_then(|slot| self.delete_profile(slot));
        result_response(max, tag::DELETE_PROFILE, r)
    }

    /// ES10c.eUICCMemoryReset (BF34, SGP.22 5.7.19)
    pub(crate) fn euicc_memory_reset(&mut self, req: &Tlv<'_>, max: usize) -> Es10Result {
        use reset_option::*;
        let options = req.find(TAG_RESET_OPTIONS).map_or(Some(0), |t| t.bits()).ok_or(Sw::WRONG_DATA)?;
        let mut done = false;
        let mut enabled_deleted = false;
        for slot in SlotId::all() {
            let Some(p) = self.profiles.installed_profile(slot) else { continue };
            let delete = (options & DELETE_OPERATIONAL_PROFILES != 0 && p.class == ProfileClass::OPERATIONAL)
                || (options & DELETE_FIELD_LOADED_TEST_PROFILES != 0 && p.class == ProfileClass::TEST)
                || (options & DELETE_PROVISIONING_PROFILES != 0 && p.class == ProfileClass::PROVISIONING);
            if !delete {
                continue;
            }
            if self.profiles.state.enabled == Some(slot) {
                self.profiles.state.enabled = None;
                enabled_deleted = true;
            }
            // SGP.22 5.7.19: the delete notifications configured in the Profile
            // Metadata; other profiles' pending notifications stay
            let _ = self.notify_profile_event(slot, NotificationEvent::Delete, None);
            self.erase_profile(slot);
            done = true;
        }
        if options & RESET_DEFAULT_SMDP_ADDRESS != 0 {
            if crate::c_compat() {
                self.profiles.state.default_dp[0] = 0; // the C core: emptied
            } else {
                // 5.7.19: back to the initial value (the factory default), not empty
                self.profiles.state.reset_default_dp(&self.cfg.default_dp_address);
            }
            done = true;
        }
        let mut b = TlvBuilder::new(max);
        let m = b.open(tag::EUICC_MEMORY_RESET);
        b.put_uint(TAG_RESULT, result_code(if done { Ok(()) } else { Err(ProfileError::NothingToDelete) }));
        b.close(m);
        // the enabled profile is gone: the terminal resets the card (REFRESH)
        if enabled_deleted {
            self.apply_profile_change(true);
        } else {
            let _ = self.profiles.save_state(); // (logged)
        }
        finish_response(b)
    }

    /// ES10c.SetNickname (BF29, SGP.22 5.7.21)
    pub(crate) fn set_nickname(&mut self, req: &Tlv<'_>, max: usize) -> Es10Result {
        let (Some(iccid), Some(nickname)) = (req.find(tag::ICCID), req.find(tag::PROFILE_NICKNAME)) else {
            return Err(Sw::WRONG_DATA);
        };
        if iccid.len() != ICCID_LEN {
            return Err(Sw::WRONG_DATA);
        }
        let r = self.profiles.find_by_iccid(iccid.val).ok_or(ProfileError::NotFound).and_then(|slot| {
            if nickname.len() > NICKNAME_MAX || core::str::from_utf8(nickname.val).is_err() {
                return Err(ProfileError::Undefined);
            }
            let stored = &mut self.profiles.slots[slot.index()].nickname;
            let before = *stored;
            stored.overwrite(nickname.val).ok_or(ProfileError::Undefined)?;
            // not stored: the old nickname stays (GetProfilesInfo shows what a reboot keeps)
            self.profiles.save(slot).inspect_err(|_| self.profiles.slots[slot.index()].nickname = before)
        });
        result_response(max, tag::SET_NICKNAME, r)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::es10::tests::{boot, fresh, RSP_LOCK};
    use crate::tlv::Tag;
    use alloc::boxed::Box;

    /// the first stored value of key in the C core's session vectors
    fn c_stored(key: &str) -> Vec<u8> {
        let path = std::format!("{}/testdata/rsp/rsp_NIST.txt", env!("CARGO_MANIFEST_DIR"));
        let text = std::fs::read_to_string(path).unwrap();
        let pfx = std::format!("K {key} =");
        let l = text.lines().find(|l| l.starts_with(&pfx)).unwrap();
        hex::decode(&l[pfx.len()..]).unwrap()
    }

    /// dpProprietaryData { dpOid }: automatic tags give dpOid [0] = 80 (the C core
    /// wrote the universal 06)
    #[test]
    fn dp_oid_tag() {
        let p = Profile {
            slot_use: SlotUse::Installed,
            dp_oid: StoredBytes::with(&[0x2B, 0x06, 0x01]).unwrap(),
            ..Profile::default()
        };
        let info = |p: &Profile| {
            let mut b = TlvBuilder::new(512);
            p.write_info(&mut b, None);
            Tlv::parse(b.as_bytes()).and_then(|t| t.find(Tag(0xB8))).map(|t| t.val.to_vec()).unwrap()
        };
        assert_eq!(info(&p), [0x80, 3, 0x2B, 0x06, 0x01]);
        let _c = crate::CCompat::on();
        assert_eq!(info(&p), [0x06, 3, 0x2B, 0x06, 0x01]);
    }

    #[test]
    fn profile_record_layout() {
        let mut p = Profile {
            slot_use: SlotUse::Installed,
            state: ProfileState::Enabled,
            class: ProfileClass::OPERATIONAL,
            aid: StoredBytes::with(&[0xA0; 16]).unwrap(),
            iccid: [0x98; 10],
            nickname: StoredBytes::with(b"ab").unwrap(),
            dp_oid: StoredBytes::with(&[1, 2, 3]).unwrap(),
            policy_rules: PolicyRules(4),
            credential: 2,
            rfu: [7, 8],
            metadata: std::vec![0xBF, 0x25, 0x00],
        };
        let b = p.encode();
        let mut want = std::vec![1u8, 1, 2, 16];
        want.extend_from_slice(&[0xA0; 16]);
        want.extend_from_slice(&[0x98; 10]);
        want.push(2);
        want.extend_from_slice(b"ab");
        want.extend_from_slice(&[0; 62]);
        want.push(3);
        want.extend_from_slice(&[1, 2, 3]);
        want.extend_from_slice(&[0; 29]);
        want.extend_from_slice(&[4, 2, 7, 8, 3, 0, 0xBF, 0x25, 0x00]);
        assert_eq!(b, want);
        assert_eq!(b.len(), RECORD_HEADER_SIZE + 3);
        assert_eq!(Profile::decode(&b), Some(p.clone()));
        assert_eq!(p.credential(), Some(1));
        assert!(p.policy_rules().forbids_delete() && !p.policy_rules().forbids_disable());
        // the load's checks
        assert_eq!(Profile::decode(&b[..RECORD_HEADER_SIZE + 2]), None); // shorter than md_len
        assert_eq!(Profile::decode(&b[..RECORD_HEADER_SIZE - 1]), None);
        let mut x = b.clone();
        x[0] = 2;
        assert_eq!(Profile::decode(&x), None);
        x[0] = 1;
        x[132..134].copy_from_slice(&1401u16.to_le_bytes());
        x.resize(RECORD_HEADER_SIZE + 1401, 0);
        assert_eq!(Profile::decode(&x), None);
        // a longer stored value: md_len counts
        let mut y = b.clone();
        y.extend_from_slice(&[9, 9]);
        assert_eq!(Profile::decode(&y).unwrap().metadata, p.metadata);
        // a shorter nickname over a longer one: the octets beyond it stay (as stored)
        p.nickname.overwrite(b"x").unwrap();
        assert_eq!(p.nickname(), b"x");
        assert_eq!(&p.encode()[30..33], &[1, b'x', b'b']);

        // a record the C core wrote: decoded and encoded again, the same bytes
        let c = c_stored("p0m");
        let q = Profile::decode(&c).unwrap();
        assert!(q.is_installed());
        assert_eq!(
            q.aid(),
            &[0xA0, 0x00, 0x00, 0x05, 0x59, 0x10, 0x10, 0xFF, 0xFF, 0xFF, 0xFF, 0x89, 0x00, 0x00, 0x10, 0x00]
        );
        assert_eq!(Tlv::parse(q.metadata()).unwrap().tag, Tag(0xBF25));
        assert_eq!(q.metadata_field(Tag(0x5A)).unwrap().val, q.iccid());
        assert_eq!(q.encode(), c);
    }

    #[test]
    fn state_layout() {
        let c = c_stored("st");
        assert_eq!(c.len(), STATE_SIZE);
        let s = CardState::decode(&c).unwrap();
        assert_eq!(&c[..12], &[0x31, 0x54, 0x53, 0x45, 1, 0, 0, 0, 0xFF, 0xFE, 0, 0]);
        assert_eq!((s.next_seq, s.enabled, s.pending), (1, None, RefreshPending::No));
        assert_eq!(s.encode().to_vec(), c);
        let mut t = s.clone();
        t.default_dp[..3].copy_from_slice(b"a.b");
        t.next_seq = 0x01020304;
        t.enabled = SlotId::new(5);
        let e = t.encode();
        assert_eq!(&e[4..9], &[4, 3, 2, 1, 5]);
        assert_eq!(&e[12..16], b"a.b\0");
        assert_eq!(t.default_dp(), b"a.b");
        assert_eq!(CardState::decode(&e), Some(t));
        assert_eq!(CardState::decode(&e[..267]), None);
        let mut bad = e;
        bad[0] ^= 1;
        assert_eq!(CardState::decode(&bad), None); // the magic
    }

    #[test]
    fn keys_and_tag_lists() {
        assert_eq!(RECORD_HEADER_SIZE, 134);
        assert_eq!(luhn_digit(b"899990000000000000"), b'6'); // the dummy template's ICCID
        assert_eq!(luhn_digit(b"7992739871"), b'3');
        assert_eq!(profile_key(SlotId(3), SlotRecord::Metadata), "p3m");
        assert_eq!(profile_key(SlotId(0), SlotRecord::AkaJournal), "p0q");
        assert_eq!(SlotId::try_from(7).map(SlotId::index), Ok(7));
        assert_eq!(SlotId::try_from(8), Err(InvalidSlot));
        assert_eq!(SlotId::try_from(0xFF), Err(InvalidSlot));
        let tl = [0x5C, 0x05, 0x5A, 0x9F, 0x70, 0xBF, 0x20];
        let t = Tlv::parse(&tl).unwrap();
        for (tag, want) in [(0x5A, true), (0x9F70, true), (0xBF20, true), (0x4F, false), (0x70, false), (0x9F, false)] {
            assert_eq!(tag_requested(Some(&t), Tag(tag)), want, "{tag:X}");
        }
        assert!(tag_requested(None, Tag(0x5A)) && !tag_requested(None, Tag(0x94)));
        // a multi-byte tag cut by the end of the list: its first byte (as C)
        let cut = [0x5C, 0x02, 0x5A, 0x9F];
        assert!(tag_requested(Some(&Tlv::parse(&cut).unwrap()), Tag(0x9F)));
    }

    #[test]
    fn load_and_activate() {
        let _g = RSP_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let e = fresh();
        assert_eq!(e.profiles.enabled(), None);
        assert!(e.fs.dummy && e.dummy_profile_wanted());
        assert!(!e.profiles.any_used() && !e.profiles.operational_installed(None));
        // without the dummy profile: the empty MF
        let mut e = boot();
        e.cfg.dummy_profile = false;
        e.activate_profile_fs();
        assert!(!e.fs.dummy && e.fs.slot.is_none() && !e.fs.is_empty());
        // the default SM-DP+ of the configuration, at most 255 bytes
        plat().storage_erase("st").unwrap();
        let mut e = Box::<Euicc>::default();
        e.cfg.default_dp_address = "d".repeat(300);
        e.profiles.load(&e.cfg.default_dp_address);
        assert_eq!(e.profiles.default_dp_address().len(), 255);
        assert_eq!(storage_get("st").unwrap(), e.profiles.state.encode().to_vec());
        plat().storage_erase("st").unwrap();
    }

    /// review: a value longer than a record field cannot panic the record
    /// (the ConfigureISDP caller bounds the SM-DP+ OID, the type the AID)
    #[test]
    fn reserve_bounds_fields() {
        let mut t = ProfileTable::default();
        let slot = SlotId::new(1).unwrap();
        t.reserve(slot, &[0xA0; AID_MAX], &[0x2B; DP_OID_MAX + 1]);
        assert!(t.is_reserved(slot));
        assert!(t.get(slot).dp_oid.is_empty());
        t.reserve(slot, &[0xA0; AID_MAX], &[0x2B; DP_OID_MAX]);
        assert_eq!(t.get(slot).dp_oid.as_slice(), &[0x2B; DP_OID_MAX]);
        let mut nickname = StoredBytes::<NICKNAME_MAX>::with(b"ab").unwrap();
        assert_eq!(nickname.overwrite(&[b'n'; NICKNAME_MAX + 1]), None);
        assert_eq!(nickname.as_slice(), b"ab");
        assert!(StoredBytes::<AID_MAX>::with(&[0; AID_MAX + 1]).is_none());
    }

    /// review: EnableProfile / DisableProfile, SetDefaultDpAddress and a
    /// sequence number whose state cannot be stored fail and change nothing
    /// (before, they answered ok, and a restart undid them or gave the
    /// number again)
    #[test]
    fn state_not_stored() {
        let _g = RSP_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut e = fresh();
        let slot = SlotId::new(0).unwrap();
        let iccid = [0x98, 0x10, 0x32, 0x54, 0x76, 0x98, 0x10, 0x32, 0x54, 0xF6];
        e.profiles.insert_for_test(slot, iccid, Vec::new(), Some(0));
        let id = crate::tlv::tlv(TAG_PROFILE_IDENTIFIER, &crate::tlv::tlv(tag::ICCID, &iccid));
        let request = |tag: Tag| crate::tlv::tlv(tag, &[id.clone(), crate::tlv::tlv(TAG_REFRESH_FLAG, &[0])].concat());
        let result = |tag: Tag, code: u8| Ok(crate::tlv::tlv(tag, &crate::tlv::tlv(TAG_RESULT, &[code])));
        let (enable, disable) = (request(tag::ENABLE_PROFILE), request(tag::DISABLE_PROFILE));
        {
            let _f = crate::platform::testing::fail_storage();
            let r = e.enable_profile_command(&Tlv::parse(&enable).unwrap(), 64);
            assert_eq!(r, result(tag::ENABLE_PROFILE, 127), "undefinedError");
            assert!(e.profiles.enabled().is_none() && !e.profiles.get(slot).is_enabled());
            let next = e.profiles.state.next_seq;
            assert_eq!(e.profiles.take_sequence_number(), Err(ProfileError::NotStored));
            assert_eq!(e.profiles.state.next_seq, next);
            let dp = e.profiles.default_dp_address().to_vec();
            assert_eq!(e.profiles.set_default_dp_address(b"dp.example"), Err(ProfileError::NotStored));
            assert_eq!(e.profiles.default_dp_address(), &dp[..]);
        }
        assert_eq!(e.enable_profile_command(&Tlv::parse(&enable).unwrap(), 64), result(tag::ENABLE_PROFILE, 0));
        assert_eq!(e.profiles.enabled(), Some(slot));
        {
            let _f = crate::platform::testing::fail_storage();
            let r = e.disable_profile_command(&Tlv::parse(&disable).unwrap(), 64);
            assert_eq!(r, result(tag::DISABLE_PROFILE, 127), "undefinedError");
            assert!(e.profiles.enabled() == Some(slot) && e.profiles.get(slot).is_enabled());
        }
        assert_eq!(e.disable_profile_command(&Tlv::parse(&disable).unwrap(), 64), result(tag::DISABLE_PROFILE, 0));
        assert_eq!(e.profiles.enabled(), None);
        for k in crate::es10::tests::rsp_keys() {
            plat().storage_erase(&k).unwrap();
        }
    }

    /// review: refreshFlag is a BOOLEAN of one octet; another length is not taken as FALSE
    #[test]
    fn refresh_flag_one_octet() {
        let _g = RSP_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut e = fresh();
        let iccid = [0x98, 0x10, 0x32, 0x54, 0x76, 0x98, 0x10, 0x32, 0x54, 0xF6];
        e.profiles.insert_for_test(SlotId::new(0).unwrap(), iccid, Vec::new(), Some(0));
        let id = crate::tlv::tlv(TAG_PROFILE_IDENTIFIER, &crate::tlv::tlv(tag::ICCID, &iccid));
        let request = |flag: &[u8]| [id.clone(), crate::tlv::tlv(TAG_REFRESH_FLAG, flag)].concat();
        let (enable, disable) = (tag::ENABLE_PROFILE, tag::DISABLE_PROFILE);
        for flag in [&[][..], &[0, 0][..]] {
            let req = crate::tlv::tlv(enable, &request(flag));
            assert_eq!(e.enable_profile_command(&Tlv::parse(&req).unwrap(), 64), Err(Sw::WRONG_DATA));
            let req = crate::tlv::tlv(disable, &request(flag));
            assert_eq!(e.disable_profile_command(&Tlv::parse(&req).unwrap(), 64), Err(Sw::WRONG_DATA));
        }
        assert_eq!(e.profiles.enabled(), None);
        let req = crate::tlv::tlv(enable, &request(&[0]));
        let ok = crate::tlv::tlv(enable, &crate::tlv::tlv(TAG_RESULT, &[0]));
        assert_eq!(e.enable_profile_command(&Tlv::parse(&req).unwrap(), 64), Ok(ok));
        assert_eq!(e.profiles.enabled(), SlotId::new(0));
        for k in crate::es10::tests::rsp_keys() {
            plat().storage_erase(&k).unwrap();
        }
    }
}

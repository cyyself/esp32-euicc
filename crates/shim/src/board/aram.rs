//! ARA-M (GlobalPlatform Secure Element Access Control v1.1): access rules
//! for Android apps.  Android's OMAPI (SecureElementService) and carrier
//! privileges read them, so phone-side LPA apps (EasyEUICC, OpenEUICC,
//! NekokoLPA2, ...) can open the ISD-R of this removable eUICC when the card
//! sits in the phone's SIM slot.
//!
//! The two Android readers want different rules (AOSP SecureElement
//! `gpac/REF_DO.java` + `AccessRuleCache.java`, telephony
//! `UiccCarrierPrivilegeRules.java`):
//! - a REF-DO without AID-REF-DO is a carrier-privilege rule: telephony uses
//!   it, OMAPI files it under the carrier-privilege AID FFFFFFFFFFFF and never
//!   grants channels with it;
//! - OMAPI channel access needs an AID-REF-DO (`4F`); telephony skips those.
//!
//! So every configured SHA-1 (or SHA-256) certificate hash gets both: a
//! carrier-privilege rule (with PERM-AR-DO) and an OMAPI rule for all SE
//! applications (`4F 00`).  The entry "*" adds one OMAPI rule for all device
//! applications (empty DeviceAppID-REF-DO) on the ISD-R only: the other apps
//! reach the LPA functions but not the USIM, and since no hash rule names the
//! ISD-R AID, OMAPI's conflict resolution (GP SEAC 3.2.1: a specific hash rule
//! on an AID denies the others) does not cancel it.  The entry "community"
//! stands for the community signing keys of the open LPA apps (below).
//! Every rule allows all APDUs and NFC events.
//!
//! The ARA-M is a native application of the board ([`freeeuicc::extension`]);
//! the console turns it off ("aram off", stored as "aram_on"): its AID then
//! selects what the profile has, if anything.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use freeeuicc::apdu::Sw;
use freeeuicc::extension::{Channel, Command};
use freeeuicc::tlv::TlvBuilder;

use super::Board;
use crate::platform::{plat, storage_get};

/// The GlobalPlatform ARA-M (Secure Element Access Control).
pub(crate) const AID_ARAM: [u8; 9] = [0xA0, 0x00, 0x00, 0x01, 0x51, 0x41, 0x43, 0x4C, 0x00];
/// The ISD-R (GSMA SGP.22): the application the "*" rule opens.
const AID_ISDR: [u8; 16] =
    [0xA0, 0x00, 0x00, 0x05, 0x59, 0x10, 0x10, 0xFF, 0xFF, 0xFF, 0xFF, 0x89, 0x00, 0x00, 0x01, 0x00];
/// The shortest partial AID that selects (ISO/IEC 7816-4: the RID).
const AID_MIN_LEN: usize = 5;
/// The ARA-M's number among the board's applications.
pub(crate) const APP_ARAM: u8 = 1;
/// GET DATA (ISO/IEC 7816-4).
const INS_GET_DATA: u8 = 0xCA;
/// The storage key of the console's "aram on|off": one byte '00' = off.
const KEY_ENABLED: &str = "aram_on";

/// The community keys: the signing-certificate SHA-1s of the Android LPA apps
/// that manage removable eUICCs through OMAPI (the Osmocom eUICC manual,
/// "Known LPAd"; NekokoLPA2's BRANDING.md). OpenEUICC itself is a privileged
/// system app and needs no rule; its unprivileged build is EasyEUICC.
const COMMUNITY: [&str; 7] = [
    "2A2FA878BC7C3354C2CF82935A5945A3EDAE4AFA", // EasyEUICC (im.angry.easyeuicc), JMP SIM Manager
    "C47350C7BA682B34A3E584A0D58463EA42B1AD73", // NekokoLPA, NekokoLPA2 Community (the published community key)
    "D1C0F48B370E74D4EA4770ED4C3CD70A3198D31F", // NekokoLPA2 Standard (Google Play, current key)
    "114514191909BEEF280CA91DE875403B03999682", // NekokoLPA M (ee.nekoko.nlpa.multisign)
    "65D0571854AFEC519A90F92D7C5D8CF8148DA373", // NekokoLPA M (ee.nekoko.nlpa.multisign)
    "6666666666A2BD0BAF0A822766B4F6522500A655", // ESTKme (me.estk.lpa)
    "8D48ECFAF44C5752145EE28B3EB7429CC6627E98", // eSIM.me (esim.me)
];

/// The list entry for every device application, on the ISD-R.
const ALL_APPS: &[u8] = b"*";
/// The list entry for the [`COMMUNITY`] keys.
const COMMUNITY_KEYS: &[u8] = b"community";

/// The storage key of the list set at run time.
const KEY_HASHES: &str = "aram";
/// The capacity of the run-time list (the C firmware's 400 bytes with the
/// terminating NUL).
const HASHES_MAX: usize = 399;
/// The largest part of the rules per GET DATA.
const ARAM_PART: usize = 255;
/// The whole Response-ALL-AR-DO: two rules per distinct hash (80 bytes for a
/// SHA-1; at most 9 SHA-1 or 6 SHA-256 in the list, plus the 7 community
/// keys: 1280 bytes), the "*" rule (32) and the FF40 header (5).
const ALL_MAX: usize = 1536;
/// Changes the Refresh tag when the rule layout changes (Android keeps the
/// rules it read while the tag stays the same).
const LAYOUT: &[u8] = b"aram-layout-2";
/// The length of the refresh tag.
const REFRESH_TAG_LEN: usize = 8;
/// The certificate hashes of a DeviceAppID-REF-DO: SHA-1 and SHA-256.
const SHA1_LEN: usize = 20;
const SHA256_LEN: usize = 32;

/// GET DATA P1-P2 of the ARA-M (GP SEAC v1.1 3.4.1 - 3.4.4).
mod get_data {
    /// [All]: the first part of the Response-ALL-AR-DO
    pub(super) const ALL: u16 = 0xFF40;
    /// [Next]: its following part
    pub(super) const NEXT: u16 = 0xFF60;
    /// [Refresh]: the Response-Refresh-Tag-DO
    pub(super) const REFRESH_TAG: u16 = 0xDF20;
    /// Not a GP SEAC P1-P2: the whole Response-ALL-AR-DO in one answer (the
    /// transfer [All] and [Next] cut into parts).
    pub(super) const ALL_COMPLETE: u16 = 0xFF41;
}

/// The data objects of the rules (GP SEAC v1.1 3.1, 3.4).
mod tag {
    use crate::tlv::Tag;
    pub(super) const RESPONSE_ALL_AR_DO: Tag = Tag(0xFF40);
    pub(super) const RESPONSE_REFRESH_TAG_DO: Tag = Tag(0xDF20);
    pub(super) const REF_AR_DO: Tag = Tag(0xE2);
    pub(super) const REF_DO: Tag = Tag(0xE1);
    pub(super) const AID_REF_DO: Tag = Tag(0x4F);
    pub(super) const DEVICE_APP_ID_REF_DO: Tag = Tag(0xC1);
    pub(super) const AR_DO: Tag = Tag(0xE3);
    pub(super) const APDU_AR_DO: Tag = Tag(0xD0);
    pub(super) const NFC_AR_DO: Tag = Tag(0xD1);
    /// Android: the permissions of a carrier-privilege rule
    pub(super) const PERM_AR_DO: Tag = Tag(0xDB);
}

/// APDU-AR-DO / NFC-AR-DO: always allowed.
const ALWAYS: [u8; 1] = [0x01];
/// PERM-AR-DO: carrier privileges (Android UiccAccessRule).
const CARRIER_PRIVILEGES: [u8; 8] = [0, 0, 0, 0, 0, 0, 0, 1];

/// The ARA-M state.
#[derive(Default)]
pub(crate) struct State {
    /// The list set at run time (console), stored as "aram" (empty: the
    /// build configuration); None until it is read.
    stored: Option<String>,
    /// turned off on the console
    off: bool,
    /// the rules still to send on each channel (GET DATA [Next])
    pub(crate) transfers: BTreeMap<Channel, RulesTransfer>,
}

impl State {
    /// Loads the console setting.
    pub(crate) fn load(&mut self) {
        let mut b = [1u8];
        self.off = plat().storage_read(KEY_ENABLED, &mut b) == Some(1) && b[0] == 0;
    }

    /// ARA-M is on.
    pub(crate) fn enabled(&self) -> bool {
        !self.off
    }

    /// The console's "aram on|off": stored first, then in effect.
    pub(crate) fn set_enabled(&mut self, on: bool) -> Result<(), AramListError> {
        if self.off != on {
            return Ok(()); // as it is
        }
        let stored = if on { plat().storage_erase(KEY_ENABLED) } else { plat().storage_write(KEY_ENABLED, &[0]) };
        stored.map_err(|_| AramListError::NotStored)?;
        self.off = !on;
        crate::logi!("ARA-M {}", if on { "on" } else { "off" });
        Ok(())
    }

    /// Back to the defaults (factory reset): on, the build's hashes.
    pub(crate) fn reset(&mut self) {
        let _ = plat().storage_erase(KEY_HASHES);
        let _ = plat().storage_erase(KEY_ENABLED);
        *self = State::default();
    }
}

/// A Response-ALL-AR-DO being sent in parts (GET DATA [All], then [Next]):
/// each logical channel has its own (Android's telephony and OMAPI read the
/// rules on two channels at once).
#[derive(Debug)]
pub(crate) struct RulesTransfer {
    rules: Vec<u8>,
    /// how much of it was sent
    sent: usize,
}

impl RulesTransfer {
    /// GET DATA [All]: the first part of `rules`, and the transfer of the
    /// rest (None: one part).
    fn start(rules: Vec<u8>, omax: usize) -> Result<(Vec<u8>, Option<RulesTransfer>), Sw> {
        let n = rules.len().min(ARAM_PART);
        if n > omax {
            return Err(Sw::UNKNOWN);
        }
        let first = rules[..n].to_vec();
        let rest = (n < rules.len()).then_some(RulesTransfer { rules, sent: n });
        Ok((first, rest))
    }

    /// GET DATA [Next]: the following part.
    fn next_part(&mut self, omax: usize) -> Result<Vec<u8>, Sw> {
        let n = (self.rules.len() - self.sent).min(ARAM_PART);
        if n > omax {
            return Err(Sw::UNKNOWN);
        }
        let part = self.rules[self.sent..self.sent + n].to_vec();
        self.sent += n;
        Ok(part)
    }

    /// All parts were sent.
    fn is_done(&self) -> bool {
        self.sent >= self.rules.len()
    }
}

/// Why a hash list was not set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AramListError {
    /// longer than the card keeps
    TooLong,
    /// the storage refused it
    NotStored,
}

impl fmt::Display for AramListError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            AramListError::TooLong => "ARA-M list too long",
            AramListError::NotStored => "ARA-M list not stored",
        })
    }
}

fn is_separator(c: u8) -> bool {
    c == b',' || c == b' ' || c == b';'
}

/// The certificate hash of a list entry (hex); None if it is not hex or
/// longer than SHA-256.
fn parse_hash(entry: &[u8]) -> Option<Vec<u8>> {
    let digit = |c: u8| (c as char).to_digit(16).map(|d| d as u8);
    if entry.len() % 2 != 0 || entry.len() > 2 * SHA256_LEN {
        return None;
    }
    entry.chunks(2).map(|p| Some(digit(p[0])? << 4 | digit(p[1])?)).collect()
}

/// An access rule (REF-AR-DO, GP SEAC v1.1 3.4): it allows every APDU and
/// NFC event.
enum Rule<'a> {
    /// Android carrier privileges for the app with the certificate `hash`:
    /// a REF-DO without AID-REF-DO, with a PERM-AR-DO.  Telephony uses it;
    /// OMAPI files it under the carrier-privilege AID and never grants
    /// channels with it.
    CarrierPrivileges { hash: &'a [u8] },
    /// OMAPI channel access of the app with the certificate `hash` (empty:
    /// every app) to the SE application `aid` (empty: every one).
    Channel { aid: &'a [u8], hash: &'a [u8] },
}

impl Rule<'_> {
    fn encode(&self, b: &mut TlvBuilder) {
        let (aid, hash) = match *self {
            Rule::CarrierPrivileges { hash } => (None, hash),
            Rule::Channel { aid, hash } => (Some(aid), hash),
        };
        let rule = b.open(tag::REF_AR_DO);
        let reference = b.open(tag::REF_DO);
        if let Some(aid) = aid {
            b.put(tag::AID_REF_DO, aid);
        }
        b.put(tag::DEVICE_APP_ID_REF_DO, hash);
        b.close(reference);
        let access = b.open(tag::AR_DO);
        b.put(tag::APDU_AR_DO, &ALWAYS);
        b.put(tag::NFC_AR_DO, &ALWAYS);
        if aid.is_none() {
            b.put(tag::PERM_AR_DO, &CARRIER_PRIVILEGES);
        }
        b.close(access);
        b.close(rule);
    }
}

/// The rules a hash list asks for.
#[derive(Debug, Default)]
struct RuleSet {
    /// the distinct certificate hashes, in the list's order
    hashes: Vec<Vec<u8>>,
    /// "*": every device application reaches the ISD-R
    all_apps: bool,
}

impl RuleSet {
    /// The rules of a list like "*,community,2A2F...": the entries that are
    /// no SHA-1 or SHA-256 hash are skipped.
    fn parse(list: &str) -> RuleSet {
        let mut set = RuleSet::default();
        for entry in list.as_bytes().split(|&c| is_separator(c)).filter(|e| !e.is_empty()) {
            if entry == ALL_APPS {
                set.all_apps = true;
            } else if entry.eq_ignore_ascii_case(COMMUNITY_KEYS) {
                for k in COMMUNITY {
                    set.add(parse_hash(k.as_bytes()));
                }
            } else {
                set.add(parse_hash(entry));
            }
        }
        set
    }

    fn add(&mut self, hash: Option<Vec<u8>>) {
        if let Some(h) = hash.filter(|h| (h.len() == SHA1_LEN || h.len() == SHA256_LEN) && !self.hashes.contains(h)) {
            self.hashes.push(h);
        }
    }

    /// The Response-ALL-AR-DO: per hash a carrier-privilege rule and an OMAPI
    /// rule for all SE applications; for "*" an OMAPI rule for all device
    /// applications on the ISD-R.  '6F00' if it is longer than `max`.
    fn encode(&self, max: usize) -> Result<Vec<u8>, Sw> {
        let mut b = TlvBuilder::new(max);
        let all = b.open(tag::RESPONSE_ALL_AR_DO);
        for hash in &self.hashes {
            Rule::CarrierPrivileges { hash }.encode(&mut b); // telephony
            Rule::Channel { aid: &[], hash }.encode(&mut b); // OMAPI: all SE applications
        }
        if self.all_apps {
            Rule::Channel { aid: &AID_ISDR, hash: &[] }.encode(&mut b); // OMAPI: all apps, the ISD-R
        }
        b.close(all);
        b.finish().map_err(|_| Sw::UNKNOWN)
    }
}

impl Board {
    /// The hashes in use: those set at run time, else the build configuration.
    pub(crate) fn aram_hashes(&mut self) -> String {
        let stored = self.aram.stored.get_or_insert_with(|| {
            let v = storage_get(KEY_HASHES).unwrap_or_default();
            if !v.is_empty() && v.len() <= HASHES_MAX {
                String::from_utf8_lossy(&v).into_owned()
            } else {
                String::new()
            }
        });
        if stored.is_empty() {
            self.cfg.aram_hashes.clone()
        } else {
            stored.clone()
        }
    }

    /// Sets the ARA-M hash list (empty: back to the build configuration),
    /// stored first.
    pub(crate) fn set_aram_hashes(&mut self, list: &str) -> Result<(), AramListError> {
        if list.len() > HASHES_MAX {
            return Err(AramListError::TooLong);
        }
        let stored = if list.is_empty() {
            plat().storage_erase(KEY_HASHES)
        } else {
            plat().storage_write(KEY_HASHES, list.as_bytes())
        };
        stored.map_err(|_| AramListError::NotStored)?;
        self.aram.stored = Some(list.into());
        Ok(())
    }

    /// The Response-ALL-AR-DO of the hashes in use, at most `max` bytes.
    fn aram_rules(&mut self, max: usize) -> Result<Vec<u8>, Sw> {
        RuleSet::parse(&self.aram_hashes()).encode(max)
    }

    /// The ARA-M, if SELECT by `aid` reaches it (a partial AID too) and it is on.
    pub(crate) fn aram_application(&self, aid: &[u8]) -> Option<(u8, Vec<u8>)> {
        let names = aid.len() >= AID_MIN_LEN && AID_ARAM.starts_with(aid);
        (names && self.aram.enabled()).then(|| (APP_ARAM, AID_ARAM.to_vec()))
    }

    /// A command to the ARA-M: GET DATA; the card answers the others.
    pub(crate) fn aram_command(
        &mut self,
        app: u8,
        channel: Channel,
        command: &Command<'_>,
        max: usize,
    ) -> Option<Result<Vec<u8>, Sw>> {
        (app == APP_ARAM && command.ins == INS_GET_DATA)
            .then(|| self.aram_get_data(channel, command.p1, command.p2, max))
    }

    /// GET DATA on the ARA-M (GP SEAC v1.1 3.4) on `channel`: the rules, in
    /// parts of [`ARAM_PART`] bytes ([Next] continues the channel's [All]),
    /// and their refresh tag.
    pub(crate) fn aram_get_data(&mut self, channel: Channel, p1: u8, p2: u8, omax: usize) -> Result<Vec<u8>, Sw> {
        match u16::from_be_bytes([p1, p2]) {
            get_data::NEXT => {
                let transfer = self.aram.transfers.get_mut(&channel).ok_or(Sw::CONDITIONS_NOT_SATISFIED)?;
                let part = transfer.next_part(omax)?;
                if transfer.is_done() {
                    self.aram.transfers.remove(&channel);
                }
                Ok(part)
            }
            get_data::ALL => {
                // a new transfer: no [Next] parts of an earlier one
                self.aram.transfers.remove(&channel);
                let all = self.aram_rules(ALL_MAX)?;
                let (first, rest) = RulesTransfer::start(all, omax)?;
                if let Some(rest) = rest {
                    self.aram.transfers.insert(channel, rest);
                }
                Ok(first)
            }
            get_data::ALL_COMPLETE => self.aram_rules(omax),
            get_data::REFRESH_TAG => {
                // Response-Refresh-Tag-DO: changes with the rules, over the list and the
                // community keys it may name (a firmware with other keys: a new tag)
                let list = self.aram_hashes();
                let mut community = Vec::with_capacity(LAYOUT.len() + COMMUNITY.len() * 2 * SHA1_LEN);
                community.extend_from_slice(LAYOUT);
                for k in COMMUNITY {
                    community.extend_from_slice(k.as_bytes());
                }
                let d = crate::crypto::sha256_2(list.as_bytes(), &community);
                let mut b = TlvBuilder::new(omax);
                b.put(tag::RESPONSE_REFRESH_TAG_DO, &d[..REFRESH_TAG_LEN]);
                b.finish().map_err(|_| Sw::UNKNOWN)
            }
            _ => Err(Sw::REF_DATA_NOT_FOUND),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use freeeuicc::tlv::{Tag, Tlv};
    use freeeuicc::transport::Interface;

    const EASY: [u8; 3] = [0x2A, 0x2F, 0xA8];
    const USIM: [u8; 7] = [0xA0, 0x00, 0x00, 0x00, 0x87, 0x10, 0x02];

    fn hash(hex: &str) -> Vec<u8> {
        parse_hash(hex.as_bytes()).unwrap()
    }

    fn basic() -> Channel {
        Channel { interface: Interface::Terminal, number: 0 }
    }

    fn all_rules(e: &mut Board) -> Vec<u8> {
        e.aram_get_data(basic(), 0xFF, 0x41, ALL_MAX).unwrap()
    }

    /// the rules as Android's OMAPI files them: (AID-REF-DO, hash, APDU always);
    /// a REF-DO without AID-REF-DO is a carrier-privilege rule (AOSP REF_DO.interpret)
    fn omapi_rules(all: &[u8]) -> Vec<(Vec<u8>, Vec<u8>, bool)> {
        let t = Tlv::parse_exact(all).unwrap();
        assert_eq!(t.tag, Tag(0xFF40));
        let mut v = Vec::new();
        for r in t.children() {
            assert_eq!(r.tag, Tag(0xE2));
            let rf = r.find(Tag(0xE1)).unwrap();
            let Some(aid) = rf.find(Tag(0x4F)) else { continue };
            let ok = r.find(Tag(0xE3)).unwrap().find(Tag(0xD0)).is_some_and(|d| d.val == [1]);
            v.push((aid.val.to_vec(), rf.find(Tag(0xC1)).unwrap().val.to_vec(), ok));
        }
        v
    }

    /// AOSP AccessRuleCache.findAccessRuleInternal: cases A-D with the GP SEAC
    /// conflict resolution after A and C
    fn omapi_allows(all: &[u8], aid: &[u8], app: &[u8]) -> bool {
        let rules = omapi_rules(all);
        let get = |a: &[u8], h: &[u8]| rules.iter().find(|r| r.0 == a && r.1 == h).map(|r| r.2);
        if let Some(ok) = get(aid, app) {
            return ok;
        }
        if rules.iter().any(|r| r.0 == aid && !r.1.is_empty()) {
            return false;
        }
        if let Some(ok) = get(aid, &[]) {
            return ok;
        }
        if let Some(ok) = get(&[], app) {
            return ok;
        }
        if rules.iter().any(|r| r.0.is_empty() && !r.1.is_empty()) {
            return false;
        }
        get(&[], &[]).unwrap_or(false)
    }

    /// the hashes telephony grants carrier privileges (UiccCarrierPrivilegeRules:
    /// no AID-REF-DO, or FFFFFFFFFFFF, and a PERM-AR-DO)
    fn carrier_hashes(all: &[u8]) -> Vec<Vec<u8>> {
        let t = Tlv::parse_exact(all).unwrap();
        t.children()
            .filter(|r| {
                let rf = r.find(Tag(0xE1)).unwrap();
                rf.find(Tag(0x4F)).is_none_or(|a| a.val == [0xFF; 6])
                    && r.find(Tag(0xE3)).unwrap().find(Tag(0xDB)).is_some()
            })
            .map(|r| r.find(Tag(0xE1)).unwrap().find(Tag(0xC1)).unwrap().val.to_vec())
            .collect()
    }

    #[test]
    fn access_rules() {
        crate::platform::testing::init();
        let mut e = Board::new(&super::super::Config::default());
        e.aram.stored = Some(String::new()); // not the shared test storage
        let easy = hash(COMMUNITY[0]);
        let neko = hash(COMMUNITY[1]);
        let community: Vec<Vec<u8>> = COMMUNITY.iter().map(|k| hash(k)).collect();
        let other = hash("0123456789ABCDEF0123456789ABCDEF01234567");

        // the default: every app reaches the ISD-R, the community apps everything
        e.cfg.aram_hashes = "*,community,0102,zz".into();
        let all = all_rules(&mut e);
        let rules: Vec<_> =
            Tlv::parse_exact(&all).unwrap().children().map(|r| r.find(Tag(0xE1)).unwrap().val.to_vec()).collect();
        assert_eq!(rules.len(), 2 * COMMUNITY.len() + 1); // 2 per community key, "*"; "0102" and "zz" are no hashes
        assert_eq!(rules[0][2..5], EASY); // C1 14 <hash>: carrier privileges first
        assert_eq!(rules[1][..5], [0x4F, 0x00, 0xC1, 0x14, 0x2A]);
        assert_eq!(rules[2 * COMMUNITY.len()], [&[0x4F, 0x10][..], &AID_ISDR, &[0xC1, 0x00]].concat());
        assert_eq!(carrier_hashes(&all), community);
        for app in [&easy, &neko, &other] {
            assert!(omapi_allows(&all, &AID_ISDR, app));
        }
        assert!(omapi_allows(&all, &USIM, &neko));
        assert!(!omapi_allows(&all, &USIM, &other));

        // without "*": only the listed apps
        e.cfg.aram_hashes =
            "community, community;0123456789ABCDEF0123456789ABCDEF01234567,D1C0F48B370E74D4EA4770ED4C3CD70A3198D31F"
                .into();
        let all = all_rules(&mut e);
        assert_eq!(carrier_hashes(&all), [community.clone(), alloc::vec![other.clone()]].concat()); // no duplicates
        assert!(omapi_allows(&all, &AID_ISDR, &other));
        assert!(!omapi_allows(&all, &AID_ISDR, &[0x55; 20]));

        // "*" alone: no carrier privileges
        e.cfg.aram_hashes = "*".into();
        let all = all_rules(&mut e);
        assert!(carrier_hashes(&all).is_empty());
        assert!(omapi_allows(&all, &AID_ISDR, &other));
        assert!(!omapi_allows(&all, &USIM, &other));

        // parts of 255 bytes; the largest list fits
        e.cfg.aram_hashes = "community,00112233445566778899AABBCCDDEEFF00112233445566778899AABBCCDDEEFF,0123456789ABCDEF0123456789ABCDEF01234567,*".into();
        let first = e.aram_get_data(basic(), 0xFF, 0x40, 300).unwrap();
        let full = all_rules(&mut e);
        assert!(full.len() > 255);
        assert_eq!(first.len(), 255);
        let mut got = first;
        while got.len() < full.len() {
            let next = e.aram_get_data(basic(), 0xFF, 0x60, 300).unwrap();
            assert!(!next.is_empty() && next.len() <= 255);
            got.extend_from_slice(&next);
        }
        assert_eq!(got, full);
        assert_eq!(e.aram_get_data(basic(), 0xFF, 0x60, 300), Err(Sw::CONDITIONS_NOT_SATISFIED));
        // the largest rule set: 9 SHA-1 (41 characters each) with both keywords
        let big: Vec<String> = (0..9).map(|i| alloc::format!("{:040X}", i + 1)).collect();
        let big = big.join(",") + ",community,*";
        assert!(big.len() <= HASHES_MAX);
        e.cfg.aram_hashes = big;
        let all = all_rules(&mut e);
        assert_eq!(carrier_hashes(&all).len(), 9 + COMMUNITY.len());
        // ... and with SHA-256 hashes (5 fit the list with both keywords)
        let big: Vec<String> = (0..5).map(|i| alloc::format!("{:064X}", i + 1)).collect();
        let big = big.join(",") + ",community,*";
        assert!(big.len() <= HASHES_MAX);
        e.cfg.aram_hashes = big;
        assert_eq!(carrier_hashes(&all_rules(&mut e)).len(), 5 + COMMUNITY.len());

        let tag = e.aram_get_data(basic(), 0xDF, 0x20, 64).unwrap();
        assert_eq!(tag[..3], [0xDF, 0x20, 0x08]);
        assert_eq!(e.aram_get_data(basic(), 0x00, 0x01, 64), Err(Sw::REF_DATA_NOT_FOUND));
    }
}

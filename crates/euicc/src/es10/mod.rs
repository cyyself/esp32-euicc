//! The ES10 functions of the ISD-R (SGP.22 v2.2 / v3.1 section 5.7): the
//! dispatcher of the ES10a / ES10b / ES10c commands (the STORE DATA payloads
//! to the ISD-R) and the functions that report the eUICC (EUICCInfo1 and 2,
//! the EID, the configured addresses, the RAT).
//!
//! The RSP session is in [`auth`], the Bound Profile Package in [`bpp`] and
//! Device Change in [`dc`]; the profile, notification and CRL functions are
//! with their stores in [`crate::rsp`].

mod auth;
mod bpp;
mod dc;

pub(crate) use auth::Session;
pub(crate) use bpp::Download;

use alloc::vec::Vec;

use crate::apdu::Sw;
use crate::crypto::{self, Curve};
use crate::platform::plat;
use crate::rsp::profiles::{PolicyRules, EUICC_MAX_PROFILES};
use crate::rsp::{der, tag};
use crate::tlv::{self, Tag, Tlv, TlvBuilder};
use crate::{logd, loge, logw, Euicc};

/// A download (Bound Profile Package) without a segment for this long can be
/// taken over by a GetEUICCChallenge from another interface.
const BPP_STALL_MS: u32 = 60_000;

/// The SGP.22 version this card claims (SVN), also the lowestSvn of the
/// ISD-R's proprietary application template.
pub(crate) const SVN: [u8; 3] = [0x02, 0x02, 0x02];
/// The SAIP (SIMalliance interoperable profile) version supported.
const SAIP_VERSION: [u8; 3] = [0x02, 0x03, 0x01];
const FIRMWARE_VERSION: [u8; 3] = [0x00, 0x01, 0x00];
const GLOBALPLATFORM_VERSION: [u8; 3] = [0x02, 0x03, 0x00];
/// ppVersion: the Protection Profile version
const PP_VERSION: [u8; 3] = [0x00, 0x00, 0x01];
/// ETSI TS 102 241 version of the UICC API (uicc.toolkit), as commercial
/// SGP.26 test eUICCs report it
const TS102241_VERSION: [u8; 3] = [0x0C, 0x00, 0x00];
/// sasAcreditationNumber
const SAS_ACCREDITATION_NUMBER: &str = "ESP32-EUICC-TEST";

/// an ECDSA signature: r || s
const SIGNATURE_LEN: usize = 64;
/// an uncompressed EC point: 04 || x || y
const POINT_LEN: usize = 65;
/// hashCc: Octet32
const HASH_CC_LEN: usize = 32;
/// The header of an eUICC signature TLV, `euiccSignatureN [APPLICATION 55]`
/// of 64 bytes, as the next SM-DP+ signature covers it.
const EUICC_SIGNATURE_HEADER: [u8; 3] = [0x5F, 0x37, 0x40];

// Tags the messages of several ES10 functions share (SGP.22 5.7).
/// transactionId [0], the first field of the RSP session's messages
const TRANSACTION_ID: Tag = Tag(0x80);
/// TransactionId ::= OCTET STRING (SIZE(1..16))
const TRANSACTION_ID_MAX: usize = 16;
/// ccRequiredFlag BOOLEAN of smdpSigned2 / smdpSigned4
const CC_REQUIRED_FLAG: Tag = der::BOOLEAN;
/// a one-time public key: euiccOtpk, smdpOtpk, bppEuiccOtpk [APPLICATION 73]
const OTPK: Tag = Tag(0x5F49);
/// The two alternatives of a response CHOICE: the result [0], the error [1].
const RESPONSE_OK: Tag = Tag(0xA0);
const RESPONSE_ERROR: Tag = Tag(0xA1);

/// EUICCInfo1 and EUICCInfo2 (SGP.22 5.7.8)
mod info {
    use crate::tlv::Tag;
    /// profileVersion [1]: the SAIP version
    pub(super) const PROFILE_VERSION: Tag = Tag(0x81);
    /// svn [2]
    pub(super) const SVN: Tag = Tag(0x82);
    /// euiccFirmwareVer [3]
    pub(super) const FIRMWARE_VERSION: Tag = Tag(0x83);
    /// extCardResource [4]
    pub(super) const EXT_CARD_RESOURCE: Tag = Tag(0x84);
    /// uiccCapability [5]
    pub(super) const UICC_CAPABILITY: Tag = Tag(0x85);
    /// ts102241Version [6]
    pub(super) const TS102241_VERSION: Tag = Tag(0x86);
    /// globalplatformVersion [7]
    pub(super) const GLOBALPLATFORM_VERSION: Tag = Tag(0x87);
    /// rspCapability [8]
    pub(super) const RSP_CAPABILITY: Tag = Tag(0x88);
    /// euiccCiPKIdListForVerification [9], euiccCiPKIdListForSigning [10]
    pub(super) const CI_PKID_LIST_FOR_VERIFICATION: Tag = Tag(0xA9);
    pub(super) const CI_PKID_LIST_FOR_SIGNING: Tag = Tag(0xAA);
    /// euiccCategory [11]
    pub(super) const EUICC_CATEGORY: Tag = Tag(0x8B);
    /// forbiddenProfilePolicyRules [25]
    pub(super) const FORBIDDEN_PROFILE_POLICY_RULES: Tag = Tag(0x99);
    /// ppVersion (VersionType, an OCTET STRING)
    pub(super) const PP_VERSION: Tag = crate::rsp::der::OCTET_STRING;
    /// sasAcreditationNumber (UTF8String)
    pub(super) const SAS_ACCREDITATION_NUMBER: Tag = crate::rsp::der::UTF8_STRING;
    /// euiccCategory basicEuicc
    pub(super) const BASIC_EUICC: u32 = 1;
}

/// extCardResource: the ETSI TS 102 226 extended card resource information
/// (8.2.1.7.2)
mod card_resource {
    use crate::tlv::Tag;
    /// the number of installed applications
    pub(super) const INSTALLED_APPLICATIONS: Tag = Tag(0x81);
    /// free non-volatile memory: this much for each free profile slot
    pub(super) const FREE_NON_VOLATILE_MEMORY: Tag = Tag(0x82);
    pub(super) const NON_VOLATILE_PER_SLOT: u32 = 64 * 1024;
    /// free volatile memory
    pub(super) const FREE_VOLATILE_MEMORY: Tag = Tag(0x83);
    pub(super) const VOLATILE: u32 = 32 * 1024;
}

/// The UICCCapability bits this card sets (SGP.22 5.7.8).
const UICC_CAPABILITIES: [u32; 17] = {
    const USIM: u32 = 1;
    const ISIM: u32 = 2;
    const AKA_MILENAGE: u32 = 4;
    const AKA_TUAK128: u32 = 6;
    const AKA_TUAK256: u32 = 7;
    const USIM_TEST_ALGORITHM: u32 = 8;
    const GBA_AUTHEN_USIM: u32 = 10;
    const GBA_AUTHEN_ISIM: u32 = 11;
    const JAVACARD: u32 = 14;
    const MULTIPLE_USIM: u32 = 16;
    const MULTIPLE_ISIM: u32 = 17;
    const BER_TLV_FILE: u32 = 19;
    const DF_LINK: u32 = 20;
    const GET_IDENTITY: u32 = 22;
    const PROFILE_A_X25519: u32 = 23;
    const PROFILE_B_P256: u32 = 24;
    const SUCI_CALCULATOR_API: u32 = 25;
    [
        USIM,
        ISIM,
        AKA_MILENAGE,
        AKA_TUAK128,
        AKA_TUAK256,
        USIM_TEST_ALGORITHM,
        GBA_AUTHEN_USIM,
        GBA_AUTHEN_ISIM,
        JAVACARD,
        MULTIPLE_USIM,
        MULTIPLE_ISIM,
        BER_TLV_FILE,
        DF_LINK,
        GET_IDENTITY,
        PROFILE_A_X25519,
        PROFILE_B_P256,
        SUCI_CALCULATOR_API,
    ]
};
/// the named bits of UICCCapability
const UICC_CAPABILITY_BITS: u32 = 26;

/// RspCapability (SGP.22 5.7.8): the bits of this card.
mod rsp_capability {
    /// another profile can be installed
    pub(super) const ADDITIONAL_PROFILE: u32 = 0;
    /// ES10b.LoadCRL (v2)
    pub(super) const CRL_SUPPORT: u32 = 1;
    pub(super) const TEST_PROFILE_SUPPORT: u32 = 3;
    /// DeviceInfo is not parsed: extensions are accepted
    pub(super) const DEVICE_INFO_EXTENSIBILITY: u32 = 4;
    /// v3 deviceChangeSupport
    pub(super) const DEVICE_CHANGE: u32 = 11;
    /// v3 encryptedDeviceChangeDataSupport
    pub(super) const ENCRYPTED_DEVICE_CHANGE_DATA: u32 = 12;
    /// the named bits
    pub(super) const BITS: u32 = 13;
}

/// PprIds (SGP.22 2.9.3): pprUpdateControl(0), ppr1(1), ppr2(2)
const PPR_BITS: u32 = 3;

/// GetEuiccDataRequest / Response (GetEID, 5.7.20): tagList, eidValue
mod eid {
    use crate::tlv::Tag;
    /// tagList [APPLICATION 28]
    pub(super) const TAG_LIST: Tag = Tag(0x5C);
    /// eidValue [APPLICATION 26]
    pub(super) const EID: Tag = Tag(0x5A);
    /// the one tagList this card answers: eidValue
    pub(super) const EID_ONLY: [u8; 1] = [0x5A];
}

/// EuiccConfiguredAddressesResponse (5.7.3): defaultDpAddress [0], rootDsAddress [1]
mod addresses {
    use crate::tlv::Tag;
    pub(super) const DEFAULT_DP_ADDRESS: Tag = Tag(0x80);
    pub(super) const ROOT_DS_ADDRESS: Tag = Tag(0x81);
}

/// SetDefaultDpAddressRequest / Response (5.7.4): defaultDpAddress [0], the result [0]
mod default_dp {
    use crate::tlv::Tag;
    pub(super) const ADDRESS: Tag = Tag(0x80);
    pub(super) const RESULT: Tag = Tag(0x80);
    /// setDefaultDpAddressResult ok / undefinedError
    pub(super) const OK: u32 = 0;
    pub(super) const UNDEFINED_ERROR: u32 = 127;
}

/// The RulesAuthorisationTable of GetRAT (5.7.22): rat [0] SEQUENCE OF
/// ProfilePolicyAuthorisationRule { pprIds [0], allowedOperators [1]
/// SEQUENCE OF OperatorId { mccMnc [0], gid1 [1], gid2 [2] }, pprFlags [2] }
mod rat {
    use crate::tlv::Tag;
    pub(super) const RAT: Tag = Tag(0xA0);
    pub(super) const PPR_IDS: Tag = Tag(0x80);
    pub(super) const ALLOWED_OPERATORS: Tag = Tag(0xA1);
    pub(super) const MCC_MNC: Tag = Tag(0x80);
    pub(super) const GID1: Tag = Tag(0x81);
    pub(super) const GID2: Tag = Tag(0x82);
    pub(super) const PPR_FLAGS: Tag = Tag(0x82);
    /// pprFlags: consentRequired(0)
    pub(super) const CONSENT_REQUIRED: u32 = 1 << 0;
    pub(super) const PPR_FLAGS_BITS: u32 = 1;
    /// mccMnc of any operator
    pub(super) const ANY_MCC_MNC: [u8; 3] = [0xEE, 0xEE, 0xEE];
}

/// An ES10 function (SGP.22 5.7): the tag of its request, which its response
/// has too.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
enum Function {
    /// ES10b.GetEUICCInfo, EUICCInfo1 (5.7.8)
    GetEuiccInfo1 = 0xBF20,
    /// ES10b.GetEUICCInfo, EUICCInfo2 (5.7.8)
    GetEuiccInfo2 = 0xBF22,
    /// ES10c.GetEID (5.7.20)
    GetEid = 0xBF3E,
    /// ES10a.GetEuiccConfiguredAddresses (5.7.3)
    GetEuiccConfiguredAddresses = 0xBF3C,
    /// ES10a.SetDefaultDpAddress (5.7.4)
    SetDefaultDpAddress = 0xBF3F,
    /// ES10b.GetEUICCChallenge (5.7.7)
    GetEuiccChallenge = 0xBF2E,
    /// ES10b.AuthenticateServer (5.7.13)
    AuthenticateServer = 0xBF38,
    /// ES10b.PrepareDownload (5.7.5)
    PrepareDownload = 0xBF21,
    /// ES10b.CancelSession (5.7.14)
    CancelSession = 0xBF41,
    /// ES10b.GetRAT (5.7.22)
    GetRat = 0xBF43,
    /// ES10c.GetProfilesInfo (5.7.15)
    GetProfilesInfo = tag::PROFILE_INFO_LIST.0,
    /// ES10c.EnableProfile (5.7.16)
    EnableProfile = tag::ENABLE_PROFILE.0,
    /// ES10c.DisableProfile (5.7.17)
    DisableProfile = tag::DISABLE_PROFILE.0,
    /// ES10c.DeleteProfile (5.7.18)
    DeleteProfile = tag::DELETE_PROFILE.0,
    /// ES10c.eUICCMemoryReset (5.7.19)
    EuiccMemoryReset = tag::EUICC_MEMORY_RESET.0,
    /// ES10c.SetNickname (5.7.21)
    SetNickname = tag::SET_NICKNAME.0,
    /// ES10b.ListNotification (5.7.9)
    ListNotification = tag::LIST_NOTIFICATION.0,
    /// ES10b.RetrieveNotificationsList (5.7.10)
    RetrieveNotificationsList = tag::RETRIEVE_NOTIFICATIONS_LIST.0,
    /// ES10b.RemoveNotificationFromList (5.7.11)
    RemoveNotificationFromList = tag::REMOVE_NOTIFICATION_FROM_LIST.0,
    /// ES10b.LoadCRL (v2 5.7.12)
    LoadCrl = tag::LOAD_CRL.0,
    /// ES10b.PrepareDeviceChange (v3.1 5.7.26)
    PrepareDeviceChange = 0xBF4D,
    /// ES10b.VerifyDeviceChange (v3.1 5.7.27)
    VerifyDeviceChange = 0xBF4B,
    /// ES10b.VerifySmdpResponse (v3.1 5.7.28)
    VerifySmdpResponse = 0xBF60,
}

impl Function {
    const ALL: [Function; 23] = [
        Function::GetEuiccInfo1,
        Function::GetEuiccInfo2,
        Function::GetEid,
        Function::GetEuiccConfiguredAddresses,
        Function::SetDefaultDpAddress,
        Function::GetEuiccChallenge,
        Function::AuthenticateServer,
        Function::PrepareDownload,
        Function::CancelSession,
        Function::GetRat,
        Function::GetProfilesInfo,
        Function::EnableProfile,
        Function::DisableProfile,
        Function::DeleteProfile,
        Function::EuiccMemoryReset,
        Function::SetNickname,
        Function::ListNotification,
        Function::RetrieveNotificationsList,
        Function::RemoveNotificationFromList,
        Function::LoadCrl,
        Function::PrepareDeviceChange,
        Function::VerifyDeviceChange,
        Function::VerifySmdpResponse,
    ];

    /// The function of a request tag.
    fn from_tag(tag: Tag) -> Option<Function> {
        Function::ALL.into_iter().find(|f| f.tag() == tag)
    }

    /// The tag of the request and of the response.
    const fn tag(self) -> Tag {
        Tag(self as u32)
    }

    /// A step of the RSP session, after its GetEUICCChallenge.
    fn is_session_step(self) -> bool {
        matches!(
            self,
            Function::AuthenticateServer
                | Function::PrepareDownload
                | Function::CancelSession
                | Function::PrepareDeviceChange
                | Function::VerifyDeviceChange
                | Function::VerifySmdpResponse
        )
    }
}

/// The response of an ES10 function, or the status word it fails with.
pub(crate) type Es10Result = Result<Vec<u8>, Sw>;

/// The response built in `b`; '6A84' if it outgrew the room for it.
pub(crate) fn finish_response(b: TlvBuilder) -> Es10Result {
    b.finish().map_err(|_| {
        loge!("ES10 response buffer overflow");
        Sw::NOT_ENOUGH_MEMORY
    })
}

/// The response `tag { ... }` that `body` fills, in at most `max` bytes.
pub(crate) fn build_response(max: usize, tag: Tag, body: impl FnOnce(&mut TlvBuilder)) -> Es10Result {
    let mut b = TlvBuilder::new(max);
    let m = b.open(tag);
    body(&mut b);
    b.close(m);
    finish_response(b)
}

/// `function { [1] { transactionId [0], code INTEGER } }`: the error answer
/// of AuthenticateServer, PrepareDownload and PrepareDeviceChange.
fn transaction_error(max: usize, function: Function, transaction_id: &[u8], code: u8) -> TlvBuilder {
    let mut b = TlvBuilder::new(max);
    let m = b.open(function.tag());
    let e = b.open(RESPONSE_ERROR);
    b.put(TRANSACTION_ID, transaction_id);
    b.put_uint(der::INTEGER, code.into());
    b.close(e);
    b.close(m);
    b
}

/// `signature` (an SM-DP+'s smdpSignatureN) is that of `key` over `signed`
/// (smdpSignedN) followed by the eUICC's `previous` signature as its TLV.
fn verify_chained(
    curve: Curve,
    key: &[u8],
    signed: &Tlv<'_>,
    signature: &Tlv<'_>,
    previous: &[u8; SIGNATURE_LEN],
) -> bool {
    let mut previous_tlv = [0; EUICC_SIGNATURE_HEADER.len() + SIGNATURE_LEN];
    previous_tlv[..EUICC_SIGNATURE_HEADER.len()].copy_from_slice(&EUICC_SIGNATURE_HEADER);
    previous_tlv[EUICC_SIGNATURE_HEADER.len()..].copy_from_slice(previous);
    signature.len() == SIGNATURE_LEN && crypto::ecdsa_verify_2(curve, key, signed.raw, &previous_tlv, signature.val)
}

impl Euicc {
    /// An ES10 command: the whole STORE DATA payload to the ISD-R (a segment
    /// of a Bound Profile Package may be a partial TLV).  Its response, at
    /// most `max` bytes; empty for a package segment that waits for the next.
    /// Err: the status word of a command refused as a whole.
    pub(crate) fn es10_dispatch(&mut self, command: &[u8], max: usize) -> Es10Result {
        let (tag, _, _) = tlv::parse_header(command).ok_or(Sw::WRONG_DATA)?;
        if bpp::is_segment(tag) {
            // a session's package comes on the session's interface only
            if self.rsp_session.interface().is_some_and(|i| i != self.command_interface()) {
                return Err(Sw::CONDITIONS_NOT_SATISFIED);
            }
            return self.load_bound_profile_package(command, max);
        }
        let req = Tlv::parse(command).ok_or(Sw::WRONG_DATA)?;
        logd!("ES10 command {:04X} ({} bytes)", tag, command.len());
        let Some(function) = Function::from_tag(tag) else {
            logw!("unsupported ES10 command {:04X}", tag);
            return Err(Sw::REF_DATA_NOT_FOUND); // '6A88', as commercial eUICCs
        };
        self.admit(function)?;
        match function {
            Function::GetEuiccInfo1 => self.get_euicc_info1(max),
            Function::GetEuiccInfo2 => self.get_euicc_info2(max),
            Function::GetEid => self.get_eid(&req, max),
            Function::GetEuiccConfiguredAddresses => self.get_euicc_configured_addresses(max),
            Function::SetDefaultDpAddress => self.set_default_dp_address(&req, max),
            Function::GetEuiccChallenge => self.get_euicc_challenge(max),
            Function::AuthenticateServer => self.authenticate_server(&req, max),
            Function::PrepareDownload => self.prepare_download(&req, max),
            Function::CancelSession => self.cancel_session(&req, max),
            Function::GetRat => self.get_rat(max),
            Function::GetProfilesInfo => self.get_profiles_info(&req, max),
            Function::EnableProfile => self.enable_profile_command(&req, max),
            Function::DisableProfile => self.disable_profile_command(&req, max),
            Function::DeleteProfile => self.delete_profile_command(&req, max),
            Function::EuiccMemoryReset => self.euicc_memory_reset(&req, max),
            Function::SetNickname => self.set_nickname(&req, max),
            Function::ListNotification => self.list_notification(&req, max),
            Function::RetrieveNotificationsList => self.retrieve_notifications_list(&req, max),
            Function::RemoveNotificationFromList => self.remove_notification_from_list(&req, max),
            Function::LoadCrl => self.load_crl(&req, max),
            Function::PrepareDeviceChange => self.prepare_device_change(&req, max),
            Function::VerifyDeviceChange => self.verify_device_change(&req, max),
            Function::VerifySmdpResponse => self.verify_smdp_response(&req, max),
        }
    }

    /// `function` may run now: the steps of an RSP session only on the
    /// interface that opened it, and while its package is being loaded only
    /// CancelSession (SGP.22 3.1.5).  A GetEUICCChallenge on another
    /// interface starts anew, unless that interface's download goes on.
    fn admit(&self, function: Function) -> Result<(), Sw> {
        let Some(owner) = self.rsp_session.interface() else { return Ok(()) };
        let here = self.command_interface();
        if function == Function::GetEuiccChallenge && owner != here {
            if let Some(last_segment_ms) = self.rsp_session.last_segment_ms() {
                // another interface's download is under way: not taken over (an idle or
                // authenticated session of another interface is, as SGP.22 starts anew),
                // unless it stalled: no segment for BPP_STALL_MS
                let idle = plat().millis().wrapping_sub(last_segment_ms);
                if idle < BPP_STALL_MS {
                    logw!("GetEUICCChallenge from another interface during a download: refused");
                    return Err(Sw::CONDITIONS_NOT_SATISFIED);
                }
                logw!("the download on interface {} stalled ({} s): taken over", owner.index(), idle / 1000);
            }
        }
        if function.is_session_step() {
            if owner != here {
                logw!("ES10 {:04X} from another interface than the RSP session's", function.tag());
                return Err(Sw::CONDITIONS_NOT_SATISFIED);
            }
            // SGP.22 3.1.5: while a Bound Profile Package is being loaded, other session
            // steps are refused, and the download goes on (CancelSession still ends it)
            if self.rsp_session.is_loading() && function != Function::CancelSession {
                logw!("ES10 {:04X} during the profile download: refused", function.tag());
                return Err(Sw::CONDITIONS_NOT_SATISFIED);
            }
        }
        Ok(())
    }

    /// euiccCiPKIdListForVerification and euiccCiPKIdListForSigning: the CIs
    /// of the credential sets.
    fn put_ci_lists(&self, b: &mut TlvBuilder) {
        for list in [info::CI_PKID_LIST_FOR_VERIFICATION, info::CI_PKID_LIST_FOR_SIGNING] {
            let m = b.open(list);
            for set in self.identity.credentials() {
                b.put(der::OCTET_STRING, &set.ci_ski);
            }
            b.close(m);
        }
    }

    /// ES10b.GetEUICCInfo for EUICCInfo1 (BF20, SGP.22 5.7.8)
    fn get_euicc_info1(&self, max: usize) -> Es10Result {
        build_response(max, Function::GetEuiccInfo1.tag(), |b| {
            b.put(info::SVN, &SVN);
            self.put_ci_lists(b);
        })
    }

    /// EUICCInfo2 (BF22): the answer of GetEUICCInfo, and part of euiccSigned1.
    fn put_euicc_info2(&self, b: &mut TlvBuilder) {
        let installed = self.profiles.used_count();
        let m = b.open(Function::GetEuiccInfo2.tag());
        b.put(info::PROFILE_VERSION, &SAIP_VERSION);
        b.put(info::SVN, &SVN);
        b.put(info::FIRMWARE_VERSION, &FIRMWARE_VERSION);
        let free_slots = EUICC_MAX_PROFILES.saturating_sub(installed) as u32;
        let r = b.open(info::EXT_CARD_RESOURCE);
        b.put(card_resource::INSTALLED_APPLICATIONS, &[u8::try_from(installed).unwrap_or(u8::MAX)]);
        b.put(
            card_resource::FREE_NON_VOLATILE_MEMORY,
            &(free_slots * card_resource::NON_VOLATILE_PER_SLOT).to_be_bytes(),
        );
        b.put(card_resource::FREE_VOLATILE_MEMORY, &card_resource::VOLATILE.to_be_bytes());
        b.close(r);
        let uicc_capability = UICC_CAPABILITIES.iter().fold(0, |mask, bit| mask | 1 << bit);
        b.put_bits(info::UICC_CAPABILITY, uicc_capability, UICC_CAPABILITY_BITS);
        b.put(info::TS102241_VERSION, &TS102241_VERSION);
        b.put(info::GLOBALPLATFORM_VERSION, &GLOBALPLATFORM_VERSION);
        let mut capabilities = [
            rsp_capability::CRL_SUPPORT,
            rsp_capability::TEST_PROFILE_SUPPORT,
            rsp_capability::DEVICE_INFO_EXTENSIBILITY,
            rsp_capability::DEVICE_CHANGE,
            rsp_capability::ENCRYPTED_DEVICE_CHANGE_DATA,
        ]
        .iter()
        .fold(0, |mask, bit| mask | 1 << bit);
        if installed < EUICC_MAX_PROFILES {
            capabilities |= 1 << rsp_capability::ADDITIONAL_PROFILE;
        }
        b.put_bits(info::RSP_CAPABILITY, capabilities, rsp_capability::BITS);
        self.put_ci_lists(b);
        b.put_uint(info::EUICC_CATEGORY, info::BASIC_EUICC);
        // forbiddenProfilePolicyRules: PPR1 while an Operational Profile is installed
        if self.profiles.operational_installed(None) {
            b.put_bits(info::FORBIDDEN_PROFILE_POLICY_RULES, PolicyRules::PPR1.into(), PPR_BITS);
        }
        b.put(info::PP_VERSION, &PP_VERSION);
        b.put_str(info::SAS_ACCREDITATION_NUMBER, SAS_ACCREDITATION_NUMBER);
        b.close(m);
    }

    /// ES10b.GetEUICCInfo for EUICCInfo2 (BF22, SGP.22 5.7.8)
    fn get_euicc_info2(&self, max: usize) -> Es10Result {
        let mut b = TlvBuilder::new(max);
        self.put_euicc_info2(&mut b);
        finish_response(b)
    }

    /// ES10c.GetEID (BF3E, SGP.22 5.7.20)
    fn get_eid(&self, req: &Tlv<'_>, max: usize) -> Es10Result {
        // a tagList asks for the EID only
        if req.find(eid::TAG_LIST).is_some_and(|list| list.val != eid::EID_ONLY) {
            return Err(Sw::WRONG_DATA);
        }
        build_response(max, Function::GetEid.tag(), |b| b.put(eid::EID, &self.identity.eid()))
    }

    /// ES10a.GetEuiccConfiguredAddresses (BF3C, SGP.22 5.7.3)
    fn get_euicc_configured_addresses(&self, max: usize) -> Es10Result {
        build_response(max, Function::GetEuiccConfiguredAddresses.tag(), |b| {
            let dp = self.profiles.default_dp_address();
            if !dp.is_empty() {
                b.put(addresses::DEFAULT_DP_ADDRESS, dp);
            }
            b.put_str(addresses::ROOT_DS_ADDRESS, &self.cfg.root_ds_address);
        })
    }

    /// ES10a.SetDefaultDpAddress (BF3F, SGP.22 5.7.4)
    fn set_default_dp_address(&mut self, req: &Tlv<'_>, max: usize) -> Es10Result {
        let stored = req.find(default_dp::ADDRESS).map(|a| self.profiles.set_default_dp_address(a.val));
        let result = if let Some(Ok(())) = stored { default_dp::OK } else { default_dp::UNDEFINED_ERROR };
        build_response(max, Function::SetDefaultDpAddress.tag(), |b| b.put_uint(default_dp::RESULT, result))
    }

    /// ES10b.GetRAT (BF43, SGP.22 5.7.22).  One rule, as commercial SGP.26
    /// test eUICCs: PPR1 and PPR2 allowed for any operator (any GID1 and
    /// GID2), with end user consent.
    fn get_rat(&self, max: usize) -> Es10Result {
        build_response(max, Function::GetRat.tag(), |b| {
            let table = b.open(rat::RAT);
            let rule = b.open(der::SEQUENCE);
            b.put_bits(rat::PPR_IDS, (PolicyRules::PPR1 | PolicyRules::PPR2).into(), PPR_BITS);
            let operators = b.open(rat::ALLOWED_OPERATORS);
            let operator = b.open(der::SEQUENCE);
            b.put(rat::MCC_MNC, &rat::ANY_MCC_MNC);
            b.put(rat::GID1, &[]);
            b.put(rat::GID2, &[]);
            b.close(operator);
            b.close(operators);
            b.put_bits(rat::PPR_FLAGS, rat::CONSENT_REQUIRED, rat::PPR_FLAGS_BITS);
            b.close(rule);
            b.close(table);
        })
    }
}

#[cfg(test)]
pub(crate) mod tests {
    //! Differential tests against the C core: complete ES10 sessions recorded
    //! with it (testdata/rsp, see testdata/README.md; the SM-DP+ emulation of
    //! host/tests/rsp_e2e.py), replayed through [`Euicc::es10_dispatch`]: every
    //! response and status word, and the storage of profiles.rs / notif.rs (and
    //! the profiles' file systems) after each phase.
    use super::*;
    use crate::crypto;
    use crate::platform::{plat, storage_get};
    use crate::tlv::Tag;
    use crate::transport::Interface;
    use crate::uicc::fs::{FileType, NodeId};
    use alloc::boxed::Box;
    use alloc::collections::BTreeSet;
    use alloc::format;
    use alloc::string::String;
    use alloc::vec;
    use std::sync::Mutex;

    /// The largest ES10 response (notification lists): the room the APDU
    /// layer gives.
    pub(crate) const EUICC_RSP_BUF_SIZE: usize = 16384;

    /// The tests of the RSP modules use the storage keys st, nt, p<slot>... of
    /// the shared test platform: one at a time.
    pub(crate) static RSP_LOCK: Mutex<()> = Mutex::new(());

    /// every key of profiles.rs / notif.rs and of the slots' file systems and AKA journals
    pub(crate) fn rsp_keys() -> Vec<String> {
        let mut v = vec![String::from("st"), String::from("nt")];
        for s in 0..8 {
            for k in ['m', 'F', 'f', 'q'] {
                v.push(format!("p{s}{k}"));
            }
            for g in ['A', 'B'] {
                for i in 0..256 {
                    v.push(format!("p{s}{g}{i:02X}"));
                }
            }
        }
        v
    }

    /// a card on empty storage (the part of euicc_init that concerns these modules)
    pub(crate) fn fresh() -> Box<Euicc> {
        crate::platform::testing::init();
        for k in rsp_keys() {
            plat().storage_erase(&k).unwrap();
        }
        boot()
    }

    /// euicc_init on the stored state: identity, session, profiles, notifications,
    /// the presented file system
    pub(crate) fn boot() -> Box<Euicc> {
        let mut e = Box::<Euicc>::default();
        e.identity.use_builtin();
        e.rsp_session_reset();
        e.profiles.load(&e.cfg.default_dp_address);
        e.profiles.convert_storage();
        e.notif.load();
        e.activate_profile_fs();
        e
    }

    fn unhex(s: &str) -> Vec<u8> {
        if s == "-" {
            return Vec::new();
        }
        hex::decode(s).unwrap_or_else(|_| panic!("bad hex {s}"))
    }

    /// `=<hex>`, `#<len>:<sha256>` or `-` (empty / absent) against a value
    fn same(want: &str, got: Option<&[u8]>) -> bool {
        match (want, got) {
            ("-", None) => true,
            ("-", Some(g)) => g.is_empty(),
            (_, None) => false,
            (w, Some(g)) => {
                if let Some(d) = w.strip_prefix('#') {
                    *d == format!("{}:{}", g.len(), hex::encode(crypto::sha256(g)))
                } else {
                    unhex(w.strip_prefix('=').unwrap_or(w)) == g
                }
            }
        }
    }

    /// PrepareDownload / PrepareDeviceChange: the same response but for the
    /// one-time public key and the signature over it, which must verify
    fn check_prepared(e: &Euicc, req: &[u8], want: &[u8], got: &[u8], ln: usize) {
        assert_eq!(got.len(), want.len(), "line {ln}: length");
        let pos = got.windows(3).position(|w| w == [0x5F, 0x49, 0x41]).expect("otPK");
        let mut adj = got.to_vec();
        adj[pos + 3..pos + 68].copy_from_slice(&want[pos + 3..pos + 68]);
        let n = adj.len();
        adj[n - 64..].copy_from_slice(&want[n - 64..]);
        assert_eq!(hex::encode(&adj), hex::encode(want), "line {ln}: response (key and signature put in)");
        let ok = Tlv::parse(got).unwrap().children().next().unwrap();
        let mut kids = ok.children();
        let (signed, sig) = (kids.next().unwrap(), kids.next().unwrap());
        let req_sig = Tlv::parse(req).unwrap().children().nth(1).unwrap();
        assert_eq!(req_sig.tag, Tag(0x5F37));
        let c = &e.identity.credentials()[e.rsp_session.credential().unwrap()];
        let pk = c.public_key().unwrap();
        assert!(crypto::ecdsa_verify_2(c.curve, &pk, signed.raw, req_sig.raw, sig.val), "line {ln}: euiccSignature");
        let otpk = &got[pos + 3..pos + 68];
        if Tlv::parse(got).unwrap().tag == Tag(0xBF21) {
            let (curve, ot_sk, ot_pk) = e.rsp_session.binding_for_test();
            assert_eq!(otpk, ot_pk, "line {ln}: otPK of the session");
            assert_eq!(crypto::ec_public_key(curve, &ot_sk).unwrap()[..], *otpk);
        } else {
            let (curve, eac_sk, euicc_sig3) = e.rsp_session.device_change_for_test();
            assert_eq!(crypto::ec_public_key(curve, &eac_sk).unwrap()[..], *otpk);
            assert_eq!(&euicc_sig3[..], sig.val);
        }
    }

    fn run(name: &str) {
        let _c = crate::CCompat::on(); // replays the C core's vectors
        let _g = RSP_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut e = fresh();
        let (stopped, cmds, dumps) = replay(&mut e, name, |_| false);
        assert!(stopped.is_none());
        assert!(cmds > 400 && dumps > 10, "{cmds} commands, {dumps} storage dumps");
    }

    /// A command of the vectors: its record (X, G or P), the request and the
    /// expected response.
    pub(super) struct Recorded {
        pub(super) record: String,
        pub(super) request: Vec<u8>,
        /// the status word (0: none, the response follows)
        pub(super) sw: u16,
        pub(super) want: String,
    }

    impl Recorded {
        /// The length of the expected response (`=<hex>`, `#<len>:<sha256>` or `<hex>`).
        pub(super) fn want_len(&self) -> usize {
            match self.want.strip_prefix('#') {
                Some(d) => d.split(':').next().unwrap().parse().unwrap(),
                None => self.want.trim_start_matches('=').len() / 2,
            }
        }
    }

    /// Replay the C core's vectors `name` on `e` (the caller holds RSP_LOCK
    /// and the C compatibility) up to the first command that `stop` picks:
    /// that command, not run; and the numbers of commands and storage dumps
    /// replayed.
    pub(super) fn replay(
        e: &mut Box<Euicc>,
        name: &str,
        mut stop: impl FnMut(&Recorded) -> bool,
    ) -> (Option<Recorded>, usize, usize) {
        let path = format!("{}/testdata/rsp/{}", env!("CARGO_MANIFEST_DIR"), name);
        let text = std::fs::read_to_string(&path).unwrap();
        let mut seen = BTreeSet::new();
        let mut blobs: Vec<(String, String)> = Vec::new();
        let (mut cmds, mut dumps) = (0, 0);
        for (i, line) in text.lines().enumerate() {
            let ln = i + 1;
            let f: Vec<&str> = line.split(' ').collect();
            match f[0] {
                "#" | "" => {}
                "B" => blobs.push((format!("{{{}}}", f[1]), String::from(f[2]))),
                "X" | "G" | "P" => {
                    let mut rq = String::from(f[1]);
                    for (k, v) in &blobs {
                        rq = rq.replace(k.as_str(), v);
                    }
                    let req = unhex(&rq);
                    let want_sw = u16::from_str_radix(f[2], 16).unwrap();
                    let recorded = Recorded {
                        record: String::from(f[0]),
                        request: req.clone(),
                        sw: want_sw,
                        want: String::from(f[3]),
                    };
                    if stop(&recorded) {
                        return (Some(recorded), cmds, dumps);
                    }
                    let (sw, got) = match e.es10_dispatch(&req, EUICC_RSP_BUF_SIZE) {
                        Ok(v) => (0, v),
                        Err(sw) => (u16::from(sw), Vec::new()),
                    };
                    assert_eq!(sw, want_sw, "line {ln}: status word of {rq}");
                    let f3 = f[3];
                    match f[0] {
                        "X" => assert!(
                            same(f3, Some(&got)),
                            "line {ln}: response\n got {}\nwant {}",
                            hex::encode(&got),
                            f[3]
                        ),
                        "G" => {
                            let w = unhex(f[3]);
                            assert!(got.len() == w.len() && got[..5] == w[..5], "line {ln}: challenge");
                        }
                        _ => check_prepared(e, &req, &unhex(f[3]), &got, ln),
                    }
                    cmds += 1;
                }
                "S" => {
                    for kv in &f[1..] {
                        let (k, v) = kv.split_once('=').unwrap();
                        e.rsp_session.set_for_test(k, &unhex(v));
                    }
                }
                "K" => {
                    let got = storage_get(f[1]);
                    let f2 = f[2];
                    assert!(
                        same(f2, got.as_deref()),
                        "line {ln}: stored {}\n got {}\nwant {}",
                        f[1],
                        got.as_deref().map_or(String::from("(absent)"), hex::encode),
                        f[2]
                    );
                    seen.insert(String::from(f[1]));
                }
                "KEND" => {
                    for k in rsp_keys() {
                        if !seen.contains(&k) {
                            assert!(storage_get(&k).is_none(), "line {ln}: {k} stored, absent in C");
                        }
                    }
                    seen.clear();
                    dumps += 1;
                }
                "RESTART" => *e = boot(),
                "W" => {
                    if f[2] == "-" {
                        plat().storage_erase(f[1]).unwrap();
                    } else {
                        plat().storage_write(f[1], &unhex(f[2])).unwrap();
                    }
                }
                "LEGACY" => {
                    let slot = crate::rsp::profiles::SlotId::new(f[1].parse().unwrap()).unwrap();
                    let im = crate::uicc::fs::read(slot).unwrap().to_bytes();
                    crate::uicc::fs::erase(slot).unwrap();
                    plat().storage_write(&format!("p{slot}f"), &im).unwrap();
                }
                "DUMMY" => {
                    assert!(e.fs.dummy && e.fs.slot.is_none(), "line {ln}: dummy profile presented");
                    let mf = NodeId::from_index(e.fs.nodes.iter().position(|x| x.typ == FileType::Mf).unwrap());
                    let adf = e.fs.find_adf(&[0xA0, 0x00, 0x00, 0x00, 0x87, 0x10, 0x02]);
                    for (j, (df, fid)) in [(Some(mf), 0x2FE2), (adf, 0x6F07), (adf, 0x6F78)].into_iter().enumerate() {
                        let n = df.and_then(|df| e.fs.find_child(df, fid));
                        assert_eq!(
                            hex::encode(n.map_or(&[][..], |n| e.fs.content(n))),
                            f[1 + j],
                            "line {ln}: dummy {fid:04X}"
                        );
                    }
                }
                "IDS" => {
                    let (iccid, imsi) = crate::rsp::profiles::dummy_ids();
                    assert_eq!((iccid.as_str(), imsi.as_str()), (f[1], f[2]), "line {ln}");
                }
                x => panic!("line {ln}: unknown record {x}"),
            }
        }
        (None, cmds, dumps)
    }

    /// a download stalled on one interface is taken over by another after
    /// BPP_STALL_MS without a segment, not before
    #[test]
    fn stalled_download_taken_over() {
        let _g = RSP_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut e = fresh();
        *e.rsp_session = Session::loading_for_test(Interface::Usb, plat().millis());
        e.uicc.interface = Interface::Terminal;
        assert_eq!(e.es10_dispatch(&[0xBF, 0x2E, 0x00], 256), Err(Sw::CONDITIONS_NOT_SATISFIED));
        crate::platform::testing::advance(BPP_STALL_MS - 1);
        assert_eq!(e.es10_dispatch(&[0xBF, 0x2E, 0x00], 256), Err(Sw::CONDITIONS_NOT_SATISFIED));
        crate::platform::testing::advance(1);
        let r = e.es10_dispatch(&[0xBF, 0x2E, 0x00], 256).unwrap();
        assert_eq!(&r[..2], &[0xBF, 0x2E]);
        assert!(e.rsp_session.is_challenged());
        assert_eq!(e.rsp_session.interface(), Some(Interface::Terminal));
        e.rsp_session_reset();
    }

    /// AuthenticateServer without a GetEUICCChallenge before: noSessionContext (4)
    /// (the C core answered euiccChallenge mismatch, 6); the same request in a
    /// session succeeds
    #[test]
    fn authenticate_server_without_session() {
        let _g = RSP_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let text =
            std::fs::read_to_string(format!("{}/testdata/rsp/rsp_NIST.txt", env!("CARGO_MANIFEST_DIR"))).unwrap();
        let mut blobs: Vec<(String, String)> = Vec::new();
        let mut challenge = Vec::new();
        let mut req = None;
        for line in text.lines() {
            let f: Vec<&str> = line.split(' ').collect();
            match f[0] {
                "B" => blobs.push((format!("{{{}}}", f[1]), String::from(f[2]))),
                "S" if f[1].starts_with("challenge=") => challenge = unhex(&f[1][10..]),
                "X" if f[1].starts_with("bf38") && f[3].starts_with('#') => {
                    let mut rq = String::from(f[1]);
                    for (k, v) in &blobs {
                        rq = rq.replace(k.as_str(), v);
                    }
                    req = Some((unhex(&rq), String::from(f[3])));
                    break;
                }
                _ => {}
            }
        }
        let (req, want) = req.unwrap();
        let mut e = fresh();
        let r = e.es10_dispatch(&req, EUICC_RSP_BUF_SIZE).unwrap();
        let err = Tlv::parse(&r).and_then(|t| {
            t.find(Tag(0xA1))
                .map(|a| (a.find(Tag(0x80)).map(|x| x.val.to_vec()), a.find(Tag(0x02)).map(|x| x.val.to_vec())))
        });
        let tid = Tlv::parse(&req).unwrap().children().next().unwrap().find(Tag(0x80)).unwrap().val.to_vec();
        assert_eq!(err, Some((Some(tid), Some(std::vec![4]))), "{}", hex::encode(&r));
        e.es10_dispatch(&[0xBF, 0x2E, 0x00], 256).unwrap();
        e.rsp_session.set_for_test("challenge", &challenge);
        let r = e.es10_dispatch(&req, EUICC_RSP_BUF_SIZE).unwrap();
        assert!(same(&want, Some(&r)), "{}", hex::encode(&r));
        e.rsp_session_reset();
    }

    /// The raw bytes of the session, as a dump of the memory shows them (also
    /// the padding and what a variant no longer in use left).
    fn session_bytes(session: &Session) -> Vec<u8> {
        let start = (session as *const Session).cast::<u8>();
        // a probe of the memory: bytes outside the live value are read too
        (0..core::mem::size_of::<Session>()).map(|i| unsafe { core::ptr::read_volatile(start.add(i)) }).collect()
    }

    /// otSK.EUICC.ECKA is not left in the session's memory when the download
    /// starts (the state moves to loading) nor after the session: the key is
    /// on the heap, and overwritten when the binding is dropped.
    #[test]
    fn one_time_key_not_left_in_session() {
        let _c = crate::CCompat::on();
        let _g = RSP_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        // the session holds a pointer to the key, never the key (a debug build may
        // overwrite a moved-from copy anyway: the probe below needs a release build)
        assert_eq!(core::mem::size_of::<auth::PrivateKey>(), core::mem::size_of::<usize>());
        let mut e = fresh();
        // the first segment of the first package that installs
        let first = |r: &Recorded| r.request.starts_with(&[0xBF, 0x36]) && r.sw == 0 && r.want == "-";
        let segment = replay(&mut e, "rsp_NIST.txt", first).0.unwrap();
        let (_, secret, _) = e.rsp_session.binding_for_test();
        let left = |e: &Euicc| session_bytes(&e.rsp_session).windows(secret.len()).any(|w| w == secret);
        assert_eq!(e.es10_dispatch(&segment.request, EUICC_RSP_BUF_SIZE), Ok(Vec::new()));
        assert!(e.rsp_session.is_loading());
        assert!(!left(&e), "otSK.EUICC.ECKA left in the session while loading");
        e.rsp_session_reset();
        assert!(!left(&e), "otSK.EUICC.ECKA left in the idle session");
    }

    /// The command `pick` finds in the vectors, with one byte less room than
    /// its response: '6A84', and `unchanged` holds (the session did not move
    /// on); then with room: the response.
    fn too_large_changes_nothing(pick: impl Fn(&Recorded) -> bool, unchanged: impl Fn(&Euicc) -> bool) -> Box<Euicc> {
        let mut e = fresh();
        let cmd = replay(&mut e, "rsp_NIST.txt", pick).0.unwrap();
        assert!(unchanged(&e), "before the command");
        assert_eq!(e.es10_dispatch(&cmd.request, cmd.want_len() - 1), Err(Sw::NOT_ENOUGH_MEMORY));
        assert!(unchanged(&e), "after the response that did not fit");
        let r = e.es10_dispatch(&cmd.request, EUICC_RSP_BUF_SIZE).unwrap();
        // (PrepareDownload / PrepareDeviceChange: a new one-time key)
        assert!(if cmd.record == "P" { r.len() == cmd.want_len() } else { same(&cmd.want, Some(&r)) });
        assert!(!unchanged(&e), "after the response");
        e
    }

    /// AuthenticateServer, PrepareDownload, PrepareDeviceChange and
    /// CancelSession whose response does not fit leave the session as it was
    /// (the LPA may retry); VerifyDeviceChange does not delete the old profile.
    #[test]
    fn session_steps_without_room() {
        let _c = crate::CCompat::on();
        let _g = RSP_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let is = |tag: [u8; 2], r: &Recorded| r.request.starts_with(&tag) && r.sw == 0;
        // a successful AuthenticateServer, PrepareDownload, PrepareDeviceChange
        too_large_changes_nothing(
            |r| is([0xBF, 0x38], r) && r.want.starts_with('#'),
            |e| e.rsp_session.is_challenged(),
        );
        let authenticated = |e: &Euicc| e.rsp_session.authenticated().is_some();
        too_large_changes_nothing(|r| is([0xBF, 0x21], r) && r.record == "P", authenticated);
        too_large_changes_nothing(|r| is([0xBF, 0x4D], r) && r.record == "P", authenticated);
        // a CancelSession that signs (euiccCancelSessionSigned)
        too_large_changes_nothing(
            |r| is([0xBF, 0x41], r) && r.want.starts_with("bf4161"),
            |e| e.rsp_session.server().is_some(),
        );
        // the VerifyDeviceChange that deletes the old profile (98001032547698103214)
        let iccid = unhex("98001032547698103214");
        let e = too_large_changes_nothing(
            |r| is([0xBF, 0x4B], r) && r.want.starts_with("bf4b55"),
            |e| e.rsp_session.device_change().is_some() && e.profiles.find_by_iccid(&iccid).is_some(),
        );
        assert!(e.profiles.find_by_iccid(&iccid).is_none() && e.rsp_session.interface().is_none());
    }

    #[test]
    fn c_sessions_nist() {
        run("rsp_NIST.txt");
    }

    #[test]
    fn c_sessions_brp() {
        run("rsp_BRP.txt");
    }
}

//! Remote SIM provisioning support around the ES10 functions: the eUICC's
//! credentials (identity, certificates, CRLs, the SGP.26 test set), the
//! profiles and their notifications.

pub(crate) mod cert;
pub(crate) mod crl;
#[rustfmt::skip] // generated: tools/gen_dummy_profile.py
pub(crate) mod dummy_profile;
pub(crate) mod identity;
pub(crate) mod notif;
pub(crate) mod profiles;
#[rustfmt::skip] // generated: tools/gen_certs.py
pub(crate) mod sgp26_certs;

/// DER universal tags (ITU-T X.680 8.4) of the certificates and CRLs.
pub(crate) mod der {
    use crate::tlv::Tag;
    pub(crate) const BOOLEAN: Tag = Tag(0x01);
    pub(crate) const INTEGER: Tag = Tag(0x02);
    pub(crate) const BIT_STRING: Tag = Tag(0x03);
    pub(crate) const OCTET_STRING: Tag = Tag(0x04);
    pub(crate) const OBJECT_IDENTIFIER: Tag = Tag(0x06);
    pub(crate) const ENUMERATED: Tag = Tag(0x0A);
    pub(crate) const UTF8_STRING: Tag = Tag(0x0C);
    pub(crate) const UTC_TIME: Tag = Tag(0x17);
    pub(crate) const GENERALIZED_TIME: Tag = Tag(0x18);
    pub(crate) const SEQUENCE: Tag = Tag(0x30);
}

/// BER-TLV tags of the SGP.22 data objects (RSPDefinitions, SGP.22 v2.2 /
/// v3.1 section 5.7) that the profile, notification and CRL functions use.
/// The context tags inside one request or response (`[0]`, `[1]`, ...) are
/// named in the module that reads or builds it.
pub(crate) mod tag {
    use crate::tlv::Tag;
    // ES10 functions
    /// ES10b.ListNotification
    pub(crate) const LIST_NOTIFICATION: Tag = Tag(0xBF28);
    /// ES10c.SetNickname
    pub(crate) const SET_NICKNAME: Tag = Tag(0xBF29);
    /// ES10b.RetrieveNotificationsList
    pub(crate) const RETRIEVE_NOTIFICATIONS_LIST: Tag = Tag(0xBF2B);
    /// ES10c.GetProfilesInfo
    pub(crate) const PROFILE_INFO_LIST: Tag = Tag(0xBF2D);
    /// ES10b.RemoveNotificationFromList
    pub(crate) const REMOVE_NOTIFICATION_FROM_LIST: Tag = Tag(0xBF30);
    /// ES10c.EnableProfile
    pub(crate) const ENABLE_PROFILE: Tag = Tag(0xBF31);
    /// ES10c.DisableProfile
    pub(crate) const DISABLE_PROFILE: Tag = Tag(0xBF32);
    /// ES10c.DeleteProfile
    pub(crate) const DELETE_PROFILE: Tag = Tag(0xBF33);
    /// ES10c.eUICCMemoryReset
    pub(crate) const EUICC_MEMORY_RESET: Tag = Tag(0xBF34);
    /// ES10b.LoadCRL
    pub(crate) const LOAD_CRL: Tag = Tag(0xBF35);

    // data objects
    /// Iccid [APPLICATION 26]
    pub(crate) const ICCID: Tag = Tag(0x5A);
    /// isdpAid [APPLICATION 15]
    pub(crate) const ISDP_AID: Tag = Tag(0x4F);
    /// ProfileInfo [PRIVATE 3]
    pub(crate) const PROFILE_INFO: Tag = Tag(0xE3);
    /// profileState [112]
    pub(crate) const PROFILE_STATE: Tag = Tag(0x9F70);
    /// profileNickname [16]
    pub(crate) const PROFILE_NICKNAME: Tag = Tag(0x90);
    /// serviceProviderName [17]
    pub(crate) const SERVICE_PROVIDER_NAME: Tag = Tag(0x91);
    /// profileName [18]
    pub(crate) const PROFILE_NAME: Tag = Tag(0x92);
    /// iconType [19]
    pub(crate) const ICON_TYPE: Tag = Tag(0x93);
    /// icon [20]
    pub(crate) const ICON: Tag = Tag(0x94);
    /// profileClass [21]
    pub(crate) const PROFILE_CLASS: Tag = Tag(0x95);
    /// notificationConfigurationInfo [22]
    pub(crate) const NOTIFICATION_CONFIGURATION_INFO: Tag = Tag(0xB6);
    /// profileOwner [23]
    pub(crate) const PROFILE_OWNER: Tag = Tag(0xB7);
    /// dpProprietaryData [24]
    pub(crate) const DP_PROPRIETARY_DATA: Tag = Tag(0xB8);
    /// profilePolicyRules [25]
    pub(crate) const PROFILE_POLICY_RULES: Tag = Tag(0x99);
    /// deviceChangeConfiguration [32] (SGP.22 v3)
    pub(crate) const DEVICE_CHANGE_CONFIGURATION: Tag = Tag(0xBF20);
    /// ProfileInstallationResultData [39]
    pub(crate) const PROFILE_INSTALLATION_RESULT_DATA: Tag = Tag(0xBF27);
    /// NotificationMetadata [47]
    pub(crate) const NOTIFICATION_METADATA: Tag = Tag(0xBF2F);
    /// ProfileInstallationResult [55]
    pub(crate) const PROFILE_INSTALLATION_RESULT: Tag = Tag(0xBF37);
    /// euiccSignature [APPLICATION 55]
    pub(crate) const EUICC_SIGNATURE: Tag = Tag(0x5F37);
}

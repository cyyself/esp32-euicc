//! SGP.22 v3.1 Device Change (section 3.11.1), the eUICC's side:
//!   ES10b.PrepareDeviceChange (5.7.26)  BF4D
//!   ES10b.VerifyDeviceChange  (5.7.27)  BF4B
//!   ES10b.VerifySmdpResponse  (5.7.28)  BF60
//!
//! On the old device: AuthenticateServer with ctxParamsForDeviceChange (the
//! ICCID of the profile to move) -> ES9+.AuthenticateClient returns
//! smdpSigned4 -> PrepareDeviceChange (the eUICC signs euiccSigned3 and, as
//! it supports encrypted Device Change data, returns otPK.EUICC.KAeac) ->
//! ES9+.ConfirmDeviceChange returns smdpSigned5 -> VerifyDeviceChange checks
//! it, decrypts the DeviceChangeData if needed, deletes the old profile when
//! asked to and returns the Activation Code for the new device.

use core::fmt;

use super::auth::{Context, DeviceChangeKeys, PrivateKey};
use super::bpp::{aes128_host_id, SecretBytes, SessionKeys, MAC_LEN, PROTECTED_MIN};
use super::{
    finish_response, transaction_error, Es10Result, Function, CC_REQUIRED_FLAG, HASH_CC_LEN, OTPK, RESPONSE_OK,
    TRANSACTION_ID, TRANSACTION_ID_MAX,
};
use crate::apdu::Sw;
use crate::crypto::{self, Curve};
use crate::rsp::notif::NotificationEvent;
use crate::rsp::profiles::{SlotId, ICCID_LEN};
use crate::rsp::{der, tag};
use crate::tlv::{Tlv, TlvBuilder};
use crate::{logi, logw, Euicc};

/// the decrypted DeviceChangeData at most
const DC_PLAIN_MAX: usize = 1024;
/// the Activation Code at most
const ACTIVATION_CODE_MAX: usize = 255;

/// smdpSigned5 (5.7.27): deviceChangeResponse [1] CHOICE { deviceChangeData
/// [0], encryptedDeviceChangeData [1] }
mod verify {
    use crate::tlv::Tag;
    pub(super) const DEVICE_CHANGE_RESPONSE: Tag = Tag(0xA1);
    pub(super) const DEVICE_CHANGE_DATA: Tag = Tag(0xA0);
    pub(super) const ENCRYPTED_DEVICE_CHANGE_DATA: Tag = Tag(0xA1);
    /// EncryptedDeviceChangeData: controlRefTemplate [6], smdpOtpk, the 87 TLVs [1]
    pub(super) const CONTROL_REF_TEMPLATE: Tag = Tag(0xA6);
    pub(super) const SEQUENCE_OF_87: Tag = Tag(0xA1);
    pub(super) const ENCRYPTED: Tag = Tag(0x87);
    /// DeviceChangeData: activationCode [0], deleteOldProfile [1],
    /// sendDeleteNotification [2], deleteNotificationAddress [3]
    pub(super) const ACTIVATION_CODE: Tag = Tag(0x80);
    pub(super) const DELETE_OLD_PROFILE: Tag = Tag(0x81);
    pub(super) const SEND_DELETE_NOTIFICATION: Tag = Tag(0x82);
    pub(super) const DELETE_NOTIFICATION_ADDRESS: Tag = Tag(0x83);
    /// profileRecoverySupport [4]
    pub(super) const PROFILE_RECOVERY_SUPPORT: Tag = Tag(0x84);
    /// the NULL flags of DeviceChangeData
    pub(super) const FLAGS: [Tag; 3] = [DELETE_OLD_PROFILE, SEND_DELETE_NOTIFICATION, PROFILE_RECOVERY_SUPPORT];
    /// verifyDeviceChangeError [1] INTEGER
    pub(super) const ERROR: Tag = Tag(0x81);
}

/// smdpSigned6 (5.7.28): requestSpecificData [0] { retryData: [0], sessionId [1] }
mod smdp_response {
    use crate::tlv::Tag;
    pub(super) const REQUEST_SPECIFIC_DATA: Tag = Tag(0xA0);
    pub(super) const RETRY_DATA: Tag = Tag(0x80);
    pub(super) const SESSION_ID: Tag = Tag(0x81);
    pub(super) const SESSION_ID_MAX: usize = 16;
    /// verifySmdpResponseOk [0] NULL, verifySmdpResponseError [1] INTEGER
    pub(super) const OK: Tag = Tag(0x80);
    pub(super) const ERROR: Tag = Tag(0x81);
}

/// The errors of PrepareDeviceChange (SGP.22 v3.1 5.7.26).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
enum PrepareError {
    InvalidSignature = 2,
    /// no SM-DP+ session for Device Change or Profile Recovery
    NoSession = 4,
    InvalidTransactionId = 5,
}

impl fmt::Display for PrepareError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", *self as u8)
    }
}

/// The errors of VerifyDeviceChange (SGP.22 v3.1 5.7.27), and of
/// VerifySmdpResponse (5.7.28; their common codes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
enum VerifyError {
    InvalidSignature = 2,
    /// PPR2: the old profile may not be deleted
    DisallowedByPolicy = 3,
    NoSession = 4,
    InvalidTransactionId = 5,
    UnsupportedCrtValues = 6,
    InvalidData = 7,
    /// the old profile is enabled: the LPA may disable it and retry
    ProfileNotInDisabledState = 8,
    Undefined = 127,
}

impl fmt::Display for VerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", *self as u8)
    }
}

/// PrepareDeviceChangeRequest (5.7.26)
struct PrepareDeviceChangeRequest<'a> {
    /// smdpSigned4, as signed
    signed4: Tlv<'a>,
    /// smdpSignature4
    signature4: Tlv<'a>,
    hash_cc: Option<&'a [u8]>,
    transaction_id: &'a [u8],
    /// ccRequiredFlag
    cc_required: bool,
}

impl<'a> PrepareDeviceChangeRequest<'a> {
    fn parse(req: &Tlv<'a>) -> Result<Self, Sw> {
        let mut fields = req.children();
        let (Some(signed4), Some(signature4)) =
            (fields.next().filter(|t| t.tag == der::SEQUENCE), fields.next().filter(|t| t.tag == tag::EUICC_SIGNATURE))
        else {
            return Err(Sw::WRONG_DATA);
        };
        let hash_cc = match fields.next() {
            Some(t) if t.tag == der::OCTET_STRING && t.len() == HASH_CC_LEN => Some(t.val),
            Some(_) => return Err(Sw::WRONG_DATA),
            None => None,
        };
        let (Some(tid), Some(cc_required)) = (signed4.find(TRANSACTION_ID), signed4.find(CC_REQUIRED_FLAG)) else {
            return Err(Sw::WRONG_DATA);
        };
        if tid.is_empty() || tid.len() > TRANSACTION_ID_MAX {
            return Err(Sw::WRONG_DATA);
        }
        Ok(PrepareDeviceChangeRequest {
            signed4,
            signature4,
            hash_cc,
            transaction_id: tid.val,
            cc_required: matches!(cc_required.val, [flag] if *flag != 0),
        })
    }
}

/// VerifyDeviceChangeRequest (5.7.27)
struct VerifyDeviceChangeRequest<'a> {
    /// smdpSigned5, as signed
    signed5: Tlv<'a>,
    /// smdpSignature5
    signature5: Tlv<'a>,
    transaction_id: &'a [u8],
    /// the deviceChangeResponse alternative
    response: Tlv<'a>,
}

impl<'a> VerifyDeviceChangeRequest<'a> {
    fn parse(req: &Tlv<'a>) -> Result<Self, Sw> {
        let mut fields = req.children();
        let (Some(signed5), Some(signature5)) =
            (fields.next().filter(|t| t.tag == der::SEQUENCE), fields.next().filter(|t| t.tag == tag::EUICC_SIGNATURE))
        else {
            return Err(Sw::WRONG_DATA);
        };
        let (Some(tid), Some(response)) = (signed5.find(TRANSACTION_ID), signed5.find(verify::DEVICE_CHANGE_RESPONSE))
        else {
            return Err(Sw::WRONG_DATA);
        };
        let response = Tlv::parse(response.val).ok_or(Sw::WRONG_DATA)?;
        Ok(VerifyDeviceChangeRequest { signed5, signature5, transaction_id: tid.val, response })
    }
}

/// DeviceChangeData (SGP.22 v3.1 5.7.27): the fields the eUICC acts on.
struct DeviceChangeData<'a> {
    iccid: &'a [u8],
    /// deleteOldProfile
    delete_old_profile: bool,
    /// notificationAddress, with deleteNotificationForDcSupport
    notification_address: Option<&'a [u8]>,
}

impl<'a> DeviceChangeData<'a> {
    /// The DeviceChangeData `data`; invalidData if it is malformed, or a
    /// field is missing or not of its type.
    fn parse(data: &Tlv<'a>) -> Result<Self, VerifyError> {
        use verify::*;
        use VerifyError::InvalidData;
        // well-formed, the NULL flags empty
        if !crate::tlv::well_formed(data.val) || FLAGS.iter().any(|&f| data.find(f).is_some_and(|t| !t.is_empty())) {
            return Err(InvalidData);
        }
        let (Some(iccid), Some(activation_code)) = (data.find(tag::ICCID), data.find(ACTIVATION_CODE)) else {
            return Err(InvalidData);
        };
        if iccid.len() != ICCID_LEN || activation_code.len() > ACTIVATION_CODE_MAX {
            return Err(InvalidData);
        }
        let address = data.find(SEND_DELETE_NOTIFICATION).and(data.find(DELETE_NOTIFICATION_ADDRESS));
        Ok(DeviceChangeData {
            iccid: iccid.val,
            delete_old_profile: data.find(DELETE_OLD_PROFILE).is_some(),
            notification_address: address.map(|a| a.val),
        })
    }
}

/// What a VerifyDeviceChange that passed its checks does.
struct DeviceChange<'a> {
    /// the DeviceChangeData (its value), whose Activation Code goes to the new device
    data: &'a [u8],
    /// the old profile to delete first (deleteOldProfile)
    delete: Option<OldProfile<'a>>,
}

/// The profile that moves to the new device, to delete (deleteOldProfile).
struct OldProfile<'a> {
    slot: SlotId,
    /// the notificationAddress of the Delete Notification for Device Change
    /// (with deleteNotificationForDcSupport)
    notification_address: Option<&'a [u8]>,
}

impl Euicc {
    /// The checks of PrepareDeviceChange: the credential set of the session
    /// and the curve of its server's key.
    fn check_prepare_device_change(
        &self,
        req: &PrepareDeviceChangeRequest<'_>,
    ) -> Result<(usize, Curve), PrepareError> {
        // an SM-DP+ session opened for Device Change or Profile Recovery
        let server = self.rsp_session.authenticated().filter(|s| {
            s.is_smdp()
                && matches!(s.context(), Context::DeviceChange { .. } | Context::ProfileRecovery { .. })
                && s.credential() < self.identity.credentials().len()
        });
        let server = server.ok_or(PrepareError::NoSession)?;
        if !server.verify(&req.signed4, &req.signature4, server.euicc_signature1()) {
            return Err(PrepareError::InvalidSignature);
        }
        if req.transaction_id != server.transaction_id() {
            return Err(PrepareError::InvalidTransactionId);
        }
        Ok((server.credential(), server.curve()))
    }

    /// ES10b.PrepareDeviceChange (BF4D, SGP.22 v3.1 5.7.26)
    pub(super) fn prepare_device_change(&mut self, req: &Tlv<'_>, max: usize) -> Es10Result {
        let req = PrepareDeviceChangeRequest::parse(req)?;
        let (credential, curve) = match self.check_prepare_device_change(&req) {
            Ok(checked) => checked,
            Err(error) => {
                logw!("PrepareDeviceChange error {}", error);
                // invalidTransactionId carries the session's transactionId
                let tid = match self.rsp_session.server() {
                    Some(server) if error == PrepareError::InvalidTransactionId => server.transaction_id(),
                    _ => req.transaction_id,
                };
                let b = transaction_error(max, Function::PrepareDeviceChange, tid, error as u8);
                self.rsp_session_reset(); // "Upon any error ... terminate the RSP Session"
                return finish_response(b);
            }
        };
        if req.cc_required && req.hash_cc.is_none() {
            logw!("PrepareDeviceChange: confirmation code required but no hashCc provided");
        }

        // otSK/otPK.EUICC.KAeac on the curve of CERT.DPauth.SIG, for encrypted Device Change data
        let (mut secret, eac_public) = crypto::ec_keygen(curve).ok_or(Sw::UNKNOWN)?;
        let eac_secret = PrivateKey::take(&mut secret);

        let mut b = TlvBuilder::new(max);
        let m = b.open(Function::PrepareDeviceChange.tag());
        let ok = b.open(RESPONSE_OK);
        let start = b.len();
        let signed = b.open(der::SEQUENCE);
        b.put(TRANSACTION_ID, req.transaction_id);
        b.put(OTPK, &eac_public);
        if let Some(hash_cc) = req.hash_cc {
            b.put(der::OCTET_STRING, hash_cc);
        }
        b.close(signed);
        b.check().map_err(|_| Sw::NOT_ENOUGH_MEMORY)?;
        // euiccSignature3 over euiccSigned3 || smdpSignature4
        let set = &self.identity.credentials()[credential];
        let signature = set.sign_concat(&b.as_bytes()[start..], req.signature4.raw).map_err(|_| Sw::UNKNOWN)?;
        b.put(tag::EUICC_SIGNATURE, &signature);
        b.close(ok);
        b.close(m);
        logi!("PrepareDeviceChange: euiccSigned3 issued");
        // the session moves on with the response only: one that does not fit
        // leaves it as it was
        let response = finish_response(b)?;
        self.rsp_session.prepare_device_change(DeviceChangeKeys { euicc_signature3: signature, eac_secret });
        Ok(response)
    }

    /// The DeviceChangeData of EncryptedDeviceChangeData, decrypted into
    /// `plain` (at most `DC_PLAIN_MAX` bytes).
    fn decrypt_device_change_data(&self, encrypted: &Tlv<'_>, plain: &mut SecretBytes) -> Result<(), VerifyError> {
        use VerifyError::*;
        let (Some(template), Some(otpk), Some(sequence)) = (
            encrypted.find(verify::CONTROL_REF_TEMPLATE),
            encrypted.find(OTPK),
            encrypted.find(verify::SEQUENCE_OF_87),
        ) else {
            return Err(InvalidData);
        };
        // AES-128 only
        let host_id = aes128_host_id(&template).ok_or(UnsupportedCrtValues)?;
        let (server, keys) = self.rsp_session.device_change().ok_or(InvalidData)?;
        // otSK.EUICC.KAeac stays until the session ends: after profileNotInDisabledState
        // the LPA retries the same request (the end of the session overwrites it)
        let eid = self.identity.eid();
        let mut session_keys = SessionKeys::derive(server.curve(), keys.eac_secret.secret(), otpk.val, host_id, &eid)
            .ok_or(InvalidData)?;
        let mut segments = sequence.children();
        while let Some(s) = segments.next_tlv().map_err(|_| InvalidData)? {
            if s.tag != verify::ENCRYPTED || s.len() < PROTECTED_MIN || plain.0.len() + s.len() - MAC_LEN > DC_PLAIN_MAX
            {
                return Err(InvalidData);
            }
            let part = session_keys.open(&s).map_err(|_| InvalidData)?;
            plain.0.extend_from_slice(&part.0);
        }
        if plain.0.is_empty() {
            return Err(InvalidData);
        }
        Ok(())
    }

    /// The checks of VerifyDeviceChange: the DeviceChangeData whose
    /// Activation Code goes to the new device, and the old profile to delete
    /// first if it asks for that.  `plain` holds decrypted data.
    fn check_device_change<'a>(
        &self,
        req: &VerifyDeviceChangeRequest<'a>,
        plain: &'a mut SecretBytes,
    ) -> Result<DeviceChange<'a>, VerifyError> {
        use VerifyError::*;
        // an SM-DP+ session opened for Device Change, PrepareDeviceChange done
        let (server, keys) = self.rsp_session.device_change().filter(|(s, _)| s.is_smdp()).ok_or(NoSession)?;
        let Context::DeviceChange { iccid: session_iccid } = server.context() else { return Err(NoSession) };
        if !server.verify(&req.signed5, &req.signature5, &keys.euicc_signature3) {
            return Err(InvalidSignature);
        }
        if req.transaction_id != server.transaction_id() {
            return Err(InvalidTransactionId);
        }

        let data = match req.response.tag {
            verify::DEVICE_CHANGE_DATA => req.response,
            verify::ENCRYPTED_DEVICE_CHANGE_DATA => {
                plain.0.try_reserve_exact(DC_PLAIN_MAX).map_err(|_| Undefined)?;
                self.decrypt_device_change_data(&req.response, plain)?;
                // the protected TLV is DeviceChangeData (as SEQUENCE '30' or as the
                // CHOICE alternative 'A0')
                let plain: &'a [u8] = &plain.0;
                let d = Tlv::parse(plain).filter(|d| d.tag == der::SEQUENCE || d.tag == verify::DEVICE_CHANGE_DATA);
                // the decrypted TLV is all of the plaintext
                d.filter(|d| d.raw.len() == plain.len()).ok_or(InvalidData)?
            }
            _ => return Err(InvalidData),
        };
        let fields = DeviceChangeData::parse(&data)?;
        // the profile in the response must be the one the session was opened for
        if fields.iccid != session_iccid {
            return Err(InvalidData);
        }

        let mut delete = None;
        if fields.delete_old_profile {
            let slot = self.profiles.find_by_iccid(fields.iccid).ok_or(Undefined)?;
            let profile = self.profiles.get(slot);
            if profile.is_enabled() {
                return Err(ProfileNotInDisabledState);
            }
            if profile.policy_rules().forbids_delete() {
                return Err(DisallowedByPolicy); // PPR2
            }
            delete = Some(OldProfile { slot, notification_address: fields.notification_address });
        }
        Ok(DeviceChange { data: data.val, delete })
    }

    /// The old profile deleted, with its Delete Notification(s).
    fn delete_old_profile(&mut self, old: &OldProfile<'_>) -> Result<(), VerifyError> {
        // the Delete Notification(s) not stored: the Activation Code is not released
        self.notify_profile_event(old.slot, NotificationEvent::Delete, old.notification_address)
            .map_err(|_| VerifyError::Undefined)?;
        self.erase_profile(old.slot);
        logi!("VerifyDeviceChange: profile slot {} deleted for Device Change", old.slot);
        Ok(())
    }

    /// ES10b.VerifyDeviceChange (BF4B, SGP.22 v3.1 5.7.27)
    pub(super) fn verify_device_change(&mut self, req: &Tlv<'_>, max: usize) -> Es10Result {
        let req = VerifyDeviceChangeRequest::parse(req)?;
        let mut plain = SecretBytes::default();
        let error = match self.check_device_change(&req, &mut plain) {
            Ok(change) => {
                let mut b = TlvBuilder::new(max);
                let m = b.open(Function::VerifyDeviceChange.tag());
                let ok = b.open(RESPONSE_OK);
                b.put_raw(change.data);
                b.close(ok);
                b.close(m);
                // the response must fit before the old profile goes: one that does not
                // changes nothing
                let response = finish_response(b)?;
                match change.delete.as_ref().map_or(Ok(()), |old| self.delete_old_profile(old)) {
                    Ok(()) => {
                        logi!("VerifyDeviceChange: Activation Code for the new device released");
                        self.rsp_session_reset();
                        return Ok(response);
                    }
                    Err(error) => error,
                }
            }
            Err(error) => error,
        };
        logw!("VerifyDeviceChange error {}", error);
        let mut b = TlvBuilder::new(max);
        let m = b.open(Function::VerifyDeviceChange.tag());
        b.put_uint(verify::ERROR, error as u32);
        b.close(m);
        // after profileNotInDisabledState the LPA may disable the profile and retry
        if error != VerifyError::ProfileNotInDisabledState {
            self.rsp_session_reset();
        }
        finish_response(b)
    }

    /// The checks of VerifySmdpResponse.
    fn check_smdp_response(&self, signed6: &Tlv<'_>, signature6: &Tlv<'_>, tid: &[u8]) -> Result<(), VerifyError> {
        use smdp_response::*;
        use VerifyError::*;
        let server = self.rsp_session.authenticated();
        let server = server.filter(|s| s.is_smdp() && matches!(s.context(), Context::DeviceChange { .. }));
        let server = server.ok_or(NoSession)?;
        if !server.verify(signed6, signature6, server.euicc_signature1()) {
            return Err(InvalidSignature);
        }
        if tid != server.transaction_id() {
            return Err(InvalidTransactionId);
        }
        // requestSpecificData (retryData) missing or malformed
        let retry = signed6.find(REQUEST_SPECIFIC_DATA).is_some_and(|rd| {
            rd.find(RETRY_DATA).is_some()
                && rd.find(SESSION_ID).is_some_and(|id| (1..=SESSION_ID_MAX).contains(&id.len()))
        });
        if !retry {
            return Err(Undefined);
        }
        Ok(())
    }

    /// ES10b.VerifySmdpResponse (BF60, SGP.22 v3.1 5.7.28): it ends the RSP
    /// session either way.
    pub(super) fn verify_smdp_response(&mut self, req: &Tlv<'_>, max: usize) -> Es10Result {
        let mut fields = req.children();
        let (Some(signed6), Some(signature6)) =
            (fields.next().filter(|t| t.tag == der::SEQUENCE), fields.next().filter(|t| t.tag == tag::EUICC_SIGNATURE))
        else {
            return Err(Sw::WRONG_DATA);
        };
        let tid = signed6.find(TRANSACTION_ID).ok_or(Sw::WRONG_DATA)?;
        let result = self.check_smdp_response(&signed6, &signature6, tid.val);
        let mut b = TlvBuilder::new(max);
        let m = b.open(Function::VerifySmdpResponse.tag());
        match result {
            Ok(()) => b.put(smdp_response::OK, &[]),
            Err(error) => b.put_uint(smdp_response::ERROR, error as u32),
        }
        b.close(m);
        match result {
            Ok(()) => logi!("VerifySmdpResponse: delayed Device Change acknowledged"),
            Err(error) => logw!("VerifySmdpResponse error {}", error),
        }
        self.rsp_session_reset();
        finish_response(b)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// DeviceChangeData with these fields after its ICCID
    fn data(fields: &[u8]) -> std::vec::Vec<u8> {
        let mut raw = std::vec![0x30, (12 + fields.len()) as u8, 0x5A, 0x0A];
        raw.extend_from_slice(&[0x98, 0x10, 0x32, 0x54, 0x76, 0x98, 0x10, 0x32, 0x54, 0xF6]);
        raw.extend_from_slice(fields);
        raw
    }

    /// The fields of DeviceChangeData: its NULL flags are empty (a
    /// deleteOldProfile with a value deletes nothing: invalidData)
    #[test]
    fn device_change_data() {
        let parse = |fields: &[u8]| {
            let raw = data(fields);
            DeviceChangeData::parse(&Tlv::parse_exact(&raw).unwrap())
                .map(|d| (d.delete_old_profile, d.notification_address.map(<[u8]>::to_vec)))
        };
        assert_eq!(parse(&[0x80, 0x01, b'A']), Ok((false, None)));
        assert_eq!(parse(&[0x80, 0x00, 0x81, 0x00, 0x82, 0x00, 0x83, 0x01, b'x']), Ok((true, Some(b"x".to_vec()))));
        assert_eq!(parse(&[0x80, 0x00, 0x83, 0x01, b'x']), Ok((false, None)));
        for bad in [
            &[0x80, 0x00, 0x81, 0x02, 0x00, 0x00][..],
            &[0x80, 0x00, 0x82, 0x01, 0x00],
            &[0x80, 0x00, 0x84, 0x01, 0x01],
            &[0x81, 0x00],
        ] {
            assert_eq!(parse(bad).err(), Some(VerifyError::InvalidData), "{bad:02X?}");
        }
    }
}

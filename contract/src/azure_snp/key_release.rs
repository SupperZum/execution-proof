// SPDX-License-Identifier: Apache-2.0

use super::{valid_uuid, BootstrapCapture, MAX_EVIDENCE_JSON_BYTES, PROFILE, VERSION};
use crate::{
    bootstrap::{BootstrapChallenge, VerifiedTenantIntent},
    frame,
    gcp_snp::key_release::{
        KeyReleaseAuthorization, KeyReleaseDelivery, KeyReleasePolicy, KeyReleaseProfile,
    },
    hex_bytes, transcript, Error, Signed,
};
use ring::digest::{digest, SHA384};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PreparationCapture {
    pub boot_id: String,
    pub keywrap_sha384: String,
    pub evidence_json: String,
}

impl PreparationCapture {
    pub fn report_data(
        &self,
        challenge: &BootstrapChallenge,
        policy: &KeyReleasePolicy,
    ) -> Result<[u8; 48], Error> {
        if !valid_uuid(&self.boot_id) {
            return Err(Error::InvalidField);
        }
        let keywrap = hex_bytes(&self.keywrap_sha384, 48)?;
        if keywrap == [0; 48] {
            return Err(Error::InvalidField);
        }
        let mut bytes = transcript(b"azure-snp-key-release-preparation", VERSION);
        frame(&mut bytes, PROFILE.as_bytes());
        frame(&mut bytes, &hex_bytes(&challenge.digest_sha384()?, 48)?);
        policy.append_to(&mut bytes)?;
        frame(&mut bytes, self.boot_id.as_bytes());
        frame(&mut bytes, &keywrap);
        Ok(digest(&SHA384, &bytes)
            .as_ref()
            .try_into()
            .expect("SHA-384 output"))
    }

    pub fn context(
        &self,
        challenge: &BootstrapChallenge,
        policy: &KeyReleasePolicy,
        report_id: &[u8; 32],
    ) -> Result<[u8; 48], Error> {
        if !(1..=MAX_EVIDENCE_JSON_BYTES).contains(&self.evidence_json.len())
            || *report_id == [0; 32]
        {
            return Err(Error::InvalidField);
        }
        let mut bytes = transcript(b"azure-snp-key-release-appraisal", VERSION);
        frame(&mut bytes, &self.report_data(challenge, policy)?);
        frame(&mut bytes, report_id);
        frame(
            &mut bytes,
            digest(&SHA384, self.evidence_json.as_bytes()).as_ref(),
        );
        Ok(digest(&SHA384, &bytes)
            .as_ref()
            .try_into()
            .expect("SHA-384 output"))
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Proof {
    pub authorization: Signed<KeyReleaseAuthorization>,
    pub delivery: Signed<KeyReleaseDelivery>,
}

impl Proof {
    pub fn verify(
        &self,
        authority_key: &[u8; 32],
        policy: &KeyReleasePolicy,
        intent: &VerifiedTenantIntent,
        challenge: &BootstrapChallenge,
        now: u64,
    ) -> Result<RecorderBinding, Error> {
        verify_authorization(
            &self.authorization,
            authority_key,
            policy,
            intent,
            challenge,
            now,
        )?;
        KeyReleaseDelivery::verify_for(
            KeyReleaseProfile::Azure,
            &self.delivery,
            &self.authorization.statement,
            &policy.kbs_proof_public_key,
        )?;
        Ok(RecorderBinding {
            boot_id: self.authorization.statement.boot_id.clone(),
            delivery_sha384: self
                .delivery
                .statement
                .digest_sha384_for(KeyReleaseProfile::Azure)?,
        })
    }

    pub fn verify_recorder(
        &self,
        binding: &RecorderBinding,
        capture: &BootstrapCapture,
        report_id: &[u8; 32],
    ) -> Result<(), Error> {
        if capture.key_release.as_ref() != Some(binding)
            || self.authorization.statement.report_id != *report_id
        {
            return Err(Error::BindingMismatch);
        }
        Ok(())
    }
}

pub fn verify_authorization(
    signed: &Signed<KeyReleaseAuthorization>,
    authority_key: &[u8; 32],
    policy: &KeyReleasePolicy,
    intent: &VerifiedTenantIntent,
    challenge: &BootstrapChallenge,
    now: u64,
) -> Result<(), Error> {
    let authorization = &signed.statement;
    policy.check_intent(intent)?;
    KeyReleaseAuthorization::verify_for(
        KeyReleaseProfile::Azure,
        signed,
        authority_key,
        &challenge.authority,
        &challenge.tenant,
        policy,
        now,
    )?;
    if authorization.attempt_id != challenge.attempt_id
        || authorization.intent_sha384 != intent.digest_sha384()
        || authorization.challenge_sha384 != challenge.digest_sha384()?
        || authorization.validity != challenge.validity
        || !valid_uuid(&authorization.boot_id)
    {
        return Err(Error::BindingMismatch);
    }
    Ok(())
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Evidence {
    pub preparation: PreparationCapture,
    pub proof: Proof,
}

/// The measured Kata role joins custody to the receipt for this exact boot.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RecorderBinding {
    pub boot_id: String,
    pub delivery_sha384: String,
}

impl RecorderBinding {
    pub(super) fn append_to(&self, bytes: &mut Vec<u8>) -> Result<(), Error> {
        if !valid_uuid(&self.boot_id) {
            return Err(Error::InvalidField);
        }
        let delivery = hex_bytes(&self.delivery_sha384, 48)?;
        if delivery == [0; 48] {
            return Err(Error::InvalidField);
        }
        frame(bytes, self.boot_id.as_bytes());
        frame(bytes, &delivery);
        Ok(())
    }
}

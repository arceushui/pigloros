//! The check of a claim's two consents against the pinned authority.
//!
//! Unlike the claim records, the consents are read from the Gateway's pinned
//! authority under the shared authority commit fence, so no revocation commits
//! while they are read.

use pos_core::{EntityId, EventId};

use super::{claim_run::WriteRefusalV1, records::ClaimRecordV1, worker::ConsentStopV1};
use crate::{
    authorization::GatewayConsentsV1, Gateway, GatewayAuthorityRecordV1, GatewayAuthorization,
    GatewayAuthorizationError,
};

/// How `consents` stop the claim of `record`, if they do.
///
/// A consent that is not found outranks a revoked one.
fn stop_of(consents: &GatewayConsentsV1, record: &ClaimRecordV1) -> Option<ConsentStopV1> {
    let actor = EntityId::from_ulid(record.actor_entity_id);
    let claimed = [record.consent_refs.room, record.consent_refs.grant]
        .map(|consent| consents.named_for(actor, EventId::from_ulid(consent)));
    match claimed {
        [Some(room), Some(grant)] if consents.subject() == actor => [room, grant]
            .iter()
            .any(|consent| consent.revocation().is_some())
            .then_some(ConsentStopV1::Revoked),
        _ => Some(ConsentStopV1::NotFound),
    }
}

/// The pinned consents, unless the store's record read under the fence is
/// ahead of the pin or did not read.
pub(crate) fn current_pin(
    authorization: &GatewayAuthorization,
    reread: Result<Option<GatewayAuthorityRecordV1>, GatewayAuthorizationError>,
) -> Option<GatewayConsentsV1> {
    reread
        .ok()
        .filter(|record| {
            record
                .as_ref()
                .is_none_or(|record| !authorization.is_behind(record))
        })
        .and_then(|_| authorization.principal_consents())
        .map(|(consents, _)| consents)
}

impl Gateway {
    /// Check both consents of a claim and answer how they stop it.
    ///
    /// The pinned authority is brought current, then read under the shared
    /// authority commit fence, which is released before this returns. It must
    /// not be called while the caller holds that fence.
    ///
    /// # Errors
    /// [`WriteRefusalV1::Refused`] on a composition without an authorizer or
    /// consents, and when the pin cannot be brought or proven current. A
    /// missing pin is never an unrevoked consent.
    pub async fn claimed_consent_stop(
        &self,
        record: &ClaimRecordV1,
    ) -> Result<Option<ConsentStopV1>, WriteRefusalV1> {
        let authorization = self
            .authorization
            .as_deref()
            .ok_or(WriteRefusalV1::Refused)?;
        self.bring_current(authorization)
            .await
            .map_err(|_| WriteRefusalV1::Refused)?;
        let fence = authorization.commit_fence().await;
        let reread = self.source_record(authorization).await;
        let pinned = current_pin(authorization, reread);
        drop(fence);
        pinned
            .map(|consents| stop_of(&consents, record))
            .ok_or(WriteRefusalV1::Refused)
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;

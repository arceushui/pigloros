//! The check of a claim's two consents against the pinned authority.
//!
//! Unlike the claim records, the consents are read from the Gateway's pinned
//! authority under the shared authority commit fence, so no revocation commits
//! while they are read. A guarded member step keeps that fence until the step
//! has ended.

use pos_core::{EntityId, EventId};

use super::{
    claim_run::WriteRefusalV1, member_run::GuardFailureV1, records::ClaimRecordV1,
    worker::ConsentStopV1,
};
use crate::{
    authorization::{GatewayConsentsV1, SharedFence},
    Gateway, GatewayAuthorityRecordV1, GatewayAuthorization, GatewayAuthorizationError,
};

/// The shared authority commit fence, held over one guarded member step.
///
/// Dropping it releases the fence.
#[must_use]
pub struct MemberGuardV1 {
    _fence: SharedFence,
    revocation_epoch: Option<u64>,
}

impl MemberGuardV1 {
    /// The revocation epoch of the claim's grant consent, for a step that reads
    /// it; it comes from the pin the consents were checked against.
    ///
    /// # Errors
    /// [`GuardFailureV1::StalePin`] when that pin holds no chain for the grant
    /// consent. Such a step writes nothing.
    pub fn revocation_epoch(&self) -> Result<u64, GuardFailureV1> {
        self.revocation_epoch.ok_or(GuardFailureV1::StalePin)
    }
}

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
    /// The guard, its fence still held, and how the consents read under it stop
    /// the claim of `record`; `None` when the pin cannot be brought or proven
    /// current.
    async fn fenced_consent_stop(
        &self,
        record: &ClaimRecordV1,
    ) -> Option<(MemberGuardV1, Option<ConsentStopV1>)> {
        let authorization = self.authorization.as_deref()?;
        self.bring_current(authorization).await.ok()?;
        let fence = authorization.commit_fence().await;
        let reread = self.source_record(authorization).await;
        current_pin(authorization, reread).map(|consents| {
            let grant = EventId::from_ulid(record.consent_refs.grant);
            let guard = MemberGuardV1 {
                _fence: fence,
                revocation_epoch: authorization.consent_revocation_epoch(grant),
            };
            (guard, stop_of(&consents, record))
        })
    }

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
        let fenced = self.fenced_consent_stop(record).await;
        fenced.map(|(_, stop)| stop).ok_or(WriteRefusalV1::Refused)
    }

    /// Take the fence one guarded member step of a claim runs under.
    ///
    /// Both consents are checked as [`Self::claimed_consent_stop`] checks them,
    /// and the fence stays held until the guard is dropped, so no revocation
    /// commits during the step. It must be taken before the step's store command
    /// and not while the caller holds the fence.
    ///
    /// # Errors
    /// [`GuardFailureV1::Consent`] when a consent stops the claim, and
    /// [`GuardFailureV1::StalePin`] when the pin cannot be brought or proven
    /// current. The fence is released in both cases.
    pub async fn guard_member_step(
        &self,
        record: &ClaimRecordV1,
    ) -> Result<MemberGuardV1, GuardFailureV1> {
        let fenced = self.fenced_consent_stop(record).await;
        match fenced {
            Some((guard, None)) => Ok(guard),
            Some((_, Some(cause))) => Err(GuardFailureV1::Consent(cause)),
            None => Err(GuardFailureV1::StalePin),
        }
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;

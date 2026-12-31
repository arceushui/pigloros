//! The check of a claim's two consents and its room's participants against
//! the pinned authority.
//!
//! Unlike the claim records, the consents are read from the Gateway's pinned
//! authority under the shared authority commit fence, so no revocation commits
//! while they are read. A guarded member step keeps that fence until the step
//! has ended. The participants are read from the store before the fence is
//! taken.

use std::sync::Arc;

use pos_core::{EntityId, ErasureHostErrorV1, EventId};
use pos_runtime::{ErasureExecutionHostV1, RoomParticipantKindV1, RoomParticipantV1};
use tokio::sync::OnceCell;

use super::{
    claim_run::WriteRefusalV1,
    commit::{load_room_sources, RoomSourcesErrorV1},
    member_run::GuardFailureV1,
    records::{ClaimRecordV1, RoomRevisionRefV1},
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
pub(crate) fn stop_of(
    consents: &GatewayConsentsV1,
    record: &ClaimRecordV1,
) -> Option<ConsentStopV1> {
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

/// How `consents` stop the Replay claim of `actor` under its one consent
/// `consent_ref`, if they do.
pub(crate) fn replay_stop_of(
    consents: &GatewayConsentsV1,
    actor: EntityId,
    consent_ref: EventId,
) -> Option<ConsentStopV1> {
    match consents.named_for(actor, consent_ref) {
        Some(consent) if consents.subject() == actor => consent
            .revocation()
            .is_some()
            .then_some(ConsentStopV1::Revoked),
        _ => Some(ConsentStopV1::NotFound),
    }
}

/// What the claim's room says about who takes part.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RoomParticipantsV1 {
    /// Every participant of the bound revision with its kind.
    Listed(Vec<RoomParticipantV1>),
    /// The revision is not found or does not decode, so its own error ends
    /// the run.
    Unavailable,
}

/// A room lost for good is an answer; a stale mode binding stops the process
/// and every other failure may pass.
const fn room_unread(error: RoomSourcesErrorV1) -> Result<RoomParticipantsV1, WriteRefusalV1> {
    match error {
        RoomSourcesErrorV1::NotFound
        | RoomSourcesErrorV1::Unreadable
        | RoomSourcesErrorV1::Erased => Ok(RoomParticipantsV1::Unavailable),
        RoomSourcesErrorV1::Host(ErasureHostErrorV1::ModeBindingStale) => {
            Err(WriteRefusalV1::Stale)
        }
        RoomSourcesErrorV1::Host(_) | RoomSourcesErrorV1::Authority(_) => {
            Err(WriteRefusalV1::Refused)
        }
    }
}

fn read_participants(
    host: &mut ErasureExecutionHostV1,
    room: &RoomRevisionRefV1,
) -> Result<RoomParticipantsV1, WriteRefusalV1> {
    load_room_sources(host, room).map_or_else(room_unread, |room| {
        Ok(RoomParticipantsV1::Listed(room.participants))
    })
}

/// The participants of one claim's room, read once and kept for the claim.
#[derive(Clone, Debug, Default)]
pub struct ClaimRoomV1(Arc<OnceCell<RoomParticipantsV1>>);

impl ClaimRoomV1 {
    /// The participants, read from the store unless an earlier call read them.
    ///
    /// It must not be called while the caller holds the authority fence.
    ///
    /// # Errors
    /// [`WriteRefusalV1::Stale`] for a stale mode binding and
    /// [`WriteRefusalV1::Refused`] for a read that may pass. Neither is kept.
    pub async fn participants(
        &self,
        gateway: &Gateway,
        record: &ClaimRecordV1,
    ) -> Result<&RoomParticipantsV1, WriteRefusalV1> {
        let room = record.scenario_room.clone();
        self.0
            .get_or_try_init(|| async move {
                let ran = gateway
                    .store
                    .run_on_host(move |host| read_participants(host, &room))
                    .await;
                ran.ok().flatten().unwrap_or(Err(WriteRefusalV1::Refused))
            })
            .await
    }
}

/// Whether a participant that is not a persona is a known person: the acting
/// entity, a persona participant or a consent subject.
pub(crate) fn participant_is_person(
    participants: &[RoomParticipantV1],
    actor: EntityId,
    subjects: &[EntityId],
) -> bool {
    let is_persona =
        |participant: &&RoomParticipantV1| participant.kind == RoomParticipantKindV1::Persona;
    let known = |entity: EntityId| {
        entity == actor
            || subjects.contains(&entity)
            || participants
                .iter()
                .filter(is_persona)
                .any(|persona| persona.entity_id == entity)
    };
    participants
        .iter()
        .filter(|participant| !is_persona(participant))
        .any(|participant| known(participant.entity_id))
}

/// The subjects of the consents in the pin, revoked and erased ones included.
pub(crate) const fn consent_subjects(consents: &GatewayConsentsV1) -> [EntityId; 1] {
    [consents.subject()]
}

/// The stop for a participant of `room` who is a known person.
fn person_stop(
    consents: &GatewayConsentsV1,
    record: &ClaimRecordV1,
    room: &RoomParticipantsV1,
) -> Option<ConsentStopV1> {
    let actor = EntityId::from_ulid(record.actor_entity_id);
    match room {
        RoomParticipantsV1::Listed(participants) => {
            participant_is_person(participants, actor, &consent_subjects(consents))
                .then_some(ConsentStopV1::ParticipantIsPerson)
        }
        RoomParticipantsV1::Unavailable => None,
    }
}

/// How the consents of `record` and the participants of its room stop it, if
/// they do; a consent stop outranks a participant one.
fn claim_stop_of(
    consents: &GatewayConsentsV1,
    record: &ClaimRecordV1,
    room: &RoomParticipantsV1,
) -> Option<ConsentStopV1> {
    stop_of(consents, record).or_else(|| person_stop(consents, record, room))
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
    /// The guard, its fence still held, and how the claim of `record` is
    /// stopped under it; `None` when the pin cannot be brought or proven
    /// current.
    async fn fenced_consent_stop(
        &self,
        record: &ClaimRecordV1,
        room: &RoomParticipantsV1,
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
            (guard, claim_stop_of(&consents, record, room))
        })
    }

    /// The fence one guarded Replay step runs under, still held, and how the
    /// claim's consent stops it; `None` when the pin cannot be brought or
    /// proven current.
    pub(crate) async fn guard_replay_step(
        &self,
        actor: EntityId,
        consent_ref: EventId,
    ) -> Option<(SharedFence, Option<ConsentStopV1>)> {
        let authorization = self.authorization.as_deref()?;
        self.bring_current(authorization).await.ok()?;
        let fence = authorization.commit_fence().await;
        let reread = self.source_record(authorization).await;
        current_pin(authorization, reread)
            .map(|consents| (fence, replay_stop_of(&consents, actor, consent_ref)))
    }

    /// Check both consents of a claim, then that no participant of `room` who
    /// is not a persona is a known person, and answer how they stop it.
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
        room: &RoomParticipantsV1,
    ) -> Result<Option<ConsentStopV1>, WriteRefusalV1> {
        let fenced = self.fenced_consent_stop(record, room).await;
        fenced.map(|(_, stop)| stop).ok_or(WriteRefusalV1::Refused)
    }

    /// Take the fence one guarded member step of a claim runs under.
    ///
    /// The claim is checked as [`Self::claimed_consent_stop`] checks it,
    /// and the fence stays held until the guard is dropped, so no revocation
    /// commits during the step. It must be taken before the step's store command
    /// and not while the caller holds the fence.
    ///
    /// # Errors
    /// [`GuardFailureV1::Consent`] when the check stops the claim, and
    /// [`GuardFailureV1::StalePin`] when the pin cannot be brought or proven
    /// current. The fence is released in both cases.
    pub async fn guard_member_step(
        &self,
        record: &ClaimRecordV1,
        room: &RoomParticipantsV1,
    ) -> Result<MemberGuardV1, GuardFailureV1> {
        let fenced = self.fenced_consent_stop(record, room).await;
        match fenced {
            Some((guard, None)) => Ok(guard),
            Some((_, Some(cause))) => Err(GuardFailureV1::Consent(cause)),
            None => Err(GuardFailureV1::StalePin),
        }
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
pub mod tests;

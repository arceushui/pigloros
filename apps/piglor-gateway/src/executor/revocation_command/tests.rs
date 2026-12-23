use super::*;
use crate::executor::OwnTracksRateLimiter;
use pos_core::{
    store::{EventStore, SeqRange},
    ConsentAppendRefusalV1, ConsentAuthorityOriginV1, ConsentAuthorityStateV1, ConsentError,
    ConsentGrantPolicyV1, EntityId, ErasureContainmentGateV1, Seq, Timeline,
};
use pos_store::memory::MemoryStore;
use std::{collections::HashMap, sync::Arc};

type TestResult = Result<(), String>;
type Revoked = Result<Event, StoreExecutorError>;

fn failed(error: impl std::fmt::Debug) -> String {
    format!("{error:?}")
}

type Fault = Option<fn() -> Result<Vec<Event>, CoreError>>;

fn store_error() -> Result<Vec<Event>, CoreError> {
    Err(CoreError::Storage("injected failure".to_owned()))
}

fn frozen() -> Result<Vec<Event>, CoreError> {
    Err(CoreError::ErasureAccessFrozen)
}

fn busy() -> Result<Vec<Event>, CoreError> {
    Err(CoreError::StoreBusy)
}

fn panics() -> Result<Vec<Event>, CoreError> {
    std::panic::resume_unwind(Box::new("injected panic"))
}

struct FaultStore {
    inner: MemoryStore,
    fault: Fault,
    frozen_head: bool,
}

impl EventStore for FaultStore {
    fn bind_erasure_gate(&mut self, gate: Arc<ErasureContainmentGateV1>) -> Result<(), CoreError> {
        self.inner.bind_erasure_gate(gate)
    }

    fn bind_consent_authority(&mut self, permit: ConsentAppendPermit) -> Result<(), CoreError> {
        self.inner.bind_consent_authority(permit)
    }

    fn create_timeline(&mut self, name: &str) -> Result<Timeline, CoreError> {
        self.inner.create_timeline(name)
    }

    fn append(
        &mut self,
        timeline: TimelineId,
        drafts: &[EventDraft],
    ) -> Result<Vec<Event>, CoreError> {
        self.inner.append(timeline, drafts)
    }

    fn append_unshared_consent_revocation(
        &mut self,
        timeline: TimelineId,
        drafts: &[EventDraft],
        permit: ConsentAppendPermit,
        cleanup_scope: AppendDedupScope,
    ) -> Result<Vec<Event>, CoreError> {
        match self.fault {
            None => self.inner.append_unshared_consent_revocation(
                timeline,
                drafts,
                permit,
                cleanup_scope,
            ),
            Some(injected) => injected(),
        }
    }

    fn read(&self, timeline: TimelineId, range: SeqRange) -> Result<Vec<Event>, CoreError> {
        self.inner.read(timeline, range)
    }

    fn fork(&mut self, parent: TimelineId, at_seq: Seq, name: &str) -> Result<Timeline, CoreError> {
        self.inner.fork(parent, at_seq, name)
    }

    fn list_timelines(&self) -> Result<Vec<Timeline>, CoreError> {
        self.inner.list_timelines()
    }

    fn get_timeline(&self, timeline: TimelineId) -> Result<Option<Timeline>, CoreError> {
        self.inner.get_timeline(timeline)
    }

    fn logical_head(&self, timeline: TimelineId) -> Result<Seq, CoreError> {
        (!self.frozen_head)
            .then_some(())
            .ok_or(CoreError::ErasureAccessFrozen)
            .and_then(|()| self.inner.logical_head(timeline))
    }
}

fn grant() -> ConsentGrantPolicyV1 {
    ConsentGrantPolicyV1 {
        subject_id: EntityId::new(),
        grantee_id: EntityId::new(),
        purpose_digest: [0; 32],
        modalities: pos_core::MODALITY_LOCATION,
        min_geo_resolution: 1,
        fork_permitted: false,
        export_permitted: false,
        retention_days: 0,
        expiry_secs: 0,
        grant_seq: 1,
    }
}

fn revoked(grant: &ConsentGrantPolicyV1, fence_seq: u64) -> ConsentRevokedV1 {
    ConsentRevokedV1 {
        subject_id: grant.subject_id,
        grantee_id: grant.grantee_id,
        grant_seq: grant.grant_seq,
        fence_seq,
    }
}

struct Rig {
    state: ExecutorState,
    authority: ConsentAuthority,
    timeline: TimelineId,
    grant: ConsentGrantPolicyV1,
}

fn rig(fault: Fault) -> Result<Rig, String> {
    rig_over(fault, false)
}

fn rig_over(fault: Fault, frozen_head: bool) -> Result<Rig, String> {
    let mut store = FaultStore {
        inner: MemoryStore::new(),
        fault,
        frozen_head,
    };
    store
        .bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open()))
        .map_err(failed)?;
    let timeline = store
        .create_timeline("revocation-command")
        .map_err(failed)?
        .id();
    let authority = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
    store
        .bind_consent_authority(crate::serving_permit(&authority))
        .map_err(failed)?;
    let grant = grant();
    drop(authority.record_grant_on_timeline(timeline, &grant));
    Ok(Rig {
        state: ExecutorState {
            store: ExecutorStore::Generic(Box::new(store)),
            owntracks_owner_key: None,
            owntracks_rate_limiter: OwnTracksRateLimiter {
                buckets: HashMap::new(),
            },
        },
        authority,
        timeline,
        grant,
    })
}

impl Rig {
    fn reserve(&self, fence_seq: u64) -> Result<ConsentRevocationReservation, ConsentError> {
        self.authority
            .begin_revocation_on_timeline(self.timeline, &revoked(&self.grant, fence_seq))
    }

    fn command(
        &self,
        reservation: ConsentRevocationReservation,
        fence_seq: u64,
    ) -> (Box<RevokeConsentCommand>, oneshot::Receiver<Revoked>) {
        let (reply, receiver) = oneshot::channel();
        let command = RevokeConsentCommand {
            timeline: self.timeline,
            revocation: (revoked(&self.grant, fence_seq), None),
            cleanup_scope: AppendDedupScope::from_keyed_hash([1; 32]),
            permit: crate::serving_permit(&self.authority),
            reservation: Some(reservation),
            authority: self.authority.clone(),
            reply,
        };
        (Box::new(command), receiver)
    }

    fn run(&mut self, fence_seq: u64) -> Result<Revoked, String> {
        let reservation = self.reserve(fence_seq).map_err(failed)?;
        let (command, receiver) = self.command(reservation, fence_seq);
        command.run_on_worker(&mut self.state);
        receiver.blocking_recv().map_err(failed)
    }

    fn is_valid(&self) -> bool {
        self.reserve(1).is_ok()
    }

    fn is_fenced(&self) -> bool {
        self.reserve(1).err() == Some(ConsentError::Revoked)
    }

    fn head(&mut self) -> Result<u64, String> {
        self.state
            .store
            .protected_logical_head(self.timeline)
            .map(Seq::as_u64)
            .map_err(failed)
    }
}

fn message(result: &Revoked) -> &str {
    match result {
        Err(StoreExecutorError::Store(CoreError::Storage(message))) => message,
        _ => "",
    }
}

#[test]
fn an_unshared_revocation_commits_one_event_and_fences_the_grant() -> TestResult {
    let mut rig = rig(None)?;
    let event = rig.run(1)?.map_err(failed)?;
    assert_eq!(event.event_type, Kind::new(EVENT_TYPE_CONSENT_REVOKED_V1));
    assert_eq!(event.seq.as_u64(), 1);
    assert_eq!(
        ConsentRevokedV1::decode(&event.payload).map_err(failed)?,
        revoked(&rig.grant, 1)
    );
    assert!(rig.is_fenced());
    assert_eq!(rig.head()?, 1);
    Ok(())
}

#[test]
fn a_fence_that_does_not_follow_the_head_rolls_the_early_fence_back() -> TestResult {
    let mut rig = rig(None)?;
    let result = rig.run(5)?;
    assert_eq!(message(&result), FENCE_MISMATCH);
    assert!(rig.is_valid());
    assert_eq!(rig.head()?, 0);
    Ok(())
}

#[test]
fn a_store_failure_quarantines_the_authority_with_an_unknown_cause() -> TestResult {
    let mut rig = rig(Some(store_error))?;
    let result = rig.run(1)?;
    assert!(matches!(
        result,
        Err(StoreExecutorError::Store(CoreError::Storage(_)))
    ));
    assert_eq!(
        rig.authority.state(),
        ConsentAuthorityStateV1::Quarantined(ConsentQuarantineCauseV1::Unknown)
    );
    assert_eq!(rig.reserve(1).err(), Some(ConsentError::Quarantined));
    assert_eq!(rig.head()?, 0);
    Ok(())
}

#[test]
fn a_refusal_before_any_write_keeps_the_authority_serving_and_releases_the_fence() -> TestResult {
    let mut rig = rig(Some(frozen))?;
    let result = rig.run(1)?;
    assert!(matches!(
        result,
        Err(StoreExecutorError::Store(CoreError::ErasureAccessFrozen))
    ));
    assert_eq!(rig.authority.state(), ConsentAuthorityStateV1::Serving);
    assert!(rig.is_valid());
    assert_eq!(rig.head()?, 0);
    Ok(())
}

#[test]
fn an_unshared_authority_stops_at_a_frozen_head_read() -> TestResult {
    let mut rig = rig_over(None, true)?;
    let result = rig.run(1)?;
    assert!(matches!(
        result,
        Err(StoreExecutorError::Store(CoreError::ErasureAccessFrozen))
    ));
    assert_eq!(rig.authority.state(), ConsentAuthorityStateV1::Serving);
    assert!(rig.is_valid());
    Ok(())
}

#[test]
fn a_busy_store_on_the_unshared_path_is_not_reported_as_a_refusal() -> TestResult {
    let mut rig = rig(Some(busy))?;
    let result = rig.run(1)?;
    assert!(matches!(
        result,
        Err(StoreExecutorError::Store(CoreError::Storage(_)))
    ));
    assert_eq!(
        rig.authority.state(),
        ConsentAuthorityStateV1::Quarantined(ConsentQuarantineCauseV1::Unknown)
    );
    Ok(())
}

#[test]
fn only_a_refusal_that_wrote_nothing_is_definite() {
    for definite in [
        CoreError::TimelineNotFound(TimelineId::new()),
        CoreError::ErasureAccessFrozen,
        CoreError::ErasureContainmentUnavailable,
        CoreError::ModeBindingStale,
        CoreError::ConsentAppendRefused(ConsentAppendRefusalV1::AuthorityUnbound),
        CoreError::ConsentAppendRefused(ConsentAppendRefusalV1::PermitMissing),
        CoreError::ConsentAppendRefused(ConsentAppendRefusalV1::PermitMismatch),
        CoreError::ConsentAppendRefused(ConsentAppendRefusalV1::CommitRolledBack),
    ] {
        assert!(refused_without_write(&definite), "{definite:?}");
    }
    for unknown in [
        CoreError::Storage("commit failed".to_owned()),
        CoreError::StorageOutcomeUnknown("commit".to_owned()),
        CoreError::ConsentAuthority(ConsentAuthorityErrorV1::LeaseFenced),
        CoreError::ArtifactUnavailable,
    ] {
        assert!(!refused_without_write(&unknown), "{unknown:?}");
    }
}

#[test]
fn an_append_without_an_event_quarantines_the_authority() -> TestResult {
    let mut rig = rig(Some(|| Ok(Vec::new())))?;
    let result = rig.run(1)?;
    assert_eq!(message(&result), NO_EVENT);
    assert_eq!(
        rig.authority.state(),
        ConsentAuthorityStateV1::Quarantined(ConsentQuarantineCauseV1::Unknown)
    );
    assert_eq!(rig.reserve(1).err(), Some(ConsentError::Quarantined));
    assert_eq!(rig.head()?, 0);
    Ok(())
}

#[test]
fn an_expired_command_rolls_the_early_fence_back() -> TestResult {
    let rig = rig(None)?;
    let reservation = rig.reserve(1).map_err(failed)?;
    let (command, receiver) = rig.command(reservation, 1);
    command.expire_unrun();
    let result = receiver.blocking_recv().map_err(failed)?;
    assert!(matches!(result, Err(StoreExecutorError::DeadlineExceeded)));
    assert!(rig.is_valid());
    Ok(())
}

#[test]
fn a_dropped_request_rolls_the_early_fence_back() -> TestResult {
    let rig = rig(None)?;
    let reservation = rig.reserve(1).map_err(failed)?;
    assert!(!rig.is_valid());
    drop(reservation);
    assert!(rig.is_valid());
    Ok(())
}

#[test]
fn a_panic_unwind_rolls_the_early_fence_back() -> TestResult {
    let mut rig = rig(Some(panics))?;
    let reservation = rig.reserve(1).map_err(failed)?;
    let (command, _receiver) = rig.command(reservation, 1);
    let state = &mut rig.state;
    let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        command.run_on_worker(state);
    }));
    assert!(unwound.is_err());
    assert!(rig.is_valid());
    Ok(())
}

#[test]
fn process_loss_before_the_commit_leaves_the_grant_valid_with_nothing_durable() -> TestResult {
    let mut rig = rig(None)?;
    let early = rig.reserve(1).map_err(failed)?;
    assert!(!rig.is_valid());
    let restarted = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
    drop(restarted.record_grant_on_timeline(rig.timeline, &rig.grant));
    let again = restarted.begin_revocation_on_timeline(rig.timeline, &revoked(&rig.grant, 1));
    assert!(again.is_ok());
    assert_eq!(rig.head()?, 0);
    drop(again);
    drop(early);
    Ok(())
}

#[test]
fn a_refusal_maps_to_its_core_error() {
    for (store, core) in [
        (
            StoreAuthorityError::LeaseFenced,
            ConsentAuthorityErrorV1::LeaseFenced,
        ),
        (StoreAuthorityError::Busy, ConsentAuthorityErrorV1::Busy),
        (
            StoreAuthorityError::Quarantined,
            ConsentAuthorityErrorV1::Quarantined,
        ),
    ] {
        assert_eq!(authority_error(store), core);
        assert!(matches!(
            refusal_to_core(Refusal::Authority(store)),
            CoreError::ConsentAuthority(mapped) if mapped == core
        ));
    }
    assert!(matches!(
        refusal_to_core(Refusal::NoConsent),
        CoreError::Storage(message) if message == Refusal::NoConsent.to_string()
    ));
}

#[cfg(all(target_os = "linux", test))]
mod seam {
    use super::*;
    use pos_store::sqlite::consent_revocation_coordinator::recover_consent_revocation;

    fn pending(rig: &Rig, requested_fence: u64) -> PendingConsentRevocationV1 {
        PendingConsentRevocationV1 {
            operation_id: ConsentRevocationOperationIdV1::fresh(),
            request: ConsentRevocationRequestV1 {
                timeline: rig.timeline,
                subject_id: rig.grant.subject_id,
                grantee_id: rig.grant.grantee_id,
                grant_seq: rig.grant.grant_seq,
            },
            requested_fence,
        }
    }

    fn append_of<'a>(
        (timeline, authority): (TimelineId, &'a ConsentAuthority),
        revocation: &'a ConsentRevokedV1,
        held: &'a RefCell<ConsentRevocationReservation>,
    ) -> RevocationAppend<'a> {
        RevocationAppend {
            timeline,
            revocation,
            correlation: None,
            permit: crate::serving_permit(authority),
            cleanup_scope: AppendDedupScope::from_keyed_hash([1; 32]),
            authority,
            reservation: Some(held),
        }
    }

    type Outcome = Result<ConsentRevocationResolutionV1, Refusal>;

    fn idle_port_reply(
        rig: &mut Rig,
        outcome: Outcome,
    ) -> Result<Result<Event, CoreError>, String> {
        let revocation = revoked(&rig.grant, 1);
        let held = RefCell::new(rig.reserve(1).map_err(failed)?);
        let append = append_of((rig.timeline, &rig.authority), &revocation, &held);
        let port = UnsharedPort {
            store: &mut rig.state.store,
            append: &append,
            outcome: None,
        };
        Ok(port.reply(outcome))
    }

    #[test]
    fn a_port_that_never_appended_reports_why() -> TestResult {
        let mut rig = rig(None)?;
        let resolved =
            idle_port_reply(&mut rig, Ok(ConsentRevocationResolutionV1::SessionResolved))?;
        assert!(matches!(
            resolved,
            Err(CoreError::Storage(message)) if message == NO_EVENT
        ));
        let refused = idle_port_reply(&mut rig, Err(Refusal::NoConsent))?;
        assert!(matches!(
            refused,
            Err(CoreError::Storage(message)) if message == Refusal::NoConsent.to_string()
        ));
        Ok(())
    }

    #[test]
    fn the_unshared_port_has_nothing_to_catch_up_verify_restamp_or_publish() -> TestResult {
        let mut rig = rig(None)?;
        let revocation = revoked(&rig.grant, 1);
        let held = RefCell::new(rig.reserve(1).map_err(failed)?);
        let append = append_of((rig.timeline, &rig.authority), &revocation, &held);
        let successor = pending(&rig, 2);
        let mut port = UnsharedPort {
            store: &mut rig.state.store,
            append: &append,
            outcome: None,
        };
        assert_eq!(port.catch_up(&successor), Ok(()));
        assert_eq!(recover_consent_revocation(&mut port), Ok(None));
        Ok(())
    }

    #[test]
    fn the_draft_carries_the_pending_fence_and_the_correlation() -> TestResult {
        let rig = rig(None)?;
        let correlation = CorrelationId::new();
        let draft = revocation_draft(&pending(&rig, 7), Some(correlation)).map_err(failed)?;
        assert_eq!(draft.event_type, Kind::new(EVENT_TYPE_CONSENT_REVOKED_V1));
        assert_eq!(draft.correlation_id, Some(correlation));
        assert_eq!(
            ConsentRevokedV1::decode(&draft.payload).map_err(failed)?,
            revoked(&rig.grant, 7)
        );
        Ok(())
    }

    #[test]
    fn the_request_names_the_revoked_session() -> TestResult {
        let rig = rig(None)?;
        let revocation = revoked(&rig.grant, 1);
        let held = RefCell::new(rig.reserve(1).map_err(failed)?);
        let append = append_of((rig.timeline, &rig.authority), &revocation, &held);
        assert_eq!(request_of(&append), pending(&rig, 1).request);
        Ok(())
    }
}

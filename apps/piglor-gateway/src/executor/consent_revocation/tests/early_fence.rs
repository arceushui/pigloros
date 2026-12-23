use super::*;
use crate::executor::{
    revocation_command::RevokeConsentCommand, Command, ExecutorState, ExecutorStore,
    OwnTracksRateLimiter, WorkerCommandV1,
};
use pos_core::{
    clock::Seq,
    store::{EventStore, SeqRange},
    Timeline,
};
use std::{
    collections::HashMap,
    panic::{catch_unwind, AssertUnwindSafe},
};
use tokio::sync::oneshot;

struct PanickingHead;

fn unsupported<T>() -> Result<T, CoreError> {
    Err(CoreError::Storage("unsupported".to_owned()))
}

impl EventStore for PanickingHead {
    fn create_timeline(&mut self, _name: &str) -> Result<Timeline, CoreError> {
        unsupported()
    }

    fn append(
        &mut self,
        _timeline: TimelineId,
        _drafts: &[EventDraft],
    ) -> Result<Vec<Event>, CoreError> {
        unsupported()
    }

    fn read(&self, _timeline: TimelineId, _range: SeqRange) -> Result<Vec<Event>, CoreError> {
        unsupported()
    }

    fn fork(
        &mut self,
        _parent: TimelineId,
        _at_seq: Seq,
        _name: &str,
    ) -> Result<Timeline, CoreError> {
        unsupported()
    }

    fn list_timelines(&self) -> Result<Vec<Timeline>, CoreError> {
        unsupported()
    }

    fn get_timeline(&self, _id: TimelineId) -> Result<Option<Timeline>, CoreError> {
        unsupported()
    }

    fn logical_head(&self, _id: TimelineId) -> Result<Seq, CoreError> {
        std::panic::resume_unwind(Box::new("head read panicked"))
    }
}

fn state_over(store: ExecutorStore) -> ExecutorState {
    ExecutorState {
        store,
        owntracks_owner_key: None,
        owntracks_rate_limiter: OwnTracksRateLimiter {
            buckets: HashMap::new(),
        },
    }
}

fn leased_executor(world: &World, authority: &ConsentAuthority) -> StoreExecutor {
    let permit = ok(authority.serving_append_permit());
    ok(StoreExecutor::new_with_erasure_host(
        world.host(true),
        permit,
    ))
}

#[tokio::test]
async fn an_exhausted_intent_backoff_rolls_the_early_fence_back() {
    let world = world();
    let authority = leased();
    let permit = ok(authority.serving_append_permit());
    let executor = leased_executor(&world, &authority);
    let blocker = ok(rusqlite::Connection::open(&world.path));
    ok(blocker.execute_batch("BEGIN IMMEDIATE"));
    let (result, token) = reserve_and_append_with(&executor, &world, &authority, (permit, 2)).await;
    ok(blocker.execute_batch("ROLLBACK"));
    assert!(result.is_err(), "{result:?}");
    assert_eq!(authority.state(), ConsentAuthorityStateV1::Serving);
    assert!(grant_valid(&world, &authority, &token, 1));
    assert_eq!(
        world.count("SELECT COUNT(*) FROM consent_revocation_journal"),
        0
    );
    drop(executor);
}

#[test]
fn a_panic_while_the_command_runs_rolls_the_early_fence_back() {
    let world = world();
    let authority = leased();
    let permit = ok(authority.serving_append_permit());
    let (token, reservation) = early_fence(&world, &authority, 2);
    let (reply, _receiver) = oneshot::channel();
    let mut state = state_over(ExecutorStore::Generic(Box::new(PanickingHead)));
    let unwound = catch_unwind(AssertUnwindSafe(|| {
        Box::new(RevokeConsentCommand {
            timeline: world.timeline,
            revocation: (world.revocation(2), None),
            cleanup_scope: scope(),
            permit,
            reservation: Some(reservation),
            authority: authority.clone(),
            reply,
        })
        .run_on_worker(&mut state);
    }));
    assert!(unwound.is_err());
    assert!(grant_valid(&world, &authority, &token, 1));
}

#[tokio::test]
async fn a_request_dropped_before_it_is_sent_rolls_the_early_fence_back() {
    let world = world();
    let authority = leased();
    let permit = ok(authority.serving_append_permit());
    let executor = leased_executor(&world, &authority);
    let (token, reservation) = early_fence(&world, &authority, 2);
    let request = executor.revoke_consent(
        world.timeline,
        (world.revocation(2), None),
        scope(),
        permit,
        reservation,
        authority.clone(),
    );
    drop(request);
    assert!(grant_valid(&world, &authority, &token, 1));
    drop(executor);
}

#[test]
fn a_queued_command_dropped_before_it_runs_rolls_the_early_fence_back() {
    let world = world();
    let authority = leased();
    let permit = ok(authority.serving_append_permit());
    let (token, reservation) = early_fence(&world, &authority, 2);
    let (reply, _receiver) = oneshot::channel();
    let command = Command::Action(Box::new(RevokeConsentCommand {
        timeline: world.timeline,
        revocation: (world.revocation(2), None),
        cleanup_scope: scope(),
        permit,
        reservation: Some(reservation),
        authority: authority.clone(),
        reply,
    }));
    drop(command);
    assert!(grant_valid(&world, &authority, &token, 1));
}

fn restored_authority(world: &World) -> ConsentAuthority {
    let authority = leased();
    let permit = ok(authority.serving_append_permit());
    let mut host = world.bound_host(permit);
    let read = ok(host_catch_up(
        &mut host,
        Some(&authority),
        world.timeline,
        catch_up_bounds(),
    ));
    ok(restore_catch_up(&authority, world.timeline, read, None));
    authority
}

fn location_valid(world: &World, authority: &ConsentAuthority) -> Result<(), ConsentError> {
    authority.validate_location_subject_on_timeline(world.timeline, world.subject, 2, 0)
}

fn revocable(world: &World, authority: &ConsentAuthority) -> bool {
    authority
        .begin_revocation_on_timeline(world.timeline, &world.revocation(2))
        .is_ok()
}

#[test]
fn process_loss_before_the_intent_leaves_no_journal_row_and_a_valid_grant_after_restart() {
    let world = world();
    let lost = leased();
    let (_token, _held) = early_fence(&world, &lost, 2);
    drop(lost);
    assert_eq!(
        world.count("SELECT COUNT(*) FROM consent_revocation_journal"),
        0
    );
    assert_eq!(world.revoked_events(), 0);
    let restarted = restored_authority(&world);
    let untouched = restored_authority(&world);
    assert_eq!(location_valid(&world, &restarted), Ok(()));
    assert_eq!(
        location_valid(&world, &restarted),
        location_valid(&world, &untouched)
    );
    assert!(revocable(&world, &restarted));
    assert_eq!(revocable(&world, &restarted), revocable(&world, &untouched));
}

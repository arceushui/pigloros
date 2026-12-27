//! A second connection commits after a write path's checks and before its
//! write. Each path must notice under the writer lock and write nothing.

use pos_core::{ForkAdmissionErrorV1, TimelineMeta};
use tempfile::TempDir;

use super::*;
use crate::classified_fork_fixture::{draft, hash, Authority, PARENT_CUT, TICK_KIND};
use crate::sqlite::blocked_write_test_support::{commit_at_next_write, UNRELATED_CHANGE};

type TestResult = Result<(), Box<dyn std::error::Error>>;

struct World {
    _directory: TempDir,
    path: String,
    store: SqliteStore,
    timeline: TimelineId,
}

impl World {
    fn new() -> Result<Self, Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("shared.sqlite");
        let path = path.to_str().ok_or("non-UTF-8 path")?.to_owned();
        let mut store = open_store_at(&path);
        let timeline = store.create_timeline("shared")?.id();
        Ok(Self {
            _directory: directory,
            path,
            store,
            timeline,
        })
    }

    /// Geographic evidence about a person goes only to their own Timeline.
    fn owned_timeline(&mut self, owner: EntityId) -> Result<TimelineId, CoreError> {
        let meta = TimelineMeta::root_owned("owned", owner);
        Ok(self.store.create_timeline_with_meta(meta)?.id())
    }

    fn commit_at_next_write(&mut self, change: &str) -> rusqlite::Result<()> {
        commit_at_next_write(&mut self.store, &self.path, change)
    }

    fn event_count(&self) -> Result<i64, rusqlite::Error> {
        Connection::open(&self.path)?.query_row("SELECT COUNT(*) FROM events", [], |row| row.get(0))
    }

    fn timeline_count(&self) -> Result<i64, rusqlite::Error> {
        Connection::open(&self.path)?
            .query_row("SELECT COUNT(*) FROM timelines", [], |row| row.get(0))
    }
}

fn refused<T: std::fmt::Debug>(result: Result<T, CoreError>) -> bool {
    matches!(result.err(), Some(CoreError::ErasureContainmentUnavailable))
}

#[test]
fn a_committed_batch_is_refused_after_a_second_writers_commit() -> TestResult {
    let mut world = World::new()?;
    let mut next = world
        .store
        .append(world.timeline, &[make_draft(EntityId::new(), b"one")])?
        .remove(0);
    next.id = EventId::new();
    next.seq = Seq::from_u64(2);
    next.origin = None;
    world.commit_at_next_write(UNRELATED_CHANGE)?;

    assert!(refused(
        world.store.append_committed(world.timeline, &[next])
    ));
    assert_eq!(world.event_count()?, 1);
    Ok(())
}

#[test]
fn an_identified_append_is_refused_after_a_second_writers_commit() -> TestResult {
    let mut world = World::new()?;
    world.commit_at_next_write(UNRELATED_CHANGE)?;

    assert!(refused(world.store.append_or_duplicate(
        world.timeline,
        append_identity(1, 2),
        WallTime::from_micros(1_000_000),
        make_draft(EntityId::new(), b"identified"),
    )));
    assert_eq!(world.event_count()?, 0);
    Ok(())
}

#[test]
fn a_registry_save_is_refused_after_a_second_writers_commit() -> TestResult {
    let mut world = World::new()?;
    world.commit_at_next_write(UNRELATED_CHANGE)?;

    assert!(refused(
        world.store.save_key_registry(&KeyRegistryStateV1::new())
    ));
    assert_eq!(world.store.load_key_registry()?, None);
    Ok(())
}

#[test]
fn a_location_admission_is_refused_after_a_second_writers_commit() -> TestResult {
    let mut world = World::new()?;
    let entity = EntityId::new();
    let timeline = world.owned_timeline(entity)?;
    world
        .store
        .set_geo_location_admission_fence(timeline, entity, geographic_fence())?;
    world.commit_at_next_write(UNRELATED_CHANGE)?;

    assert!(refused(
        world
            .store
            .admit_geo_location(geographic_request(timeline, entity))
    ));
    assert_eq!(world.event_count()?, 0);
    Ok(())
}

#[test]
fn a_location_head_is_refused_after_a_second_writers_commit() -> TestResult {
    let mut world = World::new()?;
    let timeline = world.owned_timeline(EntityId::new())?;
    Connection::open(&world.path)?.execute_batch(UNRELATED_CHANGE)?;

    // Asked about someone else: the stale handle is refused before the owner.
    assert!(refused(
        world.store.location_writer_head(timeline, EntityId::new())
    ));
    Ok(())
}

#[test]
fn a_cell_admission_is_refused_after_a_second_writers_commit() -> TestResult {
    let mut world = World::new()?;
    let entity = EntityId::new();
    let timeline = world.owned_timeline(entity)?;
    let (consent, fence, request) = geo_cell_request(timeline, entity);
    world.store.set_geo_cell_admission_consent_record(consent)?;
    world
        .store
        .set_geo_cell_admission_fence(timeline, entity, fence)?;
    world.commit_at_next_write(UNRELATED_CHANGE)?;

    assert!(refused(world.store.admit(request)));
    assert_eq!(world.event_count()?, 0);
    Ok(())
}

#[test]
fn a_timeline_creation_is_refused_after_a_second_writers_commit() -> TestResult {
    let mut world = World::new()?;
    world.commit_at_next_write(UNRELATED_CHANGE)?;

    assert!(refused(
        world
            .store
            .create_timeline_with_meta(TimelineMeta::root("second"))
    ));
    assert_eq!(world.timeline_count()?, 1);
    Ok(())
}

#[test]
fn a_timeline_deletion_is_refused_after_a_second_writers_commit() -> TestResult {
    let mut world = World::new()?;
    world.commit_at_next_write(UNRELATED_CHANGE)?;

    assert!(refused(world.store.delete_timeline(world.timeline)));
    assert_eq!(world.timeline_count()?, 1);
    Ok(())
}

#[test]
fn a_pairing_sees_the_timeline_a_second_writer_removed() -> TestResult {
    let mut world = World::new()?;
    let timeline = world.timeline;
    world.commit_at_next_write(&format!("DELETE FROM timelines WHERE id = '{timeline}'"))?;

    let paired =
        world
            .store
            .set_geo_location_admission_fence(timeline, EntityId::new(), geographic_fence());

    assert!(matches!(paired, Err(CoreError::TimelineNotFound(id)) if id == timeline));
    Ok(())
}

#[test]
fn a_fork_admission_is_refused_after_a_second_writers_commit() -> TestResult {
    let mut world = World::new()?;
    let authority = Authority::open(&mut world.store)?;
    world
        .store
        .append(world.timeline, &[draft(1, "factual"), draft(2, "factual")])?;
    world.commit_at_next_write(UNRELATED_CHANGE)?;

    let admitted = authority.fork(&mut world.store, world.timeline, PARENT_CUT, 5)?;

    assert_eq!(
        admitted,
        Err(ForkAdmissionErrorV1::ErasureContainmentUnavailable)
    );
    assert_eq!(world.timeline_count()?, 1);
    Ok(())
}

#[test]
fn a_classified_append_is_refused_after_a_second_writers_commit() -> TestResult {
    let mut world = World::new()?;
    let authority = Authority::open(&mut world.store)?;
    let fork = authority.admit(&mut world.store, 5)?;
    let permit = authority.host_permit(&world.store, fork)?;
    let before = world.event_count()?;
    world.commit_at_next_write(UNRELATED_CHANGE)?;

    let appended = world.store.append_classified(
        &authority.session,
        &permit,
        hash(0x71),
        draft(30, TICK_KIND),
    );

    assert_eq!(
        appended,
        Err(ForkEventAuthorityErrorV1::StorageIndeterminate)
    );
    assert_eq!(world.event_count()?, before);
    Ok(())
}

#[test]
fn a_classified_append_rereads_the_session_under_the_writer_lock() -> TestResult {
    let mut world = World::new()?;
    let authority = Authority::open(&mut world.store)?;
    let fork = authority.admit(&mut world.store, 5)?;
    let permit = authority.host_permit(&world.store, fork)?;
    world.commit_at_next_write("DELETE FROM fork_admission_authority")?;

    let appended = world.store.append_classified(
        &authority.session,
        &permit,
        hash(0x71),
        draft(30, TICK_KIND),
    );

    assert_eq!(appended, Err(ForkEventAuthorityErrorV1::Unauthenticated));
    Ok(())
}

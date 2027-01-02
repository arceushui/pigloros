//! The keys of what is said and remembered in a room, and their end.

use pos_core::{ResidentGrantRefV1, ResidentRetentionEndV1};
use pos_crypto::resident::record::SealedResidentRecordV1;

use super::*;
use crate::resident_service::{ResidentRoomKeyEndV1, ResidentRoomKeyErrorV1};

/// A record type that no reader gives a meaning.
const RECORD: u16 = 7;

fn entity(number: u8) -> EntityId {
    EntityId::from_ulid(Ulid::from_bytes([number; 16]))
}

fn speech(room: u8) -> ResidentKeyAssignmentV1 {
    ResidentKeyAssignmentV1::RoomSpeech { room: entity(room) }
}

fn said_by(room: u8, person: EntityId) -> ResidentKeyAssignmentV1 {
    ResidentKeyAssignmentV1::PersonSpeech {
        room: entity(room),
        person,
    }
}

fn remembered(room: u8, person: EntityId) -> ResidentKeyAssignmentV1 {
    ResidentKeyAssignmentV1::Memory {
        room: entity(room),
        person,
        grant: ResidentGrantRefV1 {
            timeline: TimelineId::from_ulid(Ulid::from_bytes([room; 16])),
            event: EventId::from_ulid(Ulid::from_bytes([room; 16])),
        },
        grant_digest: Hash::from_bytes([room; 32]),
    }
}

impl Serving {
    /// Seal `words` as the record `id`, once a key can be given.
    async fn sealed(
        &self,
        keys: &[ResidentKeyAssignmentV1],
        id: &str,
        words: &str,
    ) -> TestResult<SealedResidentRecordV1> {
        let deadline = Instant::now() + Duration::from_mins(1);
        loop {
            match self.seal(keys, id, words).await {
                Ok(sealed) => return Ok(sealed),
                Err(ResidentRoomKeyErrorV1::Unavailable) if Instant::now() <= deadline => {}
                Err(error) => return Err(error.into()),
            }
            tokio::time::sleep(TICK).await;
        }
    }

    async fn seal(
        &self,
        keys: &[ResidentKeyAssignmentV1],
        id: &str,
        words: &str,
    ) -> Result<SealedResidentRecordV1, ResidentRoomKeyErrorV1> {
        self.gateway
            .seal_resident_record(
                keys.to_vec(),
                false,
                RECORD,
                id.into(),
                Zeroizing::new(words.into()),
            )
            .await
    }

    async fn open(
        &self,
        room: u8,
        id: &str,
        record: &[u8],
    ) -> Result<String, ResidentRoomKeyErrorV1> {
        self.gateway
            .open_resident_record(entity(room), RECORD, id.into(), record.to_vec())
            .await
            .map(|opened| String::from_utf8_lossy(&opened.plaintext).into_owned())
    }

    /// The rows of the active keys of a room.
    async fn room_keys(&self, room: u8) -> TestResult<Vec<ResidentKeyRowV1>> {
        let rows = in_executor(&self.gateway.store, |rows| {
            rows.resident_keys(ResidentHolderV1::Gateway, ResidentKeyStateV1::Active)
        })
        .await
        .ok_or("no rows")?;
        Ok(rows
            .into_iter()
            .filter(|row| row.assignment.room() == Some(entity(room)))
            .collect())
    }

    /// The request of the one frozen erasure.
    async fn frozen_request(&self) -> TestResult<ErasureReferenceV1> {
        let query = ResidentStartQueryV1 {
            holder: ResidentHolderV1::Gateway,
            log_grants: Vec::new(),
            principal_grant: None,
        };
        let facts = in_executor(&self.gateway.store, move |rows| {
            rows.resident_start_facts(&query)
        })
        .await
        .ok_or("no facts")?;
        let erasure = facts.erasures.first().ok_or("no erasure")?;
        Ok(erasure.identity.request)
    }

    async fn end(&self, room: u8) -> Result<(), ResidentRoomKeyErrorV1> {
        let end = ResidentRoomKeyEndV1::Retention { room: entity(room) };
        self.gateway.end_resident_room_keys(end).await
    }
}

/// The key ids that a record names.
fn keys_in(record: &[u8]) -> TestResult<Vec<[u8; 16]>> {
    Ok(pos_crypto::resident::record::resident_record_keys_v1(record)?.1)
}

#[tokio::test]
async fn records_are_sealed_under_one_key_for_each_use_of_a_room() -> TestResult {
    let host = Host::new()?;
    let stopped = {
        let serving = host.serve()?;
        let (one, other) = (actor()?, other_actor()?);
        // Two first uses at once leave one key.
        serving.sealed(&[speech(9)], "ready", "").await?;
        let keys = [speech(1)];
        let (first, second) = tokio::join!(
            serving.seal(&keys, "first", "quokka"),
            serving.seal(&keys, "second", "numbat")
        );
        let (first, second) = (first?.bytes, second?.bytes);
        assert_eq!(keys_in(&first)?, keys_in(&second)?);
        assert_eq!(serving.room_keys(1).await?.len(), 1);
        assert_eq!(serving.open(1, "first", &first).await?, "quokka");
        assert_eq!(serving.open(1, "second", &second).await?, "numbat");

        let both = [said_by(1, one), said_by(1, other)];
        let heard = serving.sealed(&both, "heard", "bilby").await?.bytes;
        assert_eq!(keys_in(&heard)?.len(), 2);
        assert_eq!(serving.open(1, "heard", &heard).await?, "bilby");
        let memory = serving
            .sealed(&[remembered(1, one)], "memory", "dingo")
            .await?
            .bytes;
        assert_eq!(serving.open(1, "memory", &memory).await?, "dingo");
        assert_eq!(serving.room_keys(1).await?.len(), 4);
        for row in serving.room_keys(1).await? {
            assert!(!row.kept_out_of_copy);
        }

        let refused = Err(ResidentRoomKeyErrorV1::Refused);
        assert_eq!(serving.open(2, "first", &first).await, refused);
        assert_eq!(serving.open(1, "second", &first).await, refused);
        let mut changed = first.clone();
        *changed.last_mut().ok_or("empty record")? ^= 1;
        let damaged = Err(ResidentRoomKeyErrorV1::Damaged);
        assert_eq!(serving.open(1, "first", &changed).await, damaged);
        assert_eq!(serving.open(1, "first", b"no record").await, damaged);
        // A record under a key that the store has no row of.
        let key_id = *keys_in(&first)?.first().ok_or("no key id")?;
        let mut unknown = first.clone();
        let at = unknown
            .windows(key_id.len())
            .position(|bytes| bytes == key_id)
            .ok_or("no key id")?;
        unknown[at] ^= 1;
        assert_eq!(
            serving.open(1, "first", &unknown).await,
            Err(ResidentRoomKeyErrorV1::Unavailable)
        );
        serving.stop().await
    };
    stopped?;
    Ok(())
}

#[tokio::test]
async fn keys_that_are_not_of_one_record_are_refused() -> TestResult {
    let host = Host::new()?;
    let stopped = {
        let serving = host.serve()?;
        serving.sealed(&[speech(9)], "ready", "").await?;
        let person = actor()?;
        let provenance = ResidentKeyAssignmentV1::Provenance { room: entity(1) };
        let data = ResidentKeyAssignmentV1::PersonData { person, epoch: 1 };
        for keys in [
            vec![],
            vec![said_by(1, person), said_by(2, person)],
            vec![said_by(1, person), speech(1)],
            vec![provenance],
            vec![data],
            // A record of the room's speech has one key, and no key twice.
            vec![speech(3), speech(3)],
            vec![said_by(3, person), said_by(3, person)],
        ] {
            assert_eq!(
                serving.seal(&keys, "refused", "").await.map(|_| ()),
                Err(ResidentRoomKeyErrorV1::Refused),
                "{keys:?}"
            );
        }
        // A refused record leaves no key behind.
        assert_eq!(serving.room_keys(1).await?, []);
        assert_eq!(serving.room_keys(3).await?, []);
        serving.stop().await
    };
    stopped?;
    Ok(())
}

/// A room without a backup has keys that the copy never holds.
#[tokio::test]
async fn a_room_without_a_backup_keeps_its_keys_out_of_the_copy() -> TestResult {
    let host = Host::new()?;
    let stopped = {
        let serving = host.serve()?;
        serving.sealed(&[speech(9)], "ready", "").await?;
        serving
            .gateway
            .seal_resident_record(
                vec![speech(1)],
                true,
                RECORD,
                b"kept".to_vec(),
                Zeroizing::new(b"quokka".to_vec()),
            )
            .await?;
        let row = serving.room_keys(1).await?.remove(0);
        assert!(row.kept_out_of_copy);
        assert!(!host.holds(row.key_id)?);
        let kept = host
            .key_file()?
            .host
            .kept_out_keys
            .iter()
            .any(|entry| entry.key.id() == row.key_id);
        assert!(kept);
        serving.stop().await
    };
    stopped?;
    Ok(())
}

/// A held subject is given no key for their words or memories, also where
/// they have one. The room's own speech goes on.
#[tokio::test]
async fn a_held_subject_is_sealed_nothing() -> TestResult {
    let host = Host::new()?;
    let person = actor()?;
    let Serving {
        gateway,
        driver,
        app,
    } = {
        let serving = host.serve()?;
        serving
            .sealed(&[said_by(1, person)], "before", "quokka")
            .await?;
        serving
    };
    driver.stop().await;
    // Nothing drives the request now, so it stays open.
    let stopped = {
        let serving = Serving {
            driver: LocalErasureDriverTaskV1::spawn(&gateway, LocalErasureStartV1::default()),
            gateway,
            app,
        };
        serving.erase("private-subject-data").await?;
        for keys in [said_by(1, person), said_by(2, person)] {
            assert_eq!(
                serving.seal(&[keys], "after", "").await.map(|_| ()),
                Err(ResidentRoomKeyErrorV1::Unavailable)
            );
        }
        assert_eq!(serving.room_keys(2).await?, []);
        serving.sealed(&[speech(1)], "room", "").await?;
        serving
            .sealed(&[said_by(1, other_actor()?)], "other", "")
            .await?;
        serving.stop().await
    };
    stopped?;
    Ok(())
}

#[tokio::test]
async fn a_gateway_without_resident_keys_seals_nothing() -> TestResult {
    let gateway = Gateway::new(Box::new(MemoryStore::default()));
    let unavailable = ResidentRoomKeyErrorV1::Unavailable;
    let sealed = gateway
        .seal_resident_record(
            vec![speech(1)],
            false,
            RECORD,
            Vec::new(),
            Zeroizing::default(),
        )
        .await;
    assert_eq!(sealed.map(|_| ()), Err(unavailable));
    let opened = gateway
        .open_resident_record(entity(1), RECORD, Vec::new(), Vec::new())
        .await;
    assert_eq!(opened.map(|_| ()), Err(unavailable));
    let end = ResidentRoomKeyEndV1::Retention { room: entity(1) };
    assert_eq!(gateway.end_resident_room_keys(end).await, Err(unavailable));
    drop(gateway);
    Ok(())
}

/// Only rows of rooms that wait to be destroyed leave the key file, and none
/// for a reason that the log can't tell of.
#[tokio::test]
async fn only_pending_rows_of_rooms_leave_the_key_file() -> TestResult {
    let host = Host::new()?;
    let ids = {
        let serving = host.serve()?;
        let person_key = serving.person_key(actor()?).await?;
        serving.sealed(&[speech(1)], "said", "quokka").await?;
        let key_id = serving.room_keys(1).await?.remove(0).key_id;
        serving.stop().await.map(|()| (key_id, person_key))
    };
    let (key_id, person_key) = ids?;
    let (mut bound, source) = host.bound_source()?;
    let keys = source.hold(&mut bound)?.ok_or("no resident keys")?;
    let room = in_host_store(&mut bound, |store| store.resident_key(key_id))?.ok_or("no row")?;
    let person =
        in_host_store(&mut bound, |store| store.resident_key(person_key))?.ok_or("no row")?;
    let ending = ResidentDestructionReasonV1::RetentionEnding(entity(1));
    let pending = |row: ResidentKeyRowV1, reason| ResidentKeyRowV1 {
        state: ResidentKeyStateV1::DestructionPending,
        reason: Some(reason),
        ..row
    };
    let destroyed = ResidentKeyRowV1 {
        state: ResidentKeyStateV1::Destroyed,
        reason: Some(ending),
        ..room
    };
    let mut facts = facts_of(Vec::new(), Vec::new());
    facts.retentions = vec![ResidentRetentionEndV1 {
        room: entity(1),
        time: WallTime::now(),
        keys: vec![key_id],
    }];
    let status = host.paths().status_file;
    fs::write(&status, "kept")?;
    for rows in [vec![destroyed], vec![pending(person, ending)], vec![room]] {
        facts.keys = rows;
        assert_eq!(keys.delete_pending_keys(&facts), Vec::<[u8; 16]>::new());
    }
    assert_eq!(fs::read_to_string(&status)?, "kept");

    let grant = ResidentGrantRefV1 {
        timeline: TimelineId::from_ulid(Ulid::from_bytes([1; 16])),
        event: EventId::from_ulid(Ulid::from_bytes([1; 16])),
    };
    let ended = ResidentDestructionReasonV1::GrantEnding(grant);
    facts.keys = vec![pending(room, ended)];
    assert_eq!(keys.delete_pending_keys(&facts), Vec::<[u8; 16]>::new());
    assert!(host.holds(key_id)?);
    facts.keys = vec![pending(room, ending)];
    assert_eq!(keys.delete_pending_keys(&facts), [key_id]);
    assert!(!host.holds(key_id)?);
    Ok(())
}

/// The end of a room's retention deletes its keys under one log entry, and no
/// key is given to it again.
#[tokio::test]
async fn an_ended_room_keeps_no_key() -> TestResult {
    let host = Host::new()?;
    let stopped = {
        let serving = host.serve()?;
        let record = serving.sealed(&[speech(1)], "said", "quokka").await?.bytes;
        let both = [said_by(1, actor()?), said_by(1, other_actor()?)];
        serving.sealed(&both, "heard", "").await?;
        let kept = serving.sealed(&[speech(2)], "kept", "numbat").await?.bytes;
        let ids: Vec<[u8; 16]> = serving
            .room_keys(1)
            .await?
            .iter()
            .map(|row| row.key_id)
            .collect();
        assert_eq!(ids.len(), 3);

        serving.end(1).await?;
        for key_id in &ids {
            assert!(!host.holds(*key_id)?);
            assert_eq!(
                serving.row_state(*key_id).await,
                Some(ResidentKeyStateV1::Destroyed)
            );
        }
        let told: Vec<usize> = host
            .key_file()?
            .shared
            .log
            .iter()
            .filter_map(|entry| match &entry.deletion {
                ResidentDeletionV1::RetentionEnded { room, key_ids } if *room == entity(1) => {
                    Some(key_ids.len())
                }
                _ => None,
            })
            .collect();
        assert_eq!(told, [3]);
        let destroyed = Err(ResidentRoomKeyErrorV1::Destroyed);
        assert_eq!(serving.open(1, "said", &record).await, destroyed);
        assert_eq!(
            serving.seal(&[speech(1)], "late", "").await.map(|_| ()),
            Err(ResidentRoomKeyErrorV1::Destroyed)
        );
        assert_eq!(serving.open(2, "kept", &kept).await?, "numbat");
        // Ending it again changes nothing.
        serving.end(1).await?;
        serving.stop().await
    };
    stopped?;
    Ok(())
}

/// A frozen erasure takes the keys of its subject that it is asked to, and no
/// other.
#[tokio::test]
async fn an_erasure_takes_the_named_keys_of_its_subject() -> TestResult {
    let host = Host::new()?;
    let stopped = {
        let serving = host.serve()?;
        let person = actor()?;
        let record = serving
            .sealed(&[said_by(1, person)], "said", "quokka")
            .await?
            .bytes;
        serving.sealed(&[speech(1)], "room", "").await?;
        let receipt = serving.erase("private-subject-data").await?;
        serving.receipted(&receipt).await?;
        let request = serving.frozen_request().await?;
        let rows = serving.room_keys(1).await?;
        let (theirs, rooms): (Vec<&ResidentKeyRowV1>, Vec<&ResidentKeyRowV1>) = rows
            .iter()
            .partition(|row| row.assignment.person() == Some(person));
        let theirs: Vec<[u8; 16]> = theirs.iter().map(|row| row.key_id).collect();
        let rooms: Vec<[u8; 16]> = rooms.iter().map(|row| row.key_id).collect();
        let take = |keys| ResidentRoomKeyEndV1::Erasure { request, keys };

        // A key that the erasure doesn't cover is refused, and doesn't keep
        // the one it does.
        let both = rooms.iter().chain(&theirs).copied().collect();
        assert_eq!(
            serving.gateway.end_resident_room_keys(take(both)).await,
            Err(ResidentRoomKeyErrorV1::Refused)
        );
        assert!(host.holds(rooms[0])?);
        assert!(!host.holds(theirs[0])?);
        serving
            .gateway
            .end_resident_room_keys(take(theirs.clone()))
            .await?;
        assert!(!host.holds(theirs[0])?);
        assert_eq!(
            serving.open(1, "said", &record).await,
            Err(ResidentRoomKeyErrorV1::Destroyed)
        );
        assert!(host.key_file()?.shared.log.iter().any(|entry| matches!(
            &entry.deletion,
            ResidentDeletionV1::Erasure { key_ids, .. } if *key_ids == theirs
        )));
        serving.stop().await
    };
    stopped?;
    Ok(())
}

/// A log without room leaves the keys pending: nothing is sealed or opened
/// under them, and the key file keeps them.
#[tokio::test]
async fn a_full_log_leaves_a_rooms_keys_pending() -> TestResult {
    let host = Host::new()?;
    let record = {
        let serving = host.serve()?;
        let keys = [said_by(1, actor()?)];
        let record = serving.sealed(&keys, "said", "quokka").await?.bytes;
        serving.stop().await.map(|()| record)
    };
    let record = record?;
    let key_id = *keys_in(&record)?.first().ok_or("no key id")?;
    host.log(ResidentDeletionV1::RetentionEnded {
        room: actor()?,
        key_ids: (1..=3_500_000_u32)
            .map(|index| u128::from(index).to_be_bytes())
            .collect(),
    })?;
    let stopped = {
        let serving = host.serve()?;
        let receipt = serving.erase("private-subject-data").await?;
        serving.receipted(&receipt).await?;
        let end = ResidentRoomKeyEndV1::Erasure {
            request: serving.frozen_request().await?,
            keys: vec![key_id],
        };
        let pending = ResidentRoomKeyErrorV1::BeingDestroyed;
        assert_eq!(
            serving.gateway.end_resident_room_keys(end).await,
            Err(pending)
        );
        assert_eq!(serving.open(1, "said", &record).await, Err(pending));
        assert_eq!(
            serving
                .seal(&[said_by(1, actor()?)], "late", "")
                .await
                .map(|_| ()),
            Err(pending)
        );
        assert!(host.holds(key_id)?);
        host.status_with("Keys that an erasure can't delete: 1, since")
            .await?;
        serving.stop().await
    };
    stopped?;
    Ok(())
}

/// Rows that a stopped run left pending are finished while the Gateway serves.
#[tokio::test]
async fn pending_rows_of_a_room_are_finished_while_serving() -> TestResult {
    let host = Host::new()?;
    let stopped = {
        let serving = host.serve()?;
        serving.sealed(&[speech(1)], "said", "quokka").await?;
        let key_id = serving.room_keys(1).await?.remove(0).key_id;
        // What a run commits before it writes the key file.
        let room = entity(1);
        in_executor(&serving.gateway.store, move |rows| {
            rows.end_resident_room_retention(room)
        })
        .await
        .ok_or("no ending")?;
        eventually!(
            "the row stayed pending",
            serving.row_state(key_id).await == Some(ResidentKeyStateV1::Destroyed)
        );
        assert!(!host.holds(key_id)?);
        serving.stop().await
    };
    stopped?;
    Ok(())
}

/// A permission has one memory key, so another memory under it is given none.
#[tokio::test]
async fn a_permission_that_has_a_key_is_given_no_other() -> TestResult {
    let host = Host::new()?;
    let stopped = {
        let serving = host.serve()?;
        let (one, other) = (actor()?, other_actor()?);
        serving
            .sealed(&[remembered(1, one)], "first", "quokka")
            .await?;
        let second = serving.seal(&[remembered(1, other)], "second", "").await;
        assert_eq!(second.map(|_| ()), Err(ResidentRoomKeyErrorV1::Unavailable));
        assert_eq!(serving.room_keys(1).await?.len(), 1);
        serving.stop().await
    };
    stopped?;
    Ok(())
}

/// While the key file can't be written no key is handed out, neither one that
/// was just assigned nor one that would be kept out of the copy.
#[tokio::test]
async fn a_key_file_that_cannot_be_written_hands_out_no_key() -> TestResult {
    let host = Host::new()?;
    let stopped = {
        let serving = host.serve()?;
        serving.sealed(&[speech(9)], "ready", "").await?;
        let unavailable = Err(ResidentRoomKeyErrorV1::Unavailable);

        fs::set_permissions(host.state.path(), Permissions::from_mode(0o500))?;
        let assigned = serving.seal(&[speech(1)], "said", "").await;
        assert_eq!(assigned.map(|_| ()), unavailable);
        let kept = serving
            .gateway
            .seal_resident_record(
                vec![speech(2)],
                true,
                RECORD,
                b"kept".to_vec(),
                Zeroizing::default(),
            )
            .await;
        assert_eq!(kept.map(|_| ()), unavailable);

        fs::set_permissions(host.state.path(), Permissions::from_mode(0o700))?;
        serving.sealed(&[speech(1)], "said", "quokka").await?;
        serving.stop().await
    };
    stopped?;
    Ok(())
}

/// A store that stops answering gives no key and ends none.
#[tokio::test]
async fn a_store_that_does_not_answer_gives_and_ends_no_key() -> TestResult {
    let host = Host::new()?;
    let stopped = {
        let serving = host.serve()?;
        serving.sealed(&[speech(1)], "said", "quokka").await?;
        let key_id = serving.room_keys(1).await?.remove(0).key_id;
        let person = actor()?;
        let erasure = unlogged(1, person, ResidentErasureClassV1::PrivateSubjectData)?;
        let end = ResidentRoomKeyEndV1::Erasure {
            request: erasure.identity.request,
            keys: vec![key_id],
        };

        host.sql("DROP TABLE resident_records")?;
        let unavailable = Err(ResidentRoomKeyErrorV1::Unavailable);
        let sealed = serving.seal(&[speech(1)], "late", "").await;
        assert_eq!(sealed.map(|_| ()), unavailable);
        let taken = keys_of(&serving.gateway)?
            .assign_or_take(&serving.gateway.store, person)
            .await;
        assert_eq!(taken, None);
        assert_eq!(
            serving.end(1).await,
            Err(ResidentRoomKeyErrorV1::Unavailable)
        );
        assert_eq!(
            serving.gateway.end_resident_room_keys(end).await,
            Err(ResidentRoomKeyErrorV1::Unavailable)
        );
        assert!(host.holds(key_id)?);
        serving.stop().await
    };
    stopped?;
    Ok(())
}

/// A destruction that the store doesn't record stays pending, to be finished
/// at a later look.
#[tokio::test]
async fn a_destruction_that_the_store_does_not_record_stays_pending() -> TestResult {
    let host = Host::new()?;
    let key_id = {
        let serving = host.serve()?;
        serving.sealed(&[speech(1)], "said", "quokka").await?;
        let key_id = serving.room_keys(1).await?.remove(0).key_id;
        serving.stop().await.map(|()| key_id)
    };
    let key_id = key_id?;
    let (mut bound, source) = host.bound_source()?;
    let keys = source.hold(&mut bound)?.ok_or("no resident keys")?;
    let room = entity(1);
    in_host_store(&mut bound, |rows| rows.end_resident_room_retention(room))?;
    host.sql(
        "CREATE TRIGGER refuse BEFORE UPDATE ON resident_records
         BEGIN SELECT RAISE(ABORT, 'refused'); END",
    )?;

    assert_eq!(keys.settle(&mut bound), None);
    assert!(!host.holds(key_id)?);
    let row = in_host_store(&mut bound, |rows| rows.resident_key(key_id))?.ok_or("no row")?;
    assert_eq!(row.state, ResidentKeyStateV1::DestructionPending);
    Ok(())
}

/// An older database put back doesn't bring a destroyed key back, so nothing
/// under it can be read.
#[tokio::test]
async fn a_database_put_back_opens_nothing_under_a_destroyed_key() -> TestResult {
    let host = Host::new()?;
    let record = {
        let serving = host.serve()?;
        let record = serving.sealed(&[speech(1)], "said", "quokka").await?.bytes;
        serving.stop().await.map(|()| record)
    };
    let record = record?;
    let backup = host.back_up_database()?;
    let ended = {
        let serving = host.serve()?;
        serving.end(1).await?;
        serving.stop().await
    };
    ended?;
    host.put_back(&backup)?;
    let stopped = {
        let serving = host.serve()?;
        assert_eq!(
            serving.open(1, "said", &record).await,
            Err(ResidentRoomKeyErrorV1::Destroyed)
        );
        serving.stop().await
    };
    stopped?;
    let key_id = *keys_in(&record)?.first().ok_or("no key id")?;
    assert!(!host.holds(key_id)?);
    Ok(())
}

/// A run that stopped after it committed the pending rows leaves them to the
/// next one.
#[tokio::test]
async fn a_restart_finishes_the_keys_that_a_stopped_run_left_pending() -> TestResult {
    let host = Host::new()?;
    let key_id = {
        let serving = host.serve()?;
        serving.sealed(&[speech(1)], "said", "quokka").await?;
        let key_id = serving.room_keys(1).await?.remove(0).key_id;
        serving.stop().await.map(|()| key_id)
    };
    let key_id = key_id?;
    let mut store = host.store()?;
    store.end_resident_room_retention(entity(1))?;
    drop(store);
    assert!(host.holds(key_id)?);
    let stopped = {
        let serving = host.serve()?;
        eventually!(
            "the row stayed pending",
            serving.row_state(key_id).await == Some(ResidentKeyStateV1::Destroyed)
        );
        assert!(!host.holds(key_id)?);
        serving.stop().await
    };
    stopped?;
    Ok(())
}

/// Records are sealed, opened and ended while the second place is away.
#[tokio::test]
async fn a_town_runs_on_while_the_second_place_is_away() -> TestResult {
    let host = Host::new()?;
    host.back_up()?;
    let record = {
        let serving = host.serve()?;
        let record = serving.sealed(&[speech(1)], "said", "quokka").await?.bytes;
        eventually!("the copy stayed behind the key file", host.copied()?);
        serving.stop().await.map(|()| record)
    };
    let record = record?;
    let stopped = {
        let serving = host.serve_with(lose_every_job())?;
        assert_eq!(serving.open(1, "said", &record).await?, "quokka");
        let later = serving.sealed(&[speech(2)], "later", "numbat").await?.bytes;
        assert_eq!(serving.open(2, "later", &later).await?, "numbat");
        serving.end(1).await?;
        assert_eq!(
            serving.open(1, "said", &record).await,
            Err(ResidentRoomKeyErrorV1::Destroyed)
        );
        serving.stop().await
    };
    stopped?;
    Ok(())
}

/// A key restored from the copy writes new records, and the same words under
/// it don't give the same bytes.
#[tokio::test]
async fn a_restored_key_writes_new_records() -> TestResult {
    let host = Host::new()?;
    let private_key = host.back_up()?;
    let record = {
        let serving = host.serve()?;
        let record = serving.sealed(&[speech(1)], "said", "quokka").await?.bytes;
        eventually!("the copy stayed behind the key file", host.copied()?);
        serving.stop().await.map(|()| record)
    };
    let record = record?;
    host.restore(private_key)?;
    let stopped = {
        let serving = host.serve()?;
        assert_eq!(serving.open(1, "said", &record).await?, "quokka");
        let again = serving.sealed(&[speech(1)], "said", "quokka").await?.bytes;
        assert_eq!(keys_in(&again)?, keys_in(&record)?);
        assert_ne!(again, record);
        assert_eq!(serving.open(1, "said", &again).await?, "quokka");
        serving.stop().await
    };
    stopped?;
    Ok(())
}

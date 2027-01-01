//! A stop after each action of a start, then the start again.

use pos_core::{ResidentGrantStandingV1, ResidentRepeatNoteV1, ResidentWithdrawnV1};
use pos_resident_keys::ResidentFileActionsV1;

use super::*;

on_both!(a_start_stopped_after_any_action_is_finished_by_the_next);

/// A town whose next start has something to do in each of its actions.
struct Scene {
    erased_key: [u8; 16],
    memory_key: [u8; 16],
    unmarked: [u8; 16],
    erased: Erasure,
    /// Erasures that only the log tells of; `repeated` has been repeated.
    missing: Erasure,
    repeated: Erasure,
    again: Erasure,
    given: Grant,
    lacking: Grant,
}

fn scene<D: Database>(town: &mut Town<D>) -> TestResult<Scene> {
    town.data.clock.set(1_000);
    let erased_key = town.assign(speech(entity(1)))?;
    let given = town.data.grant(entity(2), ROOM)?;
    let memory_key = town.assign(given.memory())?;
    // A crash between the assignment and the mark.
    let unmarked = town.take(ResidentRoleV1::RoomSpeech)?;
    town.data.assign(unmarked, room_speech(ROOM), false)?;
    let erased = Erasure::private(entity(1), 1)?;
    town.data.freeze(&erased)?;
    town.data
        .port()
        .begin_resident_key_destruction(erased_key, erased.reason())?;

    // Deletions that the database in use never saw.
    let lacking = Grant::unheld(3, entity(3));
    let missing = Erasure::private(entity(4), 2)?;
    let repeated = Erasure::private(entity(5), 3)?;
    town.log(given.ending(Some(memory_key)), micros(900))?;
    town.log(lacking.ending(None), micros(910))?;
    town.log(missing.deletion(&[]), micros(920))?;
    town.log(repeated.deletion(&[]), micros(930))?;
    town.data
        .port()
        .note_resident_erasure_to_repeat(&ResidentRepeatNoteV1 {
            identity: repeated.identity,
            time: micros(930),
        })?;
    let again = Erasure::private(entity(5), 4)?;
    town.data.freeze(&again)?;
    town.data.finish(&again)?;
    Ok(Scene {
        erased_key,
        memory_key,
        unmarked,
        erased,
        missing,
        repeated,
        again,
        given,
        lacking,
    })
}

/// The keys and the log, as a finished start leaves them.
fn check_keys<D: Database>(town: &mut Town<D>, scene: &Scene, stop: Stop) -> TestResult {
    let destroyed = ResidentKeyStateV1::Destroyed;
    for key_id in [scene.erased_key, scene.memory_key] {
        assert_eq!(town.data.state(key_id)?, destroyed, "{stop:?}");
        assert!(!town.holds(key_id)?, "{stop:?}");
    }
    let active = ResidentKeyStateV1::Active;
    assert_eq!(town.data.state(scene.unmarked)?, active, "{stop:?}");
    assert!(town.usable(scene.unmarked)?, "{stop:?}");
    town.assert_logged(&[
        scene.given.ending(Some(scene.memory_key)),
        scene.lacking.ending(None),
        scene.missing.deletion(&[]),
        scene.repeated.deletion(&[]),
        scene.erased.deletion(&[scene.erased_key]),
        scene.again.deletion(&[]),
    ])?;
    let mut names = Vec::new();
    for entry in fs::read_dir(town.state.path())? {
        names.push(entry?.file_name());
    }
    names.sort_unstable();
    let left = ["resident-keys.v1", "resident-keys.v1.lock"];
    assert_eq!(names, left, "{stop:?}");
    Ok(())
}

/// The notes of the store, as a finished start leaves them.
fn check_notes<D: Database>(town: &Town<D>, scene: &Scene, stop: Stop) -> TestResult {
    let facts = town.data.facts_naming(vec![scene.given.log_grant()])?;
    let ended = ResidentGrantStandingV1::Ended;
    assert_eq!(facts.log_grants, [ended], "{stop:?}");
    let withdrawn = ResidentWithdrawnV1 {
        room: ROOM,
        person: scene.lacking.person,
        grant: scene.lacking.given,
        grant_digest: scene.lacking.digest,
        time: micros(910),
    };
    assert_eq!(facts.withdrawn, [withdrawn], "{stop:?}");
    let noted: Vec<ResidentRepeatNoteV1> = facts.repeats.iter().map(|repeat| repeat.note).collect();
    let missing = ResidentRepeatNoteV1 {
        identity: scene.missing.identity,
        time: micros(920),
    };
    assert_eq!(noted, [missing], "{stop:?}");
    Ok(())
}

/// A further start has nothing to do.
fn check_quiet<D: Database>(town: &mut Town<D>, stop: Stop) -> TestResult {
    let plan = town.start()?;
    assert_eq!(
        plan.file.actions,
        ResidentFileActionsV1::default(),
        "{stop:?}"
    );
    assert!(plan.revoke.is_empty(), "{stop:?}");
    assert!(plan.repeated.is_empty(), "{stop:?}");
    assert!(plan.store.destroyed.is_empty(), "{stop:?}");
    assert!(plan.store.lost.is_empty(), "{stop:?}");
    assert!(plan.store.withdrawn.is_empty(), "{stop:?}");
    assert!(plan.store.repeats.is_empty(), "{stop:?}");
    Ok(())
}

fn a_start_stopped_after_any_action_is_finished_by_the_next<D: Database>() -> TestResult {
    let stops = [
        Stop::BeforeFile,
        Stop::File,
        Stop::HighestTime,
        Stop::Rows,
        Stop::Revocations,
        Stop::Repeats,
        Stop::Finished,
    ];
    for stop in stops {
        let mut town = Town::<D>::new()?;
        let scene = scene(&mut town)?;
        town.start_until(stop)?;
        // What a process that dies during a write leaves behind.
        let unfinished = town.state.path().join("resident-keys.v1.new");
        fs::write(unfinished, b"unfinished")?;
        town.crash()?;
        town.start()?;
        check_keys(&mut town, &scene, stop)?;
        check_notes(&town, &scene, stop)?;
        town.crash()?;
        check_quiet(&mut town, stop)?;
    }
    Ok(())
}

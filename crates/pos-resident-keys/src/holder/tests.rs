//! The holder of one key file: its operations, its limits, failed writes and
//! crashes.

mod again;
mod bound;
mod copy;
mod file;
mod keys;
mod leave;
mod log;
mod place;
mod recovery;
mod restore;
mod restore_record;
mod session;
mod text;
mod unknown;

use std::fs::{self, Permissions};
use std::os::unix::fs::PermissionsExt as _;
use std::panic::{catch_unwind, resume_unwind, AssertUnwindSafe};

use pos_core::{
    EntityId, EventId, Hash, ResidentEndCauseV1, ResidentErasureClassV1, ResidentGrantRefV1,
    ResidentKeyAssignmentV1, ResidentKeyRowV1, ResidentKeyStateV1, ResidentStartActionsV1,
    ResidentStartFactsV1, TimelineId,
};
use pos_crypto::resident::keys::ResidentRecoveryKeyV1;
use tempfile::TempDir;
use ulid::Ulid;

use super::*;
use crate::{
    check_start, ResidentFileActionsV1, ResidentFilePlanV1, ResidentFileStateV1,
    ResidentPlaceAnswerV1, ResidentStartRefusalV1,
};

type TestResult = std::result::Result<(), Box<dyn std::error::Error>>;

const FILE_KEY: [u8; 32] = [0xc1; 32];
/// A finished start with nothing to say.
const SAID_NOTHING: ResidentStartDoneV1 = ResidentStartDoneV1 { record: None };
const STEPS: [Step; 6] = [
    Step::Created,
    Step::Written,
    Step::Synced,
    Step::Rechecked,
    Step::Renamed,
    Step::DirectorySynced,
];
const NOW: u64 = 1_800_000_000_000_000;
const DAY_MICROS: u64 = 86_400_000_000;
const ROOM: ResidentRoleV1 = ResidentRoleV1::RoomSpeech;
const MEMORY: ResidentRoleV1 = ResidentRoleV1::Memory;

fn now() -> WallTime {
    WallTime::from_micros(NOW)
}

fn days(count: u64) -> WallTime {
    WallTime::from_micros(NOW + count * DAY_MICROS)
}

fn state() -> std::io::Result<TempDir> {
    let directory = tempfile::tempdir()?;
    fs::set_permissions(directory.path(), Permissions::from_mode(0o700))?;
    Ok(directory)
}

fn config(directory: &TempDir) -> ResidentKeyConfigV1 {
    ResidentKeyConfigV1 {
        holder: ResidentHolderV1::Gateway,
        state_directory: directory.path().to_path_buf(),
        roles: vec![ROOM, MEMORY],
        second_place: None,
        other_directories: Vec::new(),
    }
}

fn file_key() -> Zeroizing<[u8; 32]> {
    Zeroizing::new(FILE_KEY)
}

/// The recovery key whose bytes are `fill` in X25519's clamped form.
fn recovery_key(fill: u8) -> std::result::Result<ResidentRecoveryKeyV1, ResidentErrorV1> {
    let mut bytes = [fill; 32];
    bytes[0] = 8;
    bytes[31] = 0x40;
    ResidentRecoveryKeyV1::from_bytes(bytes)
}

fn recovery() -> std::result::Result<ResidentRecoveryPublicKeyV1, ResidentErrorV1> {
    recovery_key(7).map(|key| key.public_key())
}

fn key_path(directory: &TempDir) -> PathBuf {
    directory.path().join("resident-keys.v1")
}

/// A plan that writes these into the key file and asks nothing of the store.
fn plan_of(holder: &ResidentKeyHolder, file: ResidentFileActionsV1) -> ResidentStartPlanV1 {
    let noted = ResidentNotedFileV1 {
        file_id: [0; 16],
        number: None,
    };
    ResidentStartPlanV1 {
        file: ResidentFilePlanV1 {
            file_id: holder.content.shared.file_id,
            number: holder.content.shared.number,
            actions: file,
        },
        store: ResidentStartActionsV1 {
            holder: ResidentHolderV1::Gateway,
            highest_time: WallTime::from_micros(0),
            destroyed: Vec::new(),
            lost: Vec::new(),
            withdrawn: Vec::new(),
            repeats: Vec::new(),
            file: ResidentFileNoteV1 {
                file: noted,
                logged_erasures: Vec::new(),
                logged_grants: Vec::new(),
            },
        },
        with_registry: Vec::new(),
        revoke: Vec::new(),
        askable: Vec::new(),
        repeated: Vec::new(),
    }
}

fn start(holder: &mut ResidentKeyHolder) -> Result<()> {
    holder.begin_start(plan_of(holder, ResidentFileActionsV1::default()), now())?;
    holder
        .finish_start()
        .map(|done| assert_eq!(done, SAID_NOTHING))
}

fn created(
    directory: &TempDir,
    backup: bool,
) -> std::result::Result<ResidentKeyHolder, Box<dyn std::error::Error>> {
    let recovery = if backup { Some(recovery()?) } else { None };
    let mut holder = ResidentKeyHolder::create(config(directory), file_key(), recovery)?;
    start(&mut holder)?;
    Ok(holder)
}

fn reopened(directory: &TempDir) -> Result<ResidentKeyHolder> {
    let mut holder = ResidentKeyHolder::open(config(directory), file_key())?;
    start(&mut holder)?;
    Ok(holder)
}

/// Makes keys, then takes one of a role and marks it as handed out.
fn handed_out(holder: &mut ResidentKeyHolder, role: ResidentRoleV1) -> Result<[u8; 16]> {
    holder.make_keys()?;
    let key_id = holder
        .take_ready(role)?
        .ok_or(ResidentKeyErrorV1::UnknownKey)?;
    holder.mark_handed_out(key_id)?;
    Ok(key_id)
}

fn room() -> EntityId {
    EntityId::from_ulid(Ulid::from_bytes([0x55; 16]))
}

fn person() -> EntityId {
    EntityId::from_ulid(Ulid::from_bytes([0x66; 16]))
}

fn retention(key_ids: Vec<[u8; 16]>) -> ResidentDeletionV1 {
    ResidentDeletionV1::RetentionEnded {
        room: room(),
        key_ids,
    }
}

fn permission(grant: u8, key_id: Option<[u8; 16]>) -> ResidentDeletionV1 {
    ResidentDeletionV1::PermissionEnded {
        room: room(),
        person: person(),
        key_id,
        grant_timeline: TimelineId::from_ulid(Ulid::from_bytes([0x88; 16])),
        grant_event: EventId::from_ulid(Ulid::from_bytes([grant; 16])),
        grant_digest: Hash::from_bytes([0xaa; 32]),
        cause: ResidentEndCauseV1::Revoked,
    }
}

fn erasure_of(
    request: u8,
    key_ids: Vec<[u8; 16]>,
    class: ResidentErasureClassV1,
) -> std::result::Result<ResidentDeletionV1, pos_core::ErasureErrorV1> {
    let erasure_id = Ulid::from_bytes([request; 16]);
    pos_core::local_erasure_request_v1(erasure_id).map(|request_digest| {
        ResidentDeletionV1::Erasure {
            person: person(),
            key_ids,
            erasure_id,
            request_digest,
            class,
        }
    })
}

fn erasure(
    request: u8,
    key_ids: Vec<[u8; 16]>,
) -> std::result::Result<ResidentDeletionV1, pos_core::ErasureErrorV1> {
    erasure_of(request, key_ids, ResidentErasureClassV1::PrivateSubjectData)
}

/// The facts with their keys and entries in one order, whatever the file's.
fn ordered(mut facts: ResidentFileFactsV1) -> ResidentFileFactsV1 {
    facts.keys.sort_by_key(|key| key.key_id);
    facts.log.sort_by_key(|fact| fact.entry.number);
    facts
}

/// So many key ids that an entry naming them passes every size bound.
fn countless(count: u32) -> Vec<[u8; 16]> {
    (1..=count)
        .map(|index| u128::from(index).to_be_bytes())
        .collect()
}

fn fail_at(wanted: Step, mut times: usize) -> Hook {
    Box::new(move |step| {
        if step == wanted && times > 0 {
            times -= 1;
            return Err(std::io::Error::other("injected"));
        }
        Ok(())
    })
}

fn crash_at(wanted: Step) -> Hook {
    Box::new(move |step| {
        if step == wanted {
            resume_unwind(Box::new("crash"));
        }
        Ok(())
    })
}

/// What a store with these rows knows.
fn store_with(keys: Vec<ResidentKeyRowV1>) -> ResidentStartFactsV1 {
    ResidentStartFactsV1 {
        keys,
        person_records: Vec::new(),
        files: Vec::new(),
        erasures: Vec::new(),
        ended_grants: Vec::new(),
        retentions: Vec::new(),
        log_grants: Vec::new(),
        withdrawn: Vec::new(),
        repeats: Vec::new(),
        highest_time: WallTime::from_micros(0),
        principal_actors: Vec::new(),
    }
}

fn row(
    key_id: [u8; 16],
    assignment: ResidentKeyAssignmentV1,
    state: ResidentKeyStateV1,
) -> ResidentKeyRowV1 {
    ResidentKeyRowV1 {
        key_id,
        assignment,
        kept_out_of_copy: false,
        state,
        lost: false,
        reason: None,
        highest_time_read: WallTime::from_micros(0),
    }
}

fn speech() -> ResidentKeyAssignmentV1 {
    ResidentKeyAssignmentV1::RoomSpeech { room: room() }
}

fn active(key_id: [u8; 16]) -> ResidentKeyRowV1 {
    row(key_id, speech(), ResidentKeyStateV1::Active)
}

fn noted(file_id: [u8; 16], number: u64) -> ResidentNotedFileV1 {
    ResidentNotedFileV1 {
        file_id,
        number: NonZeroU64::new(number),
    }
}

/// The start of a host: the check against the store, then both file steps.
fn host_starts(
    holder: &mut ResidentKeyHolder,
    store: &ResidentStartFactsV1,
    second_place: Option<ResidentPlaceAnswerV1>,
) -> std::result::Result<ResidentStartPlanV1, Box<dyn std::error::Error>> {
    let file = ResidentFileStateV1::Read(holder.facts());
    let plan = check_start(ResidentHolderV1::Gateway, &file, second_place, store)?
        .ok_or("nothing to start")?;
    let (plan, left) = holder.begin_start(plan, now())?;
    assert_eq!(left, ResidentStartLeftV1::default());
    assert_eq!(holder.finish_start()?, SAID_NOTHING);
    Ok(plan)
}

fn ids(facts: &ResidentFileFactsV1) -> Vec<[u8; 16]> {
    sorted(facts.keys.iter().map(|key| key.key_id).collect())
}

fn sorted(mut ids: Vec<[u8; 16]>) -> Vec<[u8; 16]> {
    ids.sort_unstable();
    ids
}

/// Whether the key file has no unfinished one beside it.
fn finished(directory: &TempDir) -> bool {
    !directory.path().join("resident-keys.v1.new").exists()
}

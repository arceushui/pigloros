//! The resident key types: what each assignment names, the codes of holders
//! and roles, and which ids and roles are refused.

use std::num::NonZeroU64;

use pos_core::{
    ensure_resident_id_v1, ensure_standalone_resident_role_v1, EntityId, ErasureReferenceV1,
    EventId, GatewayRevisionKeyV1, GatewayRevisionKindV1, Hash, KeyDestructionRequestV1,
    KeyIdentityV1, KeyRoleV1, ResidentDestructionReasonV1, ResidentEndCauseV1,
    ResidentEndedGrantV1, ResidentErasureClassV1, ResidentErasureIdentityV1, ResidentFileNoteV1,
    ResidentGrantRefV1, ResidentGrantStandingV1, ResidentHolderV1, ResidentKeyAssignmentV1,
    ResidentKeyRemovalErrorV1, ResidentKeyRowV1, ResidentKeyStateV1, ResidentKeyStoreErrorV1,
    ResidentLogGrantV1, ResidentLoggedErasureV1, ResidentNotedFileV1, ResidentPersonDestructionV1,
    ResidentPersonErasureStepV1, ResidentPersonKeyRemovalV1, ResidentPersonRecordStateV1,
    ResidentPersonRecordV1, ResidentPersonRowErrorV1, ResidentPersonRowKeyV1, ResidentRepeatNoteV1,
    ResidentRepeatV1, ResidentRetentionEndV1, ResidentRoleV1, ResidentStartActionsV1,
    ResidentStartFactsV1, ResidentStartQueryV1, ResidentStoredErasureV1, ResidentWithdrawnV1,
    TimelineId, WallTime,
};
use ulid::Ulid;

const fn entity(byte: u8) -> EntityId {
    EntityId::from_ulid(Ulid::from_bytes([byte; 16]))
}

const fn grant() -> ResidentGrantRefV1 {
    ResidentGrantRefV1 {
        timeline: TimelineId::from_ulid(Ulid::from_bytes([3; 16])),
        event: EventId::from_ulid(Ulid::from_bytes([4; 16])),
    }
}

#[test]
fn each_assignment_names_its_role_holder_room_person_and_grant() {
    let (room, person) = (entity(1), entity(2));
    let digest = Hash::from_bytes([5; 32]);
    let gateway = ResidentHolderV1::Gateway;
    let cases = [
        (
            ResidentKeyAssignmentV1::Provenance { room },
            ResidentRoleV1::Provenance,
            (ResidentHolderV1::Inference, Some(room), None, None),
        ),
        (
            ResidentKeyAssignmentV1::RoomSpeech { room },
            ResidentRoleV1::RoomSpeech,
            (gateway, Some(room), None, None),
        ),
        (
            ResidentKeyAssignmentV1::PersonSpeech { room, person },
            ResidentRoleV1::PersonSpeech,
            (gateway, Some(room), Some(person), None),
        ),
        (
            ResidentKeyAssignmentV1::Memory {
                room,
                person,
                grant: grant(),
                grant_digest: digest,
            },
            ResidentRoleV1::Memory,
            (gateway, Some(room), Some(person), Some((grant(), digest))),
        ),
        (
            ResidentKeyAssignmentV1::PersonData { person, epoch: 1 },
            ResidentRoleV1::PersonData,
            (gateway, None, Some(person), None),
        ),
    ];
    for (assignment, role, expected) in cases {
        assert_eq!(assignment.role(), role);
        assert_eq!(
            (
                assignment.holder(),
                assignment.room(),
                assignment.person(),
                assignment.grant()
            ),
            expected
        );
    }
}

#[test]
fn only_an_id_of_zeros_is_refused() {
    assert_eq!(
        ensure_resident_id_v1([0; 16]),
        Err(ResidentKeyStoreErrorV1::ZeroId)
    );
    let mut last_byte_set = [0; 16];
    last_byte_set[15] = 1;
    assert_eq!(ensure_resident_id_v1(last_byte_set), Ok(()));
}

#[test]
fn holders_and_roles_have_the_codes_of_the_key_file() {
    let holders = [ResidentHolderV1::Gateway, ResidentHolderV1::Inference];
    for (code, holder) in (0..).zip(holders) {
        assert_eq!(holder.code(), code);
        assert_eq!(ResidentHolderV1::from_code(u64::from(code)), Some(holder));
    }
    assert_eq!(ResidentHolderV1::from_code(2), None);
    let roles = [
        ResidentRoleV1::Provenance,
        ResidentRoleV1::RoomSpeech,
        ResidentRoleV1::PersonSpeech,
        ResidentRoleV1::Memory,
        ResidentRoleV1::PersonData,
    ];
    for (code, role) in (0..).zip(roles) {
        assert_eq!(role.code(), code);
        assert_eq!(ResidentRoleV1::from_code(u64::from(code)), Some(role));
    }
    assert_eq!(ResidentRoleV1::from_code(5), None);
}

#[test]
fn causes_and_classes_have_the_codes_of_the_deletion_log() {
    let causes = [ResidentEndCauseV1::Revoked, ResidentEndCauseV1::RanOut];
    for (code, cause) in (0..).zip(causes) {
        assert_eq!(cause.code(), code);
        assert_eq!(ResidentEndCauseV1::from_code(u64::from(code)), Some(cause));
    }
    assert_eq!(ResidentEndCauseV1::from_code(2), None);
    let classes = [
        ResidentErasureClassV1::PrivateSubjectData,
        ResidentErasureClassV1::ConsentedSharedData,
    ];
    for (code, class) in (0..).zip(classes) {
        assert_eq!(class.code(), code);
        assert_eq!(
            ResidentErasureClassV1::from_code(u64::from(code)),
            Some(class)
        );
    }
    assert_eq!(ResidentErasureClassV1::from_code(2), None);
}

#[test]
fn only_a_person_key_needs_the_key_registry() {
    assert_eq!(
        ensure_standalone_resident_role_v1(ResidentRoleV1::PersonData),
        Err(ResidentKeyStoreErrorV1::NeedsKeyRegistry)
    );
    for role in [
        ResidentRoleV1::Provenance,
        ResidentRoleV1::RoomSpeech,
        ResidentRoleV1::PersonSpeech,
        ResidentRoleV1::Memory,
    ] {
        assert_eq!(ensure_standalone_resident_role_v1(role), Ok(()));
    }
}

#[test]
fn a_person_destruction_names_its_reason_and_its_authorization() {
    let request = ErasureReferenceV1::from_digest([6; 32]);
    let digest = Hash::from_bytes([7; 32]);
    let erased = ResidentPersonDestructionV1::Erasure {
        request,
        authorization: digest,
    };
    assert_eq!(
        erased.reason(),
        ResidentDestructionReasonV1::Erasure(request)
    );
    assert_eq!(erased.authorization(), digest);
    let logged = ResidentPersonDestructionV1::LogEntry(digest);
    assert_eq!(
        logged.reason(),
        ResidentDestructionReasonV1::LogEntry(digest)
    );
    assert_eq!(logged.authorization(), digest);
}

#[test]
fn a_person_record_gives_its_rows_state_and_names_no_person_in_debug_text() {
    let digest = Hash::from_bytes([7; 32]);
    let states = [
        (
            ResidentPersonRecordStateV1::Active,
            ResidentKeyStateV1::Active,
        ),
        (
            ResidentPersonRecordStateV1::DestructionPending(digest),
            ResidentKeyStateV1::DestructionPending,
        ),
        (
            ResidentPersonRecordStateV1::Destroyed,
            ResidentKeyStateV1::Destroyed,
        ),
    ];
    for (state, expected) in states {
        assert_eq!(state.key_state(), expected);
    }
    let person = entity(2);
    let record = ResidentPersonRecordV1 {
        person: Some(person),
        epoch: 3,
        state: ResidentPersonRecordStateV1::Active,
    };
    assert_eq!(
        format!("{record:?}"),
        "ResidentPersonRecordV1 { epoch: 3, state: Active, .. }"
    );
}

#[test]
fn the_debug_forms_that_carry_an_authorization_digest_leave_it_out() {
    let digest = Hash::from_bytes([7; 32]);
    let request = ErasureReferenceV1::from_digest([6; 32]);
    let erasure = ResidentPersonDestructionV1::Erasure {
        request,
        authorization: digest,
    };
    let states = [
        ResidentPersonRecordStateV1::Active,
        ResidentPersonRecordStateV1::DestructionPending(digest),
        ResidentPersonRecordStateV1::Destroyed,
    ];
    assert_eq!(
        format!("{states:?}"),
        "[Active, DestructionPending(..), Destroyed]"
    );
    assert_eq!(format!("{erasure:?}"), "Erasure(..)");
    let logged = ResidentPersonDestructionV1::LogEntry(digest);
    assert_eq!(format!("{logged:?}"), "LogEntry(..)");
}

// Every record below holds these ids, so no form may show one.
const ROOM: EntityId = entity(1);
const PERSON: EntityId = entity(2);
const KEY_ID: [u8; 16] = [6; 16];
const TIME: WallTime = WallTime::from_micros(7);
const REQUEST: ErasureReferenceV1 = ErasureReferenceV1::from_digest([8; 32]);
const DIGEST: Hash = Hash::from_bytes([5; 32]);

const fn assignment() -> ResidentKeyAssignmentV1 {
    ResidentKeyAssignmentV1::Memory {
        room: ROOM,
        person: PERSON,
        grant: grant(),
        grant_digest: DIGEST,
    }
}

const fn row() -> ResidentKeyRowV1 {
    ResidentKeyRowV1 {
        key_id: KEY_ID,
        assignment: assignment(),
        kept_out_of_copy: true,
        state: ResidentKeyStateV1::DestructionPending,
        lost: false,
        reason: Some(ResidentDestructionReasonV1::RetentionEnding(ROOM)),
        highest_time_read: TIME,
    }
}

const fn noted() -> ResidentNotedFileV1 {
    ResidentNotedFileV1 {
        file_id: [9; 16],
        number: NonZeroU64::new(3),
    }
}

const fn logged() -> ResidentLoggedErasureV1 {
    ResidentLoggedErasureV1 {
        request: REQUEST,
        person: PERSON,
        time: TIME,
    }
}

const fn withdrawn() -> ResidentWithdrawnV1 {
    ResidentWithdrawnV1 {
        room: ROOM,
        person: PERSON,
        grant: grant(),
        grant_digest: DIGEST,
        time: TIME,
    }
}

const fn identity() -> ResidentErasureIdentityV1 {
    ResidentErasureIdentityV1 {
        request: REQUEST,
        erasure_id: Ulid::from_bytes([10; 16]),
        person: PERSON,
        class: ResidentErasureClassV1::PrivateSubjectData,
    }
}

const fn repeat_note() -> ResidentRepeatNoteV1 {
    ResidentRepeatNoteV1 {
        identity: identity(),
        time: TIME,
    }
}

fn repeat() -> ResidentRepeatV1 {
    ResidentRepeatV1 {
        note: repeat_note(),
        frozen_then: vec![REQUEST],
    }
}

const fn ended() -> ResidentEndedGrantV1 {
    ResidentEndedGrantV1 {
        grant: grant(),
        room: ROOM,
        person: PERSON,
        grant_digest: DIGEST,
        cause: ResidentEndCauseV1::RanOut,
        time: TIME,
        logged: true,
    }
}

fn retention() -> ResidentRetentionEndV1 {
    ResidentRetentionEndV1 {
        room: ROOM,
        time: TIME,
        keys: vec![KEY_ID, [11; 16]],
    }
}

fn file_note() -> ResidentFileNoteV1 {
    ResidentFileNoteV1 {
        file: noted(),
        logged_erasures: vec![logged()],
        logged_grants: vec![grant()],
    }
}

const fn log_grant() -> ResidentLogGrantV1 {
    ResidentLogGrantV1 {
        grant: grant(),
        digest: DIGEST,
    }
}

const FILE_FORM: &str =
    "ResidentFileNoteV1 { number: Some(3), logged_erasures: 1, logged_grants: 1, .. }";

const IDENTITY_FORM: &str = "ResidentErasureIdentityV1 { class: PrivateSubjectData, .. }";

#[test]
fn the_debug_form_of_a_record_shows_no_key_id_person_or_room() {
    for (shown, expected) in [
        (
            format!("{:?}", assignment()),
            "ResidentKeyAssignmentV1 { role: Memory, .. }",
        ),
        (
            format!("{:?}", row()),
            "ResidentKeyRowV1 { role: Memory, state: DestructionPending, .. }",
        ),
        (
            format!("{:?}", noted()),
            "ResidentNotedFileV1 { number: Some(3), .. }",
        ),
        (format!("{:?}", logged()), "ResidentLoggedErasureV1 { .. }"),
        (format!("{:?}", withdrawn()), "ResidentWithdrawnV1 { .. }"),
        (format!("{:?}", identity()), IDENTITY_FORM),
        (
            format!("{:?}", ended()),
            "ResidentEndedGrantV1 { cause: RanOut, logged: true, .. }",
        ),
        (
            format!("{:?}", retention()),
            "ResidentRetentionEndV1 { keys: 2, .. }",
        ),
        (format!("{:?}", file_note()), FILE_FORM),
        (format!("{:?}", grant()), "ResidentGrantRefV1 { .. }"),
        (format!("{:?}", log_grant()), "ResidentLogGrantV1 { .. }"),
    ] {
        assert_eq!(shown, expected);
    }
    assert_eq!(
        format!("{:?}", repeat()),
        format!(
            "ResidentRepeatV1 {{ note: ResidentRepeatNoteV1 {{ identity: {IDENTITY_FORM}, \
             time: {TIME:?} }}, frozen_then: 1, .. }}"
        )
    );
}

#[test]
fn the_debug_form_of_a_destruction_reason_names_only_its_kind() {
    for (reason, expected) in [
        (ResidentDestructionReasonV1::Erasure(REQUEST), "Erasure(..)"),
        (
            ResidentDestructionReasonV1::GrantEnding(grant()),
            "GrantEnding(..)",
        ),
        (
            ResidentDestructionReasonV1::RetentionEnding(ROOM),
            "RetentionEnding(..)",
        ),
        (
            ResidentDestructionReasonV1::LogEntry(DIGEST),
            "LogEntry(..)",
        ),
    ] {
        assert_eq!(format!("{reason:?}"), expected);
    }
}

#[test]
fn the_debug_form_of_a_start_query_shows_no_id_or_digest() {
    for (principal_grant, named) in [(Some(DIGEST), "true"), (None, "false")] {
        let query = ResidentStartQueryV1 {
            holder: ResidentHolderV1::Gateway,
            log_grants: vec![log_grant(); 2],
            principal_grant,
        };
        assert_eq!(
            format!("{query:?}"),
            format!(
                "ResidentStartQueryV1 {{ holder: Gateway, log_grants: 2, \
                 principal_grant: {named}, .. }}"
            )
        );
    }
}

#[test]
fn the_debug_forms_of_start_facts_and_actions_count_their_lists() {
    let facts = ResidentStartFactsV1 {
        keys: vec![row()],
        person_records: vec![
            ResidentPersonRecordV1 {
                person: Some(PERSON),
                epoch: 1,
                state: ResidentPersonRecordStateV1::Active,
            };
            5
        ],
        files: vec![noted(); 2],
        erasures: vec![ResidentStoredErasureV1 {
            identity: identity(),
            time: None,
            receipt: true,
            logged: false,
        }],
        ended_grants: vec![ended()],
        retentions: vec![retention()],
        log_grants: vec![ResidentGrantStandingV1::Given; 3],
        withdrawn: vec![withdrawn()],
        repeats: vec![repeat()],
        highest_time: TIME,
        principal_actors: vec![PERSON; 4],
    };
    assert_eq!(
        format!("{facts:?}"),
        "ResidentStartFactsV1 { keys: 1, person_records: 5, files: 2, erasures: 1, \
         ended_grants: 1, retentions: 1, log_grants: 3, withdrawn: 1, repeats: 1, \
         principal_actors: 4, .. }"
    );
    let actions = ResidentStartActionsV1 {
        holder: ResidentHolderV1::Gateway,
        highest_time: TIME,
        destroyed: vec![KEY_ID],
        lost: vec![KEY_ID; 2],
        withdrawn: vec![withdrawn(); 3],
        repeats: vec![repeat_note(); 4],
        file: file_note(),
    };
    assert_eq!(
        format!("{actions:?}"),
        format!(
            "ResidentStartActionsV1 {{ holder: Gateway, destroyed: 1, lost: 2, \
             withdrawn: 3, repeats: 4, file: {FILE_FORM}, .. }}"
        )
    );
}

#[test]
fn the_key_file_step_names_no_key_person_or_erasure_in_debug_text() {
    let removal = ResidentPersonKeyRemovalV1 {
        key_id: [5; 16],
        person: entity(2),
        erasure: None,
    };
    assert_eq!(format!("{removal:?}"), "ResidentPersonKeyRemovalV1 { .. }");
    let identity = KeyIdentityV1::new("subject:x", KeyRoleV1::SubjectDataEncryption, 1);
    let material = Hash::from_bytes([1; 32]);
    let step = ResidentPersonErasureStepV1 {
        removal,
        destruction: KeyDestructionRequestV1::new(identity, material, material),
    };
    assert_eq!(format!("{step:?}"), "ResidentPersonErasureStepV1 { .. }");
}

#[test]
fn a_person_row_key_names_no_id_in_debug_text() {
    let row = ResidentPersonRowKeyV1 {
        key_id: [5; 16],
        person: entity(2),
        epoch: 3,
        revision: GatewayRevisionKeyV1::new(
            GatewayRevisionKindV1::Preference,
            [4; 16],
            NonZeroU64::MIN,
        )
        .into(),
    };
    assert_eq!(
        format!("{row:?}"),
        "ResidentPersonRowKeyV1 { epoch: 3, .. }"
    );
}

#[test]
fn a_person_row_step_says_why_it_failed() {
    assert_eq!(
        ResidentPersonRowErrorV1::Refused.to_string(),
        "the person row is refused under its key"
    );
    assert_eq!(
        ResidentPersonRowErrorV1::Unavailable.to_string(),
        "the key file is unavailable"
    );
}

#[test]
fn a_refused_key_file_step_says_which_kind_it_is() {
    assert_eq!(
        ResidentKeyRemovalErrorV1::DoesNotFit.to_string(),
        "the deletion log entry does not fit the key file"
    );
    assert_eq!(
        ResidentKeyRemovalErrorV1::Unavailable.to_string(),
        "the key file is unavailable"
    );
}

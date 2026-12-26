//! The resident key types: what each assignment names, the codes of holders
//! and roles, and which ids and roles are refused.

use pos_core::{
    ensure_resident_id_v1, ensure_standalone_resident_role_v1, EntityId, ErasureReferenceV1,
    EventId, Hash, KeyDestructionRequestV1, KeyIdentityV1, KeyRoleV1, ResidentDestructionReasonV1,
    ResidentEndCauseV1, ResidentErasureClassV1, ResidentGrantRefV1, ResidentHolderV1,
    ResidentKeyAssignmentV1, ResidentKeyRemovalErrorV1, ResidentKeyStateV1,
    ResidentKeyStoreErrorV1, ResidentPersonDestructionV1, ResidentPersonErasureStepV1,
    ResidentPersonKeyRemovalV1, ResidentPersonRecordStateV1, ResidentPersonRecordV1,
    ResidentRoleV1, TimelineId,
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
    assert_eq!(
        format!("{erasure:?}"),
        format!("Erasure {{ request: {request:?}, .. }}")
    );
    let logged = ResidentPersonDestructionV1::LogEntry(digest);
    assert_eq!(format!("{logged:?}"), "LogEntry(..)");
    assert_eq!(format!("{:?}", logged.reason()), "LogEntry(..)");
    let reasons = [
        (erasure.reason(), format!("Erasure({request:?})")),
        (
            ResidentDestructionReasonV1::GrantEnding(grant()),
            format!("GrantEnding({:?})", grant()),
        ),
        (
            ResidentDestructionReasonV1::RetentionEnding(entity(1)),
            format!("RetentionEnding({:?})", entity(1)),
        ),
    ];
    for (reason, expected) in reasons {
        assert_eq!(format!("{reason:?}"), expected);
    }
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

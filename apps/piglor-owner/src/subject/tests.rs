use pos_core::{deletion_receipt, EntityId, Hash, KeyDestructionRequestV1, KeyRegistrationV1};

use super::*;
use crate::command::Command;
use crate::test_support::{Installed, TestResult};

#[test]
fn the_root_timeline_is_the_one_of_the_subject() -> TestResult {
    let fixture = Installed::new()?;
    let request = fixture.request(Command::Enroll, None);
    let mut env = fixture.env();
    let found = Session::with(&mut env, &request, |_, session| {
        root_timeline(session, fixture.subject)
    });
    assert!(found.is_ok());
    let stranger = Session::with(&mut env, &request, |_, session| {
        root_timeline(session, EntityId::new())
    });
    assert_eq!(stranger.err(), Some(CliError::SubjectUnavailable));
    Ok(())
}

#[test]
fn a_store_without_a_registry_has_no_reader_and_no_signer() -> TestResult {
    let fixture = Installed::new()?;
    let request = fixture.request(Command::Enroll, None);
    let mut env = fixture.env();
    let reading = Session::with(&mut env, &request, |_, session| {
        reader(session, fixture.subject).map(drop)
    });
    assert_eq!(reading, Err(CliError::RegistryRefused));
    let signing = Session::with(&mut env, &request, |_, session| {
        signer(session, fixture.subject).map(|signer| signer.epoch)
    });
    assert_eq!(signing, Err(CliError::RegistryRefused));
    Ok(())
}

#[test]
fn enrollment_registers_the_signing_key_for_the_reader_and_the_signer() -> TestResult {
    let fixture = Installed::enrolled()?;
    let request = fixture.request(Command::Enroll, None);
    let mut env = fixture.env();
    let reading = Session::with(&mut env, &request, |_, session| {
        reader(session, fixture.subject).map(drop)
    });
    assert_eq!(reading, Ok(()));
    let signing = Session::with(&mut env, &request, |_, session| {
        signer(session, fixture.subject).map(|signer| signer.epoch)
    });
    assert_eq!(signing, Ok(1));
    Ok(())
}

const ROLE: KeyRoleV1 = KeyRoleV1::SubjectDataEncryption;

fn owner() -> TestResult<OwnerIdV1> {
    Ok(OwnerIdV1::new(subject_owner_id(EntityId::new())?)?)
}

fn request_under(
    owner: OwnerIdV1,
    epoch: u8,
    authorization: Option<Hash>,
) -> KeyDestructionRequestV1 {
    let identity = KeyIdentityV1::new(owner, ROLE, u64::from(epoch));
    let material = Hash::from_bytes([epoch; 32]);
    KeyDestructionRequestV1::new(
        identity,
        material,
        authorization.unwrap_or_else(|| destroy_authorization_digest(&identity, &material)),
    )
}

fn request_of(owner: OwnerIdV1, epoch: u8) -> KeyDestructionRequestV1 {
    request_under(owner, epoch, None)
}

fn registry_of(owner: OwnerIdV1, epochs: &[u8]) -> TestResult<KeyRegistryStateV1> {
    let mut registry = KeyRegistryStateV1::new();
    for epoch in epochs {
        let request = request_of(owner, *epoch);
        registry.register_key(KeyRegistrationV1::new(
            request.identity,
            request.expected_material_digest,
            None,
        ))?;
    }
    Ok(registry)
}

fn destroy(
    registry: &mut KeyRegistryStateV1,
    owner: OwnerIdV1,
    begun: &[u8],
    finished: &[u8],
) -> TestResult {
    for epoch in begun {
        registry.begin_key_destruction(request_of(owner, *epoch))?;
    }
    for epoch in finished {
        let request = request_of(owner, *epoch);
        registry.complete_key_destruction(request, deletion_receipt(&request))?;
    }
    Ok(())
}

fn standing_after(epochs: &[u8], begun: &[u8], finished: &[u8]) -> TestResult<Standing> {
    let owner = owner()?;
    let mut registry = registry_of(owner, epochs)?;
    destroy(&mut registry, owner, begun, finished)?;
    Ok(Standing::of(&registry, &owner))
}

const fn standing_of(active: bool, retained: bool, pending: bool) -> Standing {
    Standing {
        active,
        retained,
        pending: if pending { Pending::Own } else { Pending::None },
    }
}

#[test]
fn a_registry_without_keys_has_no_standing() -> TestResult {
    let standing = standing_after(&[], &[], &[])?;
    assert_eq!(standing, Standing::default());
    Ok(())
}

#[test]
fn an_active_key_alone_is_active_only() -> TestResult {
    let standing = standing_after(&[1], &[], &[])?;
    assert_eq!(standing, standing_of(true, false, false));
    Ok(())
}

#[test]
fn an_older_live_key_beside_the_active_one_is_retained() -> TestResult {
    let standing = standing_after(&[1, 2], &[], &[])?;
    assert_eq!(standing, standing_of(true, true, false));
    Ok(())
}

#[test]
fn a_pending_key_alone_is_pending_only() -> TestResult {
    let standing = standing_after(&[1], &[1], &[])?;
    assert_eq!(standing, standing_of(false, false, true));
    Ok(())
}

#[test]
fn a_pending_key_beside_the_active_one_is_not_retained() -> TestResult {
    let standing = standing_after(&[1, 2], &[1], &[])?;
    assert_eq!(standing, standing_of(true, false, true));
    Ok(())
}

#[test]
fn a_pending_key_of_another_authorization_is_foreign() -> TestResult {
    let owner = owner()?;
    let mut registry = registry_of(owner, &[1, 2])?;
    registry.begin_key_destruction(request_under(owner, 1, Some(Hash::from_bytes([9; 32]))))?;
    registry.begin_key_destruction(request_of(owner, 2))?;
    let standing = Standing::of(&registry, &owner);
    assert_eq!(
        standing,
        Standing {
            pending: Pending::Foreign,
            ..Standing::default()
        }
    );
    Ok(())
}

#[test]
fn a_retained_key_remains_when_the_active_one_is_destroyed() -> TestResult {
    let standing = standing_after(&[1, 2], &[2], &[2])?;
    assert_eq!(standing, standing_of(false, true, false));
    Ok(())
}

#[test]
fn a_retained_key_and_a_pending_one_are_both_reported() -> TestResult {
    let standing = standing_after(&[1, 2, 3], &[3, 2], &[])?;
    assert_eq!(standing, standing_of(false, true, true));
    Ok(())
}

#[test]
fn destroyed_keys_leave_no_standing() -> TestResult {
    let standing = standing_after(&[1, 2], &[1, 2], &[1, 2])?;
    assert_eq!(standing, Standing::default());
    Ok(())
}

#[test]
fn another_owners_keys_are_not_counted() -> TestResult {
    let registry = registry_of(owner()?, &[1, 2])?;
    assert_eq!(Standing::of(&registry, &owner()?), Standing::default());
    Ok(())
}

const ENROLLED: Result<(), CliError> = Err(CliError::AlreadyEnrolled);
const RETRY: Result<(), CliError> = Err(CliError::DestructionRetryLater);
const NOT_ENROLLED: Result<(), CliError> = Err(CliError::NotEnrolled);

fn first(active: bool, retained: bool, pending: bool) -> Result<(), CliError> {
    standing_of(active, retained, pending).require_first_enrollment()
}

fn rotatable(active: bool, retained: bool, pending: bool) -> Result<(), CliError> {
    standing_of(active, retained, pending).require_active()
}

#[test]
fn enrollment_needs_a_subject_with_no_active_retained_or_pending_key() {
    assert_eq!(first(false, false, false), Ok(()));
    assert_eq!(first(true, false, false), ENROLLED);
    assert_eq!(first(false, true, false), ENROLLED);
    assert_eq!(first(true, true, true), ENROLLED);
    assert_eq!(first(false, true, true), ENROLLED);
    assert_eq!(first(false, false, true), RETRY);
}

#[test]
fn enrollment_refuses_a_foreign_pending_key_as_a_conflict_unless_a_key_is_live() {
    let foreign = |active, retained| Standing {
        active,
        retained,
        pending: Pending::Foreign,
    };
    assert_eq!(
        foreign(false, false).require_first_enrollment(),
        Err(CliError::DestructionConflict)
    );
    assert_eq!(foreign(true, false).require_first_enrollment(), ENROLLED);
    assert_eq!(foreign(false, true).require_first_enrollment(), ENROLLED);
}

#[test]
fn rotation_needs_an_active_key() {
    assert_eq!(rotatable(true, false, false), Ok(()));
    assert_eq!(rotatable(true, true, true), Ok(()));
    assert_eq!(rotatable(false, false, false), NOT_ENROLLED);
    assert_eq!(rotatable(false, true, false), NOT_ENROLLED);
    assert_eq!(rotatable(false, false, true), RETRY);
    assert_eq!(rotatable(false, true, true), RETRY);
}

#[test]
fn rotation_refuses_a_foreign_pending_key_as_a_conflict_unless_a_key_is_active() {
    let foreign = |active| Standing {
        active,
        pending: Pending::Foreign,
        ..Standing::default()
    };
    assert_eq!(
        foreign(false).require_active(),
        Err(CliError::DestructionConflict)
    );
    assert_eq!(foreign(true).require_active(), Ok(()));
}

#[test]
fn destruction_needs_a_subject_with_an_active_retained_or_pending_key() {
    let live = |active, retained, pending| standing_of(active, retained, pending).require_live();
    assert_eq!(live(true, false, false), Ok(()));
    assert_eq!(live(false, true, false), Ok(()));
    assert_eq!(live(false, false, true), Ok(()));
    assert_eq!(live(true, true, true), Ok(()));
    assert_eq!(live(false, false, false), NOT_ENROLLED);
}

#[test]
fn the_active_epoch_is_the_registered_active_data_key() -> TestResult {
    let fixture = Installed::enrolled()?;
    let request = fixture.request(Command::Rotate, None);
    let found = Session::with(&mut fixture.env(), &request, |_, session| {
        active_epoch(session, fixture.subject)
    });
    assert_eq!(found, Ok(1));
    let stranger = Session::with(&mut fixture.env(), &request, |_, session| {
        active_epoch(session, EntityId::new())
    });
    assert_eq!(stranger, Err(CliError::RegistryRefused));
    Ok(())
}

fn standing(fixture: &Installed, subject: EntityId, epoch: u64) -> Result<(), CliError> {
    let request = fixture.request(Command::ReadField, None);
    Session::with(&mut fixture.env(), &request, |_, session| {
        let (_, registry) = reader(session, fixture.subject)?;
        require_decryptable(&registry, subject, epoch)
    })
}

#[test]
fn only_a_registered_epoch_of_a_real_subject_may_decrypt() -> TestResult {
    let fixture = Installed::enrolled()?;
    assert_eq!(standing(&fixture, fixture.subject, 1), Ok(()));
    assert_eq!(
        standing(&fixture, fixture.subject, 9),
        Err(CliError::RegistryRefused)
    );
    let nil = EntityId::from_ulid(ulid::Ulid::nil());
    assert_eq!(standing(&fixture, nil, 1), Err(CliError::RegistryRefused));
    Ok(())
}

//! The host's revision and export seal ports over encrypted rows.

use std::error::Error;

use super::*;
use pos_core::{
    ErasedSubjectContentV1, ExportSealDraftV1, ExportSealErasureHostV1, ExportSealErrorV1,
    ExportSealStateV1, GatewayRevisionCommitV1, GatewayRevisionDraftV1, GatewayRevisionErrorV1,
    GatewayRevisionIdempotencyV1, GatewayRevisionKeyV1, GatewayRevisionKindV1,
    GatewayRevisionStateV1, PersonRowKeyV1, ResidentKeyFilePortV1, ResidentKeyRemovalErrorV1,
    ResidentPersonKeyRemovalV1, ResidentPersonRowErrorV1, ResidentPersonRowKeyV1,
    MAX_EXPORT_SEAL_BYTES,
};
use pos_crypto::person_record::PersonRowV1;
use zeroize::Zeroizing;

type TestResult = Result<(), Box<dyn Error>>;

/// A key file that seals nothing and refuses every row.
struct RefusingKeyFileV1;

impl ResidentKeyFilePortV1 for RefusingKeyFileV1 {
    fn remove_person_key(
        &self,
        _removal: &ResidentPersonKeyRemovalV1,
    ) -> Result<(), ResidentKeyRemovalErrorV1> {
        Err(ResidentKeyRemovalErrorV1::Unavailable)
    }

    fn seal_person_row(
        &self,
        _row: &ResidentPersonRowKeyV1,
        _content: &[u8],
    ) -> Result<Vec<u8>, ResidentPersonRowErrorV1> {
        Err(ResidentPersonRowErrorV1::Unavailable)
    }

    fn open_person_row(
        &self,
        _row: &ResidentPersonRowKeyV1,
        _sealed: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, ResidentPersonRowErrorV1> {
        Err(ResidentPersonRowErrorV1::Refused)
    }
}

/// A draft of `subject` for the resource and idempotency key `number`.
fn numbered_draft(
    subject: EntityId,
    number: u8,
) -> Result<GatewayRevisionDraftV1, GatewayRevisionErrorV1> {
    GatewayRevisionDraftV1::try_new(
        GatewayRevisionIdempotencyV1::new(
            [9; 16],
            GatewayRevisionKindV1::Preference,
            [number; 32],
            [3; 32],
        ),
        [number; 16],
        None,
        subject,
        [5; 32],
        vec![number; 4],
    )
}

fn numbered_key(number: u8) -> GatewayRevisionKeyV1 {
    GatewayRevisionKeyV1::new(
        GatewayRevisionKindV1::Preference,
        [number; 16],
        std::num::NonZeroU64::MIN,
    )
}

fn commit(
    host: &mut ErasureExecutionHostV1,
    draft: GatewayRevisionDraftV1,
) -> Result<Result<GatewayRevisionCommitV1, GatewayRevisionErrorV1>, Box<dyn Error>> {
    Ok(host
        .command_sender()?
        .with_gateway_revisions(|port| port.commit_gateway_revision(draft))?)
}

type Loaded = Result<Option<GatewayRevisionStateV1>, GatewayRevisionErrorV1>;

fn load(host: &mut ErasureExecutionHostV1, number: u8) -> Result<Loaded, Box<dyn Error>> {
    Ok(host
        .command_sender()?
        .with_gateway_revisions(|port| port.load_gateway_revision(numbered_key(number)))?)
}

fn looked_up(
    host: &mut ErasureExecutionHostV1,
    draft: &GatewayRevisionDraftV1,
) -> Result<Loaded, Box<dyn Error>> {
    Ok(host
        .command_sender()?
        .with_gateway_revisions(|port| port.gateway_revision_of_request(draft))?)
}

/// The content of a state that is present.
fn content(loaded: &Loaded) -> Option<&[u8]> {
    match loaded {
        Ok(Some(GatewayRevisionStateV1::Present(record))) => Some(record.content()),
        _ => None,
    }
}

const fn is_erased(loaded: &Loaded) -> bool {
    matches!(loaded, Ok(Some(GatewayRevisionStateV1::Erased(_))))
}

/// What the store itself holds at the revision of resource `number`.
fn stored(host: &ErasureExecutionHostV1, number: u8) -> Loaded {
    host.store
        .host_store_ref()
        .load_gateway_revision(numbered_key(number))
}

/// A host with a mode-bound store in which `subject` holds a person key.
fn keyed_host(subject: EntityId) -> Result<ErasureExecutionHostV1, Box<dyn Error>> {
    let mut host = mode_bound_gateway_host()?;
    host.assign_test_person_key(subject)?;
    Ok(host)
}

#[test]
fn the_store_holds_a_person_row_and_the_port_answers_its_content() -> TestResult {
    let subject = EntityId::new();
    let mut host = keyed_host(subject)?;
    let committed = commit(&mut host, numbered_draft(subject, 1)?)?;
    let Ok(GatewayRevisionCommitV1::Committed(record)) = committed else {
        return Err("the draft was not committed".into());
    };
    assert_eq!(record.content(), [1; 4]);

    let row = stored(&host, 1);
    let sealed = content(&row).ok_or("no stored row")?;
    let parsed = PersonRowV1::from_bytes(sealed)?;
    assert_eq!(
        (parsed.person_id(), parsed.revision(), parsed.epoch()),
        (subject, numbered_key(1).into(), 1)
    );
    assert_eq!(content(&load(&mut host, 1)?), Some([1; 4].as_slice()));

    let replayed = commit(&mut host, numbered_draft(subject, 1)?)?;
    assert!(matches!(
        replayed,
        Ok(GatewayRevisionCommitV1::Replayed(GatewayRevisionStateV1::Present(record)))
            if record.content() == [1; 4]
    ));
    assert_eq!(stored(&host, 1), row);
    Ok(())
}

#[test]
fn one_command_reads_two_peoples_revisions_under_their_own_keys() -> TestResult {
    let (first, second) = (EntityId::new(), EntityId::new());
    let mut host = keyed_host(first)?;
    host.assign_test_person_key(second)?;
    commit(&mut host, numbered_draft(first, 1)?)??;
    commit(&mut host, numbered_draft(second, 2)?)??;
    let loaded = host.command_sender()?.with_gateway_revisions(|port| {
        [1, 1, 2, 1].map(|number| port.load_gateway_revision(numbered_key(number)))
    })?;
    assert_eq!(
        loaded.each_ref().map(content),
        [[1; 4], [1; 4], [2; 4], [1; 4]]
            .each_ref()
            .map(|bytes| Some(bytes.as_slice()))
    );
    Ok(())
}

#[test]
fn the_port_opens_a_revision_for_its_own_subject_only() -> TestResult {
    let subject = EntityId::new();
    let mut host = keyed_host(subject)?;
    commit(&mut host, numbered_draft(subject, 1)?)??;
    let (own, other) = host.command_sender()?.with_gateway_revisions(|port| {
        (
            port.load_gateway_revision_of(numbered_key(1), subject),
            port.load_gateway_revision_of(numbered_key(1), EntityId::new()),
        )
    })?;
    assert_eq!(content(&own), Some([1; 4].as_slice()));
    assert_eq!(other, Ok(None));
    Ok(())
}

#[test]
fn a_new_revision_needs_an_active_person_key() -> TestResult {
    let mut host = mode_bound_gateway_host()?;
    let refused = commit(&mut host, numbered_draft(EntityId::new(), 1)?)?;
    assert_eq!(refused, Err(GatewayRevisionErrorV1::PersonKeyNotActive));
    assert_eq!(stored(&host, 1), Ok(None));
    Ok(())
}

#[test]
fn a_row_is_neither_written_nor_read_without_the_key_file() -> TestResult {
    let subject = EntityId::new();
    let mut host = keyed_host(subject)?;
    commit(&mut host, numbered_draft(subject, 1)?)??;
    host.resident_key_file = None;
    assert_eq!(
        commit(&mut host, numbered_draft(subject, 2)?)?,
        Err(GatewayRevisionErrorV1::PersonKeyNotActive)
    );
    assert_eq!(stored(&host, 2), Ok(None));
    assert_eq!(
        load(&mut host, 1)?,
        Err(GatewayRevisionErrorV1::Unavailable)
    );
    assert_eq!(
        commit(&mut host, numbered_draft(subject, 1)?)?,
        Err(GatewayRevisionErrorV1::Unavailable)
    );
    Ok(())
}

#[test]
fn a_key_file_refusal_fails_the_write_and_the_read() -> TestResult {
    let subject = EntityId::new();
    let mut host = keyed_host(subject)?;
    commit(&mut host, numbered_draft(subject, 1)?)??;
    host.bind_resident_key_file(Arc::new(RefusingKeyFileV1));
    assert_eq!(
        commit(&mut host, numbered_draft(subject, 2)?)?,
        Err(GatewayRevisionErrorV1::Unavailable)
    );
    assert_eq!(
        load(&mut host, 1)?,
        Err(GatewayRevisionErrorV1::InvalidRecord)
    );
    Ok(())
}

#[test]
fn a_row_under_a_key_that_is_not_active_reads_as_erased_and_is_still_erasable() -> TestResult {
    let subject = EntityId::new();
    let mut host = keyed_host(subject)?;
    commit(&mut host, numbered_draft(subject, 1)?)??;
    host.pend_test_person_key(subject)?;

    assert!(is_erased(&load(&mut host, 1)?));
    assert!(is_erased(&looked_up(
        &mut host,
        &numbered_draft(subject, 1)?
    )?));
    assert!(matches!(
        commit(&mut host, numbered_draft(subject, 1)?)?,
        Ok(GatewayRevisionCommitV1::Replayed(
            GatewayRevisionStateV1::Erased(_)
        ))
    ));
    assert_eq!(
        commit(&mut host, numbered_draft(subject, 2)?)?,
        Err(GatewayRevisionErrorV1::PersonKeyNotActive)
    );
    assert!(content(&stored(&host, 1)).is_some());

    let permit = pos_core::GatewayRevisionErasureHostV1::new().authorize_erasure(numbered_key(1));
    let erased = host
        .command_sender()?
        .with_gateway_revisions(|port| port.erase_gateway_revision(permit))?;
    assert!(matches!(erased, Ok(Some(_))));
    assert!(matches!(
        stored(&host, 1),
        Ok(Some(GatewayRevisionStateV1::Erased(_)))
    ));
    assert!(is_erased(&load(&mut host, 1)?));
    Ok(())
}

#[test]
fn a_row_under_a_destroyed_key_reads_as_erased() -> TestResult {
    let subject = EntityId::new();
    let mut host = keyed_host(subject)?;
    commit(&mut host, numbered_draft(subject, 1)?)??;
    host.destroy_test_person_key(subject)?;

    assert!(is_erased(&load(&mut host, 1)?));
    let key = host
        .store
        .host_store()
        .resident_key_store()
        .resident_key(subject.inner().to_bytes())?;
    assert_eq!(
        key.map(|row| row.state),
        Some(pos_core::ResidentKeyStateV1::Destroyed)
    );
    Ok(())
}

#[test]
fn a_recorded_request_is_looked_up_for_its_own_subject_only() -> TestResult {
    let subject = EntityId::new();
    let mut host = keyed_host(subject)?;
    assert_eq!(
        looked_up(&mut host, &numbered_draft(subject, 1)?)?,
        Ok(None)
    );
    commit(&mut host, numbered_draft(subject, 1)?)??;
    assert_eq!(
        content(&looked_up(&mut host, &numbered_draft(subject, 1)?)?),
        Some([1; 4].as_slice())
    );
    assert!(is_erased(&looked_up(
        &mut host,
        &numbered_draft(EntityId::new(), 1)?
    )?));
    Ok(())
}

#[test]
fn a_frozen_subject_has_no_recorded_request_to_look_up() -> TestResult {
    let (mut host, actor) = host_fenced_after_a_commit(true)?;
    assert_eq!(
        looked_up(&mut host, &revision_draft(actor)?)?,
        Err(GatewayRevisionErrorV1::SubjectFrozen)
    );
    Ok(())
}

#[test]
fn the_test_key_file_removes_every_key_it_is_asked_to() -> TestResult {
    let subject = EntityId::new();
    let mut host = keyed_host(subject)?;
    let removal = ResidentPersonKeyRemovalV1 {
        key_id: subject.inner().to_bytes(),
        person: subject,
        erasure: None,
    };
    let key_file = host.resident_key_file.take().ok_or("no key file")?;
    assert_eq!(key_file.remove_person_key(&removal), Ok(()));
    Ok(())
}

const SEAL: [u8; 16] = [7; 16];

type Sealed = Result<(), ExportSealErrorV1>;
type LoadedSeal = Result<Option<ExportSealStateV1>, ExportSealErrorV1>;

fn commit_seal(
    host: &mut ErasureExecutionHostV1,
    subject: EntityId,
    content: Vec<u8>,
) -> Result<Sealed, Box<dyn Error>> {
    let draft = ExportSealDraftV1::try_new(SEAL, subject, content)?;
    Ok(host
        .command_sender()?
        .with_export_seals(|port| port.commit_export_seal(draft))?)
}

fn load_seal(
    host: &mut ErasureExecutionHostV1,
    subject: EntityId,
) -> Result<LoadedSeal, Box<dyn Error>> {
    Ok(host
        .command_sender()?
        .with_export_seals(|port| port.load_export_seal_of(SEAL, subject))?)
}

/// What the store itself holds at the seal.
fn stored_seal(host: &ErasureExecutionHostV1, subject: EntityId) -> LoadedSeal {
    host.store
        .host_store_ref()
        .load_export_seal_of(SEAL, subject)
}

fn present(content: &[u8]) -> ExportSealStateV1 {
    ExportSealStateV1::Present(content.to_vec().into())
}

#[test]
fn the_store_holds_a_seal_as_a_person_row_and_the_port_answers_its_content() -> TestResult {
    let subject = EntityId::new();
    let mut host = keyed_host(subject)?;
    assert_eq!(commit_seal(&mut host, subject, vec![1, 2, 3])?, Ok(()));
    let Ok(Some(ExportSealStateV1::Present(sealed))) = stored_seal(&host, subject) else {
        return Err("no stored seal".into());
    };
    let parsed = PersonRowV1::from_bytes(&sealed)?;
    assert_eq!(
        (parsed.person_id(), parsed.revision(), parsed.epoch()),
        (subject, PersonRowKeyV1::ExportSeal(SEAL), 1)
    );
    assert_eq!(
        load_seal(&mut host, subject)?,
        Ok(Some(present(&[1, 2, 3])))
    );
    assert_eq!(load_seal(&mut host, EntityId::new())?, Ok(None));

    let permit = ExportSealErasureHostV1::new().authorize_erasure(SEAL);
    let (listed, erased) = host.command_sender()?.with_export_seals(|port| {
        (
            port.export_seals_of_subject(subject, 8),
            port.erase_subject_content(Vec::new(), vec![permit]),
        )
    })?;
    assert_eq!(listed, Ok(vec![SEAL]));
    let taken = ErasedSubjectContentV1 {
        revisions: Vec::new(),
        seals: vec![true],
    };
    assert_eq!(erased, Ok(taken));
    assert_eq!(
        load_seal(&mut host, subject)?,
        Ok(Some(ExportSealStateV1::Erased))
    );
    Ok(())
}

#[test]
fn a_seal_takes_content_up_to_its_bound() -> TestResult {
    let subject = EntityId::new();
    let mut host = keyed_host(subject)?;
    assert_eq!(
        commit_seal(&mut host, subject, vec![0; MAX_EXPORT_SEAL_BYTES + 1])?,
        Err(ExportSealErrorV1::InvalidRecord)
    );
    assert_eq!(stored_seal(&host, subject), Ok(None));
    let largest = vec![0; MAX_EXPORT_SEAL_BYTES];
    assert_eq!(commit_seal(&mut host, subject, largest.clone())?, Ok(()));
    assert_eq!(load_seal(&mut host, subject)?, Ok(Some(present(&largest))));
    Ok(())
}

#[test]
fn a_seal_needs_an_active_person_key_and_reads_as_erased_without_one() -> TestResult {
    let subject = EntityId::new();
    let not_active = Err(ExportSealErrorV1::PersonKeyNotActive);
    let mut host = mode_bound_gateway_host()?;
    assert_eq!(commit_seal(&mut host, subject, vec![1])?, not_active);
    host.assign_test_person_key(subject)?;
    assert_eq!(commit_seal(&mut host, subject, vec![1])?, Ok(()));
    host.pend_test_person_key(subject)?;
    assert_eq!(
        load_seal(&mut host, subject)?,
        Ok(Some(ExportSealStateV1::Erased))
    );
    assert!(matches!(
        stored_seal(&host, subject),
        Ok(Some(ExportSealStateV1::Present(_)))
    ));
    Ok(())
}

#[test]
fn a_seal_the_key_file_cannot_serve_is_unavailable_and_never_erased() -> TestResult {
    let subject = EntityId::new();
    let mut host = keyed_host(subject)?;
    assert_eq!(commit_seal(&mut host, subject, vec![1])?, Ok(()));
    host.resident_key_file = None;
    assert_eq!(
        load_seal(&mut host, subject)?,
        Err(ExportSealErrorV1::Unavailable)
    );
    assert_eq!(
        commit_seal(&mut host, subject, vec![1])?,
        Err(ExportSealErrorV1::PersonKeyNotActive)
    );
    host.bind_resident_key_file(Arc::new(RefusingKeyFileV1));
    assert_eq!(
        load_seal(&mut host, subject)?,
        Err(ExportSealErrorV1::InvalidRecord)
    );
    assert_eq!(
        commit_seal(&mut host, subject, vec![1])?,
        Err(ExportSealErrorV1::Unavailable)
    );
    Ok(())
}

#[test]
fn a_seal_commit_is_fenced_as_a_revision_commit_is() -> TestResult {
    for (holds, refused) in [
        (true, ExportSealErrorV1::SubjectFrozen),
        (false, ExportSealErrorV1::Unavailable),
    ] {
        let (mut host, actor) = host_fenced_after_a_commit(holds)?;
        assert_eq!(commit_seal(&mut host, actor, vec![1])?, Err(refused));
        assert_eq!(stored_seal(&host, actor), Ok(None));
    }
    Ok(())
}

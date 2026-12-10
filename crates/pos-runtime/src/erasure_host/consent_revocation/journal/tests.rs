use super::{ConsentRevocationJournalV1, GatewayRevocationSignerV1};
use crate::ErasureExecutionHostV1;
use pos_core::{
    AppendDedupScope, CanonicalBytes, ConsentAuthority, ConsentAuthorityOriginV1,
    ConsentLeaseGenerationV1, CoreError, EntityId, ErasureHostErrorV1, ErasureRecoveryLimitsV1,
    ErasureReferenceV1, EventDraft, Hash, KeyIdentityV1, KeyRoleV1, Kind, PublicKey, TimelineId,
};
use pos_store::sqlite::consent_revocation_types::{
    ConsentAuthorityErrorV1, ConsentRevocationJournalErrorV1 as Refusal,
    ConsentRevocationOperationIdV1, ConsentRevocationPublishedStateV1, ConsentRevocationRequestV1,
};
use pos_store::sqlite::consent_revocation_writers::ConsentRevocationAppendRequestV1;
use pos_store::{memory::MemoryStore, sqlite::SqliteStore, StoreConfig};
use std::time::Duration;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const FENCED: Refusal = Refusal::Authority(ConsentAuthorityErrorV1::LeaseFenced);
const PLANTED: [u8; 16] = [7; 16];

fn no_sleep(_: Duration) {}

fn generation(value: u64) -> Result<ConsentLeaseGenerationV1, Box<dyn std::error::Error>> {
    Ok(ConsentLeaseGenerationV1::new(value).ok_or("zero generation")?)
}

fn request() -> ConsentRevocationRequestV1 {
    ConsentRevocationRequestV1 {
        timeline: TimelineId::new(),
        subject_id: EntityId::new(),
        grantee_id: EntityId::new(),
        grant_seq: 1,
    }
}

fn path_of(directory: &tempfile::TempDir) -> Result<String, Box<dyn std::error::Error>> {
    let path = directory.path().join("journal.sqlite");
    Ok(path.to_str().ok_or("non-UTF-8 path")?.to_owned())
}

fn prepared(
    pending: Option<&ConsentRevocationRequestV1>,
) -> Result<(tempfile::TempDir, String), Box<dyn std::error::Error>> {
    let directory = tempfile::tempdir()?;
    let path = path_of(&directory)?;
    SqliteStore::open(&path)?.plant_consent_lease_generation_for_test(3)?;
    if let Some(request) = pending {
        rusqlite::Connection::open(&path)?.execute(
            "INSERT INTO consent_revocation_journal
             (journal_seq, operation_id, generation, timeline_id, subject_id, grantee_id,
              grant_seq, requested_fence, binding_digest, state)
             VALUES (1, ?1, 2, ?2, ?3, ?4, 1, 2, zeroblob(32), 1)",
            rusqlite::params![
                PLANTED.as_slice(),
                request.timeline.to_string(),
                request.subject_id.to_string(),
                request.grantee_id.to_string()
            ],
        )?;
    }
    Ok((directory, path))
}

fn sqlite_host(path: String) -> Result<ErasureExecutionHostV1, Box<dyn std::error::Error>> {
    Ok(ErasureExecutionHostV1::open_verified_empty(
        StoreConfig::Sqlite { path },
        ErasureRecoveryLimitsV1::compiled_maximum(),
    )?)
}

fn journal_of(
    host: &mut ErasureExecutionHostV1,
) -> Result<ConsentRevocationJournalV1<'_>, Box<dyn std::error::Error>> {
    Ok(host
        .command_sender()?
        .consent_revocation_journal()?
        .ok_or("no journal")?)
}

fn signer() -> GatewayRevocationSignerV1 {
    GatewayRevocationSignerV1::new(
        KeyIdentityV1::new("gateway", KeyRoleV1::TimelineIntegritySigning, 1),
        Hash::from_bytes([1; 32]),
        PublicKey::from_bytes([2; 32]),
        |_, _, _| Err(CoreError::Storage("unused".to_owned())),
    )
}

fn append_request() -> Result<ConsentRevocationAppendRequestV1, Box<dyn std::error::Error>> {
    Ok(ConsentRevocationAppendRequestV1 {
        timeline: TimelineId::new(),
        draft: EventDraft::new(
            EntityId::new(),
            Kind::new("consent.revoked.v1"),
            CanonicalBytes::from_vec(Vec::new()),
        ),
        permit: ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared)
            .serving_append_permit()?,
        cleanup_scope: AppendDedupScope::from_keyed_hash([0; 32]),
        operation_id: ConsentRevocationOperationIdV1::fresh(),
    })
}

#[test]
fn a_memory_store_has_no_journal() -> TestResult {
    let mut host = ErasureExecutionHostV1::recover_verified_empty(
        Box::new(MemoryStore::new().without_erasure_gate()),
        4,
    )?;
    assert!(host
        .command_sender()?
        .consent_revocation_journal()?
        .is_none());
    Ok(())
}

#[test]
fn a_stale_sender_has_no_journal() -> TestResult {
    let (_directory, path) = prepared(None)?;
    let mut host = sqlite_host(path)?;
    let mut sender = host.command_sender()?;
    sender.generation = ErasureReferenceV1::from_digest([1; 32]);
    assert_eq!(
        sender.consent_revocation_journal().err(),
        Some(ErasureHostErrorV1::StaleGeneration)
    );
    Ok(())
}

#[test]
fn the_sqlite_journal_fences_the_intent_and_the_readback_by_generation() -> TestResult {
    let (_directory, path) = prepared(None)?;
    let mut host = sqlite_host(path)?;
    let journal = journal_of(&mut host)?;
    let absent = ConsentRevocationPublishedStateV1::Absent;
    assert_eq!(journal.verify(generation(3)?, &mut no_sleep), Ok(()));
    assert_eq!(journal.verify(generation(4)?, &mut no_sleep), Err(FENCED));
    assert_eq!(
        journal.begin_intent(&request(), generation(3)?, absent, &mut no_sleep),
        Err(Refusal::NoConsent)
    );
    assert_eq!(
        journal.begin_intent(&request(), generation(4)?, absent, &mut no_sleep),
        Err(FENCED)
    );
    Ok(())
}

#[test]
fn restamping_returns_the_planted_pending_operation_and_fences_the_generation() -> TestResult {
    let planted = request();
    let (_directory, path) = prepared(Some(&planted))?;
    let mut host = sqlite_host(path)?;
    let journal = journal_of(&mut host)?;
    let operation = ConsentRevocationOperationIdV1::from_bytes(PLANTED);
    assert_eq!(journal.pending_row(operation), Ok((planted, 2)));
    assert_eq!(
        journal.restamp_pending(generation(4)?, &mut no_sleep),
        Err(FENCED)
    );
    assert_eq!(
        journal.restamp_pending(generation(3)?, &mut no_sleep),
        Ok(Some(operation))
    );
    Ok(())
}

#[test]
fn an_append_needs_the_installed_signer_before_it_reaches_the_store() -> TestResult {
    let (_directory, path) = prepared(None)?;
    let mut host = sqlite_host(path)?;
    let unsigned = journal_of(&mut host)?.append(&append_request()?, generation(3)?, &mut no_sleep);
    assert_eq!(unsigned, Err(Refusal::SigningIdentityUnavailable));
    host.install_consent_revocation_signer(signer());
    let signed = journal_of(&mut host)?.append(&append_request()?, generation(3)?, &mut no_sleep);
    assert_eq!(signed, Err(FENCED));
    Ok(())
}

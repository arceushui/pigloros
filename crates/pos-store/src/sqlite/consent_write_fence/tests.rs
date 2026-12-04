#![cfg(any(test, feature = "test-support"))]
//! The lease generation fence of a Gateway consent append.

use std::sync::Arc;

use pos_core::{
    ConsentAppendPermit, ConsentAuthority, ConsentAuthorityErrorV1, ConsentAuthorityOriginV1,
    ConsentGrantedV1, ConsentLeaseGenerationV1, CoreError, EntityId, ErasureContainmentGateV1,
    EventDraft, EventStore, Kind, TimelineId, EVENT_TYPE_CONSENT_GRANTED_V1, MODALITY_LOCATION,
};

use crate::sqlite::SqliteStore;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn permit_at(generation: u64) -> Result<ConsentAppendPermit, Box<dyn std::error::Error>> {
    let generation = ConsentLeaseGenerationV1::new(generation).ok_or("zero generation")?;
    Ok(
        ConsentAuthority::new(ConsentAuthorityOriginV1::Leased(generation))
            .serving_append_permit()?,
    )
}

fn grant_draft() -> Result<EventDraft, Box<dyn std::error::Error>> {
    let subject = EntityId::new();
    let grant = ConsentGrantedV1 {
        subject_id: subject,
        grantee_id: EntityId::new(),
        purpose: "write-fence".to_owned(),
        modalities: MODALITY_LOCATION,
        min_geo_resolution: 1,
        fork_permitted: false,
        export_permitted: false,
        retention_days: 0,
        expiry_secs: 0,
        grant_seq: 1,
    };
    Ok(EventDraft::new(
        subject,
        Kind::new(EVENT_TYPE_CONSENT_GRANTED_V1),
        grant.encode()?,
    ))
}

fn open_store() -> Result<SqliteStore, Box<dyn std::error::Error>> {
    let mut store = SqliteStore::open_in_memory()?;
    store.bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open()))?;
    Ok(store)
}

fn seed_generation(
    store: &SqliteStore,
    stored: Option<i64>,
) -> Result<(), Box<dyn std::error::Error>> {
    if let Some(generation) = stored {
        store.conn.execute(
            "INSERT INTO gateway_consent_lease (singleton, format_version, generation)
             VALUES (1, 1, ?1)",
            [generation],
        )?;
    }
    Ok(())
}

fn bound_store(
    permit: ConsentAppendPermit,
    stored: Option<i64>,
) -> Result<(SqliteStore, TimelineId), Box<dyn std::error::Error>> {
    let mut store = open_store()?;
    seed_generation(&store, stored)?;
    store.bind_leased_consent_authority(permit)?;
    let timeline = store.create_timeline("write-fence")?.id();
    Ok((store, timeline))
}

fn append(
    store: &mut SqliteStore,
    timeline: TimelineId,
    permit: ConsentAppendPermit,
) -> Result<Option<Vec<pos_core::Event>>, CoreError> {
    let draft = grant_draft().map_err(|error| CoreError::Storage(error.to_string()))?;
    store.append_consent_bounded(timeline, &[draft], permit, 10)
}

fn is_fenced(result: &Result<Option<Vec<pos_core::Event>>, CoreError>) -> bool {
    matches!(
        result,
        Err(CoreError::ConsentAuthority(
            ConsentAuthorityErrorV1::LeaseFenced
        ))
    )
}

#[test]
fn a_current_generation_commits_the_consent_append() -> TestResult {
    let permit = permit_at(3)?;
    let (mut store, timeline) = bound_store(permit, Some(3))?;
    let committed = append(&mut store, timeline, permit)?;
    assert_eq!(committed.map(|events| events.len()), Some(1));
    assert!(store.conn.is_autocommit());
    Ok(())
}

#[test]
fn a_different_generation_refuses_and_commits_nothing() -> TestResult {
    for stored in [2, 4] {
        let permit = permit_at(3)?;
        let (mut store, timeline) = bound_store(permit, Some(stored))?;
        assert!(is_fenced(&append(&mut store, timeline, permit)));
        assert!(store.conn.is_autocommit());
        assert!(store.read(timeline, pos_core::SeqRange::all())?.is_empty());
    }
    Ok(())
}

#[test]
fn a_missing_generation_row_refuses() -> TestResult {
    let permit = permit_at(1)?;
    let (mut store, timeline) = bound_store(permit, None)?;
    assert!(is_fenced(&append(&mut store, timeline, permit)));
    Ok(())
}

#[test]
fn an_unshared_permit_appends_without_a_lease_row() -> TestResult {
    let mut store = SqliteStore::open_in_memory()?;
    let permit =
        ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared).serving_append_permit()?;
    store.bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open()))?;
    store.bind_consent_authority(permit)?;
    let timeline = store.create_timeline("write-fence-unshared")?.id();
    let committed = append(&mut store, timeline, permit)?;
    assert_eq!(committed.map(|events| events.len()), Some(1));
    Ok(())
}

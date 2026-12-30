//! What the memory store does with a damaged key row, an owner without a key
//! epoch and the owner of the consent Timeline.

use std::error::Error;
use std::sync::Arc;

use pos_core::store::SeqRange;
use pos_core::{
    CanonicalBytes, ConsentAuthority, ConsentAuthorityOriginV1, CoreError, EntityId,
    ErasureContainmentGateV1, EventDraft, EventStore, Kind, Seq, TimelineMeta,
};

use super::MemoryStore;
use crate::resident_keys::{ResidentRecordsV1, KEY};

type TestResult = Result<(), Box<dyn Error>>;

fn open() -> Result<MemoryStore, CoreError> {
    let mut store = MemoryStore::new();
    store.bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open()))?;
    Ok(store)
}

fn note() -> EventDraft {
    EventDraft::new(
        EntityId::new(),
        Kind::new("note.kept"),
        CanonicalBytes::from_vec(b"secret".to_vec()),
    )
}

#[test]
fn a_damaged_key_row_refuses_what_needs_the_key() -> TestResult {
    let mut store = open()?;
    let person = EntityId::new();
    let root = store
        .create_timeline_with_meta(TimelineMeta::root_owned("owned", person))?
        .id();
    store.append(root, &[note()])?;
    store.resident_records.put(KEY, &[1], &[0])?;
    let meta = TimelineMeta::root_owned("late", person);
    for refused in [
        store.create_timeline_with_meta(meta).map(drop),
        store.fork(root, Seq::from_u64(1), "child").map(drop),
        store.append(root, &[note()]).map(drop),
        store.read(root, SeqRange::all()).map(drop),
        store.list_timelines().map(drop),
        store.person_key_epochs().map(drop),
    ] {
        assert!(matches!(refused, Err(CoreError::Storage(_))), "{refused:?}");
    }
    assert_eq!(store.timelines.len(), 1);
    Ok(())
}

#[test]
fn an_owner_without_a_key_epoch_is_refused() -> TestResult {
    let mut store = open()?;
    let clear = store.create_timeline("clear")?.id();
    store.append(clear, &[note()])?;
    let state = store.timelines.get_mut(&clear).ok_or("no Timeline")?;
    state.timeline.meta.owner = Some(EntityId::new());
    let refused = store.read(clear, SeqRange::all());
    assert!(
        matches!(&refused, Err(CoreError::Storage(message))
            if message == "an owned Timeline has no key epoch"),
        "{refused:?}"
    );
    Ok(())
}

#[test]
fn the_consent_timeline_takes_an_owner_and_stays_readable() -> TestResult {
    let mut store = open()?;
    let authority = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
    let permit = authority.serving_append_permit()?;
    store.bind_consent_authority(permit)?;
    let consent = pos_core::local_principal_consent_timeline();
    store.create_timeline_with_meta(TimelineMeta {
        id: consent,
        ..TimelineMeta::root("consents")
    })?;
    let subject = EntityId::new();
    for fence_seq in [1, 2] {
        let revocation = pos_core::ConsentRevokedV1 {
            subject_id: subject,
            grantee_id: EntityId::new(),
            grant_seq: 1,
            fence_seq,
        };
        let draft = EventDraft::new(
            subject,
            Kind::new(pos_core::EVENT_TYPE_CONSENT_REVOKED_V1),
            revocation.encode()?,
        );
        let drafts = [draft];
        store.append_bounded_with_boundary(consent, &drafts, u64::MAX, true, Some(permit), None)?;
    }
    let owner = store
        .get_timeline(consent)?
        .and_then(|found| found.meta.owner);
    assert_eq!(owner, Some(subject));
    assert_eq!(store.read(consent, SeqRange::all())?.len(), 2);
    Ok(())
}

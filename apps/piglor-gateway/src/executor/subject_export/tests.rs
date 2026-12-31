//! The Subject Export store commands on a bound in-memory host (ADR-142 S2
//! test plan). The fixtures are shared with the Gateway-level tests of
//! [`crate::subject_export`].

use std::{cell::Cell, fmt::Debug, io::Write};

use pos_core::{
    geo_admission::{GeoLocationAdmissionInputV1, GeoLocationAdmissionRequestV1},
    ErasureContainmentGateV1, ErasureRecoveryLimitsV1, ErasureReferenceV1, ErasureReplayClaimV1,
    EventStore, GatewayModeBindingHostV1, GatewayModeProfileRefV1, GatewayRevisionBlindV1,
    GatewayRevisionKindV1, GatewayRevisionStateV1, GatewayRevisionTombstoneV1,
    GeoLocationAdmissionFenceV1, Hash, KeyIdentityV1, KeyRegistrationV1, KeyRegistryStateV1,
    KeyRoleV1, OwnTracksEnrollmentRequestV1, OwnTracksEnrollmentStore, PublicKey, Signature,
    TimelineEventEnvelopeInputV1, TimelineEventEnvelopeV1, WallTime,
};
use pos_crypto::{
    key_roles::{
        sign_timeline_event_for_registered_role, verify_timeline_event_for_role, SigningKeyMaterial,
    },
    signing::verifying_key_from_public_key,
};
use pos_runtime::{
    decode_export_ensemble_member_v1, decode_export_events_member_v1, decode_export_manifest_v2,
    decode_export_revision_member_v1, export_claim_entity_v1, subject_export_claim_key_v1,
    ErasureCoordinatorCompositionV1, ExportEnsembleWithheldV1, ExportWithheldReasonV1,
    PreviewRevisionRefV1, SubjectExportLifecycleV1, EXPORT_READ_CHUNK_EVENTS_V1,
    MAX_EXPORT_MEMBER_BYTES_V1,
};
use pos_store::{memory::MemoryStore, sqlite::SqliteStore, StoreConfig};
use serde::Serialize;
use ulid::Ulid;

use super::*;
use crate::host_timelines::actor_results_root;
use crate::{
    executor::counterfactual::records::{
        ConditionV1, CounterfactualClaimV1, EnsembleConditionPlanV1, EnsembleForkRequestV1,
        EnsemblePlanRecordV1, EnsembleRequestV1, EnsembleResultRecordV1, FailureV1,
        ForkProvenanceV1, ForkRequestV1, InterventionRequestV1, MeasuresOutcomeV1, MemberLabelsV1,
        MemberStateV1, ParentCutV1, PeopleAfterCutV1, ReissueContentModeV1, ReplayTierV1,
        RequestedClaimV1, ResultConditionV1, ResultMemberV1,
    },
    executor::decision_preview::tests::{erase, raw_revision},
    host_timelines::HostTimelinesV1,
    mode_profile::{
        bind_test_store, test_attach_host, test_binding, test_bound_host, GatewayModeProfileIdV1,
    },
    revision::{GatewayRevisionFamilyV1, OptionSpecFamily, PreferenceFamily},
    startup::{open_recovered_erasure_host, GatewayHostStoreV1},
};

/// The Principal of every fixture claim.
pub(crate) const PRINCIPAL: [u8; 16] = [9; 16];
/// The `events`-only request.
pub(crate) const EVENTS: ExportIncludeV1 = ExportIncludeV1 {
    events: true,
    revisions: false,
    ensemble: false,
};
const BOTH: ExportIncludeV1 = ExportIncludeV1 {
    events: true,
    revisions: true,
    ensemble: false,
};
/// The answer of a binding port that cannot be read.
const UNAVAILABLE_BINDING: &str = "Store(ErasureContainmentUnavailable)";
/// The golden GMP1 digests `scripts/check_gateway_contract.py` pins.
const LOCAL_DIGEST: &str = "26d6c7e75b11df673a1ef2d3210733b4ca431648eab0b9ae93bf4a6f6e69da3f";
const AIR_GAPPED_DIGEST: &str = "455883a475edbf5cc24907a03e6e46a476ceec6227ecdb8429999646dac447e5";

fn export_digest_of(text: &str) -> [u8; 32] {
    let mut bytes = [0; 32];
    for (byte, pair) in bytes.iter_mut().zip(text.as_bytes().chunks_exact(2)) {
        let pair = std::str::from_utf8(pair)
            .map_err(|error| error.to_string())
            .must();
        *byte = u8::from_str_radix(pair, 16)
            .map_err(|error| error.to_string())
            .must();
    }
    bytes
}

/// The value of a fixture result; a failure stops the test with the error
/// written to stderr.
pub(crate) trait MustV1<T> {
    /// The value, or the test stops.
    fn must(self) -> T;
}

impl<T, E: Debug> MustV1<T> for Result<T, E> {
    fn must(self) -> T {
        self.unwrap_or_else(|error| {
            drop(writeln!(std::io::stderr(), "fixture failed: {error:?}"));
            std::panic::resume_unwind(Box::new(format!("{error:?}")))
        })
    }
}

/// The value of an export result, or its refusal as a test error.
pub(crate) fn export_ok<T>(result: ExportResult<T>) -> Result<T, String> {
    result.map_err(|error| format!("{error:?}"))
}

/// The refusal of an export result, as text.
pub(crate) fn refusal_text<T>(result: ExportResult<T>) -> String {
    result
        .err()
        .map_or_else(String::new, |error| format!("{error:?}"))
}

fn unbound_host() -> ErasureExecutionHostV1 {
    ErasureExecutionHostV1::open_verified_empty(
        StoreConfig::Memory,
        ErasureRecoveryLimitsV1::compiled_maximum(),
    )
    .must()
}

pub(super) fn export_host() -> ErasureExecutionHostV1 {
    let mut host = unbound_host();
    drop(test_bound_host(&mut host, GatewayModeProfileIdV1::Local));
    host
}

pub(crate) fn export_admission_of(limits: ExportLimitsV1) -> ExportAdmissionV1 {
    ExportAdmissionV1 {
        limits,
        quota: Arc::default(),
        excluded: export_excluded_of(CounterfactualTimelinesV1::default()),
        release: None,
    }
}

/// The served host Timelines and the counterfactual set `set`.
fn export_excluded_of(set: CounterfactualTimelinesV1) -> ExportExcludedV1 {
    ExportExcludedV1 {
        host_roots: HostTimelinesV1::new(None).roots(),
        counterfactual: Arc::new(RwLock::new(set)),
    }
}

/// A fresh request of `actor` under `key` for `include`.
pub(crate) fn fresh_export_commit(
    actor: EntityId,
    key: &str,
    include: ExportIncludeV1,
) -> ExportCommitV1 {
    ExportCommitV1 {
        principal_id: PRINCIPAL,
        actor,
        include,
        claim_key: subject_export_claim_key_v1(PRINCIPAL, actor, key),
        consent_ref: EventId::from_ulid(Ulid::from_bytes([5; 16])),
        consent_digest: [6; 32],
    }
}

/// Append one Event of `entity` with `kind` and `payload` to `timeline`.
pub(crate) fn append_export_event(
    host: &mut ErasureExecutionHostV1,
    timeline: TimelineId,
    entity: EntityId,
    kind: &str,
    payload: Vec<u8>,
) -> Event {
    let draft = EventDraft::new(entity, Kind::new(kind), CanonicalBytes::from_vec(payload));
    host.command_sender()
        .must()
        .append(timeline, &[draft])
        .must()
        .into_iter()
        .next()
        .ok_or("nothing was appended")
        .must()
}

/// A root owned by `actor` with `count` of its own one-byte Events.
pub(crate) fn owned_root(
    host: &mut ErasureExecutionHostV1,
    actor: EntityId,
    count: u8,
) -> TimelineId {
    let root = host
        .command_sender()
        .must()
        .create_owned_timeline("t", actor)
        .must();
    for byte in 0..count {
        append_export_event(host, root.id(), actor, "note", vec![byte]);
    }
    root.id()
}

/// Admit `commit` now, under `admission`.
pub(super) fn admit_export(
    host: &mut ErasureExecutionHostV1,
    commit: &ExportCommitV1,
    admission: &ExportAdmissionV1,
) -> ExportResult<AdmittedExportV1> {
    commit_subject_export(host, commit, admission, Instant::now())
}

/// The first page of `export_id` as `actor` reads it.
pub(crate) fn read_export_page(
    host: &mut ErasureExecutionHostV1,
    actor: EntityId,
    export_id: EventId,
    cursor: Option<SubjectExportCursorV1>,
) -> ExportResult<SubjectExportPageV1> {
    let read = ExportPageReadV1 {
        export_id,
        principal_id: PRINCIPAL,
        actor,
        cursor,
    };
    read_subject_export_page(host, &read, &ExportLimitsV1::SERVED, Instant::now())
}

/// The bytes of member `index` of `export_id` as `actor` reads it.
pub(crate) fn member_bytes_of(
    host: &mut ErasureExecutionHostV1,
    actor: EntityId,
    export_id: EventId,
    index: u64,
) -> ExportResult<Vec<u8>> {
    let read = ExportMemberReadV1 {
        export_id,
        principal_id: PRINCIPAL,
        actor,
        index,
    };
    build_subject_export_member(host, &read, &ExportLimitsV1::SERVED, Instant::now())
}

/// Every Event of the `exports` Timeline.
pub(crate) fn exports_events(host: &mut ErasureExecutionHostV1) -> Result<Vec<Event>, String> {
    export_ok(scan_subject_exports(host)).map(|scan| scan.events)
}

/// Append one Event to the `exports` Timeline outside every check, as a
/// store fault or another writer would.
fn raw_export_event(
    host: &mut ErasureExecutionHostV1,
    entity: EntityId,
    kind: &str,
    payload: Vec<u8>,
) -> Event {
    let recorded = export_ok(export_timeline_recorded(host)).must();
    export_ok(open_subject_exports_timeline(host, recorded)).must();
    append_export_event(host, subject_exports_timeline(), entity, kind, payload)
}

/// A claim of the fixture Principal and `actor`, bound to the current
/// binding, with `timelines` and `revisions` pinned.
pub(super) fn claim_of(
    actor: EntityId,
    timelines: Vec<ExportClaimTimelineV1>,
    revisions: Vec<ExportClaimRevisionV1>,
) -> ExportClaimV1 {
    ExportClaimV1 {
        principal_id: PRINCIPAL,
        actor_entity_id: actor,
        include: BOTH,
        consent_ref: EventId::from_ulid(Ulid::from_bytes([5; 16])),
        consent_digest: [6; 32],
        mode_profile_digest: export_digest_of(LOCAL_DIGEST),
        produced_under_epochs: Vec::new(),
        timelines,
        revisions,
    }
}

/// Write `claim` as a raw `export.request.v1` Event under `key`.
pub(super) fn raw_claim(
    host: &mut ErasureExecutionHostV1,
    claim: &ExportClaimV1,
    key: &str,
) -> EventId {
    let claim_v2 = ExportClaimV2 {
        claim: claim.clone(),
        seal_id: None,
    };
    let payload = encode_export_claim_v2(&claim_v2, &is_export_results_root)
        .map_err(|error| error.to_string())
        .must();
    let entity = export_claim_entity_v1(&subject_export_claim_key_v1(
        PRINCIPAL,
        claim.actor_entity_id,
        key,
    ));
    raw_export_event(host, entity, SUBJECT_EXPORT_REQUEST_EVENT_TYPE_V1, payload).id
}

const fn pinned_export_timeline(
    timeline_id: TimelineId,
    local_head: u64,
    available: bool,
) -> ExportClaimTimelineV1 {
    ExportClaimTimelineV1 {
        timeline_id,
        local_head,
        available_at_creation: available,
    }
}

#[test]
fn a_fresh_export_appends_one_claim_and_an_exact_retry_returns_it() {
    let mut host = export_host();
    let actor = EntityId::new();
    let root = owned_root(&mut host, actor, 2);
    let admission = export_admission_of(ExportLimitsV1::SERVED);
    let fresh = fresh_export_commit(actor, "k-1", EVENTS);
    let admitted = export_ok(admit_export(&mut host, &fresh, &admission)).must();
    let stored = exports_events(&mut host).must();
    assert_eq!(stored.len(), 1);
    assert_eq!(stored[0].id, admitted.export_id);
    assert_eq!(stored[0].event_type.as_str(), "export.request.v1");
    assert_eq!(stored[0].entity, export_claim_entity_v1(&fresh.claim_key));
    assert_eq!(
        decode_export_claim_v2(stored[0].payload.as_slice(), &is_export_results_root)
            .map(|stored| stored.claim),
        Ok(admitted.claim.clone())
    );
    assert_eq!(
        admitted.claim.timelines,
        [pinned_export_timeline(root, 2, true)]
    );
    assert!(admitted.claim.revisions.is_empty());
    assert_eq!(admitted.claim.produced_under_epochs, [NonZeroU64::MIN]);
    assert_eq!(
        admitted.claim.mode_profile_digest,
        export_digest_of(LOCAL_DIGEST)
    );
    assert_eq!(admitted.claim.consent_digest, [6; 32]);
    // The Timeline is the host's: found by its derived identity, unowned.
    let timeline = host
        .read_sender()
        .must()
        .timeline(subject_exports_timeline())
        .must()
        .ok_or("the exports Timeline is recorded")
        .must();
    assert_eq!(timeline.meta.name.as_deref(), Some("exports"));
    assert!(timeline.meta.owner.is_none());
    // The lookup and the commit's re-lookup answer the stored claim, and
    // nothing is appended.
    assert_eq!(
        export_ok(lookup_subject_export(&mut host, &fresh)).must(),
        Some(admitted.clone())
    );
    assert_eq!(
        export_ok(admit_export(&mut host, &fresh, &admission)).must(),
        admitted
    );
    assert_eq!(exports_events(&mut host).must().len(), 1);
    // The same key with another request conflicts before anything else.
    let other = fresh_export_commit(actor, "k-1", BOTH);
    assert_eq!(
        refusal_text(lookup_subject_export(&mut host, &other)),
        "IdempotencyConflict"
    );
    assert_eq!(
        refusal_text(admit_export(&mut host, &other, &admission)),
        "IdempotencyConflict"
    );
}

/// The derived identity and the name of the `exports` Timeline (P21). The
/// ID is the 128-bit prefix of the BLAKE3 derive-key of its context,
/// computed by an independent pure-Python BLAKE3.
#[test]
fn the_exports_timeline_has_its_derived_identity() {
    assert_eq!(
        subject_exports_timeline().to_string(),
        "00342S9C7Y1MKAXZ94W9PCWWZB"
    );
    assert_eq!(SUBJECT_EXPORTS_TIMELINE_NAME, "exports");
    assert!(HostTimelinesV1::new(None).contains(subject_exports_timeline()));
}

#[test]
fn the_scope_follows_ownership_and_fork_lineage_and_the_cut_is_pinned() {
    let mut host = export_host();
    let actor = EntityId::new();
    let root = owned_root(&mut host, actor, 2);
    let fork = host
        .command_sender()
        .must()
        .fork_timeline(root, Seq::from_u64(1), "f")
        .must()
        .id();
    append_export_event(&mut host, fork, actor, "note", vec![9]);
    // Not members: another actor's root and an unowned root such as a room.
    owned_root(&mut host, EntityId::new(), 1);
    host.command_sender().must().create_timeline("room").must();
    let admitted = export_ok(admit_export(
        &mut host,
        &fresh_export_commit(actor, "k-1", EVENTS),
        &export_admission_of(ExportLimitsV1::SERVED),
    ))
    .must();
    let mut expected = vec![
        pinned_export_timeline(root, 2, true),
        pinned_export_timeline(fork, 1, true),
    ];
    expected.sort_by_key(|timeline| timeline.timeline_id);
    assert_eq!(admitted.claim.timelines, expected);
    let before = export_ok(read_export_page(&mut host, actor, admitted.export_id, None)).must();
    assert_eq!(before.member_count, 3);
    // An append after creation changes no member and no index.
    append_export_event(&mut host, root, actor, "note", vec![7]);
    assert_eq!(
        export_ok(read_export_page(&mut host, actor, admitted.export_id, None)).must(),
        before
    );
    // The Fork's member holds only its own segment, with its Fork point.
    let index = 1 + expected
        .iter()
        .position(|timeline| timeline.timeline_id == fork)
        .ok_or("fork")
        .must();
    let bytes = export_ok(member_bytes_of(
        &mut host,
        actor,
        admitted.export_id,
        u64::try_from(index).must(),
    ))
    .must();
    let decoded = decode_export_events_member_v1(&bytes, actor)
        .map_err(|error| error.to_string())
        .must();
    assert_eq!(decoded.rows.len(), 1);
    let point = decoded
        .fork
        .ok_or("a Fork member has its Fork point")
        .must();
    assert_eq!((point.parent, point.fork_seq), (root, 1));
    assert!(decoded.actor_owned);
}

#[test]
fn another_entitys_and_subject_controlled_events_are_withheld_rows() {
    let mut host = export_host();
    let actor = EntityId::new();
    let other = EntityId::new();
    let root = owned_root(&mut host, actor, 1);
    append_export_event(&mut host, root, other, "note", vec![1]);
    append_export_event(&mut host, root, other, "retention.marker.v1", vec![2]);
    let admitted = export_ok(admit_export(
        &mut host,
        &fresh_export_commit(actor, "k-1", EVENTS),
        &export_admission_of(ExportLimitsV1::SERVED),
    ))
    .must();
    let read = export_ok(read_export_page(&mut host, actor, admitted.export_id, None)).must();
    assert_eq!(
        read.members[1].state,
        ArtifactRedactionStateV1::RedactedViews
    );
    assert_eq!(
        read.members[1].replay_claim,
        ErasureReplayClaimV1::ExactAuthoritativeWithRedactedViews
    );
    assert_eq!(
        read.replay_claim,
        ErasureReplayClaimV1::ExactAuthoritativeWithRedactedViews
    );
    let bytes = export_ok(member_bytes_of(&mut host, actor, admitted.export_id, 1)).must();
    let decoded = decode_export_events_member_v1(&bytes, actor)
        .map_err(|error| error.to_string())
        .must();
    assert!(matches!(decoded.rows[0], ExportEventRowV1::Kept(_)));
    assert_eq!(
        decoded.rows[1..],
        [
            ExportEventRowV1::Withheld(ExportWithheldReasonV1::OtherEntity),
            ExportEventRowV1::Withheld(ExportWithheldReasonV1::SubjectControlledType),
        ]
    );
    // The member's digest is the one its page lists.
    let content = read.members[1]
        .content
        .ok_or("a readable member has bytes")
        .must();
    assert_eq!(content.digest, export_member_digest_v1(&bytes));
    assert_eq!(content.byte_size, u64::try_from(bytes.len()).must());
}

#[test]
fn a_freeze_after_the_cut_degrades_the_export_and_withholds_the_member() {
    let mut host = export_host();
    let actor = EntityId::new();
    let first = owned_root(&mut host, actor, 1);
    owned_root(&mut host, actor, 1);
    let admission = export_admission_of(ExportLimitsV1::SERVED);
    let fresh = fresh_export_commit(actor, "k-1", EVENTS);
    let admitted = export_ok(admit_export(&mut host, &fresh, &admission)).must();
    host.freeze_timeline_for_test(first);
    let read = export_ok(read_export_page(&mut host, actor, admitted.export_id, None)).must();
    assert_eq!(read.lifecycle, SubjectExportLifecycleV1::Degraded);
    assert_eq!(
        read.replay_claim,
        ErasureReplayClaimV1::UnverifiableArtifactsMissing
    );
    let frozen = read
        .members
        .iter()
        .find(|item| item.content.is_none())
        .ok_or("the frozen member withholds its bytes")
        .must();
    assert_eq!(frozen.state, ArtifactRedactionStateV1::EvidenceMissing);
    assert_eq!(
        refusal_text(member_bytes_of(
            &mut host,
            actor,
            admitted.export_id,
            frozen.index
        )),
        "MemberDeleted"
    );
    // An exact retry on a frozen member is answered from the claim alone.
    assert_eq!(
        export_ok(admit_export(&mut host, &fresh, &admission)).must(),
        admitted
    );
}

/// The frozen Timeline is in the cut and pinned unavailable, so the export
/// is whole at creation yet cannot be verified.
#[test]
fn a_freeze_before_the_cut_pins_the_member_unavailable() {
    let mut host = export_host();
    let actor = EntityId::new();
    let first = owned_root(&mut host, actor, 1);
    let second = owned_root(&mut host, actor, 1);
    host.freeze_timeline_for_test(first);
    let admitted = export_ok(admit_export(
        &mut host,
        &fresh_export_commit(actor, "k-1", EVENTS),
        &export_admission_of(ExportLimitsV1::SERVED),
    ))
    .must();
    let mut expected = vec![
        pinned_export_timeline(first, 0, false),
        pinned_export_timeline(second, 1, true),
    ];
    expected.sort_by_key(|timeline| timeline.timeline_id);
    assert_eq!(admitted.claim.timelines, expected);
    assert_eq!(admitted.claim.produced_under_epochs, [NonZeroU64::MIN]);
    let read = export_ok(read_export_page(&mut host, actor, admitted.export_id, None)).must();
    assert_eq!(read.lifecycle, SubjectExportLifecycleV1::Exported);
    assert_eq!(
        read.replay_claim,
        ErasureReplayClaimV1::UnverifiableArtifactsMissing
    );
    let frozen = read
        .members
        .iter()
        .find(|item| item.content.is_none())
        .ok_or("the frozen member withholds its bytes")
        .must();
    assert_eq!(frozen.state, ArtifactRedactionStateV1::EvidenceMissing);
    assert_eq!(
        refusal_text(member_bytes_of(
            &mut host,
            actor,
            admitted.export_id,
            frozen.index
        )),
        "MemberDeleted"
    );
}

/// A Fork of a frozen root stays in the cut, in ascending order, and both
/// are pinned unavailable: the Fork's read runs inside its frozen ancestry.
#[test]
fn a_fork_of_a_frozen_root_stays_in_the_cut() {
    let mut host = export_host();
    let actor = EntityId::new();
    let root = owned_root(&mut host, actor, 1);
    let fork = host
        .command_sender()
        .must()
        .fork_timeline(root, Seq::from_u64(1), "f")
        .must()
        .id();
    host.freeze_timeline_for_test(root);
    let admitted = export_ok(admit_export(
        &mut host,
        &fresh_export_commit(actor, "k-1", EVENTS),
        &export_admission_of(ExportLimitsV1::SERVED),
    ))
    .must();
    let mut ascending = [root, fork];
    ascending.sort();
    assert_eq!(pinned_ids(&admitted.claim), ascending);
    assert_pinned_unavailable(&admitted.claim, root, 0);
    assert_pinned_unavailable(&admitted.claim, fork, 0);
}

/// The identifiers of a claim's pinned Timelines, in claim order.
fn pinned_ids(claim: &ExportClaimV1) -> Vec<TimelineId> {
    claim
        .timelines
        .iter()
        .map(|timeline| timeline.timeline_id)
        .collect()
}

/// Assert that `claim` pins `id` unavailable at creation with `head`.
fn assert_pinned_unavailable(claim: &ExportClaimV1, id: TimelineId, head: u64) {
    let pinned = claim
        .timelines
        .iter()
        .find(|timeline| timeline.timeline_id == id)
        .ok_or("the Timeline is pinned")
        .must();
    assert_eq!(
        (pinned.local_head, pinned.available_at_creation),
        (head, false)
    );
}

/// A bound `SQLite` host over a store that `seed` filled before the host
/// opened, and what `seed` returned.
fn seeded_export_host<T>(
    directory: &tempfile::TempDir,
    seed: impl FnOnce(&mut SqliteStore) -> T,
) -> (ErasureExecutionHostV1, T) {
    let path = directory
        .path()
        .join("seeded.db")
        .to_str()
        .ok_or("temporary path is not UTF-8")
        .must()
        .to_owned();
    let mut store = SqliteStore::open(&path).must();
    store
        .bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open()))
        .must();
    bind_test_store(&mut store, GatewayModeProfileIdV1::Local).must();
    let seeded = seed(&mut store);
    drop(store);
    let host = open_recovered_erasure_host(
        StoreConfig::Sqlite { path },
        GatewayHostStoreV1::Standard,
        &ErasureCoordinatorCompositionV1::closed(),
    )
    .must();
    let host = test_attach_host(host, &test_binding(GatewayModeProfileIdV1::Local, []));
    (host, seeded)
}

/// A host whose store holds a root of `actor` and a Fork of it that `other`
/// owns, with one Event of `other`; the host APIs give a Fork its parent's
/// owner, so only a seeded store can hold it.
fn foreign_fork_host(
    directory: &tempfile::TempDir,
    actor: EntityId,
    other: EntityId,
) -> (ErasureExecutionHostV1, TimelineId) {
    seeded_export_host(directory, |store| {
        let root = store
            .create_timeline_with_meta(TimelineMeta::root_owned("r", actor))
            .must()
            .id();
        let meta = TimelineMeta::forked_from_owned(root, Seq::ZERO, "f", other);
        let fork = store.create_timeline_with_meta(meta).must().id();
        let draft = EventDraft::new(other, Kind::new("note"), CanonicalBytes::from_vec(vec![1]));
        store.append(fork, &[draft]).must();
        fork
    })
}

/// The parent's chain hash at the Fork point and the exported Fork member,
/// over a parent whose first Event, another entity's, holds `hidden`. The
/// Fork has one Event of another entity, and every ID in its member is fixed.
fn fork_member_over_hidden_event(hidden: u8) -> (Hash, Vec<u8>) {
    let directory = tempfile::tempdir().must();
    let fixed = |seed| TimelineId::from_ulid(Ulid::from_bytes([seed; 16]));
    let actor = EntityId::from_ulid(Ulid::from_bytes([0x0a; 16]));
    let (mut host, hash) = seeded_export_host(&directory, |store| {
        let note = |entity, byte| {
            EventDraft::new(
                entity,
                Kind::new("note"),
                CanonicalBytes::from_vec(vec![byte]),
            )
        };
        let mut root = TimelineMeta::root_owned("r", actor);
        root.id = fixed(0x21);
        let root = store.create_timeline_with_meta(root).must().id();
        let parent = [
            note(EntityId::new(), hidden),
            note(actor, 2),
            note(actor, 3),
        ];
        store.append(root, &parent).must();
        let at = Seq::from_u64(3);
        let mut fork = TimelineMeta::forked_from_owned(root, at, "f", actor);
        fork.id = fixed(0x22);
        let fork = store.create_timeline_with_meta(fork).must().id();
        store.append(fork, &[note(EntityId::new(), 4)]).must();
        store.chain_hash_at(root, at).must()
    });
    let admitted = export_ok(admit_export(
        &mut host,
        &fresh_export_commit(actor, "k-1", EVENTS),
        &export_admission_of(ExportLimitsV1::SERVED),
    ))
    .must();
    assert_eq!(pinned_ids(&admitted.claim), [fixed(0x21), fixed(0x22)]);
    let bytes = export_ok(member_bytes_of(&mut host, actor, admitted.export_id, 2)).must();
    (hash, bytes)
}

/// Two parents whose hidden Event and generated Event IDs differ give the
/// same Fork member bytes, so the member cannot test a guess about them.
#[test]
fn the_fork_member_does_not_depend_on_hidden_parent_events() {
    let (first_hash, first) = fork_member_over_hidden_event(1);
    let (second_hash, second) = fork_member_over_hidden_event(9);
    assert_ne!(first_hash, second_hash);
    // `EXE2`: version 1, the Fork, its owner, the parent, the Fork point 3,
    // head 1 and one row withheld as another entity's.
    let expected = [
        &[0x88, 0x64][..],
        b"EXE2",
        &[0x01, 0x50],
        &[0x22; 16],
        &[0x50],
        &[0x0a; 16],
        &[0x50],
        &[0x21; 16],
        &[0x03, 0x01, 0x81, 0x83, 0x01, 0x01, 0x02],
    ]
    .concat();
    assert_eq!(first, expected);
    assert_eq!(second, expected);
}

/// A descendant Fork of another owner is in the cut, its owner is closed in
/// the member and its foreign Event is a withheld row.
#[test]
fn a_descendant_fork_of_another_owner_is_exported_with_a_closed_owner() {
    let directory = tempfile::tempdir().must();
    let actor = EntityId::new();
    let (mut host, fork) = foreign_fork_host(&directory, actor, EntityId::new());
    let admitted = export_ok(admit_export(
        &mut host,
        &fresh_export_commit(actor, "k-1", EVENTS),
        &export_admission_of(ExportLimitsV1::SERVED),
    ))
    .must();
    assert!(pinned_ids(&admitted.claim).contains(&fork));
    let index = 1 + pinned_ids(&admitted.claim)
        .iter()
        .position(|id| *id == fork)
        .ok_or("the Fork is pinned")
        .must();
    let bytes = export_ok(member_bytes_of(
        &mut host,
        actor,
        admitted.export_id,
        u64::try_from(index).must(),
    ))
    .must();
    let decoded = decode_export_events_member_v1(&bytes, actor)
        .map_err(|error| error.to_string())
        .must();
    assert!(!decoded.actor_owned);
    assert_eq!(
        decoded.rows,
        [ExportEventRowV1::Withheld(
            ExportWithheldReasonV1::OtherEntity
        )]
    );
}

/// An unrun export command answers the executor deadline.
#[test]
fn an_unrun_export_command_answers_the_executor_deadline() {
    let (reply, mut receiver) = oneshot::channel();
    let command: Box<ExportCommandV1<()>> = Box::new(ExportCommandV1 {
        operation: Box::new(|_| Ok(())),
        reply,
    });
    command.expire_unrun();
    assert_eq!(
        format!("{:?}", receiver.try_recv()),
        "Ok(Err(DeadlineExceeded))"
    );
}

/// The inventory generation an Event read answers, accepting `expected`.
fn event_read_generation(
    host: &mut ErasureExecutionHostV1,
    timeline: TimelineId,
    expected: Option<ErasureReferenceV1>,
) -> Result<ErasureReferenceV1, ErasureHostErrorV1> {
    host.read_sender()
        .and_then(|mut reads| {
            reads.read_bounded_at_generation(
                timeline,
                SeqRange::all(),
                export_scan_bounds(),
                expected,
            )
        })
        .map(|(_, generation)| generation)
}

/// The first export opens the `exports` Timeline and so invalidates an
/// outstanding Event cursor; a later export leaves the generation alone.
#[test]
fn the_first_export_invalidates_an_outstanding_event_cursor() {
    let mut host = export_host();
    let actor = EntityId::new();
    let root = owned_root(&mut host, actor, 1);
    let before = event_read_generation(&mut host, root, None).must();
    let admission = export_admission_of(ExportLimitsV1::SERVED);
    export_ok(admit_export(
        &mut host,
        &fresh_export_commit(actor, "k-1", EVENTS),
        &admission,
    ))
    .must();
    assert_eq!(
        event_read_generation(&mut host, root, Some(before)),
        Err(ErasureHostErrorV1::StaleGeneration)
    );
    let after = event_read_generation(&mut host, root, None).must();
    export_ok(admit_export(
        &mut host,
        &fresh_export_commit(actor, "k-2", EVENTS),
        &admission,
    ))
    .must();
    assert_eq!(
        event_read_generation(&mut host, root, Some(after)),
        Ok(after)
    );
}

/// A frozen or withheld scope row is pinned without any read.
#[test]
fn an_unreadable_scope_row_is_pinned_without_a_read() {
    let mut host = export_host();
    for (frozen, withheld) in [(true, false), (false, true)] {
        let row = HostTimelineScopeRowV1 {
            id: TimelineId::new(),
            owner: None,
            fork_point: None,
            frozen,
            withheld,
        };
        let entry = export_cut_timeline(&mut host, &row).must();
        assert_eq!(
            (entry.id, entry.local_head, entry.meta.is_none()),
            (row.id, 0, true)
        );
    }
}

/// A readable scope row of a Timeline the inventory does not record fails
/// closed as an unavailable store.
#[test]
fn a_readable_scope_row_of_an_unrecorded_timeline_fails_closed() {
    let mut host = export_host();
    let row = HostTimelineScopeRowV1 {
        id: TimelineId::new(),
        owner: None,
        fork_point: None,
        frozen: false,
        withheld: false,
    };
    assert_eq!(
        refusal_text(export_cut_timeline(&mut host, &row)),
        "Store(ErasureContainmentUnavailable)"
    );
}

/// A Timeline that freezes between the cut and its read is built as a
/// frozen member.
#[test]
fn a_timeline_frozen_after_the_cut_is_built_as_a_frozen_member() {
    let mut host = export_host();
    let actor = EntityId::new();
    let root = owned_root(&mut host, actor, 1);
    let meta = host
        .read_sender()
        .must()
        .timeline(root)
        .must()
        .ok_or("the root")
        .must()
        .meta;
    host.freeze_timeline_for_test(root);
    let limits = ExportLimitsV1::SERVED;
    let mut budget = export_budget(&limits, Instant::now());
    let roots = ResultsRootsV1::default();
    let subject = ExportSubjectV1 {
        actor,
        roots: &roots,
    };
    let member = build_timeline_member(&mut host, subject, &meta, 1, &mut budget, &limits).must();
    assert_eq!(member.row.fact, SubjectExportMemberFactV1::TimelineFrozen);
    assert!(member.bytes.is_none());
}

/// A frozen member contributes no commit epoch, a readable one does.
#[test]
fn a_frozen_member_contributes_no_commit_epoch() {
    let mut host = export_host();
    let actor = EntityId::new();
    let root = owned_root(&mut host, actor, 1);
    let cut = ExportCutV1 {
        events: vec![ExportCutTimelineV1 {
            local_head: 1,
            ..export_unavailable_entry(root)
        }],
        ensemble: None,
    };
    let limits = ExportLimitsV1::SERVED;
    let budget = export_budget(&limits, Instant::now());
    let frozen = [frozen_export_member(root)];
    let readable = [export_built_member(
        ExportDataSourceV1::Timeline(root),
        SubjectExportMemberFactV1::TimelineReadable,
        vec![1],
        None,
    )];
    let mut epochs = |built: &[BuiltExportMemberV1]| {
        export_produced_under_epochs(&mut host, &cut, built, &budget, &limits).must()
    };
    assert!(epochs(&frozen).is_empty());
    assert_eq!(epochs(&readable), [NonZeroU64::MIN]);
}

/// P19: a member unavailable at creation is never read again, even when
/// its Timeline is readable.
#[test]
fn a_member_unavailable_at_creation_stays_unread() {
    let mut host = export_host();
    let actor = EntityId::new();
    let root = owned_root(&mut host, actor, 1);
    let export_id = raw_claim(
        &mut host,
        &claim_of(
            actor,
            vec![pinned_export_timeline(root, 1, false)],
            Vec::new(),
        ),
        "k-1",
    );
    let read = export_ok(read_export_page(&mut host, actor, export_id, None)).must();
    assert_eq!(
        read.members[1].state,
        ArtifactRedactionStateV1::EvidenceMissing
    );
    assert_eq!(read.lifecycle, SubjectExportLifecycleV1::Exported);
}

/// A member with head 0 reads no Event and is an empty, readable member.
#[test]
fn an_empty_timeline_is_a_readable_member_without_rows() {
    let mut host = export_host();
    let actor = EntityId::new();
    owned_root(&mut host, actor, 0);
    let admitted = export_ok(admit_export(
        &mut host,
        &fresh_export_commit(actor, "k-1", EVENTS),
        &export_admission_of(ExportLimitsV1::SERVED),
    ))
    .must();
    assert!(admitted.claim.produced_under_epochs.is_empty());
    let bytes = export_ok(member_bytes_of(&mut host, actor, admitted.export_id, 1)).must();
    let decoded = decode_export_events_member_v1(&bytes, actor)
        .map_err(|error| error.to_string())
        .must();
    assert!(decoded.rows.is_empty());
    // The `EXE2` of an owned root with head 0 is 45 bytes: the array head,
    // the magic, the version, two IDs, two nulls, the head and an empty
    // array.
    assert_eq!(bytes.len(), 45);
}

/// P30: the member count and the encoded total are refused at their bound
/// with the permanent `409` variant, and nothing is appended.
#[test]
fn the_member_count_and_the_encoded_total_refuse_past_their_bound() {
    let mut host = export_host();
    let actor = EntityId::new();
    owned_root(&mut host, actor, 0);
    let one = ExportLimitsV1 {
        data_members: 1,
        bytes: 45,
        ..ExportLimitsV1::SERVED
    };
    let none = export_admission_of(ExportLimitsV1 {
        data_members: 0,
        ..one
    });
    assert_eq!(
        refusal_text(admit_export(
            &mut host,
            &fresh_export_commit(actor, "k-1", EVENTS),
            &none
        )),
        "Gateway(ExportBuildTooLarge { maximum: 0 })"
    );
    let short = export_admission_of(ExportLimitsV1 { bytes: 44, ..one });
    assert_eq!(
        refusal_text(admit_export(
            &mut host,
            &fresh_export_commit(actor, "k-1", EVENTS),
            &short
        )),
        "Gateway(ExportBuildTooLarge { maximum: 44 })"
    );
    assert!(!export_ok(export_timeline_recorded(&mut host)).must());
    export_ok(admit_export(
        &mut host,
        &fresh_export_commit(actor, "k-1", EVENTS),
        &export_admission_of(one),
    ))
    .must();
}

/// P15: withheld Events cost their full stored size against
/// `export_read_bytes` though they encode small: payload, type and 64.
#[test]
fn withheld_events_count_against_the_read_bound() {
    let mut host = export_host();
    let actor = EntityId::new();
    let root = host
        .command_sender()
        .must()
        .create_owned_timeline("t", actor)
        .must()
        .id();
    for _ in 0..2 {
        append_export_event(&mut host, root, EntityId::new(), "note", vec![0; 100]);
    }
    let limits = |read_bytes| {
        export_admission_of(ExportLimitsV1 {
            read_bytes,
            ..ExportLimitsV1::SERVED
        })
    };
    assert_eq!(
        refusal_text(admit_export(
            &mut host,
            &fresh_export_commit(actor, "k-1", EVENTS),
            &limits(335)
        )),
        "Gateway(ExportBuildTooLarge { maximum: 335 })"
    );
    export_ok(admit_export(
        &mut host,
        &fresh_export_commit(actor, "k-1", EVENTS),
        &limits(336),
    ))
    .must();
}

/// P30: a member whose encoding passes 8 MiB is the `export_bytes` refusal,
/// never the internal-failure arm, though its reads fit their bound.
#[test]
fn a_member_over_eight_mebibytes_is_refused_as_too_large() {
    let mut host = export_host();
    let actor = EntityId::new();
    let root = host
        .command_sender()
        .must()
        .create_owned_timeline("t", actor)
        .must()
        .id();
    for _ in 0..33 {
        append_export_event(&mut host, root, actor, "note", vec![1; 255 * 1024]);
    }
    let limits = ExportLimitsV1 {
        read_bytes: u64::MAX,
        ..ExportLimitsV1::SERVED
    };
    assert_eq!(
        refusal_text(admit_export(
            &mut host,
            &fresh_export_commit(actor, "k-1", EVENTS),
            &export_admission_of(limits)
        )),
        "Gateway(ExportBuildTooLarge { maximum: 8388608 })"
    );
}

/// The migration permit from the Local to the Air-Gapped profile.
fn migrate_export_host(host: ErasureExecutionHostV1) -> ErasureExecutionHostV1 {
    let reference = |id: &str, digest: &str| {
        GatewayModeProfileRefV1::try_new(id, export_digest_of(digest)).must()
    };
    let permit = GatewayModeBindingHostV1::new()
        .authorize_migration(
            reference("gateway-mode-local-v1", LOCAL_DIGEST),
            reference("gateway-mode-air-gapped-v1", AIR_GAPPED_DIGEST),
        )
        .must();
    let mut host = host;
    host.gateway_mode_binding().migrate_mode(permit).must();
    test_attach_host(host, &test_binding(GatewayModeProfileIdV1::AirGapped, []))
}

/// Section 6: across a mode rotation the claim stores both epochs, sorted,
/// the read resolves them through the history, and more epochs than
/// `export_mode_profiles` are refused.
#[test]
fn a_mode_rotation_gives_two_sorted_epochs_under_their_bound() {
    let mut host = export_host();
    let actor = EntityId::new();
    let root = owned_root(&mut host, actor, 1);
    let mut host = migrate_export_host(host);
    append_export_event(&mut host, root, actor, "note", vec![2]);
    let limits = |mode_profiles| {
        export_admission_of(ExportLimitsV1 {
            mode_profiles,
            ..ExportLimitsV1::SERVED
        })
    };
    assert_eq!(
        refusal_text(admit_export(
            &mut host,
            &fresh_export_commit(actor, "k-1", EVENTS),
            &limits(1)
        )),
        "Gateway(ExportBuildTooLarge { maximum: 1 })"
    );
    let admitted = export_ok(admit_export(
        &mut host,
        &fresh_export_commit(actor, "k-1", EVENTS),
        &limits(2),
    ))
    .must();
    let epochs: Vec<u64> = admitted
        .claim
        .produced_under_epochs
        .iter()
        .map(|epoch| epoch.get())
        .collect();
    assert_eq!(epochs, [1, 2]);
    assert_eq!(
        admitted.claim.mode_profile_digest,
        export_digest_of(AIR_GAPPED_DIGEST)
    );
    let read = export_ok(read_export_page(&mut host, actor, admitted.export_id, None)).must();
    let profiles: Vec<(String, u64)> = read
        .produced_under
        .iter()
        .map(|record| {
            (
                record.profile().profile_id().to_owned(),
                record.binding_epoch().get(),
            )
        })
        .collect();
    assert_eq!(
        profiles,
        [
            ("gateway-mode-local-v1".to_owned(), 1),
            ("gateway-mode-air-gapped-v1".to_owned(), 2)
        ]
    );
    assert_eq!(read.mode_profile.binding_epoch().get(), 2);
}

/// P28: a build whose own deadline has passed is the retryable time-bound
/// answer, at admission and on a read, whether a chunk or a member check
/// finds it.
#[test]
fn a_passed_build_deadline_is_the_time_bound_answer() {
    let mut host = export_host();
    let actor = EntityId::new();
    let root = owned_root(&mut host, actor, 1);
    let expired = ExportLimitsV1 {
        build_budget: Duration::ZERO,
        ..ExportLimitsV1::SERVED
    };
    let deadline = "Gateway(EventReadTimeExceeded { maximum_micros: 0 })";
    assert_eq!(
        refusal_text(admit_export(
            &mut host,
            &fresh_export_commit(actor, "k-1", EVENTS),
            &export_admission_of(expired)
        )),
        deadline
    );
    let empty = EntityId::new();
    owned_root(&mut host, empty, 0);
    assert_eq!(
        refusal_text(admit_export(
            &mut host,
            &fresh_export_commit(empty, "k-1", EVENTS),
            &export_admission_of(expired)
        )),
        deadline
    );
    let export_id = raw_claim(
        &mut host,
        &claim_of(
            actor,
            vec![pinned_export_timeline(root, 1, true)],
            Vec::new(),
        ),
        "k-2",
    );
    let read = ExportPageReadV1 {
        export_id,
        principal_id: PRINCIPAL,
        actor,
        cursor: None,
    };
    assert_eq!(
        refusal_text(read_subject_export_page(
            &mut host,
            &read,
            &expired,
            Instant::now()
        )),
        deadline
    );
}

#[test]
fn the_deadline_passes_at_the_deadline_itself() {
    let now = Instant::now();
    let earlier = now
        .checked_sub(Duration::from_millis(1))
        .ok_or("an earlier instant")
        .must();
    assert_eq!(
        export_deadline_check(now, now),
        Err(ExportBuildErrorV1::DeadlineExceeded)
    );
    assert_eq!(export_deadline_check(now, earlier), Ok(()));
}

/// P33: eight new claims per Principal per minute, counted only after the
/// append; exact retries and refused requests are not counted.
#[test]
fn the_per_minute_quota_counts_only_committed_claims() {
    let mut host = export_host();
    let actor = EntityId::new();
    owned_root(&mut host, actor, 0);
    let served = export_admission_of(ExportLimitsV1::SERVED);
    let refused = ExportAdmissionV1 {
        limits: ExportLimitsV1 {
            data_members: 0,
            ..ExportLimitsV1::SERVED
        },
        quota: Arc::clone(&served.quota),
        excluded: export_excluded_of(CounterfactualTimelinesV1::default()),
        release: None,
    };
    let admission = served;
    let now = Instant::now();
    for key in 0..8 {
        let fresh = fresh_export_commit(actor, &format!("k-{key}"), EVENTS);
        assert!(commit_subject_export(
            &mut host,
            &fresh_export_commit(actor, "refused", EVENTS),
            &refused,
            now
        )
        .is_err());
        export_ok(commit_subject_export(&mut host, &fresh, &admission, now)).must();
        export_ok(commit_subject_export(&mut host, &fresh, &admission, now)).must();
    }
    assert_eq!(
        refusal_text(commit_subject_export(
            &mut host,
            &fresh_export_commit(actor, "k-8", EVENTS),
            &admission,
            now
        )),
        "QuotaExceeded { retry_after: 60s }"
    );
    let later = now + Duration::from_secs(59);
    assert_eq!(
        refusal_text(commit_subject_export(
            &mut host,
            &fresh_export_commit(actor, "k-8", EVENTS),
            &admission,
            later
        )),
        "QuotaExceeded { retry_after: 1s }"
    );
    let next = now + Duration::from_mins(1);
    export_ok(commit_subject_export(
        &mut host,
        &fresh_export_commit(actor, "k-8", EVENTS),
        &admission,
        next,
    ))
    .must();
    assert_eq!(exports_events(&mut host).must().len(), 9);
}

/// P23: `exports_per_store` claims fill the Timeline for good.
#[test]
fn the_ceiling_refuses_a_claim_past_exports_per_store() {
    let mut host = export_host();
    let actor = EntityId::new();
    let admission = export_admission_of(ExportLimitsV1 {
        exports: 2,
        ..ExportLimitsV1::SERVED
    });
    export_ok(admit_export(
        &mut host,
        &fresh_export_commit(actor, "k-1", EVENTS),
        &admission,
    ))
    .must();
    export_ok(admit_export(
        &mut host,
        &fresh_export_commit(actor, "k-2", EVENTS),
        &admission,
    ))
    .must();
    assert_eq!(
        refusal_text(admit_export(
            &mut host,
            &fresh_export_commit(actor, "k-3", EVENTS),
            &admission
        )),
        "StoreFull"
    );
    // The ceiling is also the append's own bound.
    assert_eq!(refusal_text(require_export_headroom(&[], 0)), "StoreFull");
}

/// An unbound store cannot name the binding of field 7.
#[test]
fn an_unbound_store_is_refused() {
    let actor = EntityId::new();
    let served = export_admission_of(ExportLimitsV1::SERVED);
    let mut unbound = unbound_host();
    assert_eq!(
        refusal_text(admit_export(
            &mut unbound,
            &fresh_export_commit(actor, "k-1", EVENTS),
            &served
        )),
        "Store(ModeBindingStale)"
    );
}

/// The `revisions`-only request.
const REVISIONS_ONLY: ExportIncludeV1 = ExportIncludeV1 {
    events: false,
    revisions: true,
    ensemble: false,
};

/// The CBOR of `value`.
fn encoded(value: &impl Serialize) -> Vec<u8> {
    let mut bytes = Vec::new();
    ciborium::into_writer(value, &mut bytes).must();
    bytes
}

/// The canonical content of revision 1 of the `kind` resource `id`, with one
/// entry of its family.
fn canonical_content(kind: GatewayRevisionKindV1, id: Ulid, subject: EntityId) -> Vec<u8> {
    match kind {
        GatewayRevisionKindV1::Preference => encoded(&(
            PreferenceFamily::SCHEMA_ID,
            1_u64,
            id.to_string(),
            1_u64,
            None::<u64>,
            subject.to_string(),
            vec![("quiet".to_owned(), 500_000_i64)],
            GatewayRevisionBlindV1::new([7; 32]),
        )),
        GatewayRevisionKindV1::OptionSpec => encoded(&(
            OptionSpecFamily::SCHEMA_ID,
            1_u64,
            id.to_string(),
            1_u64,
            None::<u64>,
            subject.to_string(),
            vec![(
                "a".to_owned(),
                "A".to_owned(),
                vec!["t".to_owned()],
                Some(1_i64),
                Some((5_i64, -5_i64)),
            )],
            GatewayRevisionBlindV1::new([7; 32]),
        )),
    }
}

/// Commit canonical revision 1 of a fresh `kind` resource of `subject`.
fn stored_revision(
    host: &mut ErasureExecutionHostV1,
    kind: GatewayRevisionKindV1,
    subject: EntityId,
) -> PreviewRevisionRefV1 {
    let id = EntityId::new().inner();
    raw_revision(
        host,
        kind,
        id,
        subject,
        canonical_content(kind, id, subject),
    )
    .must()
}

/// Commit one revision of `kind` of `subject`, erased when `erased`.
fn committed_revision(
    host: &mut ErasureExecutionHostV1,
    kind: GatewayRevisionKindV1,
    subject: EntityId,
    erased: bool,
) -> GatewayRevisionKeyV1 {
    let reference = stored_revision(host, kind, subject);
    if erased {
        erase(host, kind, &reference).must();
    }
    GatewayRevisionKeyV1::new(kind, reference.id.to_bytes(), reference.revision)
}

const fn pinned_revision(key: GatewayRevisionKeyV1, available: bool) -> ExportClaimRevisionV1 {
    ExportClaimRevisionV1 {
        key,
        available_at_creation: available,
    }
}

/// A request for revisions pins every revision of its subject in key order,
/// an erased one unavailable, and no other subject's revision.
#[test]
fn a_fresh_export_pins_the_revisions_of_its_subject_only() {
    let mut host = export_host();
    let actor = EntityId::new();
    let root = owned_root(&mut host, actor, 1);
    let spec = committed_revision(&mut host, GatewayRevisionKindV1::OptionSpec, actor, true);
    let preference = committed_revision(&mut host, GatewayRevisionKindV1::Preference, actor, false);
    let foreign = committed_revision(
        &mut host,
        GatewayRevisionKindV1::Preference,
        EntityId::new(),
        false,
    );
    let admission = export_admission_of(ExportLimitsV1::SERVED);
    let admitted = export_ok(admit_export(
        &mut host,
        &fresh_export_commit(actor, "k-1", BOTH),
        &admission,
    ))
    .must();
    assert_eq!(
        admitted.claim.revisions,
        [
            pinned_revision(preference, true),
            pinned_revision(spec, false)
        ]
    );
    assert!(admitted
        .claim
        .revisions
        .iter()
        .all(|pinned| pinned.key != foreign));
    assert_eq!(
        admitted.claim.timelines,
        [pinned_export_timeline(root, 1, true)]
    );
    assert_eq!(admitted.claim.produced_under_epochs, [NonZeroU64::MIN]);
    let page = export_ok(read_export_page(&mut host, actor, admitted.export_id, None)).must();
    assert_eq!(page.member_count, 4);
    let states: Vec<_> = page.members[2..]
        .iter()
        .map(|member| (member.class, member.state, member.replay_claim))
        .collect();
    assert_eq!(
        states,
        [
            (
                SubjectExportClassV1::Revisions,
                ArtifactRedactionStateV1::None,
                ErasureReplayClaimV1::Exact
            ),
            (
                SubjectExportClassV1::Revisions,
                ArtifactRedactionStateV1::StructuralOnly,
                ErasureReplayClaimV1::StructuralOnly
            ),
        ]
    );
    assert_eq!(page.replay_claim, ErasureReplayClaimV1::StructuralOnly);
    assert_eq!(page.lifecycle, SubjectExportLifecycleV1::Exported);
    let bytes = export_ok(member_bytes_of(&mut host, actor, admitted.export_id, 3)).must();
    let tombstone = decode_export_revision_member_v1(&bytes, actor)
        .map_err(|error| error.to_string())
        .must();
    assert_eq!((tombstone.key, tombstone.present), (spec, None));
}

/// A revision stored at creation and erased later degrades the export and
/// weakens its claim without a new claim.
#[test]
fn a_revision_erased_after_the_cut_degrades_the_export() {
    let mut host = export_host();
    let actor = EntityId::new();
    let reference = stored_revision(&mut host, GatewayRevisionKindV1::Preference, actor);
    let admitted = export_ok(admit_export(
        &mut host,
        &fresh_export_commit(actor, "k-1", REVISIONS_ONLY),
        &export_admission_of(ExportLimitsV1::SERVED),
    ))
    .must();
    assert!(admitted.claim.timelines.is_empty());
    assert_eq!(admitted.claim.produced_under_epochs, [NonZeroU64::MIN]);
    let before = export_ok(read_export_page(&mut host, actor, admitted.export_id, None)).must();
    assert_eq!(
        (before.replay_claim, before.lifecycle),
        (
            ErasureReplayClaimV1::Exact,
            SubjectExportLifecycleV1::Exported
        )
    );
    erase(&mut host, GatewayRevisionKindV1::Preference, &reference).must();
    let after = export_ok(read_export_page(&mut host, actor, admitted.export_id, None)).must();
    assert_eq!(
        (after.replay_claim, after.lifecycle, after.member_count),
        (
            ErasureReplayClaimV1::StructuralOnly,
            SubjectExportLifecycleV1::Degraded,
            2
        )
    );
}

/// A host holding one stored Preference revision of the returned subject.
fn host_with_one_revision() -> (ErasureExecutionHostV1, EntityId) {
    let mut host = export_host();
    let actor = EntityId::new();
    committed_revision(&mut host, GatewayRevisionKindV1::Preference, actor, false);
    (host, actor)
}

/// The refusal text of a revisions-only export under `limits`, or `ok`.
fn revisions_export_outcome(
    host: &mut ErasureExecutionHostV1,
    actor: EntityId,
    key: &str,
    limits: ExportLimitsV1,
) -> String {
    let outcome = admit_export(
        host,
        &fresh_export_commit(actor, key, REVISIONS_ONLY),
        &export_admission_of(limits),
    );
    if outcome.is_ok() {
        "ok".to_owned()
    } else {
        refusal_text(outcome)
    }
}

/// The encoded size of the one revision member of `actor`.
fn revision_member_len(host: &mut ErasureExecutionHostV1, actor: EntityId) -> usize {
    let admitted = export_ok(admit_export(
        host,
        &fresh_export_commit(actor, "k-size", REVISIONS_ONLY),
        &export_admission_of(ExportLimitsV1::SERVED),
    ))
    .must();
    export_ok(member_bytes_of(host, actor, admitted.export_id, 1))
        .must()
        .len()
}

/// A revision member counts against `export_bytes` at its exact size.
#[test]
fn a_revision_member_trips_the_export_byte_limit_at_its_exact_size() {
    let (mut host, actor) = host_with_one_revision();
    let size = revision_member_len(&mut host, actor);
    let limits = |bytes| ExportLimitsV1 {
        bytes,
        ..ExportLimitsV1::SERVED
    };
    assert_eq!(
        revisions_export_outcome(&mut host, actor, "k-1", limits(size - 1)),
        format!("Gateway(ExportBuildTooLarge {{ maximum: {} }})", size - 1)
    );
    assert_eq!(
        revisions_export_outcome(&mut host, actor, "k-2", limits(size)),
        "ok"
    );
}

/// What loading one stored `kind` revision of `actor` costs `export_read_bytes`:
/// its content and 64 bytes.
fn revision_read_cost(kind: GatewayRevisionKindV1, actor: EntityId) -> u64 {
    subject_export_bound(canonical_content(kind, Ulid::nil(), actor).len())
        + EXPORT_READ_EVENT_OVERHEAD_V1
}

/// The refusal text of a revisions-only export whose read total is
/// `read_bytes`, or `ok`.
fn read_bytes_outcome(
    host: &mut ErasureExecutionHostV1,
    actor: EntityId,
    key: &str,
    read_bytes: u64,
) -> String {
    let limits = ExportLimitsV1 {
        read_bytes,
        ..ExportLimitsV1::SERVED
    };
    revisions_export_outcome(host, actor, key, limits)
}

/// A revision charges its content and 64 bytes to `export_read_bytes`.
#[test]
fn a_revision_member_trips_the_read_byte_limit_at_its_exact_cost() {
    let (mut host, actor) = host_with_one_revision();
    let cost = revision_read_cost(GatewayRevisionKindV1::Preference, actor);
    assert_eq!(
        read_bytes_outcome(&mut host, actor, "k-1", cost - 1),
        format!("Gateway(ExportBuildTooLarge {{ maximum: {} }})", cost - 1)
    );
    assert_eq!(read_bytes_outcome(&mut host, actor, "k-2", cost), "ok");
}

/// Pinning charges every revision it loads, an erased one its 64 bytes, and
/// refuses at the first one past the read total.
#[test]
fn pinning_charges_each_revision_against_the_read_total() {
    let (mut host, actor) = host_with_one_revision();
    committed_revision(&mut host, GatewayRevisionKindV1::OptionSpec, actor, false);
    committed_revision(&mut host, GatewayRevisionKindV1::Preference, actor, true);
    let cost = revision_read_cost(GatewayRevisionKindV1::Preference, actor)
        + revision_read_cost(GatewayRevisionKindV1::OptionSpec, actor)
        + EXPORT_READ_EVENT_OVERHEAD_V1;
    assert_eq!(
        read_bytes_outcome(&mut host, actor, "k-1", cost - 1),
        format!("Gateway(ExportBuildTooLarge {{ maximum: {} }})", cost - 1)
    );
    assert_eq!(read_bytes_outcome(&mut host, actor, "k-2", cost), "ok");
}

/// A stored revision contributes its commit epoch to `mode_profiles`.
#[test]
fn a_revision_member_trips_the_mode_profiles_limit_at_its_epoch_count() {
    let (mut host, actor) = host_with_one_revision();
    let limits = |mode_profiles| ExportLimitsV1 {
        mode_profiles,
        ..ExportLimitsV1::SERVED
    };
    assert_eq!(
        revisions_export_outcome(&mut host, actor, "k-1", limits(0)),
        "Gateway(ExportBuildTooLarge { maximum: 0 })"
    );
    assert_eq!(
        revisions_export_outcome(&mut host, actor, "k-2", limits(1)),
        "ok"
    );
}

/// A revision erased between the pin and the first read is rebuilt by its
/// current state: a tombstone member and a structural-only claim.
#[test]
fn a_revision_erased_between_the_pin_and_the_first_read_is_a_tombstone() {
    let mut host = export_host();
    let actor = EntityId::new();
    let kind = GatewayRevisionKindV1::Preference;
    let reference = stored_revision(&mut host, kind, actor);
    let key = GatewayRevisionKeyV1::new(kind, reference.id.to_bytes(), reference.revision);
    let admitted = export_ok(admit_export(
        &mut host,
        &fresh_export_commit(actor, "k-1", REVISIONS_ONLY),
        &export_admission_of(ExportLimitsV1::SERVED),
    ))
    .must();
    assert_eq!(admitted.claim.revisions, [pinned_revision(key, true)]);
    erase(&mut host, kind, &reference).must();
    let read = export_ok(read_export_page(&mut host, actor, admitted.export_id, None)).must();
    assert_eq!(
        (read.members[1].state, read.replay_claim),
        (
            ArtifactRedactionStateV1::StructuralOnly,
            ErasureReplayClaimV1::StructuralOnly
        )
    );
    let bytes = export_ok(member_bytes_of(&mut host, actor, admitted.export_id, 1)).must();
    let tombstone = decode_export_revision_member_v1(&bytes, actor)
        .map_err(|error| error.to_string())
        .must();
    assert_eq!((tombstone.key, tombstone.present), (key, None));
}

/// An export that does not ask for revisions pins none, and a subject whose
/// only revision is erased contributes no produced-under epoch.
#[test]
fn revisions_are_pinned_only_when_requested_and_an_erased_one_has_no_epoch() {
    let mut host = export_host();
    let actor = EntityId::new();
    committed_revision(&mut host, GatewayRevisionKindV1::Preference, actor, true);
    let admission = export_admission_of(ExportLimitsV1::SERVED);
    let events = export_ok(admit_export(
        &mut host,
        &fresh_export_commit(actor, "k-1", EVENTS),
        &admission,
    ))
    .must();
    assert!(events.claim.revisions.is_empty());
    let revisions = export_ok(admit_export(
        &mut host,
        &fresh_export_commit(actor, "k-2", REVISIONS_ONLY),
        &admission,
    ))
    .must();
    assert_eq!(revisions.claim.revisions.len(), 1);
    assert!(revisions.claim.produced_under_epochs.is_empty());
}

/// The cut's Timelines and the revisions together are bound by
/// `export_members`: the last member fits, one more is refused and nothing
/// is appended.
#[test]
fn the_revisions_count_against_the_member_bound() {
    let mut host = export_host();
    let actor = EntityId::new();
    owned_root(&mut host, actor, 0);
    committed_revision(&mut host, GatewayRevisionKindV1::Preference, actor, false);
    let limits = |data_members| {
        export_admission_of(ExportLimitsV1 {
            data_members,
            ..ExportLimitsV1::SERVED
        })
    };
    assert_eq!(
        refusal_text(admit_export(
            &mut host,
            &fresh_export_commit(actor, "k-1", BOTH),
            &limits(1)
        )),
        "Gateway(ExportBuildTooLarge { maximum: 1 })"
    );
    assert_eq!(
        refusal_text(admit_export(
            &mut host,
            &fresh_export_commit(actor, "k-1", REVISIONS_ONLY),
            &limits(0)
        )),
        "Gateway(ExportBuildTooLarge { maximum: 0 })"
    );
    assert!(!export_ok(export_timeline_recorded(&mut host)).must());
    committed_revision(&mut host, GatewayRevisionKindV1::OptionSpec, actor, false);
    assert_eq!(
        refusal_text(admit_export(
            &mut host,
            &fresh_export_commit(actor, "k-1", BOTH),
            &limits(2)
        )),
        "Gateway(ExportBuildTooLarge { maximum: 2 })"
    );
    let admitted = export_ok(admit_export(
        &mut host,
        &fresh_export_commit(actor, "k-1", BOTH),
        &limits(3),
    ))
    .must();
    assert_eq!(admitted.claim.revisions.len(), 2);
}

/// The revision port a pin reads: its answers are fixed.
struct StubRevisionsV1 {
    keys: Result<Vec<GatewayRevisionKeyV1>, GatewayRevisionErrorV1>,
    state: Result<Option<GatewayRevisionStateV1>, GatewayRevisionErrorV1>,
    loads: Cell<usize>,
}

impl GatewayRevisionPortV1 for StubRevisionsV1 {
    fn commit_gateway_revision(
        &mut self,
        _draft: pos_core::GatewayRevisionDraftV1,
    ) -> Result<pos_core::GatewayRevisionCommitV1, GatewayRevisionErrorV1> {
        Err(GatewayRevisionErrorV1::Unavailable)
    }

    fn gateway_revision_of_request(
        &mut self,
        _draft: &pos_core::GatewayRevisionDraftV1,
    ) -> Result<Option<GatewayRevisionStateV1>, GatewayRevisionErrorV1> {
        Err(GatewayRevisionErrorV1::Unavailable)
    }

    fn load_gateway_revision(
        &self,
        _key: GatewayRevisionKeyV1,
    ) -> Result<Option<GatewayRevisionStateV1>, GatewayRevisionErrorV1> {
        self.loads.set(self.loads.get() + 1);
        self.state.clone()
    }

    fn load_gateway_revision_of(
        &self,
        _key: GatewayRevisionKeyV1,
        _subject: EntityId,
    ) -> Result<Option<GatewayRevisionStateV1>, GatewayRevisionErrorV1> {
        Err(GatewayRevisionErrorV1::Unavailable)
    }

    fn gateway_revisions_of_subject(
        &self,
        _subject: EntityId,
        _maximum: usize,
    ) -> Result<Vec<GatewayRevisionKeyV1>, GatewayRevisionErrorV1> {
        self.keys.clone()
    }

    fn erase_gateway_revision(
        &mut self,
        _permit: pos_core::GatewayRevisionErasurePermitV1,
    ) -> Result<Option<pos_core::GatewayRevisionTombstoneV1>, GatewayRevisionErrorV1> {
        Err(GatewayRevisionErrorV1::Unavailable)
    }

    fn erase_gateway_revisions(
        &mut self,
        _permits: Vec<pos_core::GatewayRevisionErasurePermitV1>,
    ) -> Result<Vec<Option<pos_core::GatewayRevisionTombstoneV1>>, GatewayRevisionErrorV1> {
        Err(GatewayRevisionErrorV1::Unavailable)
    }
}

/// The count of revisions a pin over `keys` returns, whose every load
/// answers `state`, and the number of loads it made.
fn stub_pin(
    keys: Result<Vec<GatewayRevisionKeyV1>, GatewayRevisionErrorV1>,
    state: Result<Option<GatewayRevisionStateV1>, GatewayRevisionErrorV1>,
    budget: &mut ExportReadBudgetV1,
) -> (BuildResult<usize>, usize) {
    let port = StubRevisionsV1 {
        keys,
        state,
        loads: Cell::new(0),
    };
    let limits = ExportLimitsV1::SERVED;
    let pinned = pin_subject_revisions(&port, EntityId::new(), (4, 4), (budget, &limits));
    (pinned.map(|members| members.len()), port.loads.get())
}

fn stub_key() -> GatewayRevisionKeyV1 {
    GatewayRevisionKeyV1::new(GatewayRevisionKindV1::Preference, [1; 16], NonZeroU64::MIN)
}

fn erased_state() -> GatewayRevisionStateV1 {
    GatewayRevisionStateV1::Erased(GatewayRevisionTombstoneV1::new(
        stub_key(),
        EntityId::new(),
        [0; 32],
    ))
}

/// A budget with `remaining_read_bytes` that ends `ends_in` from now.
fn stub_budget(remaining_read_bytes: u64, ends_in: Duration) -> ExportReadBudgetV1 {
    ExportReadBudgetV1 {
        deadline: Instant::now() + ends_in,
        remaining_read_bytes,
    }
}

/// A store that cannot enumerate or load a pinned revision is an unavailable
/// host, a malformed record or a listed revision it cannot load is the
/// internal-failure arm.
#[test]
fn a_pin_over_a_failing_revision_store_fails_closed() {
    let key = stub_key();
    let unavailable = ExportBuildErrorV1::Host(ErasureHostErrorV1::RecoveryUnavailable);
    let pin = |keys, state| {
        let mut budget = stub_budget(1_000, Duration::from_mins(1));
        stub_pin(keys, state, &mut budget).0
    };
    assert_eq!(
        pin(Err(GatewayRevisionErrorV1::Unavailable), Ok(None)),
        Err(unavailable)
    );
    assert_eq!(
        pin(Err(GatewayRevisionErrorV1::InvalidRecord), Ok(None)),
        Err(ExportBuildErrorV1::Internal)
    );
    assert_eq!(
        pin(Ok(vec![key]), Err(GatewayRevisionErrorV1::Unavailable)),
        Err(unavailable)
    );
    assert_eq!(
        pin(Ok(vec![key]), Err(GatewayRevisionErrorV1::InvalidRecord)),
        Err(ExportBuildErrorV1::Internal)
    );
    assert_eq!(
        pin(Ok(vec![key]), Ok(None)),
        Err(ExportBuildErrorV1::Internal)
    );
}

/// Each pinned revision is charged its 64 bytes when it is loaded: a total of
/// exactly two charges pins two, one byte less stops at the second.
#[test]
fn a_pin_charges_each_loaded_revision_and_stops_at_the_first_overrun() {
    let state = Ok(Some(erased_state()));
    let overhead = EXPORT_READ_EVENT_OVERHEAD_V1;
    let mut exact = stub_budget(2 * overhead, Duration::from_mins(1));
    let pinned = stub_pin(Ok(vec![stub_key(); 2]), state.clone(), &mut exact);
    assert_eq!(pinned, (Ok(2), 2));
    assert_eq!(exact.remaining_read_bytes, 0);
    let mut short = stub_budget(2 * overhead - 1, Duration::from_mins(1));
    let pinned = stub_pin(Ok(vec![stub_key(); 3]), state, &mut short);
    let overrun = ExportBuildErrorV1::TooLarge {
        maximum: ExportLimitsV1::SERVED.read_bytes,
    };
    assert_eq!(pinned, (Err(overrun), 2));
    assert_eq!(short.remaining_read_bytes, overhead - 1);
}

/// Pinning checks the build deadline after each load, so it stops at the
/// first revision once the deadline has passed.
#[test]
fn a_pin_stops_at_the_first_load_once_the_deadline_has_passed() {
    let keys = Ok(vec![stub_key(); 3]);
    let state = Ok(Some(erased_state()));
    let mut expired = stub_budget(1_000, Duration::ZERO);
    let pinned = stub_pin(keys.clone(), state.clone(), &mut expired);
    assert_eq!(pinned, (Err(ExportBuildErrorV1::DeadlineExceeded), 1));
    let mut open = stub_budget(1_000, Duration::from_mins(1));
    assert_eq!(stub_pin(keys, state, &mut open), (Ok(3), 3));
}

/// P34 step 5: before the first export, and for an Event that is no claim
/// or another caller's claim, every read is not-found.
#[test]
fn a_read_never_enumerates() {
    let mut host = export_host();
    let actor = EntityId::new();
    let unknown = EventId::new();
    assert_eq!(
        refusal_text(read_export_page(&mut host, actor, unknown, None)),
        "NotFound"
    );
    let read = ExportMemberReadV1 {
        export_id: unknown,
        principal_id: PRINCIPAL,
        actor,
        index: 0,
    };
    assert_eq!(
        refusal_text(lookup_subject_export_member(&mut host, &read)),
        "NotFound"
    );
    assert_eq!(
        refusal_text(member_bytes_of(&mut host, actor, unknown, 1)),
        "NotFound"
    );
    let note = raw_export_event(&mut host, actor, "note", Vec::new()).id;
    let admitted = export_ok(admit_export(
        &mut host,
        &fresh_export_commit(actor, "k-1", EVENTS),
        &export_admission_of(ExportLimitsV1::SERVED),
    ))
    .must();
    for (export_id, reader, principal_id) in [
        (note, actor, PRINCIPAL),
        (unknown, actor, PRINCIPAL),
        (admitted.export_id, EntityId::new(), PRINCIPAL),
        (admitted.export_id, actor, [8; 16]),
    ] {
        let read = ExportPageReadV1 {
            export_id,
            principal_id,
            actor: reader,
            cursor: None,
        };
        let found =
            read_subject_export_page(&mut host, &read, &ExportLimitsV1::SERVED, Instant::now());
        assert_eq!(refusal_text(found), "NotFound");
    }
    // The member lookup answers the consent of a member within the export.
    let read = ExportMemberReadV1 {
        export_id: admitted.export_id,
        principal_id: PRINCIPAL,
        actor,
        index: 0,
    };
    assert_eq!(
        export_ok(lookup_subject_export_member(&mut host, &read)).must(),
        admitted.claim.consent_ref
    );
    let past = ExportMemberReadV1 { index: 1, ..read };
    assert_eq!(
        refusal_text(lookup_subject_export_member(&mut host, &past)),
        "NotFound"
    );
    assert_eq!(
        refusal_text(member_bytes_of(&mut host, actor, admitted.export_id, 1)),
        "Internal"
    );
}

/// D8, P36: a cursor of another redaction generation is stale before its
/// index is checked; an index at the member count is out of range.
#[test]
fn a_cursor_is_bound_to_the_generation_and_the_member_count() {
    let mut host = export_host();
    let actor = EntityId::new();
    owned_root(&mut host, actor, 0);
    let admitted = export_ok(admit_export(
        &mut host,
        &fresh_export_commit(actor, "k-1", EVENTS),
        &export_admission_of(ExportLimitsV1::SERVED),
    ))
    .must();
    let cursor = |generation, next_index| {
        Some(SubjectExportCursorV1 {
            generation,
            next_index,
        })
    };
    assert_eq!(
        refusal_text(read_export_page(
            &mut host,
            actor,
            admitted.export_id,
            cursor(1, 9)
        )),
        "StaleCursor"
    );
    assert_eq!(
        refusal_text(read_export_page(
            &mut host,
            actor,
            admitted.export_id,
            cursor(0, 2)
        )),
        "CursorOutOfRange"
    );
    let read = export_ok(read_export_page(
        &mut host,
        actor,
        admitted.export_id,
        cursor(0, 1),
    ))
    .must();
    assert_eq!(
        (read.generation, read.members.len(), read.next),
        (0, 1, None)
    );
    assert_eq!(read.members[0].index, 1);
}

/// P35, P45: a page holds at most 100 members and stops before its 65th
/// withheld entry; the next cursor continues it.
#[test]
fn a_page_stops_at_100_members_or_before_its_65th_withheld_entry() {
    let mut host = export_host();
    let actor = EntityId::new();
    let mut frozen: Vec<ExportClaimTimelineV1> = (0..70)
        .map(|_| pinned_export_timeline(owned_root(&mut host, actor, 0), 1, false))
        .collect();
    frozen.sort_by_key(|timeline| timeline.timeline_id);
    let erased = |count: u64| -> Vec<ExportClaimRevisionV1> {
        (1..=count)
            .filter_map(NonZeroU64::new)
            .map(|revision| ExportClaimRevisionV1 {
                key: GatewayRevisionKeyV1::new(
                    GatewayRevisionKindV1::Preference,
                    [3; 16],
                    revision,
                ),
                available_at_creation: false,
            })
            .collect()
    };
    let withheld = raw_claim(&mut host, &claim_of(actor, frozen, erased(50)), "k-1");
    let first = export_ok(read_export_page(&mut host, actor, withheld, None)).must();
    assert_eq!((first.member_count, first.members.len()), (121, 65));
    assert_eq!(
        first.next,
        Some(SubjectExportCursorV1 {
            generation: 0,
            next_index: 65
        })
    );
    let second = export_ok(read_export_page(&mut host, actor, withheld, first.next)).must();
    assert_eq!(
        (second.members.len(), second.members[0].index, second.next),
        (56, 65, None)
    );
    let structural = raw_claim(&mut host, &claim_of(actor, Vec::new(), erased(150)), "k-2");
    let first = export_ok(read_export_page(&mut host, actor, structural, None)).must();
    assert_eq!(
        (first.members.len(), first.next.map(|next| next.next_index)),
        (100, Some(100))
    );
    assert_eq!(
        first.members[1].state,
        ArtifactRedactionStateV1::StructuralOnly
    );
    let second = export_ok(read_export_page(&mut host, actor, structural, first.next)).must();
    assert_eq!((second.members.len(), second.next), (51, None));
}

/// P11, P17, P40: a pinned revision is `none` while stored and
/// `structural-only` once erased, which degrades the export; its member
/// is the `EXR1` record of its state.
#[test]
fn a_pinned_revision_is_rebuilt_from_its_current_state() {
    let mut host = export_host();
    let actor = EntityId::new();
    let reference = stored_revision(&mut host, GatewayRevisionKindV1::Preference, actor);
    let key = GatewayRevisionKeyV1::new(
        GatewayRevisionKindV1::Preference,
        reference.id.to_bytes(),
        reference.revision,
    );
    let revision = ExportClaimRevisionV1 {
        key,
        available_at_creation: true,
    };
    let export_id = raw_claim(
        &mut host,
        &claim_of(actor, Vec::new(), vec![revision]),
        "k-1",
    );
    let read = export_ok(read_export_page(&mut host, actor, export_id, None)).must();
    assert_eq!(read.members[1].class, SubjectExportClassV1::Revisions);
    assert_eq!(read.members[1].state, ArtifactRedactionStateV1::None);
    assert_eq!(read.replay_claim, ErasureReplayClaimV1::Exact);
    let bytes = export_ok(member_bytes_of(&mut host, actor, export_id, 1)).must();
    let present = decode_export_revision_member_v1(&bytes, actor)
        .map_err(|error| error.to_string())
        .must();
    let content = present
        .present
        .ok_or("a stored revision has content")
        .must();
    let canonical = canonical_content(GatewayRevisionKindV1::Preference, reference.id, actor);
    assert_eq!(
        (content.content.to_vec(), content.mode.binding_epoch().get()),
        (canonical, 1)
    );
    erase(&mut host, GatewayRevisionKindV1::Preference, &reference).must();
    let read = export_ok(read_export_page(&mut host, actor, export_id, None)).must();
    assert_eq!(
        read.members[1].state,
        ArtifactRedactionStateV1::StructuralOnly
    );
    assert_eq!(read.lifecycle, SubjectExportLifecycleV1::Degraded);
    let bytes = export_ok(member_bytes_of(&mut host, actor, export_id, 1)).must();
    let erased = decode_export_revision_member_v1(&bytes, actor)
        .map_err(|error| error.to_string())
        .must();
    assert!(erased.present.is_none());
}

/// P32: every inconsistency a read can meet is the internal-failure arm,
/// a rebuild past a size bound included.
#[test]
fn a_store_inconsistent_with_the_pinned_cut_is_the_internal_failure_arm() {
    let mut host = export_host();
    let actor = EntityId::new();
    let root = owned_root(&mut host, actor, 2);
    let key =
        |revision| GatewayRevisionKeyV1::new(GatewayRevisionKindV1::OptionSpec, [4; 16], revision);
    let other = stored_revision(
        &mut host,
        GatewayRevisionKindV1::Preference,
        EntityId::new(),
    );
    let foreign = GatewayRevisionKeyV1::new(
        GatewayRevisionKindV1::Preference,
        other.id.to_bytes(),
        NonZeroU64::MIN,
    );
    let cases = [
        claim_of(
            actor,
            vec![pinned_export_timeline(root, 3, true)],
            Vec::new(),
        ),
        claim_of(
            actor,
            Vec::new(),
            vec![ExportClaimRevisionV1 {
                key: key(NonZeroU64::MIN),
                available_at_creation: true,
            }],
        ),
        claim_of(
            actor,
            Vec::new(),
            vec![ExportClaimRevisionV1 {
                key: foreign,
                available_at_creation: true,
            }],
        ),
        ExportClaimV1 {
            produced_under_epochs: vec![NonZeroU64::MIN.saturating_add(6)],
            ..claim_of(actor, Vec::new(), Vec::new())
        },
        ExportClaimV1 {
            mode_profile_digest: [0; 32],
            ..claim_of(actor, Vec::new(), Vec::new())
        },
    ];
    for (index, claim) in cases.iter().enumerate() {
        let export_id = raw_claim(&mut host, claim, &format!("k-{index}"));
        assert_eq!(
            refusal_text(read_export_page(&mut host, actor, export_id, None)),
            "Internal",
            "case {index}"
        );
    }
}

/// P30, P32: a rebuild past a size bound is the internal-failure arm on a
/// read, because pinned bytes never grow.
#[test]
fn a_rebuild_past_a_size_bound_is_the_internal_failure_arm() {
    let mut host = export_host();
    let actor = EntityId::new();
    let root = owned_root(&mut host, actor, 2);
    let export_id = raw_claim(
        &mut host,
        &claim_of(
            actor,
            vec![pinned_export_timeline(root, 2, true)],
            Vec::new(),
        ),
        "sized",
    );
    for limits in [
        ExportLimitsV1 {
            bytes: 1,
            ..ExportLimitsV1::SERVED
        },
        ExportLimitsV1 {
            read_bytes: 1,
            ..ExportLimitsV1::SERVED
        },
    ] {
        let read = ExportPageReadV1 {
            export_id,
            principal_id: PRINCIPAL,
            actor,
            cursor: None,
        };
        assert_eq!(
            refusal_text(read_subject_export_page(
                &mut host,
                &read,
                &limits,
                Instant::now()
            )),
            "Internal"
        );
        let index = ExportMemberReadV1 {
            export_id,
            principal_id: PRINCIPAL,
            actor,
            index: 1,
        };
        assert_eq!(
            refusal_text(build_subject_export_member(
                &mut host,
                &index,
                &limits,
                Instant::now()
            )),
            "Internal"
        );
    }
    let limits = ExportLimitsV1 {
        read_bytes: 1,
        ..ExportLimitsV1::SERVED
    };
    let revision = ExportClaimRevisionV1 {
        key: GatewayRevisionKeyV1::new(GatewayRevisionKindV1::OptionSpec, [4; 16], NonZeroU64::MIN),
        available_at_creation: false,
    };
    let erased = raw_claim(
        &mut host,
        &claim_of(actor, Vec::new(), vec![revision]),
        "erased",
    );
    let read = ExportPageReadV1 {
        export_id: erased,
        principal_id: PRINCIPAL,
        actor,
        cursor: None,
    };
    assert_eq!(
        refusal_text(read_subject_export_page(
            &mut host,
            &read,
            &limits,
            Instant::now()
        )),
        "Internal"
    );
}

/// P32 cause 1: a claim payload that does not decode is the internal arm
/// for the lookup, a retry and a read alike.
#[test]
fn an_undecodable_claim_is_the_internal_failure_arm() {
    let mut host = export_host();
    let actor = EntityId::new();
    let fresh = fresh_export_commit(actor, "k-1", EVENTS);
    let entity = export_claim_entity_v1(&fresh.claim_key);
    let export_id = raw_export_event(
        &mut host,
        entity,
        SUBJECT_EXPORT_REQUEST_EVENT_TYPE_V1,
        vec![0xf6],
    )
    .id;
    assert_eq!(
        refusal_text(lookup_subject_export(&mut host, &fresh)),
        "Internal"
    );
    assert_eq!(
        refusal_text(admit_export(
            &mut host,
            &fresh,
            &export_admission_of(ExportLimitsV1::SERVED)
        )),
        "Internal"
    );
    assert_eq!(
        refusal_text(read_export_page(&mut host, actor, export_id, None)),
        "Internal"
    );
}

/// P32 cause 4: a claim with no commit epoch (written while the store was
/// unbound) is the internal arm; the scan of a Timeline holding an Event
/// past its bounds is a store failure.
#[test]
fn a_claim_without_its_commit_epoch_and_an_unreadable_scan_fail() {
    let mut host = unbound_host();
    let actor = EntityId::new();
    let export_id = raw_claim(&mut host, &claim_of(actor, Vec::new(), Vec::new()), "k-1");
    assert_eq!(
        refusal_text(read_export_page(&mut host, actor, export_id, None)),
        "Internal"
    );
    raw_export_event(&mut host, actor, &"x".repeat(18), Vec::new());
    let scanned = refusal_text(lookup_subject_export(
        &mut host,
        &fresh_export_commit(actor, "k-2", EVENTS),
    ));
    assert!(scanned.starts_with("Store("), "{scanned}");
    let committed = refusal_text(admit_export(
        &mut host,
        &fresh_export_commit(actor, "k-3", EVENTS),
        &export_admission_of(ExportLimitsV1::SERVED),
    ));
    assert!(committed.starts_with("Store("), "{committed}");
}

/// Index 0 is the manifest: its bytes decode, carry no self row and hash
/// to the digest the page lists.
#[test]
fn member_zero_is_the_manifest_of_the_page() {
    let mut host = export_host();
    let actor = EntityId::new();
    owned_root(&mut host, actor, 1);
    let admitted = export_ok(admit_export(
        &mut host,
        &fresh_export_commit(actor, "k-1", EVENTS),
        &export_admission_of(ExportLimitsV1::SERVED),
    ))
    .must();
    let read = export_ok(read_export_page(&mut host, actor, admitted.export_id, None)).must();
    let bytes = export_ok(member_bytes_of(&mut host, actor, admitted.export_id, 0)).must();
    let manifest = decode_export_manifest_v2(&bytes)
        .map_err(|error| error.to_string())
        .must();
    assert_eq!(manifest.members.len(), 1);
    assert_eq!(manifest.export_id, admitted.export_id);
    assert_eq!(read.manifest.digest, export_manifest_digest_v2(&bytes));
    let item = read.members[0];
    assert_eq!(
        (item.index, item.class),
        (0, SubjectExportClassV1::ReproManifest)
    );
    assert_eq!(item.member_ref, export_manifest_ref_v1(admitted.export_id));
    assert_eq!(
        (item.state, item.replay_claim),
        (ArtifactRedactionStateV1::None, ErasureReplayClaimV1::Exact)
    );
    assert_eq!(read.lifecycle, SubjectExportLifecycleV1::Exported);
}

/// The direct mapping of every build error at admission and on a read.
#[test]
fn every_build_error_maps_to_its_answer() {
    let limits = ExportLimitsV1 {
        build_budget: Duration::from_micros(7),
        ..ExportLimitsV1::SERVED
    };
    let cases = [
        (
            ExportBuildErrorV1::Host(ErasureHostErrorV1::RecoveryUnavailable),
            "Store(ErasureContainmentUnavailable)",
            "Store(ErasureContainmentUnavailable)",
        ),
        (ExportBuildErrorV1::Internal, "Internal", "Internal"),
        (
            ExportBuildErrorV1::TooLarge { maximum: 3 },
            "Gateway(ExportBuildTooLarge { maximum: 3 })",
            "Internal",
        ),
        (
            ExportBuildErrorV1::DeadlineExceeded,
            "Gateway(EventReadTimeExceeded { maximum_micros: 7 })",
            "Gateway(EventReadTimeExceeded { maximum_micros: 7 })",
        ),
        (
            ExportBuildErrorV1::Binding(GatewayModeBindingErrorV1::Unbound),
            "Store(ModeBindingStale)",
            "Store(ModeBindingStale)",
        ),
        (
            ExportBuildErrorV1::Binding(GatewayModeBindingErrorV1::Mismatch),
            "Store(ModeBindingStale)",
            "Store(ModeBindingStale)",
        ),
        (
            ExportBuildErrorV1::Binding(GatewayModeBindingErrorV1::Unavailable),
            UNAVAILABLE_BINDING,
            UNAVAILABLE_BINDING,
        ),
        (
            ExportBuildErrorV1::Binding(GatewayModeBindingErrorV1::InvalidRecord),
            UNAVAILABLE_BINDING,
            UNAVAILABLE_BINDING,
        ),
    ];
    for (error, admitted, read) in cases {
        assert_eq!(
            format!("{:?}", export_admission_failure(error, &limits)),
            admitted
        );
        assert_eq!(
            format!("{:?}", export_rebuild_failure(error, &limits)),
            read
        );
    }
    let reads = [
        (
            ExportReadErrorV1::Host(ErasureHostErrorV1::AccessFrozen),
            ExportBuildErrorV1::Host(ErasureHostErrorV1::AccessFrozen),
        ),
        (ExportReadErrorV1::Incomplete, ExportBuildErrorV1::Internal),
        (
            ExportReadErrorV1::ReadBytesExceeded,
            ExportBuildErrorV1::TooLarge { maximum: 8_388_608 },
        ),
        (
            ExportReadErrorV1::DeadlineExceeded,
            ExportBuildErrorV1::DeadlineExceeded,
        ),
    ];
    for (error, expected) in reads {
        assert_eq!(
            subject_export_read_error(error, &ExportLimitsV1::SERVED),
            expected
        );
    }
}

/// The served limits of ADR-142, pinned by literal, and the S1 chunk bounds
/// equal to the Gateway's `listEvents` constants.
#[test]
fn the_served_limits_are_the_adr_values() {
    let served = ExportLimitsV1::SERVED;
    assert_eq!(served.data_members, 1_023);
    assert_eq!(served.bytes, 8_388_608);
    assert_eq!(served.read_bytes, 8_388_608);
    assert_eq!(served.mode_profiles, 64);
    assert_eq!(served.exports, 1_024);
    assert_eq!(served.per_minute, 8);
    assert_eq!(served.build_budget, Duration::from_secs(2));
    assert_eq!(served.export_budget_micros(), 2_000_000);
    // `export_bytes` never exceeds `export_member_bytes`.
    assert_eq!(served.bytes.min(MAX_EXPORT_MEMBER_BYTES_V1), served.bytes);
    assert_eq!(SCAN_TOTAL_BYTES, 33_554_432);
    assert_eq!(EXPORT_QUOTA_WINDOW, Duration::from_mins(1));
    assert_eq!((EXPORT_PAGE_ITEMS, EXPORT_WITHHELD_MEMBERS), (100, 64));
    let bounds = export_scan_bounds();
    assert_eq!(bounds.max_payload_bytes(), 32_768);
    assert_eq!(bounds.max_event_type_bytes(), 17);
    assert_eq!(bounds.max_fork_depth(), 0);
    assert_eq!(bounds.max_total_bytes(), 33_554_432);
    assert_eq!(crate::MAX_EVENT_PAYLOAD_BYTES, 262_144);
    assert_eq!(crate::MAX_EVENT_TYPE_BYTES, 65_536);
    assert_eq!(crate::MAX_FORK_DEPTH, 64);
    assert_eq!(crate::MAX_EVENTS_READ_TIME_MICROS, 5_000_000);
    assert_eq!(EXPORT_READ_CHUNK_EVENTS_V1, 256);
    assert_eq!((EXPORT_EPOCH_CHUNK, EXPORT_EPOCH_SPAN), (256, 255));
}

/// P28 step 7.5: the commit-epoch lookups check the build's deadline after
/// every 256 lookups, so an overrun is at most one chunk.
#[test]
fn the_epoch_lookups_check_the_deadline_after_every_chunk() {
    let mut host = export_host();
    let actor = EntityId::new();
    let root = owned_root(&mut host, actor, 0);
    for byte in 0..257_u16 {
        append_export_event(&mut host, root, actor, "note", byte.to_be_bytes().to_vec());
    }
    let meta = host
        .read_sender()
        .must()
        .timeline(root)
        .must()
        .ok_or("the root")
        .must()
        .meta;
    let now = Instant::now();
    let deadline = now + Duration::from_secs(1);
    let calls = std::cell::Cell::new(0);
    let clock = || {
        calls.set(calls.get() + 1);
        now
    };
    let binding: &dyn GatewayModeBindingPortV1 = host.gateway_mode_binding();
    for (local_head, checks) in [(0, 0), (256, 1), (257, 2)] {
        calls.set(0);
        let timeline = ExportCutTimelineV1 {
            id: meta.id,
            meta: Some(meta.clone()),
            local_head,
        };
        let mut epochs = BTreeSet::new();
        let looked_up = export_timeline_epochs(binding, &timeline, &mut epochs, (deadline, &clock));
        assert_eq!(looked_up, Ok(()));
        assert_eq!(calls.get(), checks, "head {local_head}");
        assert_eq!(epochs.len(), usize::from(local_head > 0));
    }
    // A clock at the deadline stops the lookups after the first chunk.
    let timeline = ExportCutTimelineV1 {
        id: meta.id,
        meta: Some(meta),
        local_head: 257,
    };
    let late = || deadline;
    let mut epochs = BTreeSet::new();
    let stopped = export_timeline_epochs(binding, &timeline, &mut epochs, (deadline, &late));
    assert_eq!(stopped, Err(ExportBuildErrorV1::DeadlineExceeded));
}

/// A bound `SQLite` host in `directory`, and its store path.
fn sqlite_host(directory: &tempfile::TempDir) -> (ErasureExecutionHostV1, String) {
    let path = directory
        .path()
        .join("exports.db")
        .to_str()
        .ok_or("temporary path is not UTF-8")
        .must()
        .to_owned();
    let mut host = ErasureExecutionHostV1::open_verified_empty(
        StoreConfig::Sqlite { path: path.clone() },
        ErasureRecoveryLimitsV1::compiled_maximum(),
    )
    .must();
    drop(test_bound_host(&mut host, GatewayModeProfileIdV1::Local));
    (host, path)
}

/// A binding port whose calls fail with one error, as a store that cannot
/// read its binding tables answers, except that `load_commit_epoch` answers
/// `epoch` and records every sequence it was asked about.
struct ScriptedBindingV1 {
    error: GatewayModeBindingErrorV1,
    epoch: Result<Option<NonZeroU64>, GatewayModeBindingErrorV1>,
    seen: std::cell::RefCell<Vec<u64>>,
}

impl ScriptedBindingV1 {
    /// A port every call of which fails with `error`.
    fn failing_binding_port(error: GatewayModeBindingErrorV1) -> Self {
        Self {
            error,
            epoch: Err(error),
            seen: std::cell::RefCell::default(),
        }
    }

    /// A port that answers epoch 1 for every sequence.
    fn recording_binding_port() -> Self {
        Self {
            error: GatewayModeBindingErrorV1::Unavailable,
            epoch: Ok(Some(NonZeroU64::MIN)),
            seen: std::cell::RefCell::default(),
        }
    }
}

impl GatewayModeBindingPortV1 for ScriptedBindingV1 {
    fn bind_empty_store_mode(
        &mut self,
        _permit: pos_core::GatewayModeBindPermitV1,
    ) -> Result<GatewayModeBindingRecordV1, GatewayModeBindingErrorV1> {
        Err(self.error)
    }

    fn attach_mode_binding(
        &mut self,
        _expected: &GatewayModeProfileRefV1,
    ) -> Result<GatewayModeBindingRecordV1, GatewayModeBindingErrorV1> {
        Err(self.error)
    }

    fn rotate_mode(
        &mut self,
        _permit: pos_core::GatewayModeRotationPermitV1,
    ) -> Result<GatewayModeBindingRecordV1, GatewayModeBindingErrorV1> {
        Err(self.error)
    }

    fn migrate_mode(
        &mut self,
        _permit: pos_core::GatewayModeMigrationPermitV1,
    ) -> Result<GatewayModeBindingRecordV1, GatewayModeBindingErrorV1> {
        Err(self.error)
    }

    fn load_mode_binding(
        &self,
    ) -> Result<Option<GatewayModeBindingRecordV1>, GatewayModeBindingErrorV1> {
        Err(self.error)
    }

    fn load_mode_binding_history(
        &self,
    ) -> Result<Vec<GatewayModeBindingHistoryEntryV1>, GatewayModeBindingErrorV1> {
        Err(self.error)
    }

    fn load_commit_epoch(
        &self,
        _timeline: TimelineId,
        local_seq: Seq,
    ) -> Result<Option<NonZeroU64>, GatewayModeBindingErrorV1> {
        self.seen.borrow_mut().push(local_seq.as_u64());
        self.epoch
    }
}

/// A fault-injected binding port is a store failure on every binding
/// lookup, never the internal-failure arm nor a missing epoch: an unbound
/// store is stale, an unreadable one unavailable.
#[test]
fn a_failing_binding_port_is_a_store_failure() {
    let mut host = export_host();
    let meta = host
        .command_sender()
        .must()
        .create_owned_timeline("t", EntityId::new())
        .must()
        .meta;
    let timeline = ExportCutTimelineV1 {
        id: meta.id,
        meta: Some(meta),
        local_head: 1,
    };
    let deadline = Instant::now() + Duration::from_secs(1);
    for (error, expected) in [
        (
            GatewayModeBindingErrorV1::Unbound,
            "Store(ModeBindingStale)",
        ),
        (GatewayModeBindingErrorV1::Unavailable, UNAVAILABLE_BINDING),
    ] {
        let port = ScriptedBindingV1::failing_binding_port(error);
        let mut epochs = BTreeSet::new();
        let lookup =
            export_timeline_epochs(&port, &timeline, &mut epochs, (deadline, &Instant::now));
        assert_eq!(lookup, Err(ExportBuildErrorV1::Binding(error)));
        let answers = [
            refusal_text(export_binding_digest(&port)),
            refusal_text(export_produced_under(&port, &[NonZeroU64::MIN])),
            refusal_text(export_claim_binding(&port, Seq::from_u64(1), [0; 32])),
        ];
        assert_eq!(answers, [expected; 3]);
    }
}

/// The largest export the served limits admit, about
/// 8 MiB of reads on the `SQLite` store, is built whole under a deadline
/// passed as an injected instant, so the test never depends on the wall
/// clock; the 2-second figure is the pinned `build_budget`.
#[test]
fn the_largest_export_is_built_whole_under_an_injected_deadline() {
    let directory = tempfile::tempdir().must();
    let (mut host, _) = sqlite_host(&directory);
    let actor = EntityId::new();
    let root = host
        .command_sender()
        .must()
        .create_owned_timeline("t", actor)
        .must()
        .id();
    for _ in 0..31 {
        append_export_event(&mut host, root, actor, "note", vec![1; 256 * 1024]);
    }
    let started = Instant::now() + Duration::from_hours(1);
    let admitted = export_ok(commit_subject_export(
        &mut host,
        &fresh_export_commit(actor, "k-1", EVENTS),
        &export_admission_of(ExportLimitsV1::SERVED),
        started,
    ))
    .must();
    assert_eq!(
        admitted.claim.timelines,
        [pinned_export_timeline(root, 31, true)]
    );
    let request = ExportPageReadV1 {
        export_id: admitted.export_id,
        principal_id: PRINCIPAL,
        actor,
        cursor: None,
    };
    let read = export_ok(read_subject_export_page(
        &mut host,
        &request,
        &ExportLimitsV1::SERVED,
        started,
    ))
    .must();
    let content = read.members[1].content.ok_or("the member has bytes").must();
    assert!(content.byte_size > 31 * 256 * 1024);
    assert!(content.byte_size <= u64::try_from(MAX_EXPORT_MEMBER_BYTES_V1).must());
}

/// Every local sequence of a timeline is looked up exactly once, across
/// chunk edges, so the chunk span cannot drift by one.
#[test]
fn every_local_sequence_is_looked_up_exactly_once() {
    let mut host = export_host();
    let meta = host
        .command_sender()
        .must()
        .create_owned_timeline("t", EntityId::new())
        .must()
        .meta;
    let timeline = ExportCutTimelineV1 {
        id: meta.id,
        meta: Some(meta),
        local_head: 600,
    };
    let port = ScriptedBindingV1::recording_binding_port();
    let mut epochs = BTreeSet::new();
    let deadline = Instant::now() + Duration::from_secs(1);
    export_timeline_epochs(&port, &timeline, &mut epochs, (deadline, &Instant::now)).must();
    assert_eq!(*port.seen.borrow(), (1..=600).collect::<Vec<u64>>());
    assert_eq!(epochs.len(), 1);
}

/// A malformed stored record is the internal-failure arm; an unavailable
/// store is the retryable unavailable host.
#[test]
fn a_revision_store_failure_maps_to_its_answer() {
    assert_eq!(
        export_revision_failure(GatewayRevisionErrorV1::InvalidRecord),
        ExportBuildErrorV1::Internal
    );
    assert_eq!(
        export_revision_failure(GatewayRevisionErrorV1::Unavailable),
        ExportBuildErrorV1::Host(ErasureHostErrorV1::RecoveryUnavailable)
    );
}

/// The refusal text of a revisions-only export of one revision of `kind`
/// with raw `content`, or `ok`.
fn raw_content_outcome(kind: GatewayRevisionKindV1, content: Vec<u8>) -> String {
    let mut host = export_host();
    let actor = EntityId::new();
    raw_revision(&mut host, kind, EntityId::new().inner(), actor, content).must();
    revisions_export_outcome(&mut host, actor, "k-1", ExportLimitsV1::SERVED)
}

/// Stored content that does not decode, decodes but does not encode back to
/// its bytes, or belongs to the other family is never exported as exact.
#[test]
fn malformed_revision_content_is_the_internal_failure_arm() {
    let preference = GatewayRevisionKindV1::Preference;
    let option_spec = GatewayRevisionKindV1::OptionSpec;
    let id = Ulid::nil();
    let actor = EntityId::new();
    let mut trailing = canonical_content(preference, id, actor);
    trailing.push(0);
    assert!(crate::revision::preview_weights(&trailing).is_some());
    assert_eq!(raw_content_outcome(preference, vec![1, 2]), "Internal");
    assert_eq!(raw_content_outcome(preference, trailing), "Internal");
    assert_eq!(
        raw_content_outcome(preference, canonical_content(option_spec, id, actor)),
        "Internal"
    );
    assert_eq!(
        raw_content_outcome(option_spec, canonical_content(preference, id, actor)),
        "Internal"
    );
    assert_eq!(
        raw_content_outcome(preference, canonical_content(preference, id, actor)),
        "ok"
    );
    assert_eq!(
        raw_content_outcome(option_spec, canonical_content(option_spec, id, actor)),
        "ok"
    );
}

/// Pinning stops at the build deadline: a passed deadline is the time-bound
/// answer of an export of stored revisions.
#[test]
fn a_passed_build_deadline_stops_the_revision_pin() {
    let (mut host, actor) = host_with_one_revision();
    let expired = ExportLimitsV1 {
        build_budget: Duration::ZERO,
        ..ExportLimitsV1::SERVED
    };
    assert_eq!(
        revisions_export_outcome(&mut host, actor, "k-1", expired),
        "Gateway(EventReadTimeExceeded { maximum_micros: 0 })"
    );
}

/// An append that answers no Event is the internal-failure arm.
#[test]
fn an_append_without_an_event_is_the_internal_failure_arm() {
    assert_eq!(
        refusal_text(first_appended_export_event(Vec::new())),
        "Internal"
    );
}

#[test]
fn a_fenced_read_error_is_a_build_error_of_its_kind() {
    let busy = ConsentAuthorityErrorV1::Busy;
    let frozen = ErasureHostErrorV1::AccessFrozen;
    assert!(matches!(
        export_build_read_error(FencedReadErrorV1::Authority(busy)),
        ExportBuildErrorV1::Consent(ConsentAuthorityErrorV1::Busy)
    ));
    assert!(matches!(
        export_build_read_error(FencedReadErrorV1::Read(frozen)),
        ExportBuildErrorV1::Host(ErasureHostErrorV1::AccessFrozen)
    ));
    assert!(matches!(
        export_build_read_error(FencedReadErrorV1::Host(frozen)),
        ExportBuildErrorV1::Host(ErasureHostErrorV1::AccessFrozen)
    ));
}

#[test]
fn a_consent_build_error_is_a_store_failure_of_the_refusal() {
    let failure = export_admission_failure(
        ExportBuildErrorV1::Consent(ConsentAuthorityErrorV1::LeaseFenced),
        &ExportLimitsV1::SERVED,
    );
    assert!(matches!(
        failure,
        SubjectExportFailureV1::Store(CoreError::ConsentAuthority(
            ConsentAuthorityErrorV1::LeaseFenced
        ))
    ));
}

#[test]
fn a_consent_read_error_is_the_consent_build_error() {
    let refusal = ConsentAuthorityErrorV1::LeaseFenced;
    assert_eq!(
        subject_export_read_error(ExportReadErrorV1::Consent(refusal), &ExportLimitsV1::SERVED),
        ExportBuildErrorV1::Consent(refusal)
    );
}

/// The consent an `OwnTracks` enrollment is fenced by.
const GEOGRAPHY_CONSENT: ([u8; 32], u64, [u8; 32]) = ([1; 32], 1, [2; 32]);

/// Seed `store` with the Local binding, a root of `actor` and the `OwnTracks`
/// enrollment that lets geographic evidence reach that root.
fn seed_geographic_root<S>(store: &mut S, actor: EntityId) -> TimelineId
where
    S: EventStore + GatewayModeBindingPortV1 + OwnTracksEnrollmentStore,
{
    seed_enrolled_root(store, actor, TimelineMeta::root_owned("r", actor))
}

/// [`seed_geographic_root`] for the results root of `actor`.
fn seed_geographic_results_root<S>(store: &mut S, actor: EntityId) -> TimelineId
where
    S: EventStore + GatewayModeBindingPortV1 + OwnTracksEnrollmentStore,
{
    bind_test_store(store, GatewayModeProfileIdV1::Local).must();
    enroll_results_root(store, actor)
}

/// Create the results root of `actor` in the bound `store` and let geographic
/// evidence reach it.
pub(crate) fn enroll_results_root<S>(store: &mut S, actor: EntityId) -> TimelineId
where
    S: EventStore + OwnTracksEnrollmentStore,
{
    let meta = TimelineMeta {
        id: export_results_root(actor),
        ..TimelineMeta::root_owned("counterfactual-results", actor)
    };
    enroll_root(store, actor, meta)
}

fn seed_enrolled_root<S>(store: &mut S, actor: EntityId, meta: TimelineMeta) -> TimelineId
where
    S: EventStore + GatewayModeBindingPortV1 + OwnTracksEnrollmentStore,
{
    bind_test_store(store, GatewayModeProfileIdV1::Local).must();
    enroll_root(store, actor, meta)
}

fn enroll_root<S>(store: &mut S, actor: EntityId, meta: TimelineMeta) -> TimelineId
where
    S: EventStore + OwnTracksEnrollmentStore,
{
    let root = store.create_timeline_with_meta(meta).must().id();
    let fence = GeoLocationAdmissionFenceV1::new(1, GEOGRAPHY_CONSENT, (1, false, 1));
    store
        .pair_owntracks_enrollment(OwnTracksEnrollmentRequestV1::new(
            root, actor, fence, [3; 32],
        ))
        .must();
    root
}

/// Admit one geographic observation of `actor` into the enrolled `root`.
pub(crate) fn admit_geography(
    host: &mut ErasureExecutionHostV1,
    root: TimelineId,
    actor: EntityId,
) {
    let request = GeoLocationAdmissionRequestV1::from_input(GeoLocationAdmissionInputV1::new(
        root,
        actor,
        CanonicalBytes::from_static(b"payload"),
        1,
        GEOGRAPHY_CONSENT,
        (1, false, 2),
        ([4; 32], [5; 32]),
    ));
    let outcome = host
        .command_sender()
        .must()
        .admit_geo_location(request)
        .must()
        .must();
    assert!(outcome.is_accepted());
}

fn memory_geographic_host(actor: EntityId) -> (ErasureExecutionHostV1, TimelineId) {
    let mut store = MemoryStore::new();
    store
        .bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open()))
        .must();
    let root = seed_geographic_root(&mut store, actor);
    let host = ErasureExecutionHostV1::recover_memory_gateway_fixture(
        store,
        ErasureRecoveryLimitsV1::compiled_maximum(),
    )
    .must();
    let host = test_attach_host(host, &test_binding(GatewayModeProfileIdV1::Local, []));
    (host, root)
}

fn sqlite_geographic_host(
    directory: &tempfile::TempDir,
    actor: EntityId,
) -> (ErasureExecutionHostV1, TimelineId) {
    let path = directory
        .path()
        .join("geographic.db")
        .to_str()
        .ok_or("temporary path is not UTF-8")
        .must()
        .to_owned();
    let mut store = SqliteStore::open(&path).must();
    store
        .bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open()))
        .must();
    let root = seed_geographic_root(&mut store, actor);
    drop(store);
    let host = ErasureExecutionHostV1::open_gateway_verified_empty(
        StoreConfig::Sqlite { path },
        ErasureRecoveryLimitsV1::compiled_maximum(),
    )
    .must();
    let host = test_attach_host(host, &test_binding(GatewayModeProfileIdV1::Local, []));
    (host, root)
}

/// Of the `events` member of `timeline` in `export_id`: whether it is
/// hidden, whether it has bytes, and the refusal of a read of them.
fn hidden_state(
    host: &mut ErasureExecutionHostV1,
    actor: EntityId,
    export_id: EventId,
    timeline: TimelineId,
) -> (bool, bool, String) {
    let page = export_ok(read_export_page(host, actor, export_id, None)).must();
    let member_ref = export_member_ref_v1(ExportDataSourceV1::Timeline(timeline));
    let item = page
        .members
        .into_iter()
        .find(|item| item.member_ref == member_ref)
        .ok_or("the Timeline is a member")
        .must();
    let answer = refusal_text(member_bytes_of(host, actor, export_id, item.index));
    (item.hidden, item.content.is_some(), answer)
}

/// Geographic evidence that reaches a pinned root hides it, its pinned Fork
/// and that Fork's own Fork, and leaves the export readable; a later export
/// pins the three unavailable, and a freeze takes precedence over the evidence.
fn check_geographic_evidence(mut host: ErasureExecutionHostV1, actor: EntityId, root: TimelineId) {
    append_export_event(&mut host, root, actor, "note", vec![1]);
    let fork = host
        .command_sender()
        .must()
        .fork_timeline(root, Seq::from_u64(1), "f")
        .must()
        .id();
    append_export_event(&mut host, fork, actor, "note", vec![2]);
    let nested = host
        .command_sender()
        .must()
        .fork_timeline(fork, Seq::from_u64(2), "n")
        .must()
        .id();
    let timelines = [root, fork, nested];
    let admission = export_admission_of(ExportLimitsV1::SERVED);
    let before = export_ok(admit_export(
        &mut host,
        &fresh_export_commit(actor, "k-1", EVENTS),
        &admission,
    ))
    .must();
    admit_geography(&mut host, root, actor);

    let hidden = (true, false, "NotFound".to_owned());
    for timeline in timelines {
        assert_eq!(
            hidden_state(&mut host, actor, before.export_id, timeline),
            hidden
        );
    }
    let read = export_ok(read_export_page(&mut host, actor, before.export_id, None)).must();
    assert_eq!(read.lifecycle, SubjectExportLifecycleV1::Degraded);
    assert_eq!(
        read.replay_claim,
        ErasureReplayClaimV1::UnverifiableArtifactsMissing
    );
    drop(export_ok(member_bytes_of(&mut host, actor, before.export_id, 0)).must());

    let after = export_ok(admit_export(
        &mut host,
        &fresh_export_commit(actor, "k-2", EVENTS),
        &admission,
    ))
    .must();
    for timeline in timelines {
        let pinned = after
            .claim
            .timelines
            .iter()
            .find(|pinned| pinned.timeline_id == timeline);
        assert_eq!(
            pinned.map(|pinned| pinned.available_at_creation),
            Some(false)
        );
        assert_eq!(
            hidden_state(&mut host, actor, after.export_id, timeline),
            hidden
        );
    }
    let read = export_ok(read_export_page(&mut host, actor, after.export_id, None)).must();
    assert_eq!(read.lifecycle, SubjectExportLifecycleV1::Exported);

    host.freeze_timeline_for_test(root);
    let frozen = export_ok(admit_export(
        &mut host,
        &fresh_export_commit(actor, "k-3", EVENTS),
        &admission,
    ))
    .must();
    let erased = (false, false, "MemberDeleted".to_owned());
    for export_id in [before.export_id, after.export_id, frozen.export_id] {
        assert_eq!(hidden_state(&mut host, actor, export_id, root), erased);
    }
}

#[test]
fn geographic_evidence_after_the_cut_keeps_a_memory_export_readable() {
    let actor = EntityId::new();
    let (host, root) = memory_geographic_host(actor);
    check_geographic_evidence(host, actor, root);
}

#[test]
fn geographic_evidence_after_the_cut_keeps_a_sqlite_export_readable() {
    let directory = tempfile::tempdir().must();
    let actor = EntityId::new();
    let (host, root) = sqlite_geographic_host(&directory, actor);
    check_geographic_evidence(host, actor, root);
}

fn sqlite_export_host(directory: &tempfile::TempDir) -> ErasureExecutionHostV1 {
    let path = directory
        .path()
        .join("signed.db")
        .to_str()
        .ok_or("temporary path is not UTF-8")
        .must()
        .to_owned();
    let mut store = SqliteStore::open(&path).must();
    store
        .bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open()))
        .must();
    bind_test_store(&mut store, GatewayModeProfileIdV1::Local).must();
    drop(store);
    let host = ErasureExecutionHostV1::open_gateway_verified_empty(
        StoreConfig::Sqlite { path },
        ErasureRecoveryLimitsV1::compiled_maximum(),
    )
    .must();
    test_attach_host(host, &test_binding(GatewayModeProfileIdV1::Local, []))
}

/// The bytes of the `events` member of `timeline` in `export_id`.
fn timeline_member_bytes(
    host: &mut ErasureExecutionHostV1,
    actor: EntityId,
    export_id: EventId,
    timeline: TimelineId,
) -> Vec<u8> {
    let page = export_ok(read_export_page(host, actor, export_id, None)).must();
    let member_ref = export_member_ref_v1(ExportDataSourceV1::Timeline(timeline));
    let item = page
        .members
        .into_iter()
        .find(|item| item.member_ref == member_ref)
        .ok_or("the Timeline is a member")
        .must();
    export_ok(member_bytes_of(host, actor, export_id, item.index)).must()
}

/// The payloads of the signed rows of one exported `events` member, each
/// verified under `public_key` from the exported bytes alone.
fn verified_signed_payloads(
    member_bytes: &[u8],
    actor: EntityId,
    public_key: &PublicKey,
) -> Vec<Vec<u8>> {
    let member = decode_export_events_member_v1(member_bytes, actor).must();
    let key = verifying_key_from_public_key(public_key).must();
    member
        .rows
        .into_iter()
        .filter_map(|row| match row {
            ExportEventRowV1::Kept(kept) => Some(kept),
            ExportEventRowV1::Withheld(_) => None,
        })
        .map(|kept| {
            let signed = kept.signed.ok_or("a signed row").must();
            let payload = CanonicalBytes::from_vec(kept.payload.clone());
            let envelope = TimelineEventEnvelopeV1::new(
                TimelineEventEnvelopeInputV1 {
                    identity: signed.identity,
                    origin_timeline_id: signed.origin_timeline_id,
                    event_id: kept.event_id,
                    origin_logical_seq: Seq::from_u64(signed.origin_logical_seq),
                    entity_id: kept.entity,
                    event_type: kept.event_type,
                    schema_version: 1,
                    wall_time: WallTime::from_micros(signed.wall_time_micros),
                    causation_id: kept.causation_id,
                    correlation_id: kept.correlation_id,
                },
                &payload,
            )
            .must();
            verify_timeline_event_for_role(
                &key,
                signed.identity,
                &envelope,
                &payload,
                &Signature::from_bytes(signed.signature),
            )
            .must();
            kept.payload
        })
        .collect()
}

/// Sign one Event on a root and one on its Fork, export both and verify the
/// signatures from the exported members.
fn check_exported_signatures(mut host: ErasureExecutionHostV1) {
    let actor = EntityId::new();
    let material = SigningKeyMaterial::from_seed(&[3; 32]);
    let identity = KeyIdentityV1::new("export-owner", KeyRoleV1::TimelineIntegritySigning, 1);
    let mut registry = KeyRegistryStateV1::new();
    registry
        .register_key(KeyRegistrationV1::new(
            identity,
            material.material_digest(),
            Some(material.public_verification_key()),
        ))
        .must();
    let root = owned_root(&mut host, actor, 0);
    host.command_sender()
        .must()
        .save_key_registry(root, &registry)
        .must();
    let mut sign = |authorized: &mut KeyRegistryStateV1,
                    envelope: &TimelineEventEnvelopeV1,
                    payload: &CanonicalBytes| {
        sign_timeline_event_for_registered_role(authorized, &material, envelope, payload)
            .map_err(|error| pos_core::CoreError::Storage(error.to_string()))
    };
    let mut append = |host: &mut ErasureExecutionHostV1, timeline: TimelineId, byte: u8| {
        let draft = EventDraft::new(
            actor,
            Kind::new("note"),
            CanonicalBytes::from_vec(vec![byte]),
        );
        host.command_sender()
            .must()
            .append_timeline_signed_authorized(
                timeline,
                &registry,
                &draft,
                identity,
                material.material_digest(),
                material.public_verification_key(),
                &mut sign,
            )
            .must()
    };
    append(&mut host, root, 1);
    let fork = host
        .command_sender()
        .must()
        .fork_timeline(root, Seq::from_u64(1), "f")
        .must()
        .id();
    append(&mut host, fork, 2);
    let export_id = export_ok(admit_export(
        &mut host,
        &fresh_export_commit(actor, "k-1", EVENTS),
        &export_admission_of(ExportLimitsV1::SERVED),
    ))
    .must()
    .export_id;
    for (timeline, payload) in [(root, vec![1]), (fork, vec![2])] {
        let member = timeline_member_bytes(&mut host, actor, export_id, timeline);
        assert_eq!(
            verified_signed_payloads(&member, actor, &material.public_verification_key()),
            [payload]
        );
    }
}

#[test]
fn exported_signed_rows_of_a_memory_store_verify() {
    check_exported_signatures(export_host());
}

#[test]
fn exported_signed_rows_of_a_sqlite_store_verify() {
    let directory = tempfile::tempdir().must();
    check_exported_signatures(sqlite_export_host(&directory));
}

const ENSEMBLE_ONLY: ExportIncludeV1 = ExportIncludeV1 {
    events: false,
    revisions: false,
    ensemble: true,
};
const EVERY_CLASS: ExportIncludeV1 = ExportIncludeV1 {
    events: true,
    revisions: true,
    ensemble: true,
};

fn record_interventions() -> Vec<InterventionRequestV1> {
    vec![InterventionRequestV1 {
        effective_tick: 5,
        ordinal: 0,
        target_entity_id: Ulid::from_bytes([9; 16]),
        field: "mood".to_owned(),
        value_micro: 1,
        rationale: None,
    }]
}

fn record_cut() -> ParentCutV1 {
    ParentCutV1 {
        timeline_id: Ulid::from_bytes([7; 16]),
        seq: 2,
    }
}

fn fork_record() -> ForkContentV1 {
    ForkContentV1 {
        request: ForkRequestV1 {
            preview_id: Ulid::from_bytes([6; 16]),
            parent_cut: record_cut(),
            horizon_ticks: 10,
            profile_id: "deterministic-local-v1".to_owned(),
            label: "calm".to_owned(),
            interventions: record_interventions(),
        },
        request_digest: [0x11; 32],
        plan_digest: [0x22; 32],
        consent_epoch: 9,
        consent_decision_digest: [0x33; 32],
        replay_claim: RequestedClaimV1::StructuralOnly,
    }
}

fn ensemble_record() -> EnsembleContentV1 {
    let member = |label: &str, condition| EnsembleForkRequestV1 {
        label: label.to_owned(),
        condition,
        interventions: record_interventions(),
    };
    let mut content = EnsembleContentV1 {
        request: EnsembleRequestV1 {
            preview_id: Ulid::from_bytes([6; 16]),
            parent_cut: record_cut(),
            horizon_ticks: 10,
            profile_id: "deterministic-local-v1".to_owned(),
            forks: vec![
                member("base", ConditionV1::Ordinary),
                member("worst", ConditionV1::Adversarial),
            ],
            measures: Vec::new(),
        },
        request_digest: [0x11; 32],
        ensemble_plan_digest: [0x44; 32],
        plan: plan_of([[0x22; 32], [0x55; 32]]),
        consent_epoch: 9,
        consent_decision_digest: [0x33; 32],
        replay_claim: RequestedClaimV1::Exact,
    };
    content.plan.conditions = vec![EnsembleConditionPlanV1 {
        label: "base".to_owned(),
        condition: ConditionV1::Ordinary,
        replicates: 1,
        reissue_content_mode: ReissueContentModeV1::Recorded,
        min_complete: 1,
    }];
    content.plan.conditions.push(EnsembleConditionPlanV1 {
        label: "worst".to_owned(),
        condition: ConditionV1::Adversarial,
        ..content.plan.conditions[0].clone()
    });
    content
}

/// A plan record of two members with the plan digests `digests`.
fn plan_of(digests: [[u8; 32]; 2]) -> EnsemblePlanRecordV1 {
    let request = EnsembleRequestV1 {
        preview_id: Ulid::from_bytes([6; 16]),
        parent_cut: record_cut(),
        horizon_ticks: 10,
        profile_id: "deterministic-local-v1".to_owned(),
        forks: Vec::new(),
        measures: Vec::new(),
    };
    EnsemblePlanRecordV1::launch(&request, [0x99; 32], &digests)
}

/// An Ensemble result whose completed member has the result digest `cfr1`.
fn launch_result(cfr1: [u8; 32]) -> EnsembleResultRecordV1 {
    let condition = |condition_index, label: &str| ResultConditionV1 {
        condition_index,
        label: label.to_owned(),
        condition: ConditionV1::Ordinary,
        common_random_numbers: true,
        provider_change: None,
        complete_members: 1,
        excluded_members: 0,
        exclusion_rate_differs_from_control: false,
        mixed_models: false,
        measures: Vec::new(),
    };
    let member = |ordinal| ResultMemberV1 {
        ordinal,
        condition_index: ordinal,
        replicate_index: 0,
        counterfactual_claim: CounterfactualClaimV1::ProfileRecomputation,
        control_check: false,
        state: MemberStateV1::Complete,
        reached_tick: Some(10),
        failure: None,
        stop_reason: None,
        cfr1_digest: Some(cfr1),
        model_set: Vec::new(),
        horizon_bound_ticks: None,
        values: Vec::new(),
    };
    EnsembleResultRecordV1 {
        claim_event_id: Ulid::from_bytes([3; 16]),
        tier: ReplayTierV1::Strict,
        control_check_recorded: false,
        people_after_cut: PeopleAfterCutV1::Absent,
        people_withheld: None,
        control_check: None,
        served_models: Vec::new(),
        measures: Vec::new(),
        measures_outcome: MeasuresOutcomeV1::Complete,
        conditions: vec![condition(0, "base"), condition(1, "worst")],
        members: vec![member(0), member(1)],
    }
}

fn result_record() -> MemberResultV1 {
    MemberResultV1 {
        claim_event_id: Ulid::from_bytes([3; 16]),
        member: 0,
        state: MemberStateV1::Failed,
        timeline_id: None,
        fork_generation: None,
        committed_through_tick: None,
        suffix_digest: None,
        cfr1_digest: None,
        failure: Some(FailureV1 {
            code: "revoked".to_owned(),
            retryable: false,
        }),
        fork_provenance: None,
        labels: MemberLabelsV1::RECOMPUTED,
        ensemble: None,
    }
}

/// The results root of `actor`, as the store records it.
pub(crate) fn recorded_results_root(
    host: &mut ErasureExecutionHostV1,
    actor: EntityId,
) -> TimelineId {
    host.command_sender()
        .must()
        .create_owned_root_with_id(export_results_root(actor), "counterfactual-results", actor)
        .must()
        .id()
}

/// Append to `root` the records of a Fork and an Ensemble request and of one
/// result, each under a claim key entity.
pub(crate) fn seed_records(host: &mut ErasureExecutionHostV1, root: TimelineId) -> Vec<Event> {
    let claim_key = EntityId::new();
    [
        (CONTENT_EVENT_TYPE, fork_record().to_payload().must()),
        (CONTENT_EVENT_TYPE, ensemble_record().to_payload().must()),
        (RESULT_EVENT_TYPE, result_record().to_payload().must()),
    ]
    .into_iter()
    .map(|(kind, payload)| append_export_event(host, root, claim_key, kind, payload))
    .collect()
}

/// The disclosed row of the counterfactual record `event` with `record`.
fn disclosed_row(event: &Event, record: Vec<u8>) -> ExportEnsembleRowV1 {
    ExportEnsembleRowV1::Disclosed(Box::new(pos_runtime::ExportDisclosedEventV1 {
        event_id: event.id,
        entity: event.entity,
        event_type: event.event_type.clone(),
        record,
        causation_id: event.causation_id,
        correlation_id: event.correlation_id,
    }))
}

fn fork_of(host: &mut ErasureExecutionHostV1, parent: TimelineId, name: &str) -> TimelineId {
    host.command_sender()
        .must()
        .fork_timeline(parent, Seq::from_u64(1), name)
        .must()
        .id()
}

/// An admission under `limits` whose counterfactual set holds `forks`.
fn counterfactual_admission(forks: &[TimelineId], limits: ExportLimitsV1) -> ExportAdmissionV1 {
    let mut set = CounterfactualTimelinesV1::default();
    for (member, fork) in (0..).zip(forks) {
        set.insert_member(Ulid::from_bytes([3; 16]), member, *fork);
    }
    ExportAdmissionV1 {
        excluded: export_excluded_of(set),
        ..export_admission_of(limits)
    }
}

/// The admitted export of `actor` under `key` for `include`.
fn admitted_export(
    host: &mut ErasureExecutionHostV1,
    actor: EntityId,
    key: &str,
    include: ExportIncludeV1,
    admission: &ExportAdmissionV1,
) -> AdmittedExportV1 {
    let commit = fresh_export_commit(actor, key, include);
    export_ok(admit_export(host, &commit, admission)).must()
}

/// The counterfactual Forks and the results root are no `events` member, so
/// they do not count against the member bound.
fn check_events_scope(mut host: ErasureExecutionHostV1) {
    let actor = EntityId::new();
    let factual = owned_root(&mut host, actor, 1);
    let results = recorded_results_root(&mut host, actor);
    seed_records(&mut host, results);
    let counterfactual = fork_of(&mut host, factual, "c");
    append_export_event(&mut host, counterfactual, actor, "note", vec![1]);
    let kept = fork_of(&mut host, factual, "k");
    let limits = ExportLimitsV1 {
        data_members: 2,
        ..ExportLimitsV1::SERVED
    };
    // The set is read inside the commit, so a Fork added after the admission
    // was built is left out too.
    let admission = counterfactual_admission(&[], limits);
    admission
        .excluded
        .counterfactual
        .write()
        .must()
        .insert_member(Ulid::from_bytes([3; 16]), 0, counterfactual);
    let admitted = admitted_export(&mut host, actor, "k-1", EVENTS, &admission);
    let mut expected = vec![
        pinned_export_timeline(factual, 1, true),
        pinned_export_timeline(kept, 0, true),
    ];
    expected.sort_by_key(|timeline| timeline.timeline_id);
    assert_eq!(admitted.claim.timelines, expected);
}

#[test]
fn an_events_export_has_no_counterfactual_member_in_memory() {
    check_events_scope(export_host());
}

#[test]
fn an_events_export_has_no_counterfactual_member_in_sqlite() {
    let directory = tempfile::tempdir().must();
    check_events_scope(sqlite_export_host(&directory));
}

/// An `ensemble`-only export holds the one member of the results root, also
/// when the subject owns more Timelines than the member bound.
fn check_ensemble_member(mut host: ErasureExecutionHostV1) {
    let actor = EntityId::new();
    let factual = owned_root(&mut host, actor, 1);
    for _ in 0..2 {
        owned_root(&mut host, actor, 1);
    }
    let results = recorded_results_root(&mut host, actor);
    let records = seed_records(&mut host, results);
    append_export_event(&mut host, results, actor, "note", vec![1]);
    append_export_event(&mut host, results, actor, "retention.marker.v1", vec![2]);
    let admission = export_admission_of(ExportLimitsV1 {
        data_members: 1,
        ..ExportLimitsV1::SERVED
    });
    let admitted = admitted_export(&mut host, actor, "k-1", ENSEMBLE_ONLY, &admission);
    assert_eq!(
        admitted.claim.timelines,
        [pinned_export_timeline(results, 5, true)]
    );
    assert_eq!(admitted.claim.produced_under_epochs, [NonZeroU64::MIN]);
    let page = export_ok(read_export_page(&mut host, actor, admitted.export_id, None)).must();
    assert_eq!(page.member_count, 2);
    assert_eq!(page.members[1].class, SubjectExportClassV1::Ensemble);
    assert_eq!(
        page.members[1].state,
        ArtifactRedactionStateV1::RedactedViews
    );
    assert_eq!(
        page.replay_claim,
        ErasureReplayClaimV1::ExactAuthoritativeWithRedactedViews
    );
    assert_eq!(
        page.members[1].member_ref,
        export_member_ref_v1(ExportDataSourceV1::Ensemble(results))
    );
    let bytes = export_ok(member_bytes_of(&mut host, actor, admitted.export_id, 1)).must();
    let decoded = decode_export_ensemble_member_v1(&bytes, actor)
        .map_err(|error| error.to_string())
        .must();
    assert_eq!(decoded.timeline_id, results);
    assert_eq!(
        decoded.rows,
        [
            disclosed_row(&records[0], fork_record().disclosed_bytes()),
            disclosed_row(&records[1], ensemble_record().disclosed_bytes()),
            disclosed_row(&records[2], result_record().disclosed_bytes()),
            ExportEnsembleRowV1::Withheld(ExportEnsembleWithheldV1::NotExported),
            ExportEnsembleRowV1::Withheld(ExportEnsembleWithheldV1::SubjectControlledType),
        ]
    );
    // A later run changes no member, index or manifest digest, and a later
    // freeze degrades the member.
    let manifest = export_ok(member_bytes_of(&mut host, actor, admitted.export_id, 0)).must();
    fork_of(&mut host, factual, "later");
    seed_records(&mut host, results);
    assert_eq!(
        export_ok(member_bytes_of(&mut host, actor, admitted.export_id, 0)).must(),
        manifest
    );
    assert_eq!(
        export_ok(member_bytes_of(&mut host, actor, admitted.export_id, 1)).must(),
        bytes
    );
    assert_eq!(
        export_ok(read_export_page(&mut host, actor, admitted.export_id, None)).must(),
        page
    );
    host.freeze_timeline_for_test(results);
    let frozen = export_ok(read_export_page(&mut host, actor, admitted.export_id, None)).must();
    assert_eq!(
        frozen.members[1].state,
        ArtifactRedactionStateV1::EvidenceMissing
    );
    assert_eq!(frozen.lifecycle, SubjectExportLifecycleV1::Degraded);
    assert_eq!(
        refusal_text(member_bytes_of(&mut host, actor, admitted.export_id, 1)),
        "MemberDeleted"
    );
    // A results root frozen at creation is pinned unavailable.
    let later = admitted_export(&mut host, actor, "k-2", ENSEMBLE_ONLY, &admission);
    assert_eq!(
        later.claim.timelines,
        [pinned_export_timeline(results, 0, false)]
    );
    let read = export_ok(read_export_page(&mut host, actor, later.export_id, None)).must();
    assert_eq!(
        read.members[1].state,
        ArtifactRedactionStateV1::EvidenceMissing
    );
    assert_eq!(read.lifecycle, SubjectExportLifecycleV1::Exported);
}

#[test]
fn an_ensemble_member_discloses_the_records_in_memory() {
    check_ensemble_member(export_host());
}

#[test]
fn an_ensemble_member_discloses_the_records_in_sqlite() {
    let directory = tempfile::tempdir().must();
    check_ensemble_member(sqlite_export_host(&directory));
}

/// A factual root of `actor` with the Forks of 100 full ensembles.
fn seed_a_hundred_ensembles<S: EventStore>(
    store: &mut S,
    actor: EntityId,
) -> (TimelineId, Vec<TimelineId>) {
    let meta = TimelineMeta::root_owned("factual", actor);
    let factual = store.create_timeline_with_meta(meta).must().id();
    let forks = (0..1_600)
        .map(|_| store.fork(factual, Seq::from_u64(0), "c").must().id())
        .collect();
    (factual, forks)
}

/// The Forks of 100 full ensembles and the results root are no `events` member,
/// so the served member bound is not reached. With the same Forks in scope an
/// `events` export is refused, and an `ensemble` export still holds its one
/// data member, without any Fork's Events.
fn check_a_hundred_ensembles(
    mut host: ErasureExecutionHostV1,
    actor: EntityId,
    (factual, forks): (TimelineId, Vec<TimelineId>),
) {
    let results = recorded_results_root(&mut host, actor);
    let records = seed_records(&mut host, results);
    append_export_event(&mut host, forks[0], actor, "note", vec![7]);
    let mut set = CounterfactualTimelinesV1::default();
    for (claim, members) in (0_u128..).zip(forks.chunks(16)) {
        for (member, fork) in (0_u8..).zip(members) {
            set.insert_member(Ulid(claim), member, *fork);
        }
    }
    let admission = ExportAdmissionV1 {
        excluded: export_excluded_of(set),
        ..export_admission_of(ExportLimitsV1::SERVED)
    };
    let admitted = admitted_export(&mut host, actor, "k-1", EVERY_CLASS, &admission);
    let mut pinned: Vec<_> = admitted
        .claim
        .timelines
        .iter()
        .map(|timeline| timeline.timeline_id)
        .collect();
    pinned.sort_unstable();
    let mut expected = [factual, results];
    expected.sort_unstable();
    assert_eq!(pinned, expected);
    let bytes = export_ok(member_bytes_of(&mut host, actor, admitted.export_id, 2)).must();
    let decoded = decode_export_ensemble_member_v1(&bytes, actor)
        .map_err(|error| error.to_string())
        .must();
    assert_eq!(
        decoded.rows,
        [
            disclosed_row(&records[0], fork_record().disclosed_bytes()),
            disclosed_row(&records[1], ensemble_record().disclosed_bytes()),
            disclosed_row(&records[2], result_record().disclosed_bytes()),
        ]
    );

    let in_scope = export_admission_of(ExportLimitsV1::SERVED);
    let commit = fresh_export_commit(actor, "k-2", EVENTS);
    assert_eq!(
        refusal_text(admit_export(&mut host, &commit, &in_scope)),
        format!("{:?}", export_member_bound_failure(&ExportLimitsV1::SERVED))
    );
    let alone = admitted_export(&mut host, actor, "k-3", ENSEMBLE_ONLY, &in_scope);
    assert_eq!(
        alone.claim.timelines,
        [pinned_export_timeline(results, 3, true)]
    );
}

/// A Memory host over a store bound to the Local mode that `seed` wrote, and
/// what `seed` returned.
fn seeded_memory_host<T>(seed: impl FnOnce(&mut MemoryStore) -> T) -> (ErasureExecutionHostV1, T) {
    let mut store = MemoryStore::new();
    store
        .bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open()))
        .must();
    bind_test_store(&mut store, GatewayModeProfileIdV1::Local).must();
    let seeded = seed(&mut store);
    let host = ErasureExecutionHostV1::recover_memory_gateway_fixture(
        store,
        ErasureRecoveryLimitsV1::compiled_maximum(),
    )
    .must();
    let host = test_attach_host(host, &test_binding(GatewayModeProfileIdV1::Local, []));
    (host, seeded)
}

/// [`seeded_memory_host`] on a `SQLite` store in `directory`.
fn seeded_sqlite_host<T>(
    directory: &tempfile::TempDir,
    seed: impl FnOnce(&mut SqliteStore) -> T,
) -> (ErasureExecutionHostV1, T) {
    let path = directory
        .path()
        .join("seeded.db")
        .to_str()
        .ok_or("temporary path is not UTF-8")
        .must()
        .to_owned();
    let mut store = SqliteStore::open(&path).must();
    store
        .bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open()))
        .must();
    bind_test_store(&mut store, GatewayModeProfileIdV1::Local).must();
    let seeded = seed(&mut store);
    drop(store);
    let host = ErasureExecutionHostV1::open_gateway_verified_empty(
        StoreConfig::Sqlite { path },
        ErasureRecoveryLimitsV1::compiled_maximum(),
    )
    .must();
    let host = test_attach_host(host, &test_binding(GatewayModeProfileIdV1::Local, []));
    (host, seeded)
}

#[test]
fn a_hundred_ensembles_reach_no_member_bound_in_memory() {
    let actor = EntityId::new();
    let (host, seeded) = seeded_memory_host(|store| seed_a_hundred_ensembles(store, actor));
    check_a_hundred_ensembles(host, actor, seeded);
}

#[test]
fn a_hundred_ensembles_reach_no_member_bound_in_sqlite() {
    let directory = tempfile::tempdir().must();
    let actor = EntityId::new();
    let (host, seeded) =
        seeded_sqlite_host(&directory, |store| seed_a_hundred_ensembles(store, actor));
    check_a_hundred_ensembles(host, actor, seeded);
}

/// The actor of a fixed history.
fn history_actor() -> EntityId {
    EntityId::from_ulid(Ulid(0x42))
}

/// Import into `store` a root `id` of the history's actor holding `events`,
/// under the Event IDs from `first`.
fn import_root<S: EventStore>(
    store: &mut S,
    (id, name, first): (TimelineId, &str, u128),
    events: Vec<(EntityId, &str, Vec<u8>)>,
) -> Vec<Event> {
    let mut scratch = MemoryStore::new();
    scratch
        .bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open()))
        .must();
    let meta = TimelineMeta {
        id,
        ..TimelineMeta::root_owned(name, history_actor())
    };
    scratch.create_timeline_with_meta(meta).must();
    let drafts: Vec<_> = events
        .into_iter()
        .map(|(entity, kind, payload)| EventDraft {
            wall_time: Some(WallTime::from_micros(1_000_000)),
            ..EventDraft::new(entity, Kind::new(kind), CanonicalBytes::from_vec(payload))
        })
        .collect();
    let mut appended = scratch.append(id, &drafts).must();
    for (event, number) in appended.iter_mut().zip(first..) {
        event.id = EventId::from_ulid(Ulid(number));
    }
    let timeline = scratch
        .get_timeline(id)
        .must()
        .ok_or("the scratch Timeline exists")
        .must();
    // An owned Timeline is not copied between stores with its ids, so this is
    // the store's own import.
    store.import_committed(timeline.meta, &appended).must();
    appended
}

/// Import into `store` a factual root holding the one Event `withheld` and the
/// results root with the records of a run over it. Every ID is fixed, so two
/// histories differ only as their withheld Events do. Returns the digests the
/// records hold, the parent cut digest among them, their payload hashes and the
/// withheld Event's.
fn import_history<S: EventStore>(
    store: &mut S,
    withheld: (EntityId, &str, Vec<u8>),
) -> Vec<[u8; 32]> {
    let factual = TimelineId::from_ulid(Ulid(0x41));
    let hidden = import_root(store, (factual, "factual", 0x50), vec![withheld]);
    let cut = *store
        .chain_hash_at(factual, Seq::from_u64(1))
        .must()
        .as_bytes();
    let digest = |name: &str| blake3::derive_key(name, &cut);
    let (plan, member_plan) = (digest("plan"), digest("member plan"));
    let (ensemble_plan, consent) = (digest("ensemble plan"), digest("consent"));
    let (suffix, cfr1) = (digest("suffix"), digest("cfr1"));
    let fork = ForkContentV1 {
        plan_digest: plan,
        consent_decision_digest: consent,
        ..fork_record()
    };
    let ensemble = EnsembleContentV1 {
        ensemble_plan_digest: ensemble_plan,
        plan: plan_of([plan, member_plan]),
        consent_decision_digest: consent,
        ..ensemble_record()
    };
    let completed = MemberResultV1 {
        state: MemberStateV1::Complete,
        timeline_id: Some(Ulid(0x44)),
        fork_generation: Some(1),
        committed_through_tick: Some(10),
        suffix_digest: Some(suffix),
        cfr1_digest: Some(cfr1),
        failure: None,
        fork_provenance: Some(ForkProvenanceV1 {
            descriptor_hash: [0x66; 32],
            parent_logical_head_seq: 1,
            parent_logical_head_digest: cut,
            tick_boundary_seq: 1,
            scheduler_seed: [0x77; 32],
            plugin_composition_hash: [0x88; 32],
        }),
        ..result_record()
    };
    let claim_key = EntityId::from_ulid(Ulid(0x43));
    let records = import_root(
        store,
        (
            export_results_root(history_actor()),
            "counterfactual-results",
            0x60,
        ),
        vec![
            (claim_key, CONTENT_EVENT_TYPE, fork.to_payload().must()),
            (claim_key, CONTENT_EVENT_TYPE, ensemble.to_payload().must()),
            (claim_key, RESULT_EVENT_TYPE, completed.to_payload().must()),
            (
                claim_key,
                ENSEMBLE_RESULT_EVENT_TYPE,
                launch_result(cfr1).to_payload().must(),
            ),
        ],
    );
    [cut, plan, member_plan, ensemble_plan, consent, suffix, cfr1]
        .into_iter()
        .chain(
            hidden
                .iter()
                .chain(&records)
                .map(|event| *event.payload_hash.as_bytes()),
        )
        .collect()
}

/// The manifest, `events` and `ensemble` member bytes of an export of the
/// history `host` holds. The history has no revisions.
fn history_members(host: &mut ErasureExecutionHostV1) -> Vec<Vec<u8>> {
    let admission = export_admission_of(ExportLimitsV1::SERVED);
    let actor = history_actor();
    let admitted = admitted_export(host, actor, "k-1", EVERY_CLASS, &admission);
    (0..3)
        .map(|index| export_ok(member_bytes_of(host, actor, admitted.export_id, index)).must())
        .collect()
}

fn holds(bytes: &[u8], part: &[u8]) -> bool {
    bytes.windows(part.len()).any(|window| window == part)
}

/// Whether `bytes` hold `digest`, raw or as the lowercase hex the records use.
fn holds_digest(bytes: &[u8], digest: [u8; 32]) -> bool {
    let hex = blake3::Hash::from_bytes(digest).to_hex();
    holds(bytes, &digest) || holds(bytes, hex.as_bytes())
}

/// Two histories that differ in one withheld Event store different digests and
/// export the same `ensemble` member, and no member holds a stored digest.
fn check_withheld_histories(
    (mut one, first): (ErasureExecutionHostV1, Vec<[u8; 32]>),
    (mut two, second): (ErasureExecutionHostV1, Vec<[u8; 32]>),
) {
    // Every stored digest follows the parent cut digest.
    assert!(first.iter().zip(&second).all(|(left, right)| left != right));
    let (left, right) = (history_members(&mut one), history_members(&mut two));
    assert_eq!(left[2], right[2]);
    for (members, digests) in [(&left, &first), (&right, &second)] {
        for digest in digests {
            assert!(!members.iter().any(|member| holds_digest(member, *digest)));
        }
        // The request digest is disclosed, so the search does find a digest.
        assert!(holds_digest(&members[2], fork_record().request_digest));
    }
}

/// A withheld Event of a subject-controlled type, and one of another entity.
fn withheld_events() -> [(EntityId, &'static str); 2] {
    [
        (history_actor(), "retention.marker.v1"),
        (EntityId::from_ulid(Ulid(0x45)), "note"),
    ]
}

/// Whether a member of the export `export_id` that still reads holds the
/// disclosed Ensemble result.
fn exports_a_result(host: &mut ErasureExecutionHostV1, export_id: EventId) -> bool {
    let actor = history_actor();
    (0..3)
        .filter_map(|index| member_bytes_of(host, actor, export_id, index).ok())
        .any(|member| holds(&member, b"END1"))
}

#[test]
fn an_erased_actor_root_exports_no_ensemble_result() {
    let (mut host, _) = seeded_memory_host(|store| {
        import_history(store, (history_actor(), "retention.marker.v1", vec![1]))
    });
    let admission = export_admission_of(ExportLimitsV1::SERVED);
    let actor = history_actor();
    let before = admitted_export(&mut host, actor, "k-1", EVERY_CLASS, &admission);
    assert!(exports_a_result(&mut host, before.export_id));
    host.freeze_timeline_for_test(export_results_root(actor));
    assert!(!exports_a_result(&mut host, before.export_id));
    let after = admitted_export(&mut host, actor, "k-2", EVERY_CLASS, &admission);
    assert!(!exports_a_result(&mut host, after.export_id));
}

#[test]
fn a_withheld_event_changes_no_exported_byte_in_memory() {
    for (entity, kind) in withheld_events() {
        let history = |payload: u8| {
            seeded_memory_host(|store| import_history(store, (entity, kind, vec![payload])))
        };
        check_withheld_histories(history(1), history(2));
    }
}

#[test]
fn a_withheld_event_changes_no_exported_byte_in_sqlite() {
    for (entity, kind) in withheld_events() {
        let (first, second) = (tempfile::tempdir().must(), tempfile::tempdir().must());
        let history = |directory: &tempfile::TempDir, payload: u8| {
            seeded_sqlite_host(directory, |store| {
                import_history(store, (entity, kind, vec![payload]))
            })
        };
        check_withheld_histories(history(&first, 1), history(&second, 2));
    }
}

#[test]
fn an_ensemble_export_without_a_results_root_holds_only_the_manifest() {
    let mut host = export_host();
    let actor = EntityId::new();
    owned_root(&mut host, actor, 1);
    let admission = export_admission_of(ExportLimitsV1::SERVED);
    let admitted = admitted_export(&mut host, actor, "k-1", ENSEMBLE_ONLY, &admission);
    assert!(admitted.claim.timelines.is_empty());
    let page = export_ok(read_export_page(&mut host, actor, admitted.export_id, None)).must();
    assert_eq!(page.member_count, 1);
    assert_eq!(page.replay_claim, ErasureReplayClaimV1::Exact);
}

/// The members follow class order, and the claim pins its Timelines in ID
/// order, so a factual root with the largest ID sorts after the results root.
#[test]
fn every_class_is_exported_in_member_order() {
    let mut host = export_host();
    let actor = EntityId::new();
    let factual = host
        .command_sender()
        .must()
        .create_owned_root_with_id(TimelineId::from_ulid(Ulid(u128::MAX)), "t", actor)
        .must()
        .id();
    append_export_event(&mut host, factual, actor, "note", vec![1]);
    let results = recorded_results_root(&mut host, actor);
    seed_records(&mut host, results);
    stored_revision(&mut host, GatewayRevisionKindV1::Preference, actor);
    for (data_members, key) in [(1, "k-1"), (2, "k-2")] {
        let admission = export_admission_of(ExportLimitsV1 {
            data_members,
            ..ExportLimitsV1::SERVED
        });
        assert_eq!(
            refusal_text(admit_export(
                &mut host,
                &fresh_export_commit(actor, key, EVERY_CLASS),
                &admission
            )),
            format!("Gateway(ExportBuildTooLarge {{ maximum: {data_members} }})")
        );
    }
    let admission = export_admission_of(ExportLimitsV1 {
        data_members: 3,
        ..ExportLimitsV1::SERVED
    });
    let admitted = admitted_export(&mut host, actor, "k-3", EVERY_CLASS, &admission);
    assert_eq!(
        admitted.claim.timelines,
        [
            pinned_export_timeline(results, 3, true),
            pinned_export_timeline(factual, 1, true),
        ]
    );
    let page = export_ok(read_export_page(&mut host, actor, admitted.export_id, None)).must();
    let classes: Vec<_> = page.members.iter().map(|member| member.class).collect();
    assert_eq!(
        classes,
        [
            SubjectExportClassV1::ReproManifest,
            SubjectExportClassV1::Events,
            SubjectExportClassV1::Revisions,
            SubjectExportClassV1::Ensemble,
        ]
    );
    for member in &page.members[1..] {
        let index = member.index;
        let bytes = export_ok(member_bytes_of(&mut host, actor, admitted.export_id, index)).must();
        let content = member.content.ok_or("a member with bytes").must();
        assert_eq!(content.digest, export_member_digest_v1(&bytes));
    }
}

/// The `ensemble` records count against `export_read_bytes`, which an export
/// without that class does not spend.
#[test]
fn the_ensemble_records_count_against_the_read_bound() {
    let mut host = export_host();
    let actor = EntityId::new();
    owned_root(&mut host, actor, 0);
    let results = recorded_results_root(&mut host, actor);
    seed_records(&mut host, results);
    let admission = export_admission_of(ExportLimitsV1 {
        read_bytes: 1,
        ..ExportLimitsV1::SERVED
    });
    assert_eq!(
        refusal_text(admit_export(
            &mut host,
            &fresh_export_commit(actor, "k-1", ENSEMBLE_ONLY),
            &admission
        )),
        "Gateway(ExportBuildTooLarge { maximum: 1 })"
    );
    admitted_export(&mut host, actor, "k-2", EVENTS, &admission);
}

#[test]
fn a_counterfactual_record_that_does_not_decode_is_the_internal_failure_arm() {
    let mut host = export_host();
    let admission = export_admission_of(ExportLimitsV1::SERVED);
    for kind in [CONTENT_EVENT_TYPE, RESULT_EVENT_TYPE] {
        let actor = EntityId::new();
        let results = recorded_results_root(&mut host, actor);
        append_export_event(&mut host, results, actor, kind, vec![0]);
        assert_eq!(
            refusal_text(admit_export(
                &mut host,
                &fresh_export_commit(actor, "k-1", ENSEMBLE_ONLY),
                &admission
            )),
            "Internal"
        );
    }
}

/// Geographic evidence that reaches the results root hides its member, and a
/// later export pins it unavailable.
fn check_hidden_results_root(mut host: ErasureExecutionHostV1, actor: EntityId) {
    let results = export_results_root(actor);
    seed_records(&mut host, results);
    let admission = export_admission_of(ExportLimitsV1::SERVED);
    let before = admitted_export(&mut host, actor, "k-1", ENSEMBLE_ONLY, &admission);
    admit_geography(&mut host, results, actor);
    let after = admitted_export(&mut host, actor, "k-2", ENSEMBLE_ONLY, &admission);
    assert_eq!(
        after.claim.timelines,
        [pinned_export_timeline(results, 0, false)]
    );
    for export_id in [before.export_id, after.export_id] {
        let page = export_ok(read_export_page(&mut host, actor, export_id, None)).must();
        let member = &page.members[1];
        assert_eq!((member.hidden, member.content.is_some()), (true, false));
        assert_eq!(
            refusal_text(member_bytes_of(&mut host, actor, export_id, 1)),
            "NotFound"
        );
    }
}

#[test]
fn geographic_evidence_hides_a_memory_ensemble_member() {
    let actor = EntityId::new();
    let mut store = MemoryStore::new();
    store
        .bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open()))
        .must();
    seed_geographic_results_root(&mut store, actor);
    let host = ErasureExecutionHostV1::recover_memory_gateway_fixture(
        store,
        ErasureRecoveryLimitsV1::compiled_maximum(),
    )
    .must();
    let host = test_attach_host(host, &test_binding(GatewayModeProfileIdV1::Local, []));
    check_hidden_results_root(host, actor);
}

#[test]
fn geographic_evidence_hides_a_sqlite_ensemble_member() {
    let directory = tempfile::tempdir().must();
    let actor = EntityId::new();
    let path = directory
        .path()
        .join("results.db")
        .to_str()
        .ok_or("temporary path is not UTF-8")
        .must()
        .to_owned();
    let mut store = SqliteStore::open(&path).must();
    store
        .bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open()))
        .must();
    seed_geographic_results_root(&mut store, actor);
    drop(store);
    let host = ErasureExecutionHostV1::open_gateway_verified_empty(
        StoreConfig::Sqlite { path },
        ErasureRecoveryLimitsV1::compiled_maximum(),
    )
    .must();
    let host = test_attach_host(host, &test_binding(GatewayModeProfileIdV1::Local, []));
    check_hidden_results_root(host, actor);
}

/// Rooms are owned Timelines that an export leaves out by their name, a frozen
/// one included.
#[test]
fn an_export_leaves_rooms_out() {
    let mut host = export_host();
    let actor = EntityId::new();
    let root = owned_root(&mut host, actor, 1);
    let owned_as = |host: &mut ErasureExecutionHostV1, name: &str| {
        host.command_sender()
            .must()
            .create_owned_timeline(name, actor)
            .must()
            .id()
    };
    owned_as(&mut host, "scenario-room/open");
    let frozen = owned_as(&mut host, "scenario-room/frozen");
    host.freeze_timeline_for_test(frozen);
    let admission = export_admission_of(ExportLimitsV1::SERVED);
    let admitted = admitted_export(&mut host, actor, "k-1", EVENTS, &admission);
    assert_eq!(
        admitted.claim.timelines,
        [pinned_export_timeline(root, 1, true)]
    );
}

/// An export made under an earlier key epoch still reads, degraded, and a
/// later one pins the current results root and lists no other one.
fn check_export_across_key_epochs(include: ExportIncludeV1) {
    let mut host = export_host();
    let actor = EntityId::new();
    host.assign_test_person_key(actor).must();
    let old = recorded_results_root(&mut host, actor);
    seed_records(&mut host, old);
    let admission = export_admission_of(ExportLimitsV1::SERVED);
    let before = admitted_export(&mut host, actor, "k-1", include, &admission);
    host.freeze_timeline_for_test(old);
    host.destroy_test_person_key(actor).must();
    host.renew_test_person_key(actor).must();
    let current = actor_results_root(actor.inner(), 2);
    host.command_sender()
        .must()
        .create_owned_root_with_id(current, "counterfactual-results", actor)
        .must();
    seed_records(&mut host, current);
    let after = admitted_export(&mut host, actor, "k-2", include, &admission);
    assert_eq!(
        after.claim.timelines,
        [pinned_export_timeline(current, 3, true)]
    );
    let page = export_ok(read_export_page(&mut host, actor, before.export_id, None)).must();
    assert_eq!(page.lifecycle, SubjectExportLifecycleV1::Degraded);
    assert!(page.members.iter().any(|member| member.content.is_none()));
    assert_eq!(
        refusal_text(member_bytes_of(&mut host, actor, before.export_id, 1)),
        "MemberDeleted"
    );
}

#[test]
fn an_ensemble_export_reads_after_a_new_key_epoch() {
    check_export_across_key_epochs(ENSEMBLE_ONLY);
}

#[test]
fn a_whole_export_reads_after_a_new_key_epoch() {
    check_export_across_key_epochs(EVERY_CLASS);
}

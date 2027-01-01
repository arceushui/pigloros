#![forbid(unsafe_code)]
#![deny(clippy::all)]
#![warn(clippy::pedantic)]

//! `pos-store` — `EventStore` port adapters and backend factory.
//!
//! # Domain-Driven Design
//!
//! The domain port ([`EventStore`]) is defined in `pos-core`. This crate
//! provides the infrastructure adapters (in-memory, `SQLite`) and a factory
//! ([`open_store`]) so callers hold `Box<dyn EventStore>` and never import
//! a concrete backend type.
//!
//! # Consumer import path
//!
//! Prefer importing export/import helpers from **this crate** together with
//! [`open_store`]:
//!
//! | Intent | Export | Import |
//! |--------|--------|--------|
//! | Independent clone | [`export_timeline`] | [`import_timeline`] |
//! | Identity `CoW` | [`export_timeline_own`] | [`import_timeline_with_id`] |
//! | Verified identity | [`export_timeline_own`] | [`import_timeline_verified_v1`] |
//!
//! [`resolve_timeline_import_public_keys_v1`] checks exact owner/role/epoch
//! trust anchors without importing Events. [`import_timeline_verified_v1`]
//! additionally verifies every exact Timeline envelope before atomic import.
//!
//! # Backend features
//!
//! | Feature | Default | Dependency |
//! |---------|---------|------------|
//! | `sqlite` | ✅ on | `rusqlite` (WAL; encryption / `SQLCipher` deferred) |
//!
//! Disable `SQLite` entirely: `--no-default-features`
#![cfg_attr(coverage_nightly, feature(coverage_attribute))]

// Test-only. The shared `FAE1` fixture under `tests/support` names this crate
// `pos_store` in both the integration tests and these unit tests; the alias
// below is the cost of sharing one fixture file between them.
#[cfg(test)]
extern crate self as pos_store;

// Test-only. The fixture stays `pub` (a private module would make every
// fixture item `unreachable_pub`), which is also what keeps its helpers that
// only some test crates use from being dead code.
#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
#[path = "../tests/support/fae1_fixture.rs"]
pub mod fae1_fixture;

// Test-only. The ADR-099 revision 12 classified counterfactual fixture serves
// the public Memory and `SQLite` tests and the adapter unit tests; its items
// are `pub` for the same reason as the `FAE1` fixture above.
#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
#[path = "../tests/support/classified_fork_fixture.rs"]
pub mod classified_fork_fixture;

// Test-only. The key service that stops in the middle of a command serves the
// public geographic tests and the adapter unit tests.
#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
#[path = "../tests/support/failing_keys.rs"]
pub mod failing_keys;

// Test-only. The shared Plugin trust registry fixtures under `tests/support` serve the public
// vectors and the Memory adapter's fault-injection tests; the items are `pub` for the same
// reason as the `FAE1` fixture above.
#[cfg(all(test, target_os = "linux"))]
#[cfg_attr(coverage_nightly, coverage(off))]
#[path = "../tests/support/plugin_trust_registry_fixtures.rs"]
pub mod plugin_trust_registry_fixtures;

// Test-only. The shared community initialize planner fixtures under
// `tests/support` serve the public planner tests and the planner's unit
// tests; the items are `pub` for the same reason as the fixtures above.
#[cfg(target_os = "linux")]
#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
#[path = "../tests/support/community_initialization_fixture.rs"]
pub mod community_initialization_fixture;

// Test-only. The catalogue rows of the community erasure-budget tests
// (ADR-129 revision 13) serve the Memory counter tests and the pass
// planner's capacity tests; the items are `pub` for the same reason as the
// fixtures above.
#[cfg(all(test, target_os = "linux"))]
#[cfg_attr(coverage_nightly, coverage(off))]
#[path = "../tests/support/erasure_budget_rows.rs"]
pub mod erasure_budget_rows;

pub mod community;
pub mod composition_fallback_registry;
// Public module reachability keeps the crate-only items of the consent grant append compatible
// with both `unreachable_pub` and Clippy's `redundant_pub_crate` lint.
#[doc(hidden)]
pub mod consent_grant_append;
#[cfg(any(test, feature = "test-support"))]
pub mod consent_seed;

// Test-only. The shared composition fallback registry fixtures under `tests/support` serve the
// public vectors and the `SQLite` adapter's fault-injection tests; the items are `pub` for the
// same reason as the `FAE1` fixture above.
#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
#[path = "../tests/support/composition_fallback_fixtures.rs"]
pub mod composition_fallback_fixtures;

// Public module reachability keeps the crate-only items of the edge blocks
// compatible with both visibility lints.
#[doc(hidden)]
pub mod edge_blocks;
// Public module reachability keeps the crate-only items of the two factual Tick modules
// compatible with both `unreachable_pub` and Clippy's `redundant_pub_crate` lint.
#[doc(hidden)]
pub mod factual_declaration;
pub mod factual_segment_plan;
#[doc(hidden)]
pub mod factual_tick_plan;
pub mod fork_admission_authority;
pub mod fork_attribution_authority_import;
pub mod fork_attribution_issuer_policy;
pub mod fork_delivery_journal;
pub mod fork_event_authority;
pub mod fork_manifest_publication;
pub mod fork_replay;
pub mod memory;
#[cfg(any(test, feature = "test-support"))]
pub mod owner_store_admission;
#[cfg(all(
    feature = "sqlite",
    target_os = "linux",
    any(test, feature = "test-support")
))]
pub mod owner_store_binding;
#[cfg(all(
    feature = "sqlite",
    target_os = "linux",
    any(test, feature = "test-support")
))]
pub mod owner_store_composition;
#[cfg(all(target_os = "linux", any(test, feature = "test-support")))]
pub mod owner_store_installation;
#[cfg(all(target_os = "linux", any(test, feature = "test-support")))]
pub mod owner_store_interlock;
#[cfg(all(target_os = "linux", any(test, feature = "test-support")))]
pub mod owner_store_mode_lock;
#[cfg(all(target_os = "linux", any(test, feature = "test-support")))]
pub mod owner_store_pre_screen;
// Public module reachability keeps a helper that no store command calls yet from being
// dead code.
#[doc(hidden)]
pub mod person_seal;
#[cfg(any(test, feature = "test-support"))]
pub mod person_seal_test_support;
#[cfg(target_os = "linux")]
pub mod plugin_trust_registry;
#[cfg(target_os = "linux")]
pub mod protected_sqlite_namespace;
// Public module reachability keeps the crate-only items of the stored-row pages compatible with
// both `unreachable_pub` and Clippy's `redundant_pub_crate` lint.
#[doc(hidden)]
pub mod stored_rows;
pub use stored_rows::StoredRowsPageV1;
// Public module reachability keeps the crate-only items of the resident key
// rules compatible with both visibility lints.
#[doc(hidden)]
pub mod resident_keys;
pub mod stitch;
#[cfg(any(test, feature = "test-support"))]
pub mod subject_data_consumer;
#[cfg(any(test, feature = "test-support"))]
pub mod subject_nonce_reservation;
mod timeline_range;
pub mod trusted_clock;

pub use fork_admission_authority::{
    ForkAdmissionAuthorityBootstrapPortV1, ForkAdmissionAuthorityErrorV1,
    ForkAdmissionAuthorityPortV1, ForkAdmissionAuthoritySessionV1,
};
pub use fork_attribution_authority_import::{
    ForkAttributionAuthorityImportErrorV1, ForkAttributionAuthorityImportPortV1,
    ForkAttributionAuthorityImportReceiptV1, ForkAttributionAuthorityImportRequestV1,
};
pub use fork_attribution_issuer_policy::{
    AuthenticatedOperatorPolicyPinV1, ForkAttributionIssuerAdmissionBasisV1,
    ForkAttributionIssuerAdmissionQueryV1, ForkAttributionIssuerAdmissionV1,
    ForkAttributionIssuerPolicyErrorV1, ForkAttributionIssuerPolicyInstallationPortV1,
    IssuerPolicyFloorV1, IssuerPolicyInstallOutcomeV1, IssuerPolicyInstallReceiptV1,
    MAX_FORK_ATTRIBUTION_ISSUER_POLICY_HISTORY_V1,
};
pub use fork_delivery_journal::{
    ForkAdmissionDeliveryJournalPortV1, ForkDeliveryClaimOutcomeV1, ForkDeliveryClaimV1,
    ForkDeliveryExecutionV1, ForkDeliveryJournalErrorV1, ForkDeliveryStartupOutcomeV1,
    ForkDeliveryStateV1, ForkDeliveryTupleV1,
};
pub use fork_event_authority::{
    ClassifiedCounterfactualErrorV1, ClassifiedCounterfactualStorePortV1,
    ClassifiedProvenanceErrorV1, ClassifiedTickAuthorityV1, ForkAppendSourcePermitV1,
    ForkClassifiedAppendReceiptV1, ForkClassifierRegistrarPermitV1,
    ForkClassifierRegistrationReceiptV1, ForkEventAuthorityErrorV1, ForkEventPermitIssuerPortV1,
    ForkEventPermitIssuerV1, ForkEventProvenanceAuthorityPortV1,
};
pub use fork_manifest_publication::{
    CommittedForkManifestV1, ForkManifestPublicationErrorV1, ForkManifestPublicationPortV1,
    ForkManifestPublicationRequestV1, HeldRegistryAuthorizationV1,
};
pub use fork_replay::{
    ForkReplayAuthorityEvidenceV1, ForkReplayAuthorityReadErrorV1, ForkReplayAuthorityReadPortV1,
    ForkReplayLineageNodeV1, ForkReplayLineageReadErrorV1, ForkReplayReadBudgetV1,
    ForkReplayReadLimitsV1, ForkReplayRequirementV1,
};
pub use timeline_range::{
    verify_signed_timeline_range_v1, TimelineSignedRangeClaimV1, TimelineSignedRangeReportV1,
};
pub use trusted_clock::MemoryTrustedClockAuthorityV1;
#[cfg(feature = "sqlite")]
pub use trusted_clock::SqliteTrustedClockAuthorityV1;

#[cfg(feature = "sqlite")]
pub mod diag_trace;
#[cfg(feature = "sqlite")]
pub mod sqlite;
#[cfg(all(feature = "sqlite", target_os = "linux"))]
pub mod trust_policy_registry;

// Shared Manifest owner-admission fixtures for the memory and SQLite test modules.
#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
#[doc(hidden)]
pub mod manifest_owner_fixtures;

// Re-export the port, its append-deduplication surface, and Wave 6 export/import helpers so
// hosts need one crate.
pub use pos_core::store::{
    append_identity_expires_at, checked_append_identity_expires_at, export_timeline,
    export_timeline_cow, export_timeline_own, export_timeline_raw, import_committed_with_rollback,
    import_timeline, import_timeline_with_id, AppendDedupKey, AppendDedupScope, AppendIdentity,
    AppendIntent, AppendOrDuplicateOutcome, EventStore, PurgeOutcome, SeqRange, TimelineExport,
    APPEND_IDENTITY_RETENTION_MICROS,
};
use std::collections::BTreeSet;

use pos_core::{
    is_consent_event_type, is_geographic_event_type, pipeline_authority_revision_v1,
    pipeline_delegation_revision_v1, pipeline_erasure_revision_v1, ErasureReferenceV1, Hash,
    PipelineAdmissionBasisV1, PipelineAttemptIdV1, PipelineCommitReceiptV1,
    PipelineContractErrorV1, PipelineIngressV1, PipelineOutcomeV1, PipelinePreconditionV1,
    PipelineReceiptLookupV1, PipelineSecurityRevisionsV1, Seq,
};
pub use pos_core::{
    ArtifactRegistrationCatalogRowV1, ArtifactRegistrationCommitOutcomeV1,
    ArtifactRegistrationPersistenceErrorV1, ArtifactRegistrationPersistencePortV1,
    AuthorityCommitOutcomeV1, AuthorityMutationPermitV1, AuthorityPersistenceBindingV1,
    AuthorityPersistenceErrorV1, AuthorityPersistenceHostV1, AuthorityPersistencePortV1,
    CanonicalBytes, CapabilityRevocationV1, CoreError, CorrelationId, EntityId,
    ErasureCasOutcomeV1, ErasureFreezeAuthorizationVerifierV1, ErasurePersistencePortV1, Event,
    EventDraft, EventId, GeographicAdmissionAdmin, GeographicAdmissionOutcome,
    GeographicAdmissionStore, GeographicReplayEvidenceV1, GeographicReplayVerifier, Kind,
    LocalCutOwnerCommitKindV1, LocalCutOwnerCommitV1, LocalCutOwnerErrorV1,
    LocalCutOwnerPersistencePortV1, LocalCutOwnerRequestV1, LocalCutOwnerStateV1,
    ManifestOwnerAdmissionCommitKindV1, ManifestOwnerAdmissionCommitV1,
    ManifestOwnerAdmissionErrorV1, ManifestOwnerAdmissionOwnerStateV1,
    ManifestOwnerAdmissionPersistencePortV1, ManifestOwnerAdmissionSnapshotV1,
    ManifestOwnerLinkCutIdentityV1, ManifestOwnerLinkReadPortV1, ManifestOwnerLinkSnapshotV1,
    OwnTracksEnrollmentStore, PersistedAuthorityV1, PipelineAdmissionFencePublisherV1,
    PipelineAdmissionFenceV1, PipelineAdmissionPortV1, PreparedManifestOwnerAdmissionV1,
    TimelineId, ValidatedGeographicAdmissionV1, WallTime,
};

/// The seal the Memory and `SQLite` counterfactual adapters mint evidence with.
///
/// It stays a private crate-root item, visible to both adapters and never
/// re-exported: only this crate mints counterfactual commit evidence.
const COUNTERFACTUAL_SEAL: pos_core::CounterfactualAdapterSealV1 =
    pos_core::CounterfactualAdapterSealV1::for_adapter();

/// The person-key service a new store holds, none in a shipped build.
fn initial_person_keys() -> Option<std::sync::Arc<dyn pos_core::PersonSealPortV1>> {
    #[cfg(any(test, feature = "test-support"))]
    {
        person_seal_test_support::initial_person_keys()
    }
    #[cfg(not(any(test, feature = "test-support")))]
    {
        None
    }
}

/// Validate every row bound to one Timeline, each closure once (ADR-136 §2.6).
///
/// `validate` walks one row's closure as its root and returns every address
/// it visited. The pass has two steps:
///
/// 1. every bound MRM1 row is validated as its own root, so each gets its
///    operation-index and recorder checks;
/// 2. every other bound row that no bound row names as a child and that no
///    step-1 walk visited is validated as its own root. Step 2 does not feed
///    its own walks back into that test, so the set of rows it walks depends
///    only on the bound rows and step 1, never on their order.
///
/// Every remaining row is named as a child by a bound row, so following
/// parents (finitely, since ARD1 addresses hash the child edges and rule out
/// cycles) reaches a row walked in step 1 or 2, whose closure contains it.
/// Every bound row is therefore validated, and the result (`Ok` or the first
/// failure) is the same for every row order.
///
/// A committed batch binds its complete MRM1 closure, so in a consistent
/// catalog step 1 visits every non-MRM1 row and step 2 walks nothing. Step 2
/// walks a row as a root only when its bound parents are missing; such a row
/// must then be `Required`, as any walked root must be, so it fails closed.
fn validate_bound_closures_once(
    rows: &[&pos_core::ArtifactRegistrationCatalogRowV1],
    mut validate: impl FnMut(pos_core::Hash) -> Result<BTreeSet<pos_core::Hash>, BoundClosureError>,
) -> Result<(), BoundClosureError> {
    let mut visited = BTreeSet::new();
    for row in rows.iter().filter(|row| row.is_repro_manifest_root()) {
        visited.extend(validate(row.registration_address())?);
    }
    let named: BTreeSet<pos_core::Hash> = rows
        .iter()
        .flat_map(|row| row.registration().fields().child_artifacts.iter())
        .map(|edge| edge.registration_address)
        .collect();
    for row in rows.iter().filter(|row| !row.is_repro_manifest_root()) {
        let address = row.registration_address();
        if !named.contains(&address) && !visited.contains(&address) {
            validate(address)?;
        }
    }
    Ok(())
}

type BoundClosureError = pos_core::ArtifactRegistrationPersistenceErrorV1;

/// Check fresh Persona appends against the adapter's current validated registry,
/// never a cached subject classification. Records include every lifecycle state
/// and are retained permanently; validation also requires a record for each
/// epoch high-water entry.
fn ensure_plaintext_preference_allowed(
    registry: Option<&pos_core::KeyRegistryStateV1>,
    entity: EntityId,
    event_type: &str,
) -> Result<(), CoreError> {
    if event_type != "persona.preference" {
        return Ok(());
    }
    let owner = format!(
        "subject:{:032x}",
        u128::from_be_bytes(entity.inner().to_bytes())
    );
    let subject = registry.is_some_and(|registry| {
        registry.key_records().any(|record| {
            record.identity.role == pos_core::KeyRoleV1::SubjectDataEncryption
                && record.identity.owner_id.as_str() == owner
        })
    });
    if subject {
        Err(CoreError::SubjectPlaintextPreferenceRefused)
    } else {
        Ok(())
    }
}

/// At most one category's obligations may name `ELXR1` targets (ADR-138 §5);
/// both erasure authority snapshot adapters refuse more as
/// [`pos_core::ErasureErrorV1::ScopeInvalid`].
pub(crate) const fn export_targets_admitted(
    export_targets: &[ErasureReferenceV1],
) -> Result<(), pos_core::ErasureErrorV1> {
    if export_targets.len() > pos_core::ERASURE_MAX_OBLIGATIONS_PER_CATEGORY {
        Err(pos_core::ErasureErrorV1::ScopeInvalid)
    } else {
        Ok(())
    }
}

/// A committed or indeterminate topology write invalidates a cached inventory.
pub(crate) const fn inventory_generation_may_have_changed<T>(
    result: &Result<T, CoreError>,
) -> bool {
    matches!(result, Ok(_) | Err(CoreError::StorageOutcomeUnknown(_)))
}

/// Run a protected write under the erasure fence and keep its result.
///
/// An error is a refusal by the fence before the effect ran; once the effect
/// has run, its result is returned even if containment became unavailable
/// meanwhile, so a committed write is never reported as refused.
pub(crate) fn with_validated_erasure_write_fence<T>(
    gate: &pos_core::ErasureContainmentGateV1,
    timeline: TimelineId,
    operation: pos_core::ErasureProtectedOperationV1,
    effect: impl FnOnce() -> Result<T, CoreError>,
) -> Result<T, CoreError> {
    gate.with_fence_value(timeline, operation, effect)
        .map_err(pos_core::store::erasure_containment_error)
        .and_then(|result| result)
}

/// Apply every stitched segment's own erasure decision under the read's
/// active fence (ADR-021 Revision 4 Decision 3).
pub(crate) fn authorize_inherited_scopes(
    gate: &pos_core::ErasureContainmentGateV1,
    chain: impl IntoIterator<Item = TimelineId>,
    operation: pos_core::ErasureProtectedOperationV1,
) -> Result<(), CoreError> {
    pos_core::authorize_fork_scopes(gate, chain, operation)
        .map_err(pos_core::store::erasure_containment_error)
}

/// Finalize first-commit context for a local committed batch. A supplied
/// origin must agree with the owning segment and inherited Fork prefix.
fn finalize_committed_origins(
    timeline: TimelineId,
    inherited_prefix: u64,
    events: &mut [Event],
) -> Result<(), CoreError> {
    for event in events {
        let logical_seq = checked_logical_head(inherited_prefix, event.seq.as_u64())?;
        let expected = pos_core::EventOriginV1 {
            origin_timeline_id: timeline,
            origin_logical_seq: pos_core::Seq::from_u64(logical_seq),
        };
        if event.origin.is_some_and(|origin| origin != expected) {
            return Err(CoreError::Storage(
                "committed Event origin does not match its owning Timeline".to_owned(),
            ));
        }
        event.origin = Some(expected);
    }
    Ok(())
}

/// Finalize the exact Event fields while its store adapter owns the append
/// boundary, before the signing callback can run.
fn prepare_timeline_signing_event(
    timeline: TimelineId,
    local_head: pos_core::Seq,
    inherited_prefix: u64,
    draft: EventDraft,
    identity: pos_core::KeyIdentityV1,
    hasher: &dyn pos_core::hasher::Hasher,
) -> Result<(Event, pos_core::TimelineEventEnvelopeV1), CoreError> {
    prepare_timeline_signing_input(timeline, local_head, inherited_prefix, &draft, identity)
        .and_then(|context| finalize_timeline_signing_event(context, draft.payload, hasher))
}

/// Immutable first-commit context finalized before a protected payload exists.
///
/// The Event schema version is captured once from the draft; the envelope
/// input's numeric schema field and the committed Event both derive from it.
struct PreparedTimelineSigningContextV1 {
    local_seq: pos_core::Seq,
    schema_version: pos_core::SchemaVersion,
    input: pos_core::TimelineEventEnvelopeInputV1,
}

/// Finalize immutable first-commit context before a protected payload exists.
fn prepare_timeline_signing_input(
    timeline: TimelineId,
    local_head: pos_core::Seq,
    inherited_prefix: u64,
    draft: &EventDraft,
    identity: pos_core::KeyIdentityV1,
) -> Result<PreparedTimelineSigningContextV1, CoreError> {
    let local_seq = local_head
        .as_u64()
        .checked_add(1)
        .ok_or_else(|| CoreError::Storage("local Timeline sequence overflow".to_owned()))?;
    let origin_seq = inherited_prefix
        .checked_add(local_seq)
        .ok_or_else(|| CoreError::Storage("logical Timeline sequence overflow".to_owned()))?;
    let event_id = EventId::new();
    let wall_time = draft.wall_time.unwrap_or_else(WallTime::now);
    let schema_version = draft.schema_version;
    Ok(PreparedTimelineSigningContextV1 {
        local_seq: pos_core::Seq::from_u64(local_seq),
        schema_version,
        input: pos_core::TimelineEventEnvelopeInputV1 {
            identity,
            origin_timeline_id: timeline,
            event_id,
            origin_logical_seq: pos_core::Seq::from_u64(origin_seq),
            entity_id: draft.entity,
            event_type: draft.event_type.clone(),
            schema_version: schema_version.as_u32(),
            wall_time,
            causation_id: draft.causation_id,
            correlation_id: draft.correlation_id,
        },
    })
}

/// Bind a prepared payload to finalized first-commit context.
fn finalize_timeline_signing_event(
    context: PreparedTimelineSigningContextV1,
    payload: CanonicalBytes,
    hasher: &dyn pos_core::hasher::Hasher,
) -> Result<(Event, pos_core::TimelineEventEnvelopeV1), CoreError> {
    let PreparedTimelineSigningContextV1 {
        local_seq,
        schema_version,
        input,
    } = context;
    let envelope = pos_core::TimelineEventEnvelopeV1::new(input, &payload)
        .map_err(|error| CoreError::Storage(format!("Timeline envelope validation: {error}")))?;
    let payload_hash = envelope.payload_hash();
    if hasher.hash_payload(&payload) != payload_hash {
        return Err(CoreError::Storage(
            "store payload hash differs from Timeline envelope BLAKE3 digest".to_owned(),
        ));
    }
    let input = envelope.input();
    let event = Event {
        id: input.event_id,
        entity: input.entity_id,
        event_type: input.event_type.clone(),
        payload,
        wall_time: input.wall_time,
        seq: local_seq,
        causation_id: input.causation_id,
        correlation_id: input.correlation_id,
        schema_version,
        signature: None,
        signature_identity: None,
        origin: Some(pos_core::EventOriginV1 {
            origin_timeline_id: input.origin_timeline_id,
            origin_logical_seq: input.origin_logical_seq,
        }),
        payload_hash,
    };
    Ok((event, envelope))
}

/// Check the order for a prepared protected append: an active encryption key
/// first, then an active signing key.
///
/// Neither check runs a crypto operation; both only fix the identities that
/// the caller's serialization boundary keeps unchanged through commit. The
/// caller must already have pinned the signing identity's role.
#[cfg(all(
    feature = "sqlite",
    target_os = "linux",
    any(test, feature = "test-support")
))]
fn authorize_prepared_subject_append(
    registry: &mut pos_core::KeyRegistryStateV1,
    authorization: &pos_core::PreparedSubjectAppendAuthorizationV1,
) -> Result<(), CoreError> {
    registry
        .with_encryption_authorization(
            authorization.encryption_identity,
            authorization.encryption_material_digest,
            || (),
        )
        .map_err(|error| CoreError::Storage(format!("subject encryption authorization: {error}")))
        .and_then(|()| authorize_prepared_timeline_signing(registry, authorization))
}

/// Authorize the prepared append's signing identity against the registry.
#[cfg(all(
    feature = "sqlite",
    target_os = "linux",
    any(test, feature = "test-support")
))]
fn authorize_prepared_timeline_signing(
    registry: &mut pos_core::KeyRegistryStateV1,
    authorization: &pos_core::PreparedSubjectAppendAuthorizationV1,
) -> Result<(), CoreError> {
    registry
        .with_signing_authorization(
            authorization.signing_identity,
            authorization.signing_material_digest,
            authorization.signing_public_key,
            || (),
        )
        .map_err(|error| CoreError::Storage(format!("Timeline signing authorization: {error}")))
}

/// Reject a callback result that is not a signature over the finalized
/// envelope under the exact authorized public key.
fn verify_new_timeline_signature(
    public_key: pos_core::PublicKey,
    identity: pos_core::KeyIdentityV1,
    envelope: &pos_core::TimelineEventEnvelopeV1,
    payload: &CanonicalBytes,
    signature: &pos_core::Signature,
) -> Result<(), CoreError> {
    let verifying_key = pos_crypto::signing::verifying_key_from_public_key(&public_key)?;
    pos_crypto::key_roles::verify_timeline_event_for_role(
        &verifying_key,
        identity,
        envelope,
        payload,
        signature,
    )
    .map_err(|error| CoreError::Storage(format!("Timeline signature validation: {error}")))
}

pub(crate) fn issue_erasure_topology_store_binding(
    already_bound: bool,
    gate: &pos_core::ErasureContainmentGateV1,
) -> Result<pos_core::ErasureTopologyStoreBindingV1, CoreError> {
    if already_bound {
        return Err(CoreError::Storage(
            "erasure containment gate is already bound".to_owned(),
        ));
    }
    gate.issue_topology_store_binding()
        .map_err(|_| CoreError::ErasureContainmentUnavailable)
}

pub(crate) fn validate_bound_erasure_inventory_generation(
    gate_bound: bool,
    gate: &pos_core::ErasureContainmentGateV1,
    inventory_generation: Option<pos_core::ErasureReferenceV1>,
) -> Result<(), CoreError> {
    if !gate_bound {
        return Ok(());
    }
    match gate.inventory_generation() {
        Ok(generation) if Some(generation) == inventory_generation => Ok(()),
        Err(_) if gate.permits_unverified_test_fixture() => Ok(()),
        Ok(_) | Err(_) => Err(CoreError::ErasureContainmentUnavailable),
    }
}

/// Local persistence and admission seam for ADR-060 `ERRJ1` rejoin proofs.
///
/// The adapter stores the proof's exact canonical bytes under its content
/// address. It does not authenticate host-owned attestations or decide
/// topology policy; [`pos_core::ErasureRejoinProofV1::admit`] performs the
/// structural gate and invokes the caller-supplied verifier. Backends may use
/// any durable local object table, but must preserve exact bytes and make
/// retries idempotent.
pub trait ErasureRejoinPersistencePortV1 {
    /// Persist one content-addressed proof, returning `ExactRetry` when the
    /// same bytes were already present.
    ///
    /// # Errors
    ///
    /// Returns a closed erasure error when canonical encoding or storage
    /// fails, or when an existing address contains different bytes.
    fn store_rejoin_proof(
        &mut self,
        proof: &pos_core::ErasureRejoinProofV1,
    ) -> Result<pos_core::ErasureCasOutcomeV1, pos_core::ErasureErrorV1>;

    /// Load and validate one exact proof by content address.
    ///
    /// # Errors
    ///
    /// Returns a closed erasure error when stored bytes are malformed or no
    /// longer authenticate their requested address.
    fn load_rejoin_proof(
        &self,
        reference: pos_core::ErasureReferenceV1,
    ) -> Result<Option<pos_core::ErasureRejoinProofV1>, pos_core::ErasureErrorV1>;

    /// Admit a stored proof against one terminal receipt using a host-owned
    /// attestation verifier.
    ///
    /// # Errors
    ///
    /// Returns a closed erasure error when the proof is absent, malformed,
    /// incomplete, or rejected by the structural gate/verifier.
    fn admit_rejoin(
        &self,
        reference: pos_core::ErasureReferenceV1,
        receipt: &pos_core::ErasureReceiptV1,
        verifier: &dyn pos_core::ErasureRejoinAttestationVerifierV1,
    ) -> Result<pos_core::ErasureRejoinAdmissionV1, pos_core::ErasureErrorV1> {
        self.load_rejoin_proof(reference)?
            .ok_or(pos_core::ErasureErrorV1::ProvenanceMissing)?
            .admit(receipt, verifier)
    }
}

pub(crate) fn validate_rejoin_proof_reference(
    reference: pos_core::ErasureReferenceV1,
    proof: pos_core::ErasureRejoinProofV1,
) -> Result<pos_core::ErasureRejoinProofV1, pos_core::ErasureErrorV1> {
    (proof.reference() == reference)
        .then_some(proof)
        .ok_or(pos_core::ErasureErrorV1::ProvenanceMissing)
}

pub(crate) fn canonical_rejoin_bytes(proof: &pos_core::ErasureRejoinProofV1) -> Vec<u8> {
    // The proof constructor already bounds every field and the encoder writes
    // only to an in-memory Vec, so this serialization path is infallible for a
    // validated proof. An empty fallback remains fail-closed at decode/admit.
    proof.to_canonical_cbor().unwrap_or_default()
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
pub(crate) fn test_rejoin_proof() -> pos_core::ErasureRejoinProofV1 {
    pos_core::ErasureRejoinProofV1::new(pos_core::ErasureRejoinProofInputV1 {
        request: pos_core::ErasureReferenceV1::from_digest([1; 32]),
        terminal_receipt: pos_core::ErasureReferenceV1::from_digest([2; 32]),
        replica_set: pos_core::ErasureReferenceV1::from_digest([3; 32]),
        replica_id: pos_core::ErasureReferenceV1::from_digest([4; 32]),
        inventory_generation: pos_core::ErasureReferenceV1::from_digest([5; 32]),
        entries: Vec::new(),
        attestation: pos_core::ErasureReferenceV1::from_digest([6; 32]),
    })
    .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(error)))
}

#[cfg(test)]
const TEST_EXPORT_DIGEST: pos_core::ErasureReferenceV1 =
    pos_core::ErasureReferenceV1::from_digest([211; 32]);

#[cfg(test)]
fn test_export_evaluation() -> pos_core::ReplayClaimEvaluationV1 {
    pos_core::ReplayClaimEvaluatorV1::evaluate(
        pos_core::ErasureReplayClaimV1::Exact,
        &[pos_core::ArtifactClaimInputV1 {
            registration: pos_core::RegisteredArtifactV1::new(
                pos_core::ErasureArtifactClassV1::Export,
                TEST_EXPORT_DIGEST,
                pos_core::ArtifactDataClassV1::StructuralAuditMetadata,
                None,
                pos_core::ErasureReferenceV1::from_digest([212; 32]),
                pos_core::ArtifactOptionalityV1::Required,
                pos_core::ArtifactTransitionRuleV1::PreserveExact,
            ),
            current_claim: pos_core::ErasureReplayClaimV1::Exact,
            state: pos_core::ArtifactStateV1::Retained,
        }],
    )
    .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))))
}

/// Resolve a generic-adapter visibility check without exposing protected Timeline state.
///
/// Both store backends use this concrete seam so that an unavailable presence marker
/// remains a backend error, while an existing marker is indistinguishable from a
/// missing Timeline to ordinary callers.
pub(crate) fn ensure_generic_timeline_visibility(
    geographic_presence: Result<bool, CoreError>,
    timeline: TimelineId,
) -> Result<(), CoreError> {
    generic_timeline_is_visible(geographic_presence).and_then(|visible| {
        if visible {
            Ok(())
        } else {
            Err(CoreError::TimelineNotFound(timeline))
        }
    })
}

/// The host scope row of one selected Timeline with its two flags: a Read
/// fence that refused with `AccessFrozen` yields `None` and marks the row
/// frozen, and geographic evidence marks it withheld. Any other failure of
/// either probe fails the row.
pub(crate) fn subject_scope_row_with_flags(
    row: pos_core::HostTimelineScopeRowV1,
    fence: Result<Option<()>, CoreError>,
    geographic: Result<bool, CoreError>,
) -> Result<pos_core::HostTimelineScopeRowV1, CoreError> {
    fence.and_then(|open| {
        geographic.map(|withheld| pos_core::HostTimelineScopeRowV1 {
            frozen: open.is_none(),
            withheld,
            ..row
        })
    })
}

/// The ids of the `timelines` whose name starts with `prefix`.
pub(crate) fn timeline_ids_named_from<'a>(
    timelines: impl Iterator<Item = &'a pos_core::Timeline>,
    prefix: &str,
) -> Vec<TimelineId> {
    timelines
        .filter(|timeline| {
            let name = timeline.meta.name.as_deref();
            name.is_some_and(|name| name.starts_with(prefix))
        })
        .map(pos_core::Timeline::id)
        .collect()
}

/// Accept a host Timeline read permit only from the gate a store is bound to.
pub(crate) fn ensure_host_timeline_read_permit(
    gate: Option<&std::sync::Arc<pos_core::ErasureContainmentGateV1>>,
    permit: &pos_core::HostTimelineReadPermitV1,
) -> Result<(), CoreError> {
    gate.filter(|gate| gate.accepts_host_timeline_read(permit))
        .map(|_| ())
        .ok_or(CoreError::ErasureContainmentUnavailable)
}

/// Convert a backend's protected-evidence marker into its generic visibility.
pub(crate) fn generic_timeline_is_visible(
    geographic_presence: Result<bool, CoreError>,
) -> Result<bool, CoreError> {
    match geographic_presence {
        Ok(false) => Ok(true),
        Ok(true) => Ok(false),
        Err(error) => Err(error),
    }
}

/// Validate one exact persisted Fork child independently of backend storage.
///
/// Backends supply their own metadata and ordered event readers, while this
/// helper owns the shared metadata, sequence, and chain-head invariant.
pub(crate) struct ForkChildVerificationInput<'a, I> {
    pub(crate) expected_meta: &'a pos_core::TimelineMeta,
    pub(crate) actual_meta: &'a pos_core::TimelineMeta,
    pub(crate) stored_head: pos_core::Seq,
    pub(crate) stored_chain_head: &'a [u8],
    pub(crate) chain_head: pos_core::Hash,
    pub(crate) events: I,
    pub(crate) hasher: &'a dyn pos_core::Hasher,
}

pub(crate) fn fork_child_is_exact<I>(
    input: ForkChildVerificationInput<'_, I>,
) -> Result<bool, pos_core::ErasureErrorV1>
where
    I: IntoIterator<
        Item = Result<
            (pos_core::Seq, pos_core::EventId, pos_core::CanonicalBytes),
            pos_core::ErasureErrorV1,
        >,
    >,
{
    let ForkChildVerificationInput {
        expected_meta,
        actual_meta,
        stored_head,
        stored_chain_head,
        chain_head,
        events,
        hasher,
    } = input;
    if actual_meta != expected_meta {
        return Ok(false);
    }
    let mut expected_head = pos_core::Seq::ZERO;
    let mut expected_chain_head = chain_head;
    for event in events {
        let (seq, event_id, payload) = event?;
        if seq.as_u64().saturating_sub(expected_head.as_u64()) != 1 {
            return Ok(false);
        }
        expected_chain_head = hasher.hash_event(
            &expected_chain_head,
            event_id.to_string().as_bytes(),
            &payload,
        );
        expected_head = seq;
    }
    Ok(stored_head == expected_head && stored_chain_head == expected_chain_head.as_bytes())
}

/// Refuse protected drafts before a generic adapter evaluates Timeline visibility.
///
/// This preserves the public boundary's `TimelineNotFound` response and, importantly,
/// avoids querying a possibly unavailable presence marker for an already-forbidden
/// draft.
pub(crate) fn ensure_non_geographic_draft(
    draft: &EventDraft,
    timeline: TimelineId,
) -> Result<(), CoreError> {
    if pos_core::is_geographic_event_type(&draft.event_type)
        || pos_core::is_consent_event_type(&draft.event_type)
    {
        Err(CoreError::TimelineNotFound(timeline))
    } else {
        Ok(())
    }
}

/// Apply [`ensure_non_geographic_draft`] to one batched generic append.
pub(crate) fn ensure_non_geographic_drafts(
    drafts: &[EventDraft],
    timeline: TimelineId,
) -> Result<(), CoreError> {
    match drafts.iter().find(|draft| {
        pos_core::is_geographic_event_type(&draft.event_type)
            || pos_core::is_consent_event_type(&draft.event_type)
    }) {
        Some(_) => Err(CoreError::TimelineNotFound(timeline)),
        None => Ok(()),
    }
}

/// Validate that a batch holds only consent revocations.
pub(crate) fn ensure_gateway_consent_types(
    drafts: &[EventDraft],
    timeline: TimelineId,
) -> Result<(), CoreError> {
    if drafts.is_empty()
        || drafts
            .iter()
            .any(|draft| draft.event_type.as_str() != pos_core::EVENT_TYPE_CONSENT_REVOKED_V1)
    {
        Err(CoreError::TimelineNotFound(timeline))
    } else {
        Ok(())
    }
}

/// Refuse a Gateway consent append whose permit is not the bound authority's.
pub(crate) fn ensure_gateway_consent_permit(
    bound: Option<pos_core::ConsentAppendPermit>,
    permit: Option<pos_core::ConsentAppendPermit>,
) -> Result<(), CoreError> {
    bound
        .ok_or(pos_core::ConsentAppendRefusalV1::AuthorityUnbound)
        .and_then(|bound| {
            permit
                .ok_or(pos_core::ConsentAppendRefusalV1::PermitMissing)
                .and_then(|permit| {
                    (permit == bound)
                        .then_some(())
                        .ok_or(pos_core::ConsentAppendRefusalV1::PermitMismatch)
                })
        })
        .map_err(CoreError::ConsentAppendRefused)
}

/// Validate the single-revocation batch required by the atomic revocation seam.
pub(crate) fn ensure_gateway_consent_revocation(
    drafts: &[EventDraft],
    timeline: TimelineId,
) -> Result<(), CoreError> {
    if drafts.len() != 1 || drafts[0].event_type.as_str() != pos_core::EVENT_TYPE_CONSENT_REVOKED_V1
    {
        Err(CoreError::TimelineNotFound(timeline))
    } else {
        Ok(())
    }
}

/// Validate the dedicated Gateway-owned consent revocation seam, including the
/// canonical payload and logical Timeline coordinates.
pub(crate) fn ensure_gateway_consent_drafts(
    drafts: &[EventDraft],
    timeline: TimelineId,
    existing_owner: Option<pos_core::EntityId>,
    expected_first_seq: u64,
) -> Result<pos_core::EntityId, CoreError> {
    ensure_gateway_consent_types(drafts, timeline)?;
    // `ensure_gateway_consent_types` guarantees a non-empty batch, so the
    // first draft supplies a safe initial owner when the Timeline has not
    // recorded one yet. Coordinate validation below rejects any mismatch.
    let owner = existing_owner.unwrap_or(drafts[0].entity);
    for (index, draft) in drafts.iter().enumerate() {
        let expected_seq =
            expected_first_seq.saturating_add(u64::try_from(index).unwrap_or(u64::MAX));
        let revocation = pos_core::ConsentRevokedV1::decode(&draft.payload)
            .map_err(|error| CoreError::Storage(error.to_string()))?;
        if draft.entity != revocation.subject_id || revocation.fence_seq != expected_seq {
            return Err(CoreError::Storage(
                "consent revocation coordinate mismatch".to_owned(),
            ));
        }
        if owner != revocation.subject_id {
            return Err(CoreError::Storage(
                "consent Timeline owner mismatch".to_owned(),
            ));
        }
    }
    Ok(owner)
}

/// Refuse committed sensitive Events before a generic import or append path can
/// mutate a Timeline. Geographic admission and Gateway-owned consent both use
/// dedicated host seams; generic import and append remain closed.
pub(crate) fn ensure_non_geographic_events(
    events: &[Event],
    timeline: TimelineId,
) -> Result<(), CoreError> {
    match events.iter().find(|event| {
        pos_core::is_geographic_event_type(&event.event_type)
            || pos_core::is_consent_event_type(&event.event_type)
    }) {
        Some(_) => Err(CoreError::TimelineNotFound(timeline)),
        None => Ok(()),
    }
}

/// The admission screen an append applies to its committed Events.
pub(crate) trait AppendScreenV1 {
    /// Refuse the batch before any state changes.
    fn screen(events: &[Event], timeline: TimelineId) -> Result<(), CoreError>;
}

/// The screen every public append uses.
pub(crate) struct GenericAppendScreenV1;

impl AppendScreenV1 for GenericAppendScreenV1 {
    fn screen(events: &[Event], timeline: TimelineId) -> Result<(), CoreError> {
        ensure_non_geographic_events(events, timeline)
    }
}

/// Compute the next backend-owned Event head and enforce its atomic ceiling.
///
/// Keeping this arithmetic shared gives every adapter identical overflow and
/// limit semantics before it mutates backend state.
pub(crate) fn bounded_owned_head(
    owned_head: u64,
    batch_len: u64,
    max_owned_events: u64,
) -> Result<Option<u64>, CoreError> {
    let next_head = owned_head
        .checked_add(batch_len)
        .ok_or_else(|| CoreError::Storage("bounded append owned Event head overflow".to_owned()))?;
    Ok((next_head <= max_owned_events).then_some(next_head))
}

/// Validate the logical head implied by a fork prefix and backend-owned head.
pub(crate) fn checked_logical_head(logical_prefix: u64, owned_head: u64) -> Result<u64, CoreError> {
    logical_prefix
        .checked_add(owned_head)
        .ok_or_else(|| CoreError::Storage("logical Timeline sequence overflow".to_owned()))
}

/// Convert the optional result of a bounded append helper for an unbounded call.
pub(crate) fn unbounded_append_outcome(
    outcome: Option<AppendOrDuplicateOutcome>,
) -> Result<AppendOrDuplicateOutcome, CoreError> {
    outcome.ok_or_else(|| {
        CoreError::Storage("unbounded append unexpectedly hit an event limit".to_owned())
    })
}

/// Convert the optional result of a bounded append helper that had no ceiling.
pub(crate) fn unbounded_append_events(events: Option<Vec<Event>>) -> Result<Vec<Event>, CoreError> {
    events.ok_or_else(|| {
        CoreError::Storage("unbounded append unexpectedly hit an event limit".to_owned())
    })
}

// ADR-021 admission comparison shared by every store adapter. Adapters call
// these helpers inside their final commit serialization point, so
// `MemoryStore` and `SqliteStore` apply one comparison order and one set of
// typed fail-closed outcomes.

/// The persisted authority chain an admission fence names, if it resolves.
type AuthorityResolutionV1 = Result<PersistedAuthorityV1, AuthorityPersistenceErrorV1>;

/// Persisted state an adapter has read inside its serialization point.
pub(crate) struct PipelinePersistedStateV1<'a> {
    /// The host-published fence persisted for the basis Timeline.
    pub(crate) fence: Option<&'a PipelineAdmissionFenceV1>,
    /// The authoritative Logical Head, including inherited Fork history.
    pub(crate) logical_head: Seq,
    /// The persisted erasure inventory generation already validated against
    /// the adapter's bound containment gate.
    pub(crate) erasure_inventory_generation: Option<ErasureReferenceV1>,
}

/// Compare one ADR-021 admission basis with an adapter's persisted state.
///
/// `Ok` carries the fence after the batch consumes its Event budget; `Err` is
/// the typed fail-closed outcome for which the adapter commits nothing. The
/// authority, delegation, and erasure revisions are compared with their
/// persisted owners; the remaining revisions are compared with the persisted
/// host-published fence, which is their persisted source until an owning
/// contract stores them in the Event Store (see `pos_core::pipeline_admission`).
pub(crate) fn evaluate_pipeline_admission(
    basis: &PipelineAdmissionBasisV1,
    persisted: &PipelinePersistedStateV1<'_>,
    resolve_authority: impl FnOnce(Hash) -> AuthorityResolutionV1,
) -> Result<PipelineAdmissionFenceV1, PipelineOutcomeV1> {
    let Some(fence) = persisted.fence else {
        return Err(PipelineOutcomeV1::PolicyIndeterminate);
    };
    let revisions = basis.security_revisions();
    if fence.security_revisions() != revisions
        || pipeline_erasure_revision_v1(persisted.erasure_inventory_generation)
            != revisions.as_draft().erasure
    {
        return Err(PipelineOutcomeV1::AdmissionConflict);
    }
    evaluate_pipeline_authority(basis, resolve_authority(fence.authority_grant()))?;
    if basis.attempt().observation().observed_through() > persisted.logical_head {
        return Err(PipelineOutcomeV1::InvalidObservation);
    }
    match basis.precondition() {
        PipelinePreconditionV1::ExpectedLogicalHead(expected)
            if expected != persisted.logical_head =>
        {
            return Err(PipelineOutcomeV1::AdmissionConflict);
        }
        PipelinePreconditionV1::DomainStateRevision(expected)
            if fence.domain_state_revision() != Some(expected) =>
        {
            return Err(PipelineOutcomeV1::DomainConflict);
        }
        PipelinePreconditionV1::ExpectedLogicalHead(_)
        | PipelinePreconditionV1::DomainStateRevision(_) => {}
    }
    let drafts = basis.batch().drafts();
    if drafts.iter().any(|draft| {
        is_geographic_event_type(&draft.event_type) || is_consent_event_type(&draft.event_type)
    }) {
        return Err(match basis.attempt().ingress() {
            PipelineIngressV1::HumanProposedAction => PipelineOutcomeV1::InvalidPluginResult,
            PipelineIngressV1::ScheduledAiDriver => PipelineOutcomeV1::InvalidProviderResult,
        });
    }
    u64::try_from(drafts.len())
        .ok()
        .and_then(|events| fence.after_commit(events))
        .ok_or(PipelineOutcomeV1::ResourceExhausted)
}

/// Compose the persisted authority chain named by an admission fence.
fn evaluate_pipeline_authority(
    basis: &PipelineAdmissionBasisV1,
    authority: AuthorityResolutionV1,
) -> Result<(), PipelineOutcomeV1> {
    let Ok(authority) = authority else {
        return Err(PipelineOutcomeV1::PolicyIndeterminate);
    };
    let grants = authority.chain().grants();
    if grants
        .iter()
        .any(|grant| grant.revocation_fence().is_some())
    {
        return Err(PipelineOutcomeV1::AuthorityRevoked);
    }
    if grants
        .iter()
        .any(|grant| authority.head_position() >= grant.valid_until_position())
    {
        return Err(PipelineOutcomeV1::AuthorityExpired);
    }
    if !binds_persisted_authority(&basis.security_revisions(), &authority) {
        return Err(PipelineOutcomeV1::AdmissionConflict);
    }
    Ok(())
}

/// Whether the authority and delegation revisions both name the persisted
/// chain, its revocation epoch, and its persisted revocation records.
fn binds_persisted_authority(
    revisions: &PipelineSecurityRevisionsV1,
    authority: &PersistedAuthorityV1,
) -> bool {
    let revisions = revisions.as_draft();
    pipeline_authority_revision_v1(authority) == revisions.authority
        && pipeline_delegation_revision_v1(authority) == revisions.delegation
}

/// Run `install` for a passing comparison, or return its typed rejection
/// without touching adapter state.
pub(crate) fn install_or_reject(
    evaluated: Result<PipelineAdmissionFenceV1, PipelineOutcomeV1>,
    install: impl FnOnce(&PipelineAdmissionFenceV1) -> Result<PipelineOutcomeV1, CoreError>,
) -> Result<PipelineOutcomeV1, CoreError> {
    match evaluated {
        Ok(next_fence) => install(&next_fence),
        Err(rejected) => Ok(rejected),
    }
}

/// Bind a just-committed admitted batch to its authoritative receipt and the
/// Gateway mode-binding epoch recorded for its commit (ADR-134 §8).
pub(crate) fn committed_pipeline_receipt(
    basis: &PipelineAdmissionBasisV1,
    timeline: TimelineId,
    events: &[Event],
    mode_binding_epoch: Option<std::num::NonZeroU64>,
) -> Result<PipelineCommitReceiptV1, CoreError> {
    PipelineCommitReceiptV1::try_from_committed_events(basis, timeline, events)
        .map(|receipt| receipt.with_mode_binding_epoch(mode_binding_epoch))
        .map_err(pipeline_receipt_error)
}

/// Rebuild the original receipt for an exact retained retry from its committed Events.
pub(crate) fn recovered_pipeline_receipt(
    basis: &PipelineAdmissionBasisV1,
    timeline: TimelineId,
    events: &[Event],
    mode_binding_epoch: Option<std::num::NonZeroU64>,
) -> Result<PipelineOutcomeV1, CoreError> {
    committed_pipeline_receipt(basis, timeline, events, mode_binding_epoch)
        .map(PipelineOutcomeV1::RecoveredDuplicate)
}

/// Answer a pipeline admission whose append met a stale Gateway mode-binding
/// epoch with [`PipelineOutcomeV1::ModeBindingStale`]; every other error
/// stays an error. The adapter has already rolled the attempt back.
pub(crate) fn pipeline_mode_binding_stale_outcome(
    error: CoreError,
) -> Result<PipelineOutcomeV1, CoreError> {
    match error {
        CoreError::ModeBindingStale => Ok(PipelineOutcomeV1::ModeBindingStale),
        error => Err(error),
    }
}

/// Rebuild the receipt of a retained attempt found by a basis-free lookup.
pub(crate) fn retained_pipeline_receipt(
    attempt_id: PipelineAttemptIdV1,
    timeline: TimelineId,
    draft_batch_digest: Hash,
    events: &[Event],
    mode_binding_epoch: Option<std::num::NonZeroU64>,
) -> Result<PipelineReceiptLookupV1, CoreError> {
    PipelineCommitReceiptV1::try_from_retained_events(
        attempt_id,
        timeline,
        draft_batch_digest,
        events,
    )
    .map(|receipt| {
        PipelineReceiptLookupV1::Retained(receipt.with_mode_binding_epoch(mode_binding_epoch))
    })
    .map_err(pipeline_receipt_error)
}

fn pipeline_receipt_error(error: PipelineContractErrorV1) -> CoreError {
    CoreError::Storage(format!(
        "admitted pipeline batch receipt is invalid: {error}"
    ))
}

/// Selects which backend [`open_store`] constructs.
///
/// `Memory` is always available. The `Sqlite` variants require the
/// `sqlite` Cargo feature (enabled by default).
#[derive(Clone, Debug)]
pub enum StoreConfig {
    /// Pure in-memory store. Fast, no persistence. Ideal for tests and
    /// short-lived experiments.
    Memory,

    /// `SQLite` WAL store at a filesystem path.
    ///
    /// Requires the `sqlite` feature.
    #[cfg(feature = "sqlite")]
    Sqlite {
        /// Filesystem path to the `.db` file. Created if it does not exist.
        path: String,
    },

    /// `SQLite` store backed by a private in-memory database.
    ///
    /// Behaves identically to [`StoreConfig::Sqlite`] but without touching
    /// the filesystem. Useful for tests that need full `SQLite` semantics.
    ///
    /// Requires the `sqlite` feature.
    #[cfg(feature = "sqlite")]
    SqliteInMemory,
}

/// Construct an event store backend and return it as `Box<dyn EventStore>`.
///
/// This is the single entry point for infrastructure wiring. Callers
/// should never import `MemoryStore` or `SqliteStore` directly.
///
/// # Errors
///
/// Returns [`CoreError::StoreVersion`] for a database of another store version,
/// and [`CoreError::Storage`] if the backend cannot be initialised
/// (e.g. the `SQLite` file path is not writable or schema initialisation fails).
///
/// # Panics
///
/// Panics if in-memory `SQLite` store cannot be opened (should never happen in practice).
///
/// # Examples
///
/// ```rust
/// use std::sync::Arc;
///
/// use pos_core::{
///     clock::Seq,
///     event::{CanonicalBytes, EventDraft, Kind},
///     ids::EntityId,
///     store::{EventStore, SeqRange},
///     ArtifactClaimInputV1, ArtifactDataClassV1, ArtifactOptionalityV1,
///     ArtifactStateV1, ArtifactTransitionRuleV1, ErasureArtifactClassV1,
///     ErasureReferenceV1, ErasureReplayClaimV1, RegisteredArtifactV1,
///     ErasureContainmentGateV1, ReplayClaimEvaluatorV1,
/// };
/// use pos_store::{
///     export_timeline_own, import_timeline_with_id, open_store, StoreConfig,
/// };
///
/// // Parent-then-child CoW sync (identity-preserving).
/// let mut src = open_store(StoreConfig::Memory).unwrap();
/// src.bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open()))
///     .unwrap();
/// let root = src.create_timeline("root").unwrap();
/// let entity = EntityId::new();
/// src.append(
///     root.id(),
///     &[EventDraft::new(
///         entity,
///         Kind::new("demo"),
///         CanonicalBytes::from_vec(b"p1".to_vec()),
///     )],
/// )
/// .unwrap();
/// let child = src.fork(root.id(), Seq::from_u64(1), "child").unwrap();
///
/// // The host supplies the registered Export artifact identity and the latest
/// // replay-claim evaluation before any source bytes are read.
/// let host_export_authorization = |_| {
///     let artifact = ErasureReferenceV1::from_digest([21; 32]);
///     let evaluation = ReplayClaimEvaluatorV1::evaluate(
///         ErasureReplayClaimV1::Exact,
///         &[ArtifactClaimInputV1 {
///             registration: RegisteredArtifactV1::new(
///                 ErasureArtifactClassV1::Export,
///                 artifact,
///                 ArtifactDataClassV1::StructuralAuditMetadata,
///                 None,
///                 ErasureReferenceV1::from_digest([22; 32]),
///                 ArtifactOptionalityV1::Required,
///                 ArtifactTransitionRuleV1::PreserveExact,
///             ),
///             current_claim: ErasureReplayClaimV1::Exact,
///             state: ArtifactStateV1::Retained,
///         }],
///     )
///     .unwrap();
///     (artifact, evaluation)
/// };
/// let (root_artifact, root_evaluation) = host_export_authorization(root.id());
/// let (child_artifact, child_evaluation) = host_export_authorization(child.id());
/// let mut dst = open_store(StoreConfig::Memory).unwrap();
/// dst.bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open()))
///     .unwrap();
/// import_timeline_with_id(
///     &mut *dst,
///     export_timeline_own(&*src, root.id(), root_artifact, &root_evaluation).unwrap(),
/// )
/// .unwrap();
/// import_timeline_with_id(
///     &mut *dst,
///     export_timeline_own(&*src, child.id(), child_artifact, &child_evaluation).unwrap(),
/// )
/// .unwrap();
/// assert_eq!(dst.read(child.id(), SeqRange::all()).unwrap().len(), 1);
/// ```
pub fn open_store(config: StoreConfig) -> Result<Box<dyn EventStore>, CoreError> {
    open_store_with_hasher(config, Box::new(pos_crypto::chain::Blake3Hasher))
}

/// Open an existing `SQLite` store for read-only consumers.
///
/// Unlike [`open_store`], this never creates a database, initializes schema,
/// or returns a writable backend.
///
/// # Errors
/// Returns [`CoreError::StoreVersion`] for a database of another store version,
/// and `CoreError::Storage` if it cannot be opened or its current
/// schema/invariants are invalid.
#[cfg(feature = "sqlite")]
pub fn open_store_read_only(sqlite_path: &str) -> Result<Box<dyn EventStore>, CoreError> {
    sqlite::SqliteStore::open_read_only(sqlite_path)
        .map(|store| Box::new(store) as Box<dyn EventStore>)
}

/// The persisted binding when it is exactly `expected`: the attach check of
/// both adapters (ADR-134 §8), made on the one read the attach uses.
pub(crate) fn expected_mode_binding(
    current: Option<pos_core::GatewayModeBindingRecordV1>,
    expected: &pos_core::GatewayModeProfileRefV1,
) -> Result<pos_core::GatewayModeBindingRecordV1, pos_core::GatewayModeBindingErrorV1> {
    current
        .ok_or(pos_core::GatewayModeBindingErrorV1::Unbound)
        .and_then(|record| {
            (record.profile() == expected)
                .then_some(record)
                .ok_or(pos_core::GatewayModeBindingErrorV1::Mismatch)
        })
}

/// Open the SQLite-backed local `OwnTracks` enrollment administration capability.
///
/// This deliberately returns only [`OwnTracksEnrollmentStore`], not generic
/// [`EventStore`] or geographic-admission capabilities.
///
/// # Errors
///
/// Returns [`CoreError::StoreVersion`] for a database of another store version,
/// and [`CoreError::Storage`] when it cannot be opened or its enrollment schema
/// cannot be initialized.
#[cfg(feature = "sqlite")]
pub fn open_owntracks_enrollment_store(
    sqlite_path: &str,
) -> Result<Box<dyn OwnTracksEnrollmentStore>, CoreError> {
    sqlite::SqliteStore::open(sqlite_path).map(|store| Box::new(store) as Box<_>)
}

/// Like [`open_store`] but with a custom [`pos_core::Hasher`] for hash-chain computation.
///
/// # Errors
/// Returns [`CoreError::StoreVersion`] for a database of another store version,
/// and [`CoreError::Storage`] if the backend cannot be initialised.
pub fn open_store_with_hasher(
    config: StoreConfig,
    hasher: Box<dyn pos_core::Hasher>,
) -> Result<Box<dyn EventStore>, CoreError> {
    match config {
        StoreConfig::Memory => Ok(Box::new(memory::MemoryStore::with_hasher(hasher))),
        #[cfg(feature = "sqlite")]
        StoreConfig::Sqlite { path } => {
            let store = sqlite::SqliteStore::open_with_hasher(&path, hasher)?;
            Ok(Box::new(store))
        }
        #[cfg(feature = "sqlite")]
        StoreConfig::SqliteInMemory => {
            let store = sqlite::SqliteStore::open_in_memory_with_hasher(hasher)?;
            Ok(Box::new(store))
        }
    }
}

/// Resolve each signed Event's exact trusted owner/role/epoch public key.
///
/// The result has one public key per Event, in export order. Mixed owner and
/// epoch histories are accepted when every Event has one exact anchor matching
/// the destination registry, including retained public keys for destroyed
/// identities. Duplicate or mismatched anchors fail closed. An empty Event
/// list returns an empty result.
///
/// This checks identity and trust resolution only. It does not verify any
/// signature or import any Event. A host must not treat the result as Timeline
/// integrity evidence; use [`import_timeline_verified_v1`] for verified import.
///
/// # Errors
/// Returns [`CoreError::SignatureVerificationFailed`] if any Event is unsigned,
/// lacks an exact trust anchor, or has a mismatched retained registry key.
pub fn resolve_timeline_import_public_keys_v1(
    store: &dyn EventStore,
    export: &TimelineExport,
    trust_anchors: &[(pos_core::KeyIdentityV1, pos_core::PublicKey)],
) -> Result<Vec<pos_core::PublicKey>, CoreError> {
    resolve_import_trust_context(store, export, trust_anchors).map(|(public_keys, _)| public_keys)
}

fn resolve_import_trust_context(
    store: &dyn EventStore,
    export: &TimelineExport,
    trust_anchors: &[(pos_core::KeyIdentityV1, pos_core::PublicKey)],
) -> Result<
    (
        Vec<pos_core::PublicKey>,
        Option<pos_core::KeyRegistryStateV1>,
    ),
    CoreError,
> {
    let mut anchors = std::collections::BTreeMap::new();
    for (identity, public_key) in trust_anchors {
        // Only Timeline integrity keys sign Timeline Events.
        if identity.epoch == 0
            || identity.role != pos_core::KeyRoleV1::TimelineIntegritySigning
            || pos_crypto::signing::verifying_key_from_public_key(public_key).is_err()
            || anchors.insert(*identity, *public_key).is_some()
        {
            return Err(CoreError::SignatureVerificationFailed);
        }
    }
    let registry = load_import_registry(store, export)?;
    let mut public_keys = Vec::with_capacity(export.events.len());
    for event in &export.events {
        public_keys.push(resolve_import_event_key(
            event,
            &anchors,
            registry.as_ref(),
        )?);
    }
    Ok((public_keys, registry))
}

/// Verify every exact V1 Timeline envelope before identity-preserving import.
///
/// The destination registry and caller-supplied trust set must agree on each
/// Event's owner/role/epoch public key using one registry snapshot. An Event's
/// retained first-commit origin must describe its own exported segment,
/// including the Fork's inherited Timeline Order prefix. The store's
/// `import_committed` operation then applies
/// the validated batch atomically or rolls it back. This makes no signed-range
/// completeness claim or ADR-060 `ReplayClaim`.
///
/// # Errors
/// Rejects missing or mismatched trust context, invalid envelopes or
/// signatures, origin transplants, and any atomic import failure.
pub fn import_timeline_verified_v1(
    store: &mut dyn EventStore,
    export: TimelineExport,
    trust_anchors: &[(pos_core::KeyIdentityV1, pos_core::PublicKey)],
) -> Result<pos_core::Timeline, CoreError> {
    verify_timeline_import_v1(store, &export, trust_anchors)?;
    pos_core::store::import_timeline_with_id(store, export)
}

/// Apply the pre-mutation checks of [`import_timeline_verified_v1`] to one
/// export without importing it.
///
/// The ADR-105 `FAE1` import runs exactly these checks inside its own
/// transaction, so it neither calls the mutating import first nor accepts a
/// weaker duplicate verifier.
///
/// # Errors
/// Rejects missing or mismatched trust context, invalid envelopes or
/// signatures, and origin transplants.
pub(crate) fn verify_timeline_import_v1(
    store: &dyn EventStore,
    export: &TimelineExport,
    trust_anchors: &[(pos_core::KeyIdentityV1, pos_core::PublicKey)],
) -> Result<(), CoreError> {
    let (public_keys, registry) = resolve_import_trust_context(store, export, trust_anchors)?;
    let inherited_prefix = export
        .timeline
        .meta
        .fork_point
        .map_or(0, |(_, at)| at.as_u64());
    for (event, public_key) in export.events.iter().zip(public_keys) {
        let origin_logical_seq = inherited_prefix
            .checked_add(event.seq.as_u64())
            .ok_or(CoreError::SignatureVerificationFailed)?;
        if event.origin
            != Some(pos_core::EventOriginV1 {
                origin_timeline_id: export.timeline.id(),
                origin_logical_seq: pos_core::Seq::from_u64(origin_logical_seq),
            })
        {
            return Err(CoreError::SignatureVerificationFailed);
        }
        let trust_anchor = event
            .signature_identity
            .map(|identity| (identity, public_key));
        if pos_crypto::key_roles::verify_committed_timeline_event_v1(
            event,
            registry.as_ref(),
            trust_anchor,
        ) != pos_core::TimelineEventVerificationV1::Verified
        {
            return Err(CoreError::SignatureVerificationFailed);
        }
    }
    Ok(())
}

fn load_import_registry(
    store: &dyn EventStore,
    export: &TimelineExport,
) -> Result<Option<pos_core::KeyRegistryStateV1>, CoreError> {
    if export.events.is_empty() {
        return Ok(None);
    }
    store
        .load_key_registry()?
        .ok_or_else(|| {
            CoreError::Storage(
                "Timeline import trust resolution requires a persisted key registry".to_owned(),
            )
        })
        .map(Some)
}

fn resolve_import_event_key(
    event: &pos_core::Event,
    anchors: &std::collections::BTreeMap<pos_core::KeyIdentityV1, pos_core::PublicKey>,
    registry: Option<&pos_core::KeyRegistryStateV1>,
) -> Result<pos_core::PublicKey, CoreError> {
    if event.signature.is_none() {
        return Err(CoreError::SignatureVerificationFailed);
    }
    let Some(identity) = event.signature_identity else {
        return Err(CoreError::SignatureVerificationFailed);
    };
    if identity.role != pos_core::KeyRoleV1::TimelineIntegritySigning || identity.epoch == 0 {
        return Err(CoreError::SignatureVerificationFailed);
    }
    let Some(public_key) = anchors.get(&identity) else {
        return Err(CoreError::SignatureVerificationFailed);
    };
    let Some(record) = registry.and_then(|value| value.key_record(identity)) else {
        return Err(CoreError::SignatureVerificationFailed);
    };
    if record.public_verification_key != Some(*public_key) {
        return Err(CoreError::SignatureVerificationFailed);
    }
    Ok(*public_key)
}

/// The consent permit bound to one store adapter (ADR-137 L8). A store
/// carries the Gateway's [`pos_core::ConsentAppendPermit`] or the owner's
/// [`pos_core::OwnerConsentPermitV1`], never both, and each binding accepts
/// only the same permit again; the Memory and `SQLite` adapters share it.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct ConsentPermitBinding {
    gateway: Option<pos_core::ConsentAppendPermit>,
    owner: Option<pos_core::OwnerConsentPermitV1>,
}

impl ConsentPermitBinding {
    /// The bound Gateway consent permit, if any.
    pub(crate) const fn gateway(&self) -> Option<pos_core::ConsentAppendPermit> {
        self.gateway
    }

    /// The bound owner consent permit, if any.
    #[cfg(all(
        feature = "sqlite",
        target_os = "linux",
        any(test, feature = "test-support")
    ))]
    pub(crate) const fn owner(&self) -> Option<pos_core::OwnerConsentPermitV1> {
        self.owner
    }

    /// Bind the Gateway consent permit.
    pub(crate) fn bind_gateway(
        &mut self,
        permit: pos_core::ConsentAppendPermit,
    ) -> Result<(), pos_core::CoreError> {
        bind_consent_permit_once(
            &mut self.gateway,
            permit,
            self.owner.is_some(),
            "Gateway consent authority is already bound",
        )
    }

    /// Bind the owner consent permit.
    pub(crate) fn bind_owner(
        &mut self,
        permit: pos_core::OwnerConsentPermitV1,
    ) -> Result<(), pos_core::CoreError> {
        bind_consent_permit_once(
            &mut self.owner,
            permit,
            self.gateway.is_some(),
            "owner consent permit is already bound",
        )
    }
}

fn bind_consent_permit_once<T: Copy + PartialEq>(
    slot: &mut Option<T>,
    permit: T,
    other_bound: bool,
    already: &str,
) -> Result<(), pos_core::CoreError> {
    if other_bound {
        return Err(pos_core::CoreError::Storage(
            "a store binds the Gateway or the owner consent permit, not both".to_owned(),
        ));
    }
    match *slot {
        Some(existing) if existing != permit => {
            Err(pos_core::CoreError::Storage(already.to_owned()))
        }
        Some(_) => Ok(()),
        None => {
            *slot = Some(permit);
            Ok(())
        }
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;
    use pos_core::Hasher;

    trait TestValueExt<T> {
        fn test_ok(self) -> T;
    }

    impl<T, E: std::fmt::Debug> TestValueExt<T> for Result<T, E> {
        fn test_ok(self) -> T {
            self.unwrap_or_else(|error| {
                std::panic::resume_unwind(Box::new(format!(
                    "unexpected store facade fixture error: {error:?}"
                )))
            })
        }
    }

    impl<T> TestValueExt<T> for Option<T> {
        fn test_ok(self) -> T {
            self.unwrap_or_else(|| {
                std::panic::resume_unwind(Box::new("missing store facade fixture value"))
            })
        }
    }

    trait TestErrorExt<T, E> {
        fn test_err(self) -> E;
    }

    impl<T: std::fmt::Debug, E> TestErrorExt<T, E> for Result<T, E> {
        fn test_err(self) -> E {
            match self {
                Ok(value) => std::panic::resume_unwind(Box::new(format!(
                    "unexpected successful store facade fixture value: {value:?}"
                ))),
                Err(error) => error,
            }
        }
    }

    #[test]
    fn a_write_that_ran_keeps_its_result_when_containment_fails_after_it() {
        let gate = pos_core::ErasureContainmentGateV1::new_test_open();
        let timeline = TimelineId::new();
        let operation = pos_core::ErasureProtectedOperationV1::Append;
        let committed = with_validated_erasure_write_fence(&gate, timeline, operation, || {
            gate.poison();
            Ok(7)
        });
        assert_eq!(committed.test_ok(), 7);
        let refused = with_validated_erasure_write_fence(&gate, timeline, operation, || Ok(8));
        assert!(matches!(
            refused.test_err(),
            CoreError::ErasureContainmentUnavailable
        ));
    }

    fn serving_permit() -> pos_core::ConsentAppendPermit {
        pos_core::ConsentAuthority::new(pos_core::ConsentAuthorityOriginV1::Unshared)
            .serving_append_permit()
            .test_ok()
    }

    fn permit_refusal(
        bound: Option<pos_core::ConsentAppendPermit>,
        permit: Option<pos_core::ConsentAppendPermit>,
    ) -> Option<pos_core::ConsentAppendRefusalV1> {
        match ensure_gateway_consent_permit(bound, permit) {
            Err(CoreError::ConsentAppendRefused(refusal)) => Some(refusal),
            _ => None,
        }
    }

    #[test]
    fn a_consent_append_permit_must_be_the_bound_one() {
        let bound = serving_permit();
        assert!(ensure_gateway_consent_permit(Some(bound), Some(bound)).is_ok());
        assert_eq!(
            permit_refusal(None, Some(bound)),
            Some(pos_core::ConsentAppendRefusalV1::AuthorityUnbound)
        );
        assert_eq!(
            permit_refusal(Some(bound), None),
            Some(pos_core::ConsentAppendRefusalV1::PermitMissing)
        );
        assert_eq!(
            permit_refusal(Some(bound), Some(serving_permit())),
            Some(pos_core::ConsentAppendRefusalV1::PermitMismatch)
        );
    }

    fn open_fixture_store(config: StoreConfig) -> Box<dyn EventStore> {
        let mut store = open_store(config).test_ok();
        store
            .bind_erasure_gate(std::sync::Arc::new(
                pos_core::ErasureContainmentGateV1::new_test_open(),
            ))
            .test_ok();
        store
    }

    fn fixture_anchors(
        public_key: pos_core::PublicKey,
    ) -> [(pos_core::KeyIdentityV1, pos_core::PublicKey); 1] {
        [(
            pos_core::KeyIdentityV1::new(
                "test-owner",
                pos_core::KeyRoleV1::TimelineIntegritySigning,
                1,
            ),
            public_key,
        )]
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn only_a_stale_mode_binding_becomes_the_stale_pipeline_outcome() {
        assert_eq!(
            pipeline_mode_binding_stale_outcome(CoreError::ModeBindingStale).test_ok(),
            PipelineOutcomeV1::ModeBindingStale
        );
        assert!(matches!(
            pipeline_mode_binding_stale_outcome(CoreError::ArtifactUnavailable),
            Err(CoreError::ArtifactUnavailable)
        ));
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn bounded_head_helpers_cover_accept_reject_and_overflow() {
        assert_eq!(bounded_owned_head(2, 1, 3).test_ok(), Some(3));
        assert_eq!(bounded_owned_head(2, 2, 3).test_ok(), None);
        assert!(matches!(
            bounded_owned_head(u64::MAX, 1, u64::MAX),
            Err(CoreError::Storage(_))
        ));
        assert_eq!(checked_logical_head(2, 3).test_ok(), 5);
        assert!(matches!(
            checked_logical_head(u64::MAX, 1),
            Err(CoreError::Storage(_))
        ));
    }

    #[test]
    fn committed_origin_rejects_logical_sequence_overflow() {
        let mut store = open_fixture_store(StoreConfig::Memory);
        let timeline = store.create_timeline("origin-overflow").test_ok();
        let mut events = store
            .append(
                timeline.id(),
                &[EventDraft::new(
                    EntityId::new(),
                    Kind::new("test.origin"),
                    CanonicalBytes::from_vec(vec![1]),
                )],
            )
            .test_ok();
        assert!(finalize_committed_origins(timeline.id(), u64::MAX, &mut events).is_err());
    }

    #[test]
    fn finalized_timeline_signing_rejects_sequence_overflow_and_invalid_key() {
        let identity = pos_core::KeyIdentityV1::new(
            "test-owner",
            pos_core::KeyRoleV1::TimelineIntegritySigning,
            1,
        );
        let draft = EventDraft::new(
            EntityId::new(),
            Kind::new("test.timeline"),
            CanonicalBytes::from_static(b"signed"),
        );
        let hasher = pos_crypto::chain::Blake3Hasher;
        let timeline = TimelineId::new();
        assert!(prepare_timeline_signing_event(
            timeline,
            pos_core::Seq::from_u64(u64::MAX),
            0,
            draft.clone(),
            identity,
            &hasher,
        )
        .is_err());
        assert!(prepare_timeline_signing_event(
            timeline,
            pos_core::Seq::ZERO,
            u64::MAX,
            draft.clone(),
            identity,
            &hasher,
        )
        .is_err());

        let (event, envelope) = prepare_timeline_signing_event(
            timeline,
            pos_core::Seq::ZERO,
            0,
            draft,
            identity,
            &hasher,
        )
        .test_ok();
        let invalid_key = (0..=u8::MAX)
            .map(|byte| pos_core::PublicKey::from_bytes([byte; 32]))
            .find(|key| pos_crypto::signing::verifying_key_from_public_key(key).is_err())
            .test_ok();
        assert!(verify_new_timeline_signature(
            invalid_key,
            identity,
            &envelope,
            &event.payload,
            &pos_core::Signature::from_bytes([0; 64]),
        )
        .is_err());
    }

    #[test]
    fn fork_child_exactness_propagates_event_reader_failure() {
        let parent = pos_core::TimelineId::new();
        let expected = pos_core::TimelineMeta::forked_from(parent, pos_core::Seq::ZERO, "child");
        let hasher = pos_crypto::chain::Blake3Hasher;
        let genesis = hasher.genesis_hash();
        assert_eq!(
            fork_child_is_exact(ForkChildVerificationInput {
                expected_meta: &expected,
                actual_meta: &expected,
                stored_head: pos_core::Seq::ZERO,
                stored_chain_head: genesis.as_bytes(),
                chain_head: genesis,
                events: [Err(pos_core::ErasureErrorV1::ProvenanceMissing)],
                hasher: &hasher,
            }),
            Err(pos_core::ErasureErrorV1::ProvenanceMissing)
        );
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn consent_draft_guards_cover_revocation_and_owner_failures() {
        let timeline = pos_core::TimelineId::new();
        let subject = pos_core::EntityId::new();
        let other = pos_core::EntityId::new();
        assert!(ensure_gateway_consent_revocation(&[], timeline).is_err());

        let revocation = pos_core::ConsentRevokedV1 {
            subject_id: subject,
            grantee_id: pos_core::EntityId::new(),
            grant_seq: 1,
            fence_seq: 1,
        };
        let revocation_draft = EventDraft::new(
            subject,
            Kind::new(pos_core::EVENT_TYPE_CONSENT_REVOKED_V1),
            revocation.encode().test_ok(),
        );
        let revocation_owner_error = ensure_gateway_consent_drafts(
            std::slice::from_ref(&revocation_draft),
            timeline,
            Some(other),
            1,
        )
        .test_err();
        assert!(revocation_owner_error
            .to_string()
            .contains("owner mismatch"));
    }

    fn assert_consent_store_authority_boundary(store: &mut dyn EventStore) {
        let timeline = store.create_timeline("consent-authority").test_ok();
        let subject = EntityId::new();
        let draft = EventDraft::new(
            subject,
            Kind::new(pos_core::EVENT_TYPE_CONSENT_REVOKED_V1),
            CanonicalBytes::from_static(b"revocation"),
        );
        let authority =
            pos_core::ConsentAuthority::new(pos_core::ConsentAuthorityOriginV1::Unshared);
        let permit = authority.serving_append_permit().test_ok();
        let scope = AppendDedupScope::from_keyed_hash([2; 32]);
        let missing = store
            .append_unshared_consent_revocation(timeline.id(), &[draft], permit, scope)
            .test_err();
        assert!(missing.to_string().contains("not bound"));

        store.bind_consent_authority(permit).test_ok();
        store.bind_consent_authority(permit).test_ok();
        let foreign = pos_core::ConsentAuthority::new(pos_core::ConsentAuthorityOriginV1::Unshared)
            .serving_append_permit()
            .test_ok();
        assert!(store.bind_consent_authority(foreign).is_err());

        let owned = store
            .create_timeline_with_meta(pos_core::timeline::TimelineMeta::root_owned(
                "owned-authority",
                subject,
            ))
            .test_ok();
        let fetched = store.get_timeline(owned.id()).test_ok().test_ok();
        assert_eq!(fetched.meta.owner, Some(subject));
        let child = store
            .fork(owned.id(), pos_core::Seq::ZERO, "owned-child")
            .test_ok();
        assert_eq!(child.meta.owner, Some(subject));
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn consent_store_authority_boundary_is_shared_by_backends() {
        let mut memory = open_fixture_store(StoreConfig::Memory);
        assert_consent_store_authority_boundary(memory.as_mut());
        #[cfg(feature = "sqlite")]
        {
            let mut sqlite = open_fixture_store(StoreConfig::SqliteInMemory);
            assert_consent_store_authority_boundary(sqlite.as_mut());
        }
    }

    #[test]
    fn unbounded_append_outcome_maps_both_optional_states() {
        assert!(matches!(
            unbounded_append_outcome(Some(AppendOrDuplicateOutcome::Conflict)),
            Ok(AppendOrDuplicateOutcome::Conflict)
        ));
        assert!(unbounded_append_outcome(None).is_err());
    }

    #[test]
    fn unbounded_append_events_maps_both_optional_states() {
        assert!(unbounded_append_events(Some(Vec::new())).is_ok());
        assert!(unbounded_append_events(None).is_err());
    }

    #[cfg(feature = "sqlite")]
    #[test]
    fn owntracks_factory_exposes_only_the_narrow_enrollment_capability() {
        let directory = tempfile::tempdir().test_ok();
        let path = directory.path().join("owntracks.db");
        let store = open_owntracks_enrollment_store(path.to_str().test_ok()).test_ok();
        assert_eq!(
            store.owntracks_enrollment_status().test_ok().status(),
            pos_core::OwnTracksEnrollmentStatusV1::Absent
        );
    }

    /// Helper: run a minimal contract against any backend via the port.
    fn contract(store: &mut dyn EventStore) {
        let tl = store.create_timeline("contract-test").test_ok();
        assert_eq!(store.list_timelines().test_ok().len(), 1);
        let events = store.read(tl.id(), SeqRange::all()).test_ok();
        assert!(events.is_empty());
    }

    #[cfg_attr(coverage_nightly, coverage(off))]
    fn append_identity(key: u8, scope: u8) -> AppendIdentity {
        AppendIdentity::new(
            AppendDedupKey::from_keyed_hash([key; 32]),
            AppendDedupScope::from_keyed_hash([scope; 32]),
        )
    }

    #[cfg_attr(coverage_nightly, coverage(off))]
    fn assert_scope_withdrawal(
        store: &mut dyn EventStore,
        timeline: pos_core::TimelineId,
        draft: &EventDraft,
    ) {
        let first = store
            .append_or_duplicate(
                timeline,
                append_identity(3, 4),
                WallTime::from_micros(40),
                draft.clone(),
            )
            .test_ok();
        let _ = appended_event_id(first);
        assert_eq!(
            store
                .remove_append_identities(AppendDedupScope::from_keyed_hash([4; 32]))
                .test_ok(),
            1
        );
        let after_withdrawal = store
            .append_or_duplicate(
                timeline,
                append_identity(3, 4),
                WallTime::from_micros(40),
                draft.clone(),
            )
            .test_ok();
        let _ = appended_event_id(after_withdrawal);
    }

    #[cfg_attr(coverage_nightly, coverage(off))]
    fn appended_event_id(outcome: AppendOrDuplicateOutcome) -> EventId {
        match outcome {
            AppendOrDuplicateOutcome::Appended(event) => event.id,
            AppendOrDuplicateOutcome::Duplicate { .. } | AppendOrDuplicateOutcome::Conflict => {
                std::panic::resume_unwind(Box::new("identified append must append an Event"))
            }
        }
    }

    #[cfg_attr(coverage_nightly, coverage(off))]
    fn assert_wall_time_contract(
        store: &mut dyn EventStore,
        timeline: pos_core::TimelineId,
        draft: &EventDraft,
        event_id: EventId,
    ) {
        let duplicate = store
            .append_or_duplicate(
                timeline,
                append_identity(1, 2),
                WallTime::from_micros(21),
                draft.clone(),
            )
            .test_ok();
        assert_eq!(duplicate, AppendOrDuplicateOutcome::Duplicate { event_id });
        let mut retry_without_wall_time = draft.clone();
        retry_without_wall_time.wall_time = None;
        assert_eq!(
            store
                .append_or_duplicate(
                    timeline,
                    append_identity(1, 2),
                    WallTime::from_micros(21),
                    retry_without_wall_time,
                )
                .test_ok(),
            AppendOrDuplicateOutcome::Duplicate { event_id }
        );
        // Generated Event metadata is not part of canonical retry intent. A
        // caller retrying with a different wall-time hint remains a duplicate;
        // identified append owns admission time at the store boundary.
        let mut wall_time_variant = draft.clone();
        wall_time_variant.wall_time = Some(WallTime::from_micros(31));
        assert_eq!(
            store
                .append_or_duplicate(
                    timeline,
                    append_identity(1, 2),
                    WallTime::from_micros(21),
                    wall_time_variant,
                )
                .test_ok(),
            AppendOrDuplicateOutcome::Duplicate { event_id }
        );
    }

    fn assert_timeline_deletion_removes_identities(
        store: &mut dyn EventStore,
        timeline: TimelineId,
        draft: &EventDraft,
    ) {
        store.delete_timeline(timeline).test_ok();
        let replacement = store
            .create_timeline("append-or-duplicate-replacement")
            .test_ok();
        let first_retry = store
            .append_or_duplicate(
                replacement.id(),
                append_identity(1, 2),
                WallTime::from_micros(50),
                draft.clone(),
            )
            .test_ok();
        let _ = appended_event_id(first_retry);
        let second_retry = store
            .append_or_duplicate(
                replacement.id(),
                append_identity(3, 4),
                WallTime::from_micros(50),
                draft.clone(),
            )
            .test_ok();
        let _ = appended_event_id(second_retry);
    }

    #[cfg_attr(coverage_nightly, coverage(off))]
    fn append_or_duplicate_contract(store: &mut dyn EventStore) {
        let timeline = store.create_timeline("append-or-duplicate").test_ok();
        let mut draft = EventDraft::new(
            EntityId::new(),
            Kind::new("test.append"),
            CanonicalBytes::from_vec(b"retained-canonical-content".to_vec()),
        )
        .with_wall_time(WallTime::from_micros(30));
        draft.causation_id = Some(EventId::new());
        draft.correlation_id = Some(CorrelationId::new());
        let first = store
            .append_or_duplicate(
                timeline.id(),
                append_identity(1, 2),
                WallTime::from_micros(20),
                draft.clone(),
            )
            .test_ok();
        let event_id = appended_event_id(first);
        let admitted_events = store.read(timeline.id(), SeqRange::all()).test_ok();
        assert_eq!(admitted_events[0].causation_id, draft.causation_id);
        assert_eq!(admitted_events[0].correlation_id, draft.correlation_id);
        assert_wall_time_contract(store, timeline.id(), &draft, event_id);
        let conflict_draft = EventDraft::new(
            draft.entity,
            Kind::new("test.append"),
            CanonicalBytes::from_vec(b"different-retained-canonical-content".to_vec()),
        );
        let conflict = store
            .append_or_duplicate(
                timeline.id(),
                append_identity(1, 2),
                WallTime::from_micros(21),
                conflict_draft,
            )
            .test_ok();
        assert_eq!(conflict, AppendOrDuplicateOutcome::Conflict);
        assert_eq!(
            store.read(timeline.id(), SeqRange::all()).test_ok().len(),
            1
        );

        assert_eq!(
            store
                .purge_expired_append_identities(WallTime::from_micros(
                    20 + APPEND_IDENTITY_RETENTION_MICROS - 1,
                ))
                .test_ok(),
            0
        );
        assert_eq!(
            store
                .purge_expired_append_identities(WallTime::from_micros(
                    20 + APPEND_IDENTITY_RETENTION_MICROS,
                ))
                .test_ok(),
            1
        );
        match store
            .append_or_duplicate(
                timeline.id(),
                append_identity(1, 2),
                WallTime::from_micros(40),
                draft.clone(),
            )
            .test_ok()
        {
            AppendOrDuplicateOutcome::Appended(_) => {}
            AppendOrDuplicateOutcome::Duplicate { .. } | AppendOrDuplicateOutcome::Conflict => {
                std::panic::resume_unwind(Box::new("expired identity must append a new Event"))
            }
        }
        assert_eq!(
            store.read(timeline.id(), SeqRange::all()).test_ok().len(),
            2
        );

        assert_timeline_scoped_and_delayed_expiry(store, timeline.id(), &draft);

        assert_scope_withdrawal(store, timeline.id(), &draft);
        assert_timeline_deletion_removes_identities(store, timeline.id(), &draft);
    }

    #[cfg_attr(coverage_nightly, coverage(off))]
    fn assert_timeline_scoped_and_delayed_expiry(
        store: &mut dyn EventStore,
        timeline: pos_core::TimelineId,
        draft: &EventDraft,
    ) {
        let other_timeline = store.create_timeline("append-or-duplicate-other").test_ok();
        // A target Timeline is part of the admission boundary: reusing an
        // opaque key against another Timeline must not disclose the retained
        // Event or return its EventId.
        assert_eq!(
            store
                .append_or_duplicate(
                    other_timeline.id(),
                    append_identity(1, 2),
                    WallTime::from_micros(21),
                    draft.clone(),
                )
                .test_ok(),
            AppendOrDuplicateOutcome::Conflict
        );
        assert!(matches!(
            store.append_or_duplicate(
                pos_core::TimelineId::new(),
                append_identity(1, 2),
                WallTime::from_micros(21),
                draft.clone(),
            ),
            Err(pos_core::CoreError::TimelineNotFound(_))
        ));

        // Admission must replace a logically expired identity even when
        // asynchronous maintenance has not purged it yet.
        let delayed_identity = append_identity(13, 14);
        let delayed_draft = EventDraft::new(
            EntityId::new(),
            Kind::new("test.delayed-expiry"),
            CanonicalBytes::from_vec(b"delayed".to_vec()),
        );
        let delayed_first = store
            .append_or_duplicate(
                timeline,
                delayed_identity,
                WallTime::from_micros(100),
                delayed_draft.clone(),
            )
            .test_ok();
        let _ = appended_event_id(delayed_first);
        assert!(matches!(
            store.append_or_duplicate(
                timeline,
                delayed_identity,
                WallTime::from_micros(100 + APPEND_IDENTITY_RETENTION_MICROS),
                delayed_draft,
            ),
            Ok(AppendOrDuplicateOutcome::Appended(_))
        ));
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn factory_memory() {
        let mut store = open_fixture_store(StoreConfig::Memory);
        contract(&mut *store);
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn append_or_duplicate_contract_memory() {
        let mut store = open_fixture_store(StoreConfig::Memory);
        append_or_duplicate_contract(&mut *store);
    }

    fn bounded_identity_contract(store: &mut dyn EventStore) {
        let timeline = store.create_timeline("bounded-identity").test_ok();
        let entity = EntityId::new();
        let draft = EventDraft::new(
            entity,
            Kind::new("test.bounded"),
            CanonicalBytes::from_vec(b"bounded".to_vec()),
        );
        let identity = append_identity(21, 22);
        let intent = AppendIntent::new(&draft);
        let first = store
            .append_intent_or_duplicate_bounded(timeline.id(), identity, intent.clone(), 1)
            .test_ok()
            .test_ok();
        let event_id = appended_event_id(first);
        assert_eq!(
            store
                .append_intent_or_duplicate_bounded(timeline.id(), identity, intent.clone(), 1)
                .test_ok(),
            Some(AppendOrDuplicateOutcome::Duplicate { event_id })
        );
        assert_eq!(
            store
                .read_event_by_id(timeline.id(), event_id)
                .test_ok()
                .test_ok()
                .id,
            event_id
        );
        assert!(store
            .read_event_by_id(timeline.id(), EventId::new())
            .test_ok()
            .is_none());
        assert!(store
            .append_intent_or_duplicate_bounded(timeline.id(), append_identity(23, 24), intent, 1,)
            .test_ok()
            .is_none());
    }

    #[test]
    fn bounded_identity_contract_memory() {
        let mut store = open_fixture_store(StoreConfig::Memory);
        bounded_identity_contract(&mut *store);
    }

    #[cfg(feature = "sqlite")]
    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn factory_sqlite_in_memory() {
        let mut store = open_fixture_store(StoreConfig::SqliteInMemory);
        contract(&mut *store);
    }

    #[cfg(feature = "sqlite")]
    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn append_or_duplicate_contract_sqlite() {
        let mut store = open_fixture_store(StoreConfig::SqliteInMemory);
        append_or_duplicate_contract(&mut *store);
    }

    #[test]
    fn bounded_identity_contract_sqlite() {
        let mut store = open_fixture_store(StoreConfig::SqliteInMemory);
        bounded_identity_contract(&mut *store);
    }

    #[cfg(feature = "sqlite")]
    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn factory_sqlite_file() {
        let tmp = tempfile::NamedTempFile::new().test_ok();
        let path = tmp.path().to_str().test_ok().to_owned();
        let mut store = open_fixture_store(StoreConfig::Sqlite { path });
        contract(&mut *store);
    }

    #[cfg(feature = "sqlite")]
    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn open_store_sqlite_rejects_directory_path() {
        let dir = tempfile::tempdir().test_ok();
        let result = open_store(StoreConfig::Sqlite {
            path: dir.path().to_str().test_ok().to_owned(),
        });
        assert!(matches!(result, Err(CoreError::Storage(_))));
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn export_import_roundtrip_memory() {
        let mut src = open_fixture_store(StoreConfig::Memory);
        let tl = src.create_timeline("source").test_ok();
        let entity = EntityId::new();
        let drafts = vec![
            EventDraft::new(
                entity,
                Kind::new("test.event"),
                CanonicalBytes::from_vec(b"hello".to_vec()),
            ),
            EventDraft::new(
                entity,
                Kind::new("test.event"),
                CanonicalBytes::from_vec(b"world".to_vec()),
            ),
        ];
        src.append(tl.id(), &drafts).test_ok();

        // Export from source
        let export = pos_core::store::export_timeline(
            src.as_ref(),
            tl.id(),
            TEST_EXPORT_DIGEST,
            &test_export_evaluation(),
        )
        .test_ok();
        assert_eq!(export.events.len(), 2);

        // Import into a fresh store — different backend, same data
        let mut dst = open_fixture_store(StoreConfig::Memory);
        let imported = pos_core::store::import_timeline(dst.as_mut(), export).test_ok();
        let events = dst.read(imported.id(), SeqRange::all()).test_ok();
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].payload.as_slice(), b"hello");
        assert_eq!(events[1].payload.as_slice(), b"world");
    }

    #[cfg(feature = "sqlite")]
    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn export_memory_import_sqlite() {
        let mut src = open_fixture_store(StoreConfig::Memory);
        let tl = src.create_timeline("mem-src").test_ok();
        let entity = EntityId::new();
        src.append(
            tl.id(),
            &[EventDraft::new(
                entity,
                Kind::new("e"),
                CanonicalBytes::from_vec(b"data".to_vec()),
            )],
        )
        .test_ok();

        let export = pos_core::store::export_timeline(
            src.as_ref(),
            tl.id(),
            TEST_EXPORT_DIGEST,
            &test_export_evaluation(),
        )
        .test_ok();

        let mut dst = open_fixture_store(StoreConfig::SqliteInMemory);
        let imported = pos_core::store::import_timeline(dst.as_mut(), export).test_ok();
        let events = dst.read(imported.id(), SeqRange::all()).test_ok();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].payload.as_slice(), b"data");
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn import_anchor_resolution_checks_exact_registry_keys() {
        use pos_core::{
            clock::{Seq, WallTime},
            event::{Event, SchemaVersion},
            ids::EventId,
            store::TimelineExport,
            timeline::{Timeline, TimelineMeta},
            KeyIdentityV1, KeyRegistrationV1, KeyRegistryStateV1, KeyRoleV1,
        };
        use pos_crypto::{
            key_roles::key_material_digest,
            signing::{generate_keypair, public_key_from_verifying_key},
        };

        let (sk, vk) = generate_keypair();
        let pk = public_key_from_verifying_key(&vk);
        let identity = KeyIdentityV1::new("test-owner", KeyRoleV1::TimelineIntegritySigning, 1);
        let mut registry = KeyRegistryStateV1::new();
        registry
            .register_key(KeyRegistrationV1::new(
                identity,
                key_material_digest(&sk.to_bytes()),
                Some(pk),
            ))
            .test_ok();
        let payload = CanonicalBytes::from_vec(b"signed".to_vec());
        let entity = EntityId::new();
        let event = Event {
            id: EventId::new(),
            entity,
            event_type: Kind::new("t"),
            payload: payload.clone(),
            wall_time: WallTime::from_micros(1),
            seq: Seq::from_u64(1),
            causation_id: None,
            correlation_id: None,
            schema_version: SchemaVersion::V1,
            // Anchor resolution treats signature bytes as opaque; the verified
            // import boundary checks the full Timeline envelope separately.
            signature: Some(pos_core::Signature::from_bytes([0; 64])),
            signature_identity: Some(identity),
            origin: None,
            payload_hash: pos_crypto::chain::hash_payload(&payload),
        };
        let second_payload = CanonicalBytes::from_vec(b"signed-second".to_vec());
        let mut second_event = event.clone();
        second_event.id = EventId::new();
        second_event.payload = second_payload.clone();
        second_event.seq = Seq::from_u64(2);
        second_event.payload_hash = pos_crypto::chain::hash_payload(&second_payload);
        let export = TimelineExport {
            timeline: Timeline::new(TimelineMeta::root("signed")),
            events: vec![event, second_event],
            parent_fork_hash: None,
        };

        let mut ok_store = open_fixture_store(StoreConfig::Memory);
        ok_store.save_key_registry(&registry).test_ok();
        assert_eq!(
            resolve_timeline_import_public_keys_v1(
                ok_store.as_ref(),
                &export,
                &fixture_anchors(pk),
            )
            .test_ok(),
            vec![pk, pk]
        );
        assert!(ok_store.list_timelines().test_ok().is_empty());
        assert_anchor_resolution_rejections(&export, &registry, &pk);

        let (_, reject_vk) = generate_keypair();
        let reject_key = public_key_from_verifying_key(&reject_vk);
        let mut bad_store = open_fixture_store(StoreConfig::Memory);
        bad_store.save_key_registry(&registry).test_ok();
        let err = resolve_timeline_import_public_keys_v1(
            bad_store.as_ref(),
            &export,
            &fixture_anchors(reject_key),
        )
        .test_err();
        assert!(matches!(err, CoreError::SignatureVerificationFailed));
    }

    fn assert_anchor_resolution_rejections(
        export: &pos_core::store::TimelineExport,
        registry: &pos_core::KeyRegistryStateV1,
        public_key: &pos_core::PublicKey,
    ) {
        use pos_core::{KeyIdentityV1, KeyRoleV1};
        let anchors = fixture_anchors(*public_key);

        let missing_registry_store = open_fixture_store(StoreConfig::Memory);
        let missing_registry = resolve_timeline_import_public_keys_v1(
            missing_registry_store.as_ref(),
            export,
            &anchors,
        )
        .test_err();
        assert!(missing_registry
            .to_string()
            .contains("persisted key registry"));

        let mut missing_identity = export.clone();
        missing_identity.events[0].signature_identity = None;
        let mut missing_identity_store = open_fixture_store(StoreConfig::Memory);
        missing_identity_store.save_key_registry(registry).test_ok();
        assert!(matches!(
            resolve_timeline_import_public_keys_v1(
                missing_identity_store.as_ref(),
                &missing_identity,
                &anchors,
            )
            .test_err(),
            CoreError::SignatureVerificationFailed
        ));

        let mut wrong_role = export.clone();
        wrong_role.events[0].signature_identity = Some(KeyIdentityV1::new(
            "test-owner",
            KeyRoleV1::SubjectDataEncryption,
            1,
        ));
        let mut wrong_role_store = open_fixture_store(StoreConfig::Memory);
        wrong_role_store.save_key_registry(registry).test_ok();
        assert!(matches!(
            resolve_timeline_import_public_keys_v1(
                wrong_role_store.as_ref(),
                &wrong_role,
                &anchors,
            )
            .test_err(),
            CoreError::SignatureVerificationFailed
        ));

        let mut mismatched_identity = export.clone();
        mismatched_identity.events[1].signature_identity = Some(KeyIdentityV1::new(
            "test-owner",
            KeyRoleV1::TimelineIntegritySigning,
            2,
        ));
        let mut mismatched_identity_store = open_fixture_store(StoreConfig::Memory);
        mismatched_identity_store
            .save_key_registry(registry)
            .test_ok();
        assert!(matches!(
            resolve_timeline_import_public_keys_v1(
                mismatched_identity_store.as_ref(),
                &mismatched_identity,
                &anchors,
            )
            .test_err(),
            CoreError::SignatureVerificationFailed
        ));

        let mut missing_record = export.clone();
        missing_record.events.truncate(1);
        missing_record.events[0].signature_identity = Some(KeyIdentityV1::new(
            "test-owner",
            KeyRoleV1::TimelineIntegritySigning,
            2,
        ));
        let mut missing_record_store = open_fixture_store(StoreConfig::Memory);
        missing_record_store.save_key_registry(registry).test_ok();
        assert!(matches!(
            resolve_timeline_import_public_keys_v1(
                missing_record_store.as_ref(),
                &missing_record,
                &anchors,
            )
            .test_err(),
            CoreError::SignatureVerificationFailed
        ));
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn fixture_anchor_resolution_rejects_invalid_public_key() {
        use pos_core::{
            store::TimelineExport,
            timeline::{Timeline, TimelineMeta},
            PublicKey,
        };
        use pos_crypto::signing::{generate_keypair, public_key_from_verifying_key};

        let export = TimelineExport {
            timeline: Timeline::new(TimelineMeta::root("x")),
            events: vec![],
            parent_fork_hash: None,
        };
        let store = open_fixture_store(StoreConfig::Memory);
        let (_, verifying_key) = generate_keypair();
        let valid = public_key_from_verifying_key(&verifying_key);
        assert!(resolve_timeline_import_public_keys_v1(
            store.as_ref(),
            &export,
            &fixture_anchors(valid)
        )
        .test_ok()
        .is_empty());
        let mut bytes = [0u8; 32];
        bytes[31] = 0xff;
        let bad = PublicKey::from_bytes(bytes);
        let err =
            resolve_timeline_import_public_keys_v1(store.as_ref(), &export, &fixture_anchors(bad))
                .test_err();
        assert!(matches!(err, CoreError::SignatureVerificationFailed));
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn fixture_anchor_resolution_rejects_unsigned_event() {
        use pos_core::{
            clock::{Seq, WallTime},
            event::{Event, SchemaVersion},
            ids::EventId,
            store::TimelineExport,
            timeline::{Timeline, TimelineMeta},
            KeyRegistryStateV1,
        };
        use pos_crypto::signing::{generate_keypair, public_key_from_verifying_key};

        let (_, vk) = generate_keypair();
        let pk = public_key_from_verifying_key(&vk);
        let payload = CanonicalBytes::from_vec(b"unsigned".to_vec());
        let export = TimelineExport {
            timeline: Timeline::new(TimelineMeta::root("u")),
            events: vec![Event {
                id: EventId::new(),
                entity: EntityId::new(),
                event_type: Kind::new("t"),
                payload: payload.clone(),
                wall_time: WallTime::from_micros(1),
                seq: Seq::from_u64(1),
                causation_id: None,
                correlation_id: None,
                schema_version: SchemaVersion::V1,
                signature: None,
                signature_identity: None,
                origin: None,
                payload_hash: pos_crypto::chain::hash_payload(&payload),
            }],
            parent_fork_hash: None,
        };
        let mut store = open_fixture_store(StoreConfig::Memory);
        store
            .save_key_registry(&KeyRegistryStateV1::new())
            .test_ok();
        let err =
            resolve_timeline_import_public_keys_v1(store.as_ref(), &export, &fixture_anchors(pk))
                .test_err();
        assert!(matches!(err, CoreError::SignatureVerificationFailed));
    }

    #[cfg(feature = "sqlite")]
    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn open_store_sqlite_in_memory_propagates_open_error() {
        sqlite::FAIL_OPEN_IN_MEMORY.with(|f| f.set(true));
        let result = open_store(StoreConfig::SqliteInMemory);
        sqlite::FAIL_OPEN_IN_MEMORY.with(|f| f.set(false));
        assert!(
            matches!(result, Err(CoreError::Storage(_))),
            "expected Storage error from injected open_in_memory failure"
        );
    }

    #[test]
    fn store_owned_clock_drives_canonical_intent_and_bounded_cleanup() {
        let admission = WallTime::from_micros(APPEND_IDENTITY_RETENTION_MICROS + 42);
        let mut store =
            memory::MemoryStore::with_clock(Box::new(pos_core::FixedAdmissionClock(admission)));
        store
            .bind_erasure_gate(std::sync::Arc::new(
                pos_core::ErasureContainmentGateV1::new_test_open(),
            ))
            .test_ok();
        let timeline = store.create_timeline("clock").test_ok();
        let draft = EventDraft::new(
            EntityId::new(),
            Kind::new("clock.test"),
            CanonicalBytes::from_vec(b"payload".to_vec()),
        );
        let intent = AppendIntent::new(&draft);
        let first = store
            .append_or_duplicate(
                timeline.id(),
                append_identity(9, 9),
                WallTime::from_micros(0),
                draft.clone(),
            )
            .test_ok();
        let event_id = appended_event_id(first);
        let replaced = store
            .append_intent_or_duplicate(timeline.id(), append_identity(9, 9), intent.clone())
            .test_ok();
        let _ = appended_event_id(replaced);
        let second = store
            .append_intent_or_duplicate(timeline.id(), append_identity(8, 8), intent.clone())
            .test_ok();
        let second_event_id = appended_event_id(second);
        let second_event = store.read(timeline.id(), SeqRange::all()).test_ok()[1].clone();
        assert_eq!(second_event.wall_time, admission);
        store
            .append_or_duplicate(
                timeline.id(),
                append_identity(10, 10),
                WallTime::from_micros(0),
                draft,
            )
            .test_ok();
        store
            .append_or_duplicate(
                timeline.id(),
                append_identity(11, 11),
                WallTime::from_micros(1),
                EventDraft::new(
                    EntityId::new(),
                    Kind::new("clock.test.second"),
                    CanonicalBytes::from_vec(b"second".to_vec()),
                ),
            )
            .test_ok();
        assert_eq!(
            store
                .append_intent_or_duplicate(timeline.id(), append_identity(8, 8), intent)
                .test_ok(),
            AppendOrDuplicateOutcome::Duplicate {
                event_id: second_event_id
            }
        );
        let outcome = store
            .purge_expired_append_identities_bounded(std::num::NonZeroUsize::new(1).test_ok())
            .test_ok();
        assert_eq!(outcome.removed, 1);
        assert!(outcome.more_may_remain);
        assert_eq!(
            store
                .purge_expired_append_identities_bounded(std::num::NonZeroUsize::new(1).test_ok())
                .test_ok(),
            PurgeOutcome {
                removed: 1,
                more_may_remain: false
            }
        );
        assert_ne!(event_id, second_event_id);
    }
}

#[cfg(test)]
mod coverage_entrypoints {
    use super::*;

    struct RegistryLoadErrorStore;

    #[cfg_attr(coverage_nightly, coverage(off))]
    impl EventStore for RegistryLoadErrorStore {
        fn create_timeline(&mut self, name: &str) -> Result<pos_core::Timeline, CoreError> {
            Ok(pos_core::Timeline::new(pos_core::TimelineMeta::root(name)))
        }

        fn append(
            &mut self,
            _timeline: TimelineId,
            _drafts: &[EventDraft],
        ) -> Result<Vec<Event>, CoreError> {
            Ok(Vec::new())
        }

        fn read(
            &self,
            _timeline: TimelineId,
            _range: pos_core::store::SeqRange,
        ) -> Result<Vec<Event>, CoreError> {
            Ok(Vec::new())
        }

        fn fork(
            &mut self,
            _parent: TimelineId,
            _at_seq: pos_core::clock::Seq,
            name: &str,
        ) -> Result<pos_core::Timeline, CoreError> {
            Ok(pos_core::Timeline::new(pos_core::TimelineMeta::root(name)))
        }

        fn list_timelines(&self) -> Result<Vec<pos_core::Timeline>, CoreError> {
            Ok(Vec::new())
        }

        fn get_timeline(&self, _id: TimelineId) -> Result<Option<pos_core::Timeline>, CoreError> {
            Ok(None)
        }

        fn load_key_registry(&self) -> Result<Option<pos_core::KeyRegistryStateV1>, CoreError> {
            Err(CoreError::Storage("registry load failed".to_owned()))
        }
    }

    #[cfg_attr(coverage_nightly, coverage(off))]
    fn ok<T, E: std::fmt::Debug>(value: Result<T, E>) -> T {
        value.unwrap_or_else(|error| {
            std::panic::resume_unwind(Box::new(format!(
                "unexpected consent guard fixture error: {error:?}"
            )))
        })
    }

    #[test]
    fn consent_type_boundaries_are_instrumented() {
        let timeline = TimelineId::new();
        assert!(ensure_gateway_consent_types(&[], timeline).is_err());
        let invalid = EventDraft::new(
            EntityId::new(),
            Kind::new("not-consent"),
            CanonicalBytes::from_static(b"invalid"),
        );
        assert!(ensure_gateway_consent_types(&[invalid], timeline).is_err());
        let grant = EventDraft::new(
            EntityId::new(),
            Kind::new(pos_core::EVENT_TYPE_CONSENT_GRANTED_V1),
            CanonicalBytes::from_static(b"grant"),
        );
        assert!(ensure_gateway_consent_types(&[grant], timeline).is_err());
        let revocation = EventDraft::new(
            EntityId::new(),
            Kind::new(pos_core::EVENT_TYPE_CONSENT_REVOKED_V1),
            CanonicalBytes::from_static(b"revocation"),
        );
        assert!(ensure_gateway_consent_types(&[revocation], timeline).is_ok());
    }

    #[test]
    fn consent_draft_type_errors_propagate_through_the_public_guard() {
        let invalid = EventDraft::new(
            EntityId::new(),
            Kind::new("not-consent"),
            CanonicalBytes::from_static(b"invalid"),
        );
        assert!(ensure_gateway_consent_drafts(&[invalid], TimelineId::new(), None, 1,).is_err());
    }

    #[test]
    fn consent_revocation_boundaries_are_instrumented() {
        let timeline = TimelineId::new();
        let subject = EntityId::new();
        let revocation = pos_core::ConsentRevokedV1 {
            subject_id: subject,
            grantee_id: EntityId::new(),
            grant_seq: 1,
            fence_seq: 2,
        };
        let revocation_draft = EventDraft::new(
            subject,
            Kind::new(pos_core::EVENT_TYPE_CONSENT_REVOKED_V1),
            ok(revocation.encode()),
        );
        assert!(
            ensure_gateway_consent_drafts(&[revocation_draft], timeline, Some(subject), 2).is_ok()
        );

        let malformed_revocation = EventDraft::new(
            subject,
            Kind::new(pos_core::EVENT_TYPE_CONSENT_REVOKED_V1),
            CanonicalBytes::from_static(b"malformed-revocation"),
        );
        assert!(
            ensure_gateway_consent_drafts(&[malformed_revocation], timeline, Some(subject), 2)
                .is_err()
        );

        let mismatched_revocation = EventDraft::new(
            subject,
            Kind::new(pos_core::EVENT_TYPE_CONSENT_REVOKED_V1),
            ok((pos_core::ConsentRevokedV1 {
                fence_seq: 3,
                ..revocation
            })
            .encode()),
        );
        assert!(ensure_gateway_consent_drafts(
            &[mismatched_revocation],
            timeline,
            Some(subject),
            2,
        )
        .is_err());
        let owner_mismatch_revocation = EventDraft::new(
            subject,
            Kind::new(pos_core::EVENT_TYPE_CONSENT_REVOKED_V1),
            ok(revocation.encode()),
        );
        assert!(ensure_gateway_consent_drafts(
            &[owner_mismatch_revocation],
            timeline,
            Some(EntityId::new()),
            2,
        )
        .is_err());
    }

    #[cfg_attr(coverage_nightly, coverage(off))]
    #[test]
    fn import_anchor_resolution_requires_a_registry_snapshot() {
        let export = TimelineExport {
            timeline: pos_core::Timeline::new(pos_core::TimelineMeta::root("missing-registry")),
            events: vec![pos_core::Event {
                id: pos_core::EventId::new(),
                entity: EntityId::new(),
                event_type: Kind::new("coverage.event"),
                payload: CanonicalBytes::from_static(b"coverage"),
                wall_time: WallTime::from_micros(1),
                seq: pos_core::Seq::from_u64(1),
                causation_id: None,
                correlation_id: None,
                schema_version: pos_core::SchemaVersion::V1,
                signature: None,
                signature_identity: None,
                origin: None,
                payload_hash: pos_core::Hash::from_bytes([0; 32]),
            }],
            parent_fork_hash: None,
        };
        let missing_registry = ok(open_store(StoreConfig::Memory));
        assert!(matches!(
            resolve_timeline_import_public_keys_v1(missing_registry.as_ref(), &export, &[]),
            Err(CoreError::Storage(_))
        ));
    }

    #[cfg_attr(coverage_nightly, coverage(off))]
    #[test]
    fn import_anchor_resolution_propagates_registry_load_failure() {
        let export = TimelineExport {
            timeline: pos_core::Timeline::new(pos_core::TimelineMeta::root("registry-load-error")),
            events: vec![pos_core::Event {
                id: pos_core::EventId::new(),
                entity: EntityId::new(),
                event_type: Kind::new("coverage.event"),
                payload: CanonicalBytes::from_static(b"coverage"),
                wall_time: WallTime::from_micros(1),
                seq: pos_core::Seq::from_u64(1),
                causation_id: None,
                correlation_id: None,
                schema_version: pos_core::SchemaVersion::V1,
                signature: None,
                signature_identity: None,
                origin: None,
                payload_hash: pos_core::Hash::from_bytes([0; 32]),
            }],
            parent_fork_hash: None,
        };
        let store = RegistryLoadErrorStore;
        assert!(matches!(
            resolve_timeline_import_public_keys_v1(&store, &export, &[]),
            Err(CoreError::Storage(message)) if message == "registry load failed"
        ));
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod bound_closure_tests {
    use super::*;
    use pos_core::{
        ArtifactDataClassV1, ArtifactOptionalityV1, ArtifactRegistrationCatalogRowV1,
        ArtifactRegistrationFieldsV1, ArtifactRegistrationV1, ArtifactTransitionRuleV1,
        ErasureArtifactClassV1, Hash, OwnerIdV1,
    };
    use std::collections::BTreeMap;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn row(
        artifact_class: ErasureArtifactClassV1,
        bytes: &[u8],
        children: &[&ArtifactRegistrationCatalogRowV1],
    ) -> Result<ArtifactRegistrationCatalogRowV1, Box<dyn std::error::Error>> {
        let owner_id = OwnerIdV1::from_static("bound-closure-owner");
        let mut child_artifacts: Vec<_> = children
            .iter()
            .map(|child| pos_core::ArtifactChildEdgeV1 {
                artifact_class: child.artifact_class(),
                artifact_digest: child.artifact_digest(),
                registration_address: child.registration_address(),
                required: true,
            })
            .collect();
        child_artifacts.sort_by_key(|edge| edge.registration_address);
        let registration = ArtifactRegistrationV1::new(ArtifactRegistrationFieldsV1 {
            artifact_class,
            artifact_digest: ArtifactRegistrationV1::artifact_digest(artifact_class, bytes),
            owner_reference: ArtifactRegistrationV1::owner_reference(&owner_id),
            data_class: ArtifactDataClassV1::StructuralAuditMetadata,
            optionality: ArtifactOptionalityV1::Required,
            transition_rule: ArtifactTransitionRuleV1::PreserveExact,
            required_key_roles: Vec::new(),
            key_dependencies: Vec::new(),
            child_artifacts,
        })?;
        Ok(ArtifactRegistrationCatalogRowV1::from_persisted(
            owner_id,
            artifact_class,
            registration.fields().artifact_digest,
            registration.address(),
            bytes.to_vec(),
            registration.canonical_cbor(),
        )?)
    }

    /// Each bound closure is walked once: MRM1 roots first, then only
    /// unnamed rows that no earlier walk visited.
    #[test]
    fn each_bound_closure_is_walked_exactly_once() -> TestResult {
        let leaf = row(ErasureArtifactClassV1::TimelineReplay, b"leaf", &[])?;
        // `orphan` is named by no bound row but lies in the root's closure.
        let orphan = row(ErasureArtifactClassV1::TimelineReplay, b"orphan", &[])?;
        let root = row(
            ErasureArtifactClassV1::ReproManifest,
            b"\x00\x00MRM1-root",
            &[&leaf],
        )?;
        let child = row(ErasureArtifactClassV1::TimelineReplay, b"child", &[])?;
        let parent = row(ErasureArtifactClassV1::TimelineReplay, b"parent", &[&child])?;
        assert!(root.is_repro_manifest_root());
        let closures: BTreeMap<Hash, BTreeSet<Hash>> = [
            (
                root.registration_address(),
                [&root, &leaf, &orphan]
                    .iter()
                    .map(|row| row.registration_address())
                    .collect(),
            ),
            (
                parent.registration_address(),
                [&parent, &child]
                    .iter()
                    .map(|row| row.registration_address())
                    .collect(),
            ),
        ]
        .into_iter()
        .collect();
        let mut rows = vec![&leaf, &orphan, &root, &child, &parent];
        rows.sort_by_key(|row| row.registration_address());
        let mut walks: BTreeMap<Hash, usize> = BTreeMap::new();
        validate_bound_closures_once(&rows, |address| {
            *walks.entry(address).or_default() += 1;
            Ok(closures
                .get(&address)
                .cloned()
                .unwrap_or_else(|| BTreeSet::from([address])))
        })?;
        let expected: BTreeMap<Hash, usize> = [
            (root.registration_address(), 1),
            (parent.registration_address(), 1),
        ]
        .into_iter()
        .collect();
        assert_eq!(walks, expected);

        // Step 2 never marks rows visited, so an unnamed row reached only
        // through an unbound intermediate is still walked as its own root,
        // and fails alike in either order.
        let reaching = row(ErasureArtifactClassV1::TimelineReplay, b"reaching", &[])?;
        let reached = row(ErasureArtifactClassV1::TimelineReplay, b"reached", &[])?;
        let unbound = Hash::from_bytes([0x5a; 32]);
        for order in [[&reaching, &reached], [&reached, &reaching]] {
            let mut walked = BTreeSet::new();
            let result = validate_bound_closures_once(&order, |address| {
                walked.insert(address);
                if address == reached.registration_address() {
                    Err(BoundClosureError::CorruptCatalog)
                } else {
                    Ok(BTreeSet::from([
                        address,
                        unbound,
                        reached.registration_address(),
                    ]))
                }
            });
            assert_eq!(result, Err(BoundClosureError::CorruptCatalog));
            assert!(walked.contains(&reached.registration_address()));
        }

        // A failed walk fails the pass.
        assert_eq!(
            validate_bound_closures_once(&rows, |_| Err(BoundClosureError::CorruptCatalog)),
            Err(BoundClosureError::CorruptCatalog)
        );
        Ok(())
    }

    /// A child shared by two MRM1 roots and a non-MRM1 parent is never walked
    /// as a root, and every permutation of the bound rows walks the same
    /// closures and reaches the same result: ARD1 addresses hash the child
    /// edges, so the pass depends on the edges, not the row order.
    #[test]
    fn permuted_rows_with_a_shared_child_walk_the_same_closures() -> TestResult {
        let shared = row(ErasureArtifactClassV1::TimelineReplay, b"shared", &[])?;
        let root_a = row(
            ErasureArtifactClassV1::ReproManifest,
            b"\x00\x00MRM1-a",
            &[&shared],
        )?;
        let root_b = row(
            ErasureArtifactClassV1::ReproManifest,
            b"\x00\x00MRM1-b",
            &[&shared],
        )?;
        let parent = row(
            ErasureArtifactClassV1::TimelineReplay,
            b"parent",
            &[&shared],
        )?;
        assert!(root_a.is_repro_manifest_root() && root_b.is_repro_manifest_root());
        let bound = [&shared, &root_a, &root_b, &parent];
        let closure = |address: Hash| BTreeSet::from([address, shared.registration_address()]);
        let expected: BTreeMap<Hash, usize> = [&root_a, &root_b, &parent]
            .iter()
            .map(|row| (row.registration_address(), 1))
            .collect();
        let mut permutations = 0;
        for code in 0..256_usize {
            let indices = [code % 4, code / 4 % 4, code / 16 % 4, code / 64];
            if (0..4).any(|index| !indices.contains(&index)) {
                continue;
            }
            permutations += 1;
            let order = indices.map(|index| bound[index]);
            let mut walks: BTreeMap<Hash, usize> = BTreeMap::new();
            validate_bound_closures_once(&order, |address| {
                *walks.entry(address).or_default() += 1;
                Ok(closure(address))
            })?;
            assert_eq!(walks, expected);
            assert_eq!(
                validate_bound_closures_once(&order, |address| {
                    if address == parent.registration_address() {
                        Err(BoundClosureError::CorruptCatalog)
                    } else {
                        Ok(closure(address))
                    }
                }),
                Err(BoundClosureError::CorruptCatalog)
            );
        }
        assert_eq!(permutations, 24);
        Ok(())
    }
}

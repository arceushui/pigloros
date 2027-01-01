#![forbid(unsafe_code)]
#![deny(clippy::all)]
#![warn(clippy::pedantic)]

//! `pos-core` — the five kernel primitives.
//!
//! No I/O or async. Everything else depends on this crate.
//! Core-owned security policy may live here when an accepted ADR requires a
//! non-bypassable cross-cutting boundary; Plugins remain forbidden from owning
//! those protected domain concepts.
#![cfg_attr(all(coverage_nightly, test), feature(coverage_attribute))]

pub mod adapter_admission;
pub mod adapter_recording;
pub mod adapter_transcript;
pub mod authority;
#[cfg(test)]
extern crate self as pos_core;

pub(crate) mod canonical_length;
pub mod clock;
pub mod community_lifecycle;
pub mod composition_fallback;
pub mod consent;
pub mod consent_authority;
pub mod consent_grant_append;
pub mod consent_policy;
pub mod counterfactual_dependency;
pub mod counterfactual_store;
pub mod crypto;
pub mod entity;
pub mod erasure;
pub mod error;
pub mod event;
pub mod executable_budget;
pub mod export_seal;
pub mod factual_dependency;
pub mod factual_segment;
pub use canonical_length::CanonicalLengthErrorV1;

pub mod fork_admission;
pub mod fork_admission_authority;
pub mod fork_admission_command;
pub mod fork_ancestry;
pub mod fork_attribution;
pub mod fork_authentication;
pub mod fork_event_provenance;
pub mod gateway_mode_binding;
pub mod gateway_revision;
pub mod geo_access;
pub mod geo_admission;
pub mod geo_cell_admission;
pub mod hasher;
pub mod host_timeline_scope;
pub mod ids;
pub mod key_registry;
pub mod local_cut_commit;
pub mod local_cut_heads;
pub mod local_cut_owner;
pub mod local_cut_seal;
pub mod local_cut_world_closure;
pub mod manifest;
pub mod manifest_owner_admission;
pub mod manifest_owner_link;
pub mod manifest_owner_link_verifier;
pub mod manifest_owner_members;
pub mod manifest_plugin_roster;
pub mod manifest_roster_comparison;
pub mod output_policy;
#[cfg(any(test, feature = "test-support"))]
pub mod owner_consent_permit;
pub mod owntracks_enrollment;
pub mod owntracks_ingress;
pub mod person_seal;
pub mod pipeline;
pub mod pipeline_admission;
pub mod pipeline_evidence;
pub mod plugin;
pub mod recipient_key;
pub mod repro_manifest_root;
pub mod resident_key_store;
pub mod retention;
pub mod staged_install;
pub mod state;
pub mod store;
pub mod test_trust_keys;
pub mod timeline;
pub mod timeline_envelope;
pub mod trusted_clock;
#[cfg(any(test, feature = "test-support"))]
pub mod trusted_clock_fixture;
pub mod world_artifact;
pub mod world_closure_binding;
pub mod world_consumer_set;
pub mod world_dependency_directory;
pub mod world_dependency_packing;
pub mod world_history;
pub mod world_key_evidence;
pub mod world_recording_receipt;
pub mod world_replay;
pub mod world_replay_handle;
pub mod world_transform;

/// Append the lowercase hexadecimal form of `bytes` to `out`.
pub(crate) fn append_hex(out: &mut String, bytes: &[u8]) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for byte in bytes {
        out.push(char::from(HEX[usize::from(byte >> 4)]));
        out.push(char::from(HEX[usize::from(byte & 15)]));
    }
}

/// Write the preferred definite-length CBOR header for one major type.
pub(crate) fn encode_head(out: &mut Vec<u8>, major: u8, value: u64) {
    let prefix = major << 5;
    let bytes = value.to_be_bytes();
    match value {
        0..=23 => out.push(prefix | bytes[7]),
        24..=0xff => out.extend_from_slice(&[prefix | 0x18, bytes[7]]),
        0x100..=0xffff => {
            out.push(prefix | 0x19);
            out.extend_from_slice(&bytes[6..]);
        }
        0x1_0000..=0xffff_ffff => {
            out.push(prefix | 0x1a);
            out.extend_from_slice(&bytes[4..]);
        }
        _ => {
            out.push(prefix | 0x1b);
            out.extend_from_slice(&bytes);
        }
    }
}

/// Write one preferred definite-length CBOR byte or text string.
pub(crate) fn encode_bytes(out: &mut Vec<u8>, bytes: &[u8], major: u8) {
    encode_head(out, major, bytes.len() as u64);
    out.extend_from_slice(bytes);
}

/// Write one preferred definite-length CBOR hash byte string.
pub(crate) fn encode_hash(out: &mut Vec<u8>, hash: Hash) {
    encode_bytes(out, hash.as_bytes(), 2);
}

/// Low-level structural read failure for bounded definite-length CBOR records.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum CborReadError {
    /// The requested token, byte range, or CBOR major type is invalid.
    InvalidEncoding,
}

/// Shared byte cursor for the bounded structural CBOR codecs.
///
/// Protocol modules retain their own field bounds, semantic validation, and
/// public errors. This cursor owns only byte movement and basic CBOR heads.
#[derive(Clone)]
pub(crate) struct CborCursor<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> CborCursor<'a> {
    pub(crate) const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, offset: 0 }
    }

    pub(crate) const fn is_finished(&self) -> bool {
        self.offset == self.bytes.len()
    }

    pub(crate) const fn position(&self) -> usize {
        self.offset
    }

    pub(crate) fn consume_if(&mut self, byte: u8) -> bool {
        if self.bytes.get(self.offset) == Some(&byte) {
            self.offset += 1;
            true
        } else {
            false
        }
    }

    /// Take an exact byte range and advance the cursor.
    ///
    /// # Errors
    /// Returns `InvalidEncoding` when the range exceeds the remaining input.
    pub(crate) fn take(&mut self, length: usize) -> Result<&'a [u8], CborReadError> {
        self.bytes
            .get(self.offset..)
            .and_then(|remaining| remaining.get(..length))
            .inspect(|_| self.offset += length)
            .ok_or(CborReadError::InvalidEncoding)
    }

    /// Read one byte and advance the cursor.
    ///
    /// # Errors
    /// Returns `InvalidEncoding` when no byte remains.
    pub(crate) fn byte(&mut self) -> Result<u8, CborReadError> {
        self.take(1).map(|bytes| bytes[0])
    }

    /// Match and consume an exact byte prefix.
    ///
    /// # Errors
    /// Returns `InvalidEncoding` when the bytes do not match or are truncated.
    pub(crate) fn fixed(&mut self, expected: &[u8]) -> Result<(), CborReadError> {
        self.take(expected.len()).and_then(|actual| {
            if actual == expected {
                Ok(())
            } else {
                Err(CborReadError::InvalidEncoding)
            }
        })
    }

    /// Read a definite-length CBOR head of the expected major type.
    ///
    /// # Errors
    /// Returns `InvalidEncoding` for a wrong major type, reserved additional
    /// information, or a truncated numeric argument.
    pub(crate) fn head(&mut self, expected_major: u8) -> Result<u64, CborReadError> {
        self.byte().and_then(|first| {
            if first >> 5 != expected_major {
                return Err(CborReadError::InvalidEncoding);
            }
            match first & 0x1f {
                small @ 0..=23 => Ok(u64::from(small)),
                24 => self.number::<1>(),
                25 => self.number::<2>(),
                26 => self.number::<4>(),
                27 => self.number::<8>(),
                _ => Err(CborReadError::InvalidEncoding),
            }
        })
    }

    /// Read an unsigned integer represented by exactly `N` big-endian bytes.
    ///
    /// # Errors
    /// Returns `InvalidEncoding` when fewer than `N` bytes remain.
    pub(crate) fn number<const N: usize>(&mut self) -> Result<u64, CborReadError> {
        self.unsigned_bytes(N)
    }

    /// Read an unsigned integer represented by the requested big-endian width.
    ///
    /// # Errors
    /// Returns `InvalidEncoding` when the requested width exceeds the input.
    pub(crate) fn unsigned_bytes(&mut self, length: usize) -> Result<u64, CborReadError> {
        self.take(length).map(|bytes| {
            bytes
                .iter()
                .fold(0_u64, |value, byte| (value << 8) | u64::from(*byte))
        })
    }
}

pub use adapter_admission::{
    adapter_configuration_digest_v1, public_adapter_schema_digest_v1, AdapterAdmissionEntryV1,
    AdapterAdmissionErrorV1, AdapterAdmissionInputV1, AdapterAdmissionV1, AdapterDataClassV1,
    AdapterEffectModeV1, MAX_ADAPTER_ADMISSION_BYTES_V1, MAX_ADAPTER_ADMISSION_ENTRIES_V1,
    MAX_ADAPTER_CONFIGURATION_BYTES_V1,
};
pub use adapter_recording::{
    close_adapter_recording_v1, completed_adapter_call_v1, validate_closed_adapter_recording_v1,
    AdapterCallReservationOutcomeV1, AdapterCallReservationV1, AdapterRecordingSessionV1,
    AdapterRecordingStoreErrorV1, AdapterRecordingStoreV1,
};
pub use adapter_transcript::{
    adapter_output_digest_v1, AdapterInvocationInputV1, AdapterInvocationV1,
    AdapterTranscriptCallV1, AdapterTranscriptErrorV1, AdapterTranscriptInputV1,
    AdapterTranscriptV1, MAX_ADAPTER_CALL_BYTES_V1, MAX_ADAPTER_TRANSCRIPT_BYTES_V1,
    MAX_ADAPTER_TRANSCRIPT_CALLS_V1,
};
pub use local_cut_commit::{
    local_cut_receipt_signature_preimage_v1, LocalCutCommitErrorV1, LocalCutCommitInputV1,
    LocalCutCommitV1, LocalCutReceiptInputV1, LocalCutReceiptV1, MAX_LOCAL_CUT_COMMIT_BYTES_V1,
    MAX_LOCAL_CUT_RECEIPT_BYTES_V1,
};
pub use local_cut_heads::{
    LocalCutExpectedHeadRowV1, LocalCutHeadsTableV1, LocalCutResultHeadRowV1,
};
pub use local_cut_owner::{
    local_cut_owner_intent_digest_v1, prepare_local_cut_owner_commit_v1,
    validate_local_cut_owner_result_v1, validate_local_cut_owner_successor_v1,
    LocalCutCompositionBindingRowV1, LocalCutOwnerCommitKindV1, LocalCutOwnerCommitV1,
    LocalCutOwnerErrorV1, LocalCutOwnerPersistencePortV1, LocalCutOwnerRequestV1,
    LocalCutOwnerStateV1, LocalCutOwnerVerifierV1, LocalCutRecordingContextRowV1,
    PreparedLocalCutOwnerCommitV1, SignedLocalCutReceiptV1, MAX_LOCAL_CUT_OWNER_ROWS_V1,
};
pub use local_cut_seal::{
    local_cut_tree_scope_v1, LocalCutBranchChildV1, LocalCutManifestBindingBranchV1,
    LocalCutManifestBindingPageV1, LocalCutManifestBindingRowV1, LocalCutManifestBindingTableV1,
    LocalCutSealErrorV2, LocalCutSealInputV2, LocalCutSealV2, LocalCutTableRefV1,
    MAX_LOCAL_CUT_SEAL_BYTES_V2, MAX_LOCAL_CUT_TABLE_ROWS_V1,
};
pub use local_cut_world_closure::{
    derive_local_cut_world_closure_v1, validate_local_cut_owner_predecessors_v1,
    validate_local_cut_owner_recordings_v1, LocalCutWorldClosureSourceV1, LocalCutWorldClosureV1,
    LocalCutWorldRecordingV1,
};
pub use manifest_owner_admission::{
    manifest_owner_admission_intent_digest_v1, prepare_manifest_owner_admission_v1,
    validate_manifest_owner_admission_snapshot_v1, ManifestOwnerAdmissionCommitKindV1,
    ManifestOwnerAdmissionCommitV1, ManifestOwnerAdmissionErrorV1, ManifestOwnerAdmissionInputV1,
    ManifestOwnerAdmissionOwnerStateV1, ManifestOwnerAdmissionPersistencePortV1,
    ManifestOwnerAdmissionRequestV1, ManifestOwnerAdmissionSnapshotV1,
    ManifestOwnerAdmissionVerifierV1, ManifestOwnerPolicyCopiesV1,
    ManifestOwnerTimelineAdmissionRequestV1, ManifestOwnerTimelineAdmissionV1,
    ManifestSlotAdmissionReceiptDraftV1, OutputPolicyClosureEnvelopeErrorV1,
    OutputPolicyClosureEnvelopeV1, PreparedManifestOwnerAdmissionV1,
    SignedManifestSlotAdmissionReceiptV1, MAX_MANIFEST_OWNER_ADMISSION_NATIVE_BYTES_V1,
    MAX_MANIFEST_OWNER_ADMISSION_SCOPES_V1, MAX_MANIFEST_OWNER_POLICY_COPY_BYTES_V1,
    OUTPUT_POLICY_CLOSURE_MEMBER_COUNT_V1,
};
pub use manifest_owner_link::{
    ManifestAdmissionCatalogInputV1, ManifestAdmissionCatalogRowV1, ManifestAdmissionCatalogV1,
    ManifestOwnerLinkErrorV1, ManifestSlotAdmissionReceiptInputV1, ManifestSlotAdmissionReceiptV1,
    ManifestSlotBindingInputV1, ManifestSlotBindingRowV1, ManifestSlotBindingV1,
    MAX_MANIFEST_ADMISSION_CATALOG_BYTES_V1, MAX_MANIFEST_OWNER_PLUGINS_V1,
    MAX_MANIFEST_SLOT_ADMISSION_RECEIPT_BYTES_V1, MAX_MANIFEST_SLOT_BINDING_BYTES_V1,
};
pub use manifest_owner_link_verifier::{
    collect_manifest_owner_link_ancestors_v1, collect_manifest_owner_link_branches_v1,
    collect_manifest_owner_link_key_evidence_v1, verify_manifest_owner_link_v1,
    ManifestOwnerLinkAncestorV1, ManifestOwnerLinkAuthorityV1, ManifestOwnerLinkCutIdentityV1,
    ManifestOwnerLinkDigestsV1, ManifestOwnerLinkHeadV1, ManifestOwnerLinkReadPortV1,
    ManifestOwnerLinkReleaseV1, ManifestOwnerLinkRequestV1, ManifestOwnerLinkSnapshotV1,
    ManifestOwnerLinkUseFenceV1, ManifestOwnerLinkVerificationErrorV1, VerifiedManifestOwnerLinkV1,
};
pub use manifest_owner_members::{
    build_manifest_owner_scope_v1, validate_manifest_owner_lease_replacement_v1,
    ManifestOwnerClassifiedLeafV1, ManifestOwnerConsumerReferenceV1,
    ManifestOwnerLeafClassificationV1, ManifestOwnerMemberLeafV1, ManifestOwnerPolicySourceV1,
    ManifestOwnerScopeMembersV1, ManifestOwnerScopeSourceV1, ManifestOwnerScopeV1,
    MAX_MANIFEST_OWNER_MEMBER_NATIVE_BYTES_V1,
};
pub use manifest_plugin_roster::{
    checked_manifest_plugin_roster_size_v1, ManifestPluginEntryV1, ManifestPluginFieldV1,
    ManifestPluginRosterErrorV1, ManifestPluginRosterV1, MAX_MANIFEST_PLUGIN_CLOSURE_BYTES_V1,
    MAX_MANIFEST_PLUGIN_ROSTER_BYTES_V1, MAX_MANIFEST_PLUGIN_ROSTER_ENTRIES_V1,
};
pub use manifest_roster_comparison::{
    compare_manifest_plugin_rosters_v1, ClosureProblemV1, ComparedFieldV1, ComparisonSideV1,
    ReservationMismatchKindV1, RosterComparisonErrorV1, RosterEquivalenceV1,
};
pub use person_seal::{
    person_key_of_row_v1, PersonColumnV1, PersonEventHeaderV1, PersonKeyColumnV1, PersonKeyRefV1,
    PersonRecordRefV1, PersonRecordSaltV1, PersonSealErrorV1, PersonSealPortV1,
    PersonSealSessionV1, PersonTickReaderV1, PersonTickRefV1, PersonTickRowRefV1,
    PersonTickTableV1, PersonTickWriterV1, ServedPersonKeysPortV1,
};
pub use repro_manifest_root::{
    ReproManifestRootErrorV1, ReproManifestRootInputV1, ReproManifestRootV1,
    MAX_REPRO_MANIFEST_LABEL_BYTES_V1, MAX_REPRO_MANIFEST_ROOT_BYTES_V1,
};
pub use resident_key_store::{
    ensure_resident_id_v1, ensure_standalone_resident_role_v1, PersonRowKeyV1,
    ResidentDestructionReasonV1, ResidentEndCauseV1, ResidentEndedGrantV1, ResidentErasureClassV1,
    ResidentErasureIdentityV1, ResidentFileNoteV1, ResidentGrantRefV1, ResidentGrantStandingV1,
    ResidentHolderV1, ResidentKeyAssignmentV1, ResidentKeyFilePortV1, ResidentKeyRemovalErrorV1,
    ResidentKeyRowV1, ResidentKeyStateV1, ResidentKeyStoreErrorV1, ResidentKeyStorePortV1,
    ResidentLogGrantV1, ResidentLoggedErasureV1, ResidentNotedFileV1, ResidentPersonDestructionV1,
    ResidentPersonErasurePortV1, ResidentPersonErasureStepV1, ResidentPersonKeyRemovalV1,
    ResidentPersonRecordStateV1, ResidentPersonRecordV1, ResidentPersonRowErrorV1,
    ResidentPersonRowKeyV1, ResidentRecordV1, ResidentRepeatNoteV1, ResidentRepeatV1,
    ResidentRetentionEndV1, ResidentRoleV1, ResidentStartActionsV1, ResidentStartFactsV1,
    ResidentStartQueryV1, ResidentStoredErasureV1, ResidentWithdrawnV1,
    EXPORT_SEAL_PERSON_ROW_KIND_V1,
};
pub use world_artifact::{
    WorldArtifactErrorV1, WorldArtifactKeyDependencyV1, WorldArtifactKindV1,
    WorldArtifactLeafInputV1, WorldArtifactLeafV1, MAX_WORLD_ARTIFACT_CHILDREN_V1,
    MAX_WORLD_ARTIFACT_KEYS_V1, MAX_WORLD_ARTIFACT_LEAF_BYTES_V1,
};
pub use world_closure_binding::{
    WorldClosureBindingErrorV1, WorldClosureBindingInputV1, WorldClosureBindingV1,
    WorldClosureCutCoordinateV1, WorldClosureReadLimitsV1, MAX_WORLD_CLOSURE_BINDING_BYTES_V1,
};

// Re-export commonly used types at the crate root.
pub use authority::{
    AiGoalPolicyRevisionV1, AssuranceLevelV1, AuthenticatedPrincipalDraftV1,
    AuthenticatedPrincipalResultV1, AuthorityCommitOutcomeV1, AuthorityErrorV1,
    AuthorityEvaluatorV1, AuthorityGranteeV1, AuthorityMutationPermitV1,
    AuthorityPersistenceBindingV1, AuthorityPersistenceErrorV1, AuthorityPersistenceHostV1,
    AuthorityPersistencePortV1, AuthorityPersistenceStateV1, AuthorityRegistrySnapshotV1,
    AuthorityRoleV1, AuthorityTrustRootSealV1, AuthorityViewV1, AuthorizationDecisionV1,
    AuthorizationDenialEvidenceV1, AuthorizationDenialPermitV1, AuthorizationDenialRecordV1,
    AuthorizationDenialScopeV1, AuthorizationDenialSuppressionV1, AuthorizationExpiryV1,
    AuthorizationOutcomeV1, AuthorizationRequestDraftV1, AuthorizationRequestV1,
    BeliefRecordDraftV1, BeliefRecordV1, CapabilityGrantDraftV1, CapabilityGrantV1,
    CapabilityRevocationDraftV1, CapabilityRevocationV1, CapabilityScopeDraftV1, CapabilityScopeV1,
    ConfidenceV1, ConsentEvidenceV1, ConsentGrantRefDraftV1, ConsentGrantRefV1,
    ConsentGrantStatusV1, DelegateClassV1, DelegationChainV1, KnowledgeSnapshotDraftV1,
    KnowledgeSnapshotV1, MemoryPolicyRevisionV1, ObservationArtifactV1, ObservationRecordDraftV1,
    ObservationRecordV1, ObservationSnapshotDraftV1, ObservationSnapshotV1, ObservationStatusV1,
    PersistedAuthorityV1, PreferenceValueRevisionV1, PrincipalRefV1,
    AUTHORIZATION_DENIAL_RECORD_BYTES, AUTHORIZATION_DENIAL_SUPPRESSION_BYTES, DELEGATE_ACTION_V1,
    MAX_AUTHORITY_DELEGATION_DEPTH, MAX_AUTHORITY_REGISTRY_BINDINGS, MAX_AUTHORITY_SCOPE_MEMBERS,
    MAX_AUTHORITY_SELECTORS, MAX_AUTHORITY_TEXT_BYTES, MAX_AUTHORIZATION_DENIALS_PER_READ,
    MAX_AUTHORIZATION_DENIAL_RECORDS, MAX_CAPABILITY_CONSENT_REFERENCES,
    MAX_CAPABILITY_RECORD_BYTES, MAX_DECISION_RECORD_BYTES, MAX_KNOWLEDGE_SNAPSHOT_BYTES,
    MAX_KNOWLEDGE_SNAPSHOT_RECORDS, MAX_OBSERVATION_ARTIFACT_BYTES, MAX_OBSERVATION_RECORD_BYTES,
    MAX_OBSERVATION_SNAPSHOT_BYTES, MAX_OBSERVATION_SNAPSHOT_RECORDS,
    MAX_PERSISTED_AUTHORITY_GRANTS, MAX_PERSISTED_AUTHORITY_STATE_BYTES,
    MAX_PRINCIPAL_RECORD_BYTES,
};
pub use clock::{
    AdmissionClock, FixedAdmissionClock, Seq, SimDuration, SimTime, SystemAdmissionClock, WallTime,
};
pub use composition_fallback::{
    CompositionPinV1, DomainFallbackPolicyV1, FallbackActivatedInputV1, FallbackActivatedPayloadV1,
    FallbackActivationModeV1, FallbackActivationOriginV1, FallbackDeclaredPayloadV1,
    FallbackEntryV1, FallbackFieldV1, FallbackRebasedEntryV1, FallbackRecordErrorV1,
    FallbackSkipReasonV1, FallbackSkippedCandidateV1, FallbackTriggerBasisV1,
    FallbackTriggerCodeV1, ImplementationKeyV1, COMPOSITION_FALLBACK_ACTIVATED_EVENT_TYPE_V1,
    COMPOSITION_FALLBACK_DECLARED_EVENT_TYPE_V1, COMPOSITION_PIN_DIGEST_DOMAIN_V1,
    FALLBACK_POLICY_DIGEST_DOMAIN_V1, IMPLEMENTATION_KEY_DIGEST_DOMAIN_V1,
    MAX_COMPOSITION_PIN_BYTES_V1, MAX_FALLBACK_CANDIDATES_V1, MAX_FALLBACK_ENTRIES_V1,
    MAX_FALLBACK_ENTRY_BYTES_V1, MAX_FALLBACK_ENTRY_KEY_BYTES_V1,
    MAX_FALLBACK_EVENT_PAYLOAD_BYTES_V1, MAX_FALLBACK_PLUGIN_ID_BYTES_V1,
    MAX_FALLBACK_POLICY_BYTES_V1, MAX_FALLBACK_ROLES_V1, MAX_FALLBACK_ROLE_BYTES_V1,
    MAX_FALLBACK_SCOPE_BYTES_V1, MAX_FALLBACK_SKIPPED_V1, MAX_FALLBACK_VERSION_BYTES_V1,
    MAX_IMPLEMENTATION_KEY_BYTES_V1,
};
pub use consent::{
    is_consent_event_type, is_consent_sensitive_event_type, is_subject_controlled_event_type,
    required_modality_for_event, ConsentAppendPermit, ConsentAuthority, ConsentCapabilityToken,
    ConsentCodecError, ConsentError, ConsentGate, ConsentHistoryEntry,
    ConsentRevocationFoldListener, ConsentRevocationReservation, ConsentRevokedV1, FieldStateV1,
    OwnerConsentPermitV1, EVENT_TYPE_CONSENT_GRANTED_V1, EVENT_TYPE_CONSENT_REVOKED_V1,
    HOST_CONSENT_CLOSED_EVENT_TYPE, MAX_CONSENT_HISTORY_EVENTS, MODALITY_EXPORT, MODALITY_LOCATION,
    MODALITY_MODEL_FIT, MODALITY_PERSONA,
};
pub use consent_authority::{
    ConsentAuthorityErrorV1, ConsentAuthorityOriginV1, ConsentAuthorityStateV1,
    ConsentLeaseGenerationV1, ConsentPermanentRefusalV1, ConsentQuarantineCauseV1,
};
pub use consent_grant_append::{
    ConsentGrantAppendPortV1, ConsentGrantAppendV1, ConsentGrantBuildV1, ConsentGrantSignV1,
};
pub use consent_policy::ConsentGrantPolicyV1;
pub use counterfactual_dependency::{
    CounterfactualDependencyErrorV1, CounterfactualDependencyReadPortV1,
    CounterfactualDependencyRecordingPortV1, DependencyEdgeRecordV1, DependencyNodeCoordinateV1,
    DependencyNodeRecordV1, DependencyPageCursorV1, DependencyPageRequestV1, DependencyPageV1,
    DependencyPagedRowV1, DependencyReadScopeV1, RecordedDependencyClassV1, RecordedNodeOriginV1,
    RecordedSetCountsV1, ReferencedRootProofV1, ReferencedRootV1, SealedPrefixV1,
    TickDependencyRecordV1, MAX_DEPENDENCY_EDGE_BYTES_V1, MAX_DEPENDENCY_NODE_INPUTS_V1,
    MAX_DEPENDENCY_OWNER_ID_BYTES_V1, MAX_DEPENDENCY_PAGE_ROWS_V1,
    MAX_RECORDED_DEPENDENCY_EDGES_V1, MAX_RECORDED_DEPENDENCY_NODES_V1,
    MAX_TICK_DEPENDENCY_EDGES_V1, MAX_TICK_DEPENDENCY_EDGE_BYTES_V1, MAX_TICK_DEPENDENCY_NODES_V1,
};
pub use counterfactual_store::{
    CounterfactualAdapterSealV1, CounterfactualBasisV1, CounterfactualFactsV1,
    CounterfactualGenerationReceiptV1, CounterfactualGenerationRecordV1,
    CounterfactualInvalidationCommandV1, CounterfactualInvalidationInputV1,
    CounterfactualInvalidationOutcomeV1, CounterfactualStoreErrorV1, CounterfactualStorePortV1,
    CounterfactualTickOutcomeV1, ForkGenerationV1, FrontierSuffixBindingV1, InvalidationConflictV1,
    RecomputationFrontierBytesV1, StoredCounterfactualArtifactV1, SuffixInvalidationBytesV1,
    MAX_COUNTERFACTUAL_EVICTIONS_V1, MAX_COUNTERFACTUAL_FRONTIER_BYTES_V1,
    MAX_COUNTERFACTUAL_INVALIDATION_BYTES_V1, MAX_COUNTERFACTUAL_INVALID_ARTIFACTS_V1,
};
pub use crypto::{Hash, PublicKey, Signature};
pub use entity::{Entity, EntityKind, Relationship, RelationshipKind};
pub use erasure::LocalReplicaResidualPortV1;
#[cfg(any(test, feature = "test-support"))]
pub use erasure::NonInvokingErasureGateForTest;
pub use erasure::{
    acknowledgement_inventory_reference, counterfactual_requests_timeline,
    decision_previews_timeline, destruction_command_reference, erasure_evidence_set_reference,
    extract_adapter_admission_registration_v1, extract_adapter_transcript_registration_v1,
    extract_repro_manifest_root_registration_v1, fixed_host_timelines,
    inspect_artifact_registration_graph_v1, local_erasure_body_digest_v1,
    local_erasure_bundle_signing_message_v1, local_erasure_coordinator_v1,
    local_erasure_executor_version_v1, local_erasure_export_recipient_v1,
    local_erasure_export_seals_v1, local_erasure_fork_admission_v1, local_erasure_fork_scope_v1,
    local_erasure_gateway_revision_keys_v1, local_erasure_gateway_revisions_target_v1,
    local_erasure_host_timeline_v1, local_erasure_id_v1, local_erasure_key_digest_v1,
    local_erasure_owner_ref_v1, local_erasure_receipt_body_reference_v1,
    local_erasure_receipt_body_v1, local_erasure_replica_id_v1, local_erasure_replica_set_v1,
    local_erasure_request_v1, local_erasure_requester_v1, local_erasure_signature_message_v1,
    local_erasure_signer_key_id_v1, local_erasure_store_target_v1, local_erasure_subject_v1,
    local_erasure_timeline_payload_v1, local_principal_authority_timeline,
    local_principal_consent_timeline, prepare_artifact_registration_batch_v1,
    selected_obligations_reference, subject_exports_timeline,
    validate_artifact_registration_catalog_graph_v1, world_bodies_timeline,
    AdapterArtifactRegistrationErrorV1, ArtifactChildEdgeV1, ArtifactClaimInputV1,
    ArtifactDataClassV1, ArtifactDestructionDispositionV1, ArtifactKeyDependencyV1,
    ArtifactOptionalityV1, ArtifactRedactionStateV1, ArtifactRegistrationCatalogRowV1,
    ArtifactRegistrationCommitOutcomeV1, ArtifactRegistrationErrorV1, ArtifactRegistrationFieldsV1,
    ArtifactRegistrationGraphErrorV1, ArtifactRegistrationGraphNodeV1,
    ArtifactRegistrationGraphSummaryV1, ArtifactRegistrationInputV1,
    ArtifactRegistrationOwnerVerificationErrorV1, ArtifactRegistrationOwnerVerifierV1,
    ArtifactRegistrationPersistenceErrorV1, ArtifactRegistrationPersistencePortV1,
    ArtifactRegistrationPreparationErrorV1, ArtifactRegistrationV1, ArtifactStateV1,
    ArtifactTransitionRuleV1, ErasureAcknowledgementOutcomeV1,
    ErasureAcknowledgementProvenanceInputV1, ErasureAcknowledgementProvenanceV1,
    ErasureAcknowledgementV1, ErasureAdministrativeResolutionActionV1,
    ErasureAdministrativeResolutionInputV1, ErasureAdministrativeResolutionV1,
    ErasureAdmittedForkContextV1, ErasureApplicabilityDecisionV1, ErasureArtifactClassV1,
    ErasureArtifactTransitionV1, ErasureAtomicFreezeAdmissionInputV1,
    ErasureAtomicFreezeAdmissionV1, ErasureAtomicFreezeResultV1, ErasureAttemptOutcomeInputV1,
    ErasureAttemptOutcomeV1, ErasureAttemptQuotaReservationV1, ErasureAuthorityExecutionV1,
    ErasureAuthoritySnapshotV1, ErasureAuthorityTimelineRowV1, ErasureAuthorizationDecisionV1,
    ErasureAuthorizationRejectionInputV1, ErasureAuthorizationRejectionV1, ErasureCasEffectV1,
    ErasureCasOutcomeV1, ErasureContainmentErrorV1, ErasureContainmentGateV1, ErasureCoordinator,
    ErasureCoordinatorPortV1, ErasureCoordinatorStateMachineV1, ErasureCorrectionProvenanceInputV1,
    ErasureCorrectionProvenanceV1, ErasureDestructionCommandV1, ErasureErrorV1,
    ErasureForkAdmissionInputV1, ErasureForkPersistencePortV1, ErasureForkRecoveryContentV1,
    ErasureForkRecoveryMutationV1, ErasureForkRecoveryProofV1, ErasureForkRecoveryV1,
    ErasureForkRetryScopeRequirementV1, ErasureForkScopeRequirementV1,
    ErasureFreezeAdmissionEvidenceInputV1, ErasureFreezeAdmissionEvidenceV1,
    ErasureFreezeApplicabilityRowV1, ErasureFreezeAuthorizationEvidenceInputV1,
    ErasureFreezeAuthorizationEvidenceV1, ErasureFreezeAuthorizationVerifierV1,
    ErasureFreezeFailureInputV1, ErasureFreezeFailureV1, ErasureFreezeProvenanceInputV1,
    ErasureFreezeProvenanceV1, ErasureGate, ErasureHostErrorV1, ErasureIndexInsertV1,
    ErasureInventoryCategoryV1, ErasureInventoryObservationV1, ErasureInventoryPersistencePortV1,
    ErasureInventoryResultV1, ErasureKeyRoleV1, ErasureLifecycleV1, ErasureObligationInputV1,
    ErasureObligationSetInputV1, ErasureObligationSetV1, ErasureObligationV1,
    ErasureOwnerCommandV1, ErasureOwnerResultV1, ErasurePersistedStateV1,
    ErasurePersistenceInventorySnapshotV1, ErasurePersistenceObjectV1, ErasurePersistencePortV1,
    ErasureProtectedEffectDispositionV1, ErasureProtectedEffectIntervalV1,
    ErasureProtectedOperationV1, ErasureReceiptInputV1, ErasureReceiptInventoriesV1,
    ErasureReceiptProvenanceInputV1, ErasureReceiptProvenanceV1, ErasureReceiptV1,
    ErasureRecordedAttemptReadV1, ErasureRecordedProgressReadV1, ErasureRecordedProgressV1,
    ErasureRecordedScopeReadV1, ErasureRecoveryAuthorizationVerifierV1,
    ErasureRecoveryErrorQueryV1, ErasureRecoveryErrorV1, ErasureRecoveryLimitsV1,
    ErasureReferenceV1, ErasureRejoinAdmissionV1, ErasureRejoinAttestationVerifierV1,
    ErasureRejoinDispositionV1, ErasureRejoinInventoryV1, ErasureRejoinProofInputV1,
    ErasureRejoinProofV1, ErasureReplayClaimV1, ErasureRequestInputV1, ErasureRequestV1,
    ErasureRequiredTargetV1, ErasureRetainedObjectV1, ErasureRetryAdmissionInputV1,
    ErasureRetryAdmissionV1, ErasureScopeCommitmentInputV1, ErasureScopeCommitmentV1,
    ErasureScopeExtensionInputV1, ErasureScopeExtensionV1, ErasureScopeV1, ErasureStateResolverV1,
    ErasureStateTransitionV1, ErasureStateV1, ErasureTopologyStoreBindingV1,
    ErasureTopologyTransitionPermitV1, ErasureVerifiedEmptyInventoryQueryV1,
    ErasureVerifiedInventoryQueryV1, ErasureVerifiedInventoryV1, ErasureVerifiedStateQueryV1,
    ErasureVerifiedStateV1, ErasureVerifiedTopologyObservationV1, ErasureVerifiedTopologyProofV1,
    EvaluatedArtifactClaimV1, LocalErasureAdmissionV1, LocalErasureArtifactDispositionV1,
    LocalErasureAuthorizationV1, LocalErasureBundleSignatureV1, LocalErasureBundleV1,
    LocalErasureCacheGenerationV1, LocalErasureClassificationV1, LocalErasureDisclosureV1,
    LocalErasureExecutionBindingV1, LocalErasureGatewayRevisionsV1, LocalErasureIdempotencyV1,
    LocalErasureLineageRuleV1, LocalErasureNegativeResultV1, LocalErasureOwnerResultV1,
    LocalErasureOwnerRowV1, LocalErasurePolicyV1, LocalErasureRecipientExportWithdrawalV1,
    LocalErasureRedactionV1, LocalErasureRejectionV1, LocalErasureReplicaPurgeV1,
    LocalErasureSelectorV1, LocalErasureSignaturePurposeV1, LocalErasureSignatureV1,
    LocalErasureSignerIdentityV1, LocalErasureTrustAnchorV1, LocalOwnerEffectV1,
    LocalOwnerResultBindingV1, PreparedArtifactRegistrationBatchV1,
    PreparedArtifactRegistrationRecordV1, PreparedErasureCasV1, PreparedErasureForkAdmissionV1,
    PreparedErasureForkBatchV1, PreparedErasureRecoveryErrorV1, PreparedLocalOwnerEffectV1,
    RecipientExportPublicationRowV1, RecipientExportWithdrawalBindingV1,
    RecipientExportWithdrawalRowV1, RecipientExportWithdrawalStateV1, RegisteredArtifactV1,
    ReplayClaimEvaluationV1, ReplayClaimEvaluatorV1, ReproManifestArtifactRegistrationErrorV1,
    ReproManifestRootRegistrationInputV1, StoredErasureManifestV1,
    ERASURE_ACKNOWLEDGEMENT_PROVENANCE_TAG_V1, ERASURE_ADMINISTRATIVE_RESOLUTION_TAG_V1,
    ERASURE_ATTEMPT_OUTCOME_TAG_V1, ERASURE_AUTHORIZATION_REJECTION_TAG_V1,
    ERASURE_BUNDLE_ROOT_PREFIX_V1, ERASURE_COORDINATOR_RECORD_MAX_BYTES,
    ERASURE_CORRECTION_PROVENANCE_TAG_V1, ERASURE_FORK_RECOVERY_PROOF_MAX_BYTES,
    ERASURE_FORK_RECOVERY_PROOF_TAG_V1, ERASURE_FREEZE_ADMISSION_AUTHORIZATION_TAG_V1,
    ERASURE_FREEZE_ADMISSION_EVIDENCE_MAX_BYTES, ERASURE_FREEZE_ADMISSION_EVIDENCE_TAG_V1,
    ERASURE_FREEZE_AUTHORIZATION_EVIDENCE_TAG_V1, ERASURE_FREEZE_FAILURE_TAG_V1,
    ERASURE_FREEZE_PROVENANCE_TAG_V1, ERASURE_MAX_ACKNOWLEDGEMENTS_PER_ATTEMPT,
    ERASURE_MAX_ADMINISTRATIVE_RESOLUTIONS, ERASURE_MAX_ATTEMPT_OUTCOMES,
    ERASURE_MAX_DIAGNOSTIC_KEY_INPUTS, ERASURE_MAX_INVENTORY_CLASSIFICATIONS,
    ERASURE_MAX_INVENTORY_REQUESTS, ERASURE_MAX_INVENTORY_RESULTS, ERASURE_MAX_INVENTORY_TIMELINES,
    ERASURE_MAX_OBLIGATIONS, ERASURE_MAX_OBLIGATIONS_PER_CATEGORY, ERASURE_MAX_OUTCOME_OWNERS,
    ERASURE_MAX_RECOVERY_ERRORS, ERASURE_MAX_REFERENCES, ERASURE_MAX_SCOPE_EXTENSIONS,
    ERASURE_MAX_TARGETS, ERASURE_OBLIGATION_SET_MAX_BYTES, ERASURE_OBLIGATION_SET_TAG_V1,
    ERASURE_OBLIGATION_TAG_V1, ERASURE_PORTABLE_RECORD_MAX_BYTES, ERASURE_RECEIPT_MAX_BYTES,
    ERASURE_RECEIPT_PROVENANCE_TAG_V1, ERASURE_RECEIPT_TAG_V1, ERASURE_RECORD_TAG_MAX_BYTES_V1,
    ERASURE_RECORD_TAG_MIN_BYTES_V1, ERASURE_RECOVERY_ERROR_TAG_V1, ERASURE_REJOIN_PROOF_TAG_V1,
    ERASURE_REQUEST_OR_STATE_MAX_BYTES, ERASURE_RETAINED_OBJECT_MAX_BYTES_V1,
    ERASURE_RETRY_ADMISSION_MAX_BYTES, ERASURE_RETRY_ADMISSION_TAG_V1,
    ERASURE_SCOPE_COMMITMENT_TAG_V1, ERASURE_SCOPE_EXTENSION_HEAD_TAG_V1,
    ERASURE_SCOPE_EXTENSION_TAG_V1, ERASURE_SCOPE_LEDGER_MAX_BYTES, ERASURE_SIGNER_KEY_PREFIX_V1,
    LOCAL_ERASURE_ATTEMPT_WINDOW_V1, LOCAL_ERASURE_MAX_QUOTA_ATTEMPTS_V1,
    LOCAL_ERASURE_MAX_REQUEST_RESERVE_V1, LOCAL_OWNER_EFFECT_MAX_BYTES_V1,
    LOCAL_OWNER_RESULT_MAX_BYTES_V1, MAX_ARTIFACT_GRAPH_DEPTH_V1, MAX_ARTIFACT_GRAPH_EDGES_V1,
    MAX_ARTIFACT_GRAPH_KEYS_V1, MAX_ARTIFACT_GRAPH_REGISTRATIONS_V1,
    MAX_ARTIFACT_GRAPH_REGISTRATION_BYTES_V1, MAX_ARTIFACT_REGISTRATION_BATCH_BYTES_V1,
    MAX_ARTIFACT_REGISTRATION_BYTES_V1, MAX_ARTIFACT_REGISTRATION_CHILDREN_V1,
    MAX_ARTIFACT_REGISTRATION_KEYS_V1, REDACTION_GENERATION_MAX_V1,
};
pub use erasure::{ErasureAdmissionsPortV1, ErasureAdmissionsStateV1};
pub use error::{ConsentAppendRefusalV1, CoreError, StoreVersionRefusalV1};
pub use event::{
    CanonicalBytes, Determinism, Event, EventDraft, EventOriginV1, Kind, RunMode, SchemaVersion,
};
pub use executable_budget::{
    ExecutableBudgetErrorV1, ExecutableBudgetPolicyInputV1, ExecutableBudgetPolicyV1,
    FidelityBudgetV1, PluginCpuReservationV1, WorkloadProfileV1, WorldCutMeterIdentityV1,
    MAX_EXECUTABLE_BUDGET_POLICY_BYTES_V1, MAX_PLUGIN_CPU_RESERVATIONS_V1,
};
pub use export_seal::{
    ensure_export_seal_capacity_v1, export_seal_erasure_ids_v1, ErasedSubjectContentV1,
    ExportSealDraftV1, ExportSealErasureHostV1, ExportSealErasurePermitV1, ExportSealErrorV1,
    ExportSealPortV1, ExportSealStateV1, EXPORT_SEALS_PER_SUBJECT_MAX_V1, MAX_EXPORT_SEAL_BYTES,
    MAX_EXPORT_SEAL_ROW_BYTES,
};
pub use factual_dependency::{
    assemble_factual_tick, assemble_provisional_tick, ensure_factual_set_headroom,
    factual_artifact_digest, factual_classification_bundle_bytes,
    factual_classification_bundle_digest, factual_event_schema_id,
    factual_fold_checkpoint_content_digest, factual_fold_history_content_digest,
    factual_fold_layout, factual_history_content_digest, factual_ingress_content_digest,
    factual_node_schema_ids, factual_output_content_digest, factual_owner_id,
    factual_provenance_digest, factual_step_content_digest, factual_verified_prefix_content_digest,
    is_factual_fold_input, EventNodeBindingV1, FactualAdmissionPortV1, FactualCutV1,
    FactualDependencyErrorV1, FactualDriverStepV1, FactualEventRefV1, FactualFoldBindingV1,
    FactualFoldChunkV1, FactualFoldCursorV1, FactualFoldEventV1, FactualFoldLayoutV1,
    FactualFoldRestV1, FactualFoldSourceV1, FactualFoldWindowV1, FactualHeadV1, FactualHostOwnerV1,
    FactualIngressEventV1, FactualInputV1, FactualNodeKeyV1, FactualOutputV1, FactualOwnerIdV1,
    FactualOwnerSourceV1, FactualPrefixReadPortV1, FactualPriorNodeV1, FactualRuleV1,
    FactualScheduledTickV1, FactualTickContextV1, FactualTickDependenciesV1, FactualTickShapeV1,
    OutputNodeBindingV1, ProvisionalDriverStepV1, ProvisionalInputV1, ProvisionalOutputV1,
    ProvisionalRootAuthorizationV1, ProvisionalRootV1, ProvisionalTickContextV1,
    ProvisionalTickShapeV1, FACTUAL_FOLD_HISTORY_SCHEMA_ID_V1, FACTUAL_FOLD_RESERVED_EDGES_V1,
    FACTUAL_FOLD_RESERVED_NODES_V1, FACTUAL_FOLD_SCHEMA_ID_V1, FACTUAL_HISTORY_SCHEMA_ID_V1,
    FACTUAL_PREFIX_SCHEMA_ID_V1, FACTUAL_PROVIDER_REQUEST_SCHEMA_ID_V1,
    FACTUAL_PROVIDER_RESPONSE_EVENT_TYPES_V1, FACTUAL_PROVIDER_RESPONSE_SCHEMA_ID_V1,
    FACTUAL_SNAPSHOT_SCHEMA_ID_V1, FACTUAL_STEP_SCHEMA_ID_V1,
    MAX_FACTUAL_FOLD_CHECKPOINTS_PER_TICK_V1, MAX_FACTUAL_FOLD_EVENTS_PER_CHECKPOINT_V1,
    MAX_FACTUAL_FOLD_INPUT_EDGES_PER_TICK_V1, MAX_FACTUAL_FOLD_SCAN_PER_TICK_V1,
    MAX_FACTUAL_FORWARDED_EDGES_PER_TICK_V1, MAX_FACTUAL_FORWARDED_EVENTS_PER_TICK_V1,
    MAX_FORWARDED_EVENTS_PER_DRIVER_V1, MAX_HOST_DERIVED_STEP_INPUTS_V1,
    MAX_OUTPUT_DIRECT_INPUTS_V1, MAX_STEP_INPUTS_PER_DRIVER_V1,
};
pub use factual_segment::{
    factual_record_chain_digest_v1, generation_graph_digest_v1, prefix_commitment_digest_v1,
    referenced_root_closure_digest_v1, referenced_roots_digest_v1, FactualNextSegmentV1,
    FactualSegmentBindingV1, PrefixCommitmentEntryV1, SegmentErrorV1, SegmentFoldBindingV1,
    SegmentFrontierV1, SegmentSealV1, MAX_SEGMENT_FRONTIER_BYTES_V1, MAX_SEGMENT_SEAL_BYTES_V1,
};
pub use fork_admission::{
    ForkAdmissionErrorV1, ForkAdmissionOperationKindV1, ForkAdmissionOperationResultV1,
    ForkAdmissionReceiptV1, ForkAuthorityOriginV1, PrincipalOwnerBindingInputV1,
    PrincipalOwnerBindingV1, MAX_PRINCIPAL_OWNER_BINDING_BYTES_V1,
};
pub use fork_admission_authority::{
    ForkAdmissionAuthorityCodecErrorV1, ForkAdmissionHostRecordV1,
    ForkAdmissionInitializeChallengeV1, ForkAdmissionOpenChallengeV1,
    MAX_FORK_ADMISSION_HOST_RECORD_BYTES_V1, MAX_FORK_ADMISSION_INITIALIZE_CHALLENGE_BYTES_V1,
    MAX_FORK_ADMISSION_OPEN_CHALLENGE_BYTES_V1,
};
pub use fork_admission_command::{
    ForkAdmissionCommandCodecErrorV1, ForkAdmissionCommandFactsV1, ForkAdmissionHostCommandV1,
    ForkAdmissionRecoveryCommandFactsV1, ForkAdmissionRecoveryCommandV1,
    ForkAdmissionRecoveryProofV1, ForkCreateCommandV1, ForkCreateCommitmentInputV1,
    PrincipalOwnerCommandV1, PrincipalOwnerCommitmentInputV1,
    MAX_FORK_ADMISSION_HOST_COMMAND_BYTES_V1, MAX_FORK_ADMISSION_RECOVERY_COMMAND_BYTES_V1,
    MAX_FORK_ADMISSION_RECOVERY_PROOF_BYTES_V1, MAX_FORK_CREATE_COMMAND_BYTES_V1,
    MAX_PRINCIPAL_OWNER_COMMAND_BYTES_V1,
};
pub use fork_ancestry::{
    authorize_fork_scopes, fork_ancestry, validate_fork_ancestry, with_fork_ancestry_fence,
};
pub use fork_attribution::{
    fork_attribution_authority_origin_digest_v1, fork_attribution_closure_leaf_v1,
    ForkAdmissionRecordInputV1, ForkAdmissionRecordV1, ForkAttributionAuthorityEnvelopeInputV1,
    ForkAttributionAuthorityEnvelopeV1, ForkAttributionAuthorityRecordsV1,
    ForkAttributionAuthorityUnsignedEnvelopeV1, ForkAttributionClassifierRecordsV1,
    ForkAttributionClosureLeafTypeV1, ForkAttributionCodecErrorV1,
    ForkAttributionImportClosureErrorV1, ForkAttributionImportClosureV1,
    ForkAttributionIssuerPolicyEntryV1, ForkAttributionIssuerPolicyInputV1,
    ForkAttributionIssuerPolicyV1, ForkAttributionIssuerStateV1, ForkAttributionIssuerV1,
    ForkAttributionOriginV1, ForkEventEvidenceV1, ForkPublicationArtifactInputV1,
    ForkPublicationArtifactV1, ForkPublicationBindingInputV1, ForkPublicationBindingV1,
    ForkPublicationOperationInputV1, ForkPublicationOperationV1, ForkPublicationReceiptV1,
    ForkReproManifestInputV1, ForkReproManifestV1, ForkTimelineImportInputV1, ForkTimelineImportV1,
    ImportedForkAdmissionRecordV1, ImportedForkAttributionAdmissionInputV1,
    ImportedForkAttributionAdmissionV1, ImportedForkClassifierGraphV1,
    ImportedForkPublicationOperationV1, ImportedKeyRecordV1, ImportedKeyTombstoneV1,
    ImportedPrincipalOwnerBindingV1, SignedForkReproManifestV1, MAX_FORK_ADMISSION_RECORD_BYTES_V1,
    MAX_FORK_ATTRIBUTION_AUTHORITY_ENVELOPE_BYTES_V1, MAX_FORK_ATTRIBUTION_AUTHORITY_EVENTS_V1,
    MAX_FORK_ATTRIBUTION_AUTHORITY_INTERVENTIONS_V1,
    MAX_FORK_ATTRIBUTION_AUTHORITY_PAYLOAD_BYTES_V1, MAX_FORK_ATTRIBUTION_ISSUER_BYTES_V1,
    MAX_FORK_ATTRIBUTION_ISSUER_ID_BYTES_V1, MAX_FORK_ATTRIBUTION_ISSUER_POLICY_BYTES_V1,
    MAX_FORK_ATTRIBUTION_ISSUER_POLICY_ENTRIES_V1, MAX_FORK_EVENT_EVIDENCE_BYTES_V1,
    MAX_FORK_MANIFEST_INTERVENTIONS_V1, MAX_FORK_PUBLICATION_ARTIFACT_BYTES_V1,
    MAX_FORK_PUBLICATION_BINDING_BYTES_V1, MAX_FORK_PUBLICATION_OPERATION_BYTES_V1,
    MAX_FORK_PUBLICATION_RECEIPT_BYTES_V1, MAX_FORK_REPRO_MANIFEST_BYTES_V1,
    MAX_FORK_TIMELINE_IMPORT_BYTES_V1, MAX_FORK_TIMELINE_IMPORT_NAME_BYTES_V1,
    MAX_IMPORTED_FORK_ATTRIBUTION_ADMISSION_BYTES_V1, MAX_IMPORTED_KEY_RECORD_BYTES_V1,
    MAX_IMPORTED_KEY_TOMBSTONE_BYTES_V1, MAX_IMPORTED_PRINCIPAL_OWNER_BINDING_BYTES_V1,
    MAX_SIGNED_FORK_REPRO_MANIFEST_BYTES_V1,
};
pub use fork_authentication::{
    AuthenticatedPrincipalRecordV1, ForkAuthenticationAdapterPolicyV1, ForkAuthenticationPolicyV1,
};
pub use fork_event_provenance::{
    EventOriginRecordInputV1, EventOriginRecordV1, ForkAppendOperationInputV1,
    ForkAppendOperationV1, ForkAppendSourceIdentityV1, ForkClassifiedEventV1,
    ForkClassifiedProvenanceV1, ForkClassifierRegistrationInputV1, ForkClassifierRegistrationV1,
    ForkClassifierSourceInputV1, ForkClassifierSourceV1, ForkClassifierTableInputV1,
    ForkClassifierTableV1, ForkEventAppendRequestV1, ForkEventClassificationV1,
    ForkEventClassifierV1, ForkEventOriginKindV1, ForkEventProvenanceErrorV1,
    ForkEventSourceDescriptorV1, ForkEventSourceV1, ForkExternalInputRouteV1,
    ForkInterventionAdmissionInputV1, ForkInterventionAdmissionV1,
    MAX_EVENT_ORIGIN_RECORD_BYTES_V1, MAX_FORK_EVENT_APPEND_OPERATION_BYTES_V1,
    MAX_FORK_EVENT_APPEND_PAYLOAD_BYTES_V1, MAX_FORK_EVENT_CLASSIFIER_REGISTRATION_BYTES_V1,
    MAX_FORK_EVENT_CLASSIFIER_ROUTES_V1, MAX_FORK_EVENT_CLASSIFIER_TABLE_BYTES_V1,
    MAX_FORK_EVENT_REGISTRAR_BYTES_V1, MAX_FORK_EVENT_SOURCE_ROUTE_BYTES_V1,
    MAX_FORK_EVENT_TYPE_BYTES_V1, MAX_FORK_INTERVENTION_ADMISSION_BYTES_V1,
};
pub use gateway_mode_binding::{
    commit_epoch_for_append_v1, GatewayModeBindPermitV1, GatewayModeBindingErrorV1,
    GatewayModeBindingHistoryEntryV1, GatewayModeBindingHostV1, GatewayModeBindingKindV1,
    GatewayModeBindingPortV1, GatewayModeBindingRecordV1, GatewayModeMigrationPermitV1,
    GatewayModeProfileRefV1, GatewayModeRotationPermitV1, MAX_GATEWAY_MODE_PROFILE_ID_BYTES,
};
pub use gateway_revision::{
    admit_gateway_revision_v1, ensure_gateway_revision_capacity_v1,
    gateway_revision_erasure_keys_v1, gateway_revision_mode_v1, replay_gateway_revision_v1,
    GatewayRevisionBlindV1, GatewayRevisionCommitV1, GatewayRevisionDraftV1,
    GatewayRevisionErasureHostV1, GatewayRevisionErasurePermitV1, GatewayRevisionErrorV1,
    GatewayRevisionIdempotencyV1, GatewayRevisionKeyV1, GatewayRevisionKindV1,
    GatewayRevisionPortV1, GatewayRevisionRecordV1, GatewayRevisionStateV1,
    GatewayRevisionTombstoneV1, ERASED_GATEWAY_REVISION_REQUEST_DIGEST,
    GATEWAY_REVISION_ERASURE_MAX_V1, MAX_GATEWAY_REVISION_CONTENT_BYTES,
};
pub use geo_access::{is_geographic_event_type, GEOGRAPHIC_CELL_EVENT_TYPE, GEOGRAPHIC_EVENT_TYPE};
pub use geo_admission::{GeoLocationAdmissionFenceV1, GEO_LOCATION_V1_RESOLUTION};
pub use geo_cell_admission::{
    hash_admission_consent_record_bytes, hash_admission_snapshot_bytes, AdmissionConsentRecordV1,
    AdmissionEntitlementDraftV1, AdmissionEntitlementSnapshotV1, AdmissionSnapshotHash,
    AdmissionSnapshotId, AdmissionSnapshotLinkageV1, ConsentRecordHash, GeoCellAdmissionFenceV1,
    GeoCellAdmissionInputV1, GeoCellAdmissionRequestV1, GeoCellObservationPolicyVersion,
    GeographicAdmissionAdmin, GeographicAdmissionConsentResolver, GeographicAdmissionFingerprintV1,
    GeographicAdmissionIntentV1, GeographicAdmissionOutcome, GeographicAdmissionStore,
    GeographicObservationV1, GeographicReplayEvidenceV1, GeographicReplayVerifier,
    SourceTimeBucket, ValidatedGeoCellV1, ValidatedGeographicAdmissionV1,
};
pub use hasher::Hasher;
pub use host_timeline_scope::{
    select_subject_timeline_scope, HostTimelineReadPermitV1, HostTimelineScopeRowV1,
};
pub use ids::{CorrelationId, EntityId, EventId, PluginId, RelationshipId, TimelineId};
pub use key_registry::{
    deletion_receipt, KeyDestructionBeginOutcomeV1, KeyDestructionOutcomeV1, KeyDestructionPortV1,
    KeyDestructionRequestV1, KeyIdentityV1, KeyRecordV1, KeyRegistrationOutcomeV1,
    KeyRegistrationV1, KeyRegistryEncryptionPortV1, KeyRegistryErrorV1,
    KeyRegistryHistoricalDecryptionPortV1, KeyRegistryPortV1, KeyRegistryReadErrorV1,
    KeyRegistryReadGuardV1, KeyRegistryReadRefusedV1, KeyRegistryReadWorkV1,
    KeyRegistrySigningPortV1, KeyRegistryStateV1, KeyRoleV1, KeyTombstoneV1, OwnerIdV1,
    RESERVED_OWNER_PROCESS_OWNER_ID,
};
pub use manifest::{
    checked_repro_manifest_input_len, AdapterRecord, ReproManifest, ReproManifestError,
    MAX_REPRO_MANIFEST_ADAPTER_RECORDS, MAX_REPRO_MANIFEST_INPUT_BYTES,
};
pub use owntracks_enrollment::{
    OwnTracksEnrollmentRequestV1, OwnTracksEnrollmentStateV1, OwnTracksEnrollmentStatusV1,
    OwnTracksEnrollmentStatusViewV1, OwnTracksEnrollmentStore,
};
pub use owntracks_ingress::{
    OwnTracksIngressInputV1, OwnTracksIngressRateKeyV1, OwnTracksIngressStore,
    PreparedOwnTracksIngressV1,
};
pub use pipeline::{
    pipeline_draft_vector_digest_v1, CommittedPipelineEventV1, PipelineAdmissionBasisDraftV1,
    PipelineAdmissionBasisV1, PipelineAttemptDraftV1, PipelineAttemptIdV1, PipelineAttemptV1,
    PipelineCommitReceiptV1, PipelineContractErrorV1, PipelineDraftBatchV1, PipelineEvidenceRefV1,
    PipelineIngressV1, PipelineObservationAnchorV1, PipelineOutcomeKindV1, PipelineOutcomeV1,
    PipelinePreconditionV1, PipelineSecurityRevisionsDraftV1, PipelineSecurityRevisionsV1,
    TentativePipelineResultV1, MAX_PIPELINE_DRAFTS_PER_BATCH, MAX_PIPELINE_DRAFT_BATCH_BYTES,
    PIPELINE_CONTRACT_VERSION_V1,
};
pub use pipeline_admission::{
    pipeline_authority_revision_v1, pipeline_delegation_revision_v1, pipeline_erasure_revision_v1,
    PipelineAdmissionFencePublisherV1, PipelineAdmissionFenceV1, PipelineAdmissionPortV1,
    PipelineReceiptLookupV1, PIPELINE_ADMISSION_FENCE_BYTES_V1,
};
pub use pipeline_evidence::{
    PipelineCommitEvidenceV1, PipelineCommittedRangeV1, PipelineProjectionCutV1,
    ScheduledObservationProfileV1,
};
pub use plugin::{
    ActionApprover, ActionRejected, Capability, Plugin, ProposedAction,
    MAX_PROPOSED_ACTION_PAYLOAD_BYTES,
};
pub use recipient_key::{
    recipient_owner_id_from_grantee, RecipientKeyDescriptorErrorV1, RecipientKeyDescriptorV1,
};
pub use state::{Reducer, State, StateRegistry};
pub use store::{
    append_identity_expires_at, checked_append_identity_expires_at, export_timeline,
    export_timeline_cow, export_timeline_own, export_timeline_raw, import_committed_with_rollback,
    import_timeline, import_timeline_with_id, validate_committed_batch, AppendDedupKey,
    AppendDedupScope, AppendIdentity, AppendIntent, AppendOrDuplicateOutcome, EventReadBounds,
    EventStore, PreparedSubjectAppendAuthorizationV1, PurgeOutcome, SeqRange, TimelineExport,
    APPEND_IDENTITY_RETENTION_MICROS,
};
pub use timeline::{Timeline, TimelineMeta, TimelineMode};
pub use timeline_envelope::{
    TimelineEventEnvelopeErrorV1, TimelineEventEnvelopeInputV1, TimelineEventEnvelopeV1,
    TimelineEventVerificationV1, MAX_TIMELINE_EVENT_ENVELOPE_BYTES_V1,
    MAX_TIMELINE_EVENT_PAYLOAD_BYTES_V1,
};
pub use trusted_clock::{
    acknowledge_trusted_clock_overrun, commit_pending_overrun_latch, handoff_checked,
    open_release_guard, reserve_trusted_clock, wall_time_from_epoch_duration,
    wall_time_from_system_time, AuthorizedArtifactUseV1, HandoffTokenV1,
    HostAuthorizationProvenanceV1, ProtectedHandoffTargetV1, ReleaseGuardPortV1,
    StagedProtectedOutputV1, TrustedClockErrorV1, TrustedClockStorePortV1, WaitPhaseV1,
};
pub use world_consumer_set::{
    WorldConsumerSetErrorV1, WorldConsumerSetInputV1, WorldConsumerSetV1, WorldConsumerV1,
    WorldProducerV1, WORLD_CONSUMER_SET_MAX_BYTES, WORLD_CONSUMER_SET_MAX_CONSUMERS,
    WORLD_CONSUMER_SET_MAX_CONSUMER_ID_BYTES, WORLD_CONSUMER_SET_MAX_PRODUCERS_OR_VIEWS,
};
pub use world_dependency_directory::{
    WorldDependencyBranchChildV1, WorldDependencyBranchErrorV1, WorldDependencyBranchInputV1,
    WorldDependencyBranchV1, WorldDependencyKeyV1, MAX_WORLD_DEPENDENCY_DIRECTORY_BYTES_V1,
    MAX_WORLD_DEPENDENCY_DIRECTORY_CHILDREN_V1, MAX_WORLD_DEPENDENCY_DIRECTORY_HEIGHT_V1,
};
pub use world_dependency_packing::{
    check_manifest_policy_seeds_v1, ManifestPolicyLeafExpectationV1, ManifestPolicySeedV1,
    WorldDependencyDirectoryErrorV1, WorldDependencyDirectoryV1,
};
pub use world_history::{
    WorldEventOccurrenceV1, WorldEventPageV1, WorldEventRowInputV1, WorldEventRowV1,
    WorldHistoryBranchInputV1, WorldHistoryBranchV1, WorldHistoryChildRecordRefV1,
    WorldHistoryChildV1, WorldHistoryErrorV1, MAX_WORLD_EVENT_OCCURRENCE_BYTES_V1,
    MAX_WORLD_EVENT_PAGE_BYTES_V1, MAX_WORLD_EVENT_PAGE_ROWS_V1, MAX_WORLD_EVENT_TYPE_BYTES_V1,
    MAX_WORLD_HISTORY_BRANCH_BYTES_V1, MAX_WORLD_HISTORY_BRANCH_CHILDREN_V1,
    MAX_WORLD_HISTORY_HEIGHT_V1,
};
pub use world_key_evidence::{
    resolve_coordinator_key_evidence_v1, CoordinatorKeyEvidenceErrorV1, CoordinatorKeyEvidenceV1,
    CoordinatorSignedReceiptV1, WorldKeyEvidenceErrorV1, WorldKeyEvidenceInputV1,
    WorldKeyEvidenceV1, MAX_WORLD_KEY_EVIDENCE_BYTES_V1,
};
#[cfg(any(test, feature = "test-support"))]
pub use world_key_evidence::{
    test_coordinator_key_evidence, test_coordinator_key_registration,
    test_coordinator_key_registry, TEST_COORDINATOR_OWNER,
};
pub use world_recording_receipt::{
    WorldRecordingReceiptErrorV1, WorldRecordingReceiptInputV1, WorldRecordingReceiptV1,
    MAX_WORLD_RECORDING_RECEIPT_BYTES_V1,
};
#[cfg(feature = "test-support")]
pub use world_replay::WorldReplayClosureAuthorityV1;
pub use world_replay::{
    WorldReplayAdmissionV1, WorldReplayArtifactObservationV1, WorldReplayClosureErrorV1,
    WorldReplayClosureInputV1, WorldReplayClosureV1, MAX_WORLD_REPLAY_ARTIFACTS_V1,
};
pub use world_replay_handle::{
    WorldReplayHandleErrorV1, WorldReplayHandleInputV1, WorldReplayHandleV1,
    MAX_WORLD_REPLAY_HANDLE_BYTES_V1,
};
pub use world_transform::{
    Wgs84PositionV1, WorldCoordinateV1, WorldGeographicEvidenceCapabilityV1,
    WorldOriginReferenceV1, WorldOriginRegistryV1, WorldOriginV1, WorldTransformError,
    WorldTransformV1,
};

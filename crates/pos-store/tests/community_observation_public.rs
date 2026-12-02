//! The pre-Reserve observation materialization preparer (#560 A4b'; ADR-129
//! revision 9, R9.2–R9.7 and R9.10) at its public seam, over the Memory
//! domain: the genesis and full-prefix cuts, the Fork-prefix ownership, the
//! store-side re-checks, the deterministic fold-cost and row bounds, and the
//! stage-2 CPE1 and Observation CPN1.
//!
//! Every expected identity is rebuilt independently with `blake3` and
//! `ciborium` from the ADR formulas and the owner decisions of 2026-11-21
//! (#560).

use std::error::Error as StdError;
use std::sync::Arc;
use std::time::Duration;

use ciborium::Value;
use pos_core::community_lifecycle::{
    community_catalogue_owner_reference_v1, community_observation_materialization_id_v1,
    ArtifactRefV1, CommunityArtifactKindV1, CommunityArtifactOperationV1,
    CommunityArtifactPurposeV1, CommunityAuthorityEvidenceV1, CommunityClockBoundV1,
    CommunityDecisionRowV1, CommunityDurableBackendV1, CommunityDurableProfileInputV1,
    CommunityDurableProfileV1, CommunityEventSourceInputV1, CommunityEventSourceRefV1,
    CommunityEventSourceV1, CommunityInputGroupInputV1, CommunityInputGroupV1,
    CommunityInputIndexV1, CommunityLifecycleErrorV1 as Error, CommunityMaterializationV1,
    CommunityMemberSlotsV1, CommunityNativeNodeInputV1, CommunityNativeNodeKindV1,
    CommunityNativeNodeReferenceV1, CommunityNativeNodeReferencesV1, CommunityNativeNodeV1,
    CommunityObjectBindingV1, CommunityObservationSourceInputV1, CommunityObservationSourceV1,
    CommunityObservationValueInputV1, CommunityObservationValueV1, CommunityOriginalProvenanceV1,
    CommunityPassGraphTermsV1, CommunityProducerBindingV1, CommunityProfileMemberV1,
    CommunityProfileRetentionV1, CommunityProtectionSizesV1, CommunityRecordKindsV1,
    CommunityReducerBindingV1, CommunityScopeBindingV1, CommunitySourceCatalogueV1,
    CommunitySourceSchemaRuleV1, CommunityTypedInputRefV1, CommunityTypedInputRefsV1,
};
use pos_core::store::{EventStore, SeqRange};
use pos_core::{
    ArtifactChildEdgeV1, AuthorityTrustRootSealV1, CanonicalBytes, EntityId,
    ErasureArtifactClassV1, ErasureContainmentGateV1, Event, EventDraft, Hash, Hasher,
    ImplementationKeyV1, Kind, RecordedDependencyClassV1, Seq, TimelineId,
};
use pos_crypto::chain::Blake3Hasher;
use pos_store::community::{
    prepare_community_artifact_batch_v1, prepare_community_observation_v1,
    CommunityArtifactBatchFormV1, CommunityArtifactProtectorV1, CommunityArtifactRecordInputV1,
    CommunityControlBatchInputV1, CommunityMintedObservationV1,
    CommunityObservationAuthorityInputV1, CommunityObservationBatchInputV1,
    CommunityObservationBindingsV1, CommunityObservationConsumerV1, CommunityObservationEventV1,
    CommunityObservationEvidenceInputV1, CommunityObservationEvidenceV1,
    CommunityObservationInstallationV1, CommunityObservationMaterializationInputV1,
    CommunityObservationMaterializationV1, CommunityObservationPassV1,
    CommunityObservationProtectedV1, CommunityObservationRecordsV1,
    CommunityObservationSourceKeyV1, CommunityObservationSourcesV1,
    CommunityObservationStageInputV1, CommunityObservationUnionKeyV1, CommunityProtectedRecordV1,
    CommunityProtectionCohortV1, CommunityRecordEvidenceV1, CommunityRetainedSourceV1,
    CommunityStagedObservationV1, CommunityStagedRecordV1, MemoryCommunityDomainV1,
};
use pos_store::memory::MemoryStore;
use pos_store::MemoryTrustedClockAuthorityV1;
use zeroize::Zeroizing;

type Fallible<T> = Result<T, Box<dyn StdError>>;
type TestResult = Fallible<()>;

const SEAL: AuthorityTrustRootSealV1 = AuthorityTrustRootSealV1::for_composition_root();
const INCARNATION: [u8; 16] = [0x5a; 16];
const GENERATION: [u8; 16] = [0x20; 16];
const RESERVATION: [u8; 16] = [0x30; 16];
const ENCODER: u32 = 0x4f42_0001;
const HORIZON: u64 = 5_000;
const EVENT_TYPE: &str = "world.action";
const RULE: CommunitySourceSchemaRuleV1<'static> = CommunitySourceSchemaRuleV1 {
    event_type: EVENT_TYPE,
    schema_version: 1,
    extractor_rule: "pos.community.native-event",
    extractor_rule_version: 1,
};

const fn hash(byte: u8) -> Hash {
    Hash::from_bytes([byte; 32])
}

/// `H(M, bytes)`: BLAKE3 of `PiglorOS.Community.<M>.v1`, a zero byte and
/// the bytes.
fn adr_h(m: &str, bytes: &[u8]) -> Hash {
    let mut hasher = blake3::Hasher::new();
    hasher.update(format!("PiglorOS.Community.{m}.v1\0").as_bytes());
    hasher.update(bytes);
    Hash::from_bytes(*hasher.finalize().as_bytes())
}

fn encode(value: &Value) -> Fallible<Vec<u8>> {
    let mut out = Vec::new();
    ciborium::ser::into_writer(value, &mut out)?;
    Ok(out)
}

fn bytes(value: &[u8]) -> Value {
    Value::Bytes(value.to_vec())
}

const fn id(timeline: TimelineId) -> [u8; 16] {
    timeline.inner().to_bytes()
}

/// One installed profile and catalogue for every case.
struct Installed<'r> {
    implementation: ImplementationKeyV1,
    rules: Vec<CommunitySourceSchemaRuleV1<'r>>,
}

impl<'r> Installed<'r> {
    fn new(rules: Vec<CommunitySourceSchemaRuleV1<'r>>) -> Fallible<Self> {
        Ok(Self {
            implementation: ImplementationKeyV1::new("plugin-a".into(), "host-v1".into(), hash(3))?,
            rules,
        })
    }

    fn catalogue(&self) -> Fallible<CommunitySourceCatalogueV1<'_>> {
        Ok(CommunitySourceCatalogueV1::new(&self.rules)?)
    }

    fn members(&self) -> Fallible<Vec<CommunityProfileMemberV1<'_>>> {
        Ok(vec![CommunityProfileMemberV1::new(
            "Entry-A_1",
            &self.implementation,
            hash(4),
            hash(5),
            hash(6),
            ArtifactRefV1 {
                schema_id: 0x4353_0001,
                byte_length: 9,
                digest: [7; 32],
            },
            10,
        )?])
    }
}

fn profile<'a>(
    roster: &'a [CommunityProfileMemberV1<'a>],
    catalogue_digest: Hash,
) -> Fallible<CommunityDurableProfileV1<'a>> {
    Ok(CommunityDurableProfileV1::new(
        CommunityDurableProfileInputV1 {
            backend: CommunityDurableBackendV1::RetainedMemory,
            execution_profile_digest: hash(1),
            roster,
            source_catalogue_digest: catalogue_digest,
            authority_catalogue_digest: hash(9),
            retention: CommunityProfileRetentionV1 {
                generation_not_after_micros: HORIZON,
                recovery_window_micros: 1,
                quarantine_not_after_micros: HORIZON,
                metadata_not_after_micros: HORIZON,
                recording_not_after_micros: HORIZON,
            },
        },
    )?)
}

/// A store with a root Timeline of `events` Events and, if `fork_at` is
/// set, a Fork child of it at that cut. The root's Events and chain hashes
/// are read before the store moves into the domain.
struct History {
    domain: MemoryCommunityDomainV1,
    root: TimelineId,
    child: Option<TimelineId>,
    cut: u64,
    events: Vec<Event>,
    chain: Vec<Hash>,
    /// The child's whole logical prefix, its own Events included (empty
    /// without child Events).
    stitched: Vec<Event>,
}

impl History {
    /// The Events visible through `timeline`: the root's, or the child's
    /// inherited prefix.
    fn visible(&self, timeline: TimelineId) -> &[Event] {
        if Some(timeline) == self.child {
            let cut = usize::try_from(self.cut).unwrap_or(0);
            &self.events[..cut.min(self.events.len())]
        } else {
            &self.events
        }
    }
}

fn drafts_of(count: usize, event_type: &str) -> Vec<EventDraft> {
    (0..count)
        .map(|index| {
            EventDraft::new(
                EntityId::new(),
                Kind::new(event_type),
                CanonicalBytes::from_vec(vec![u8::try_from(index % 251).unwrap_or(0)]),
            )
        })
        .collect()
}

fn history(events: usize, event_type: &str, fork_at: Option<u64>) -> Fallible<History> {
    grown_history(events, event_type, (fork_at, 0))
}

/// A root of `events` Events, a child forked at `fork_at` and the Events
/// the child commits itself.
fn grown_history(
    events: usize,
    event_type: &str,
    (fork_at, child_events): (Option<u64>, usize),
) -> Fallible<History> {
    let mut store = MemoryStore::new();
    store.bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open()))?;
    let root = store.create_timeline("root")?.id();
    let drafts = drafts_of(events, event_type);
    if !drafts.is_empty() {
        store.append(root, &drafts)?;
    }
    let child = match fork_at {
        Some(at) => Some(store.fork(root, Seq::from_u64(at), "child")?.id()),
        None => None,
    };
    let stitched = match child {
        Some(child) if child_events > 0 => {
            store.append(child, &drafts_of(child_events, event_type))?;
            let head = store.logical_head(child)?;
            store.read(
                child,
                SeqRange {
                    from: Seq::from_u64(1),
                    to: Some(head),
                },
            )?
        }
        _ => Vec::new(),
    };
    let head = store.logical_head(root)?;
    let stored = if head.as_u64() == 0 {
        Vec::new()
    } else {
        store.read(
            root,
            SeqRange {
                from: Seq::from_u64(1),
                to: Some(head),
            },
        )?
    };
    let chain = (0..=head.as_u64())
        .map(|seq| store.chain_hash_at(root, Seq::from_u64(seq)))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(History {
        domain: MemoryCommunityDomainV1::new(
            store,
            INCARNATION,
            MemoryTrustedClockAuthorityV1::new(),
        )?,
        root,
        child,
        cut: fork_at.unwrap_or(0),
        events: stored,
        chain,
        stitched,
    })
}

const fn consumer(byte: u8, bound: Duration) -> CommunityObservationConsumerV1 {
    CommunityObservationConsumerV1 {
        binding: CommunityReducerBindingV1 {
            consumer_identity_digest: hash(byte),
            schema_digest: hash(0x61),
            reducer_digest: hash(0x62),
            configuration_digest: hash(0x63),
            admission_evidence_digest: hash(0x64),
            minimization_policy_digest: hash(0x65),
        },
        callback_bound: bound,
    }
}

const OBSERVATION: &[u8] = b"observation";

/// The publisher's honest input for `timeline`'s current cut. In these
/// fixtures every Event is committed by the root.
fn honest(history: &History, timeline: TimelineId) -> CommunityObservationMaterializationInputV1 {
    let events = history.visible(timeline);
    let mut scopes = vec![(timeline, hash(0x70))];
    if timeline != history.root && !events.is_empty() {
        scopes.push((history.root, hash(0x71)));
    }
    CommunityObservationMaterializationInputV1 {
        timeline,
        through_seq: events.len() as u64,
        events: events
            .iter()
            .map(|event| CommunityObservationEventV1 {
                owning_timeline: history.root,
                logical_seq: event.seq.as_u64(),
                event_id: event.id.inner().to_bytes(),
                payload_hash: event.payload_hash,
            })
            .collect(),
        consumers: vec![consumer(0x50, Duration::from_millis(1))],
        timeline_scopes: scopes,
        observation_artifact_ref: ArtifactRefV1 {
            schema_id: ENCODER,
            byte_length: OBSERVATION.len() as u64,
            digest: [0x77; 32],
        },
        observation_bytes: Zeroizing::new(OBSERVATION.to_vec()),
    }
}

/// The publisher's input for a child that owns Events after its fork point:
/// the root owns the inherited prefix, the child the rest.
fn honest_stitched(history: &History) -> Fallible<CommunityObservationMaterializationInputV1> {
    let child = history.child.ok_or("a child")?;
    let mut input = honest(history, child);
    input.through_seq = history.stitched.len() as u64;
    input.events = history
        .stitched
        .iter()
        .map(|event| CommunityObservationEventV1 {
            owning_timeline: if event.seq.as_u64() <= history.cut {
                history.root
            } else {
                child
            },
            logical_seq: event.seq.as_u64(),
            event_id: event.id.inner().to_bytes(),
            payload_hash: event.payload_hash,
        })
        .collect();
    Ok(input)
}

const fn pass() -> CommunityObservationPassV1 {
    CommunityObservationPassV1 {
        generation: GENERATION,
        reservation_operation_id: RESERVATION,
    }
}

fn prepare(
    history: &History,
    installed: &Installed<'_>,
    input: CommunityObservationMaterializationInputV1,
) -> Fallible<Result<CommunityObservationSourcesV1, Error>> {
    let catalogue = installed.catalogue()?;
    let members = installed.members()?;
    let profile = profile(&members, catalogue.digest())?;
    Ok(prepare_community_observation_v1(
        &history.domain,
        CommunityObservationInstallationV1 {
            profile: &profile,
            source_catalogue: catalogue,
            observation_schema_id: ENCODER,
        },
        pass(),
        &CommunityObservationMaterializationV1::new(&SEAL, input),
    ))
}

/// One whole-Timeline scope row `[scope_ref, U, owner_ref, lease_ref,
/// not_after]`, rebuilt from the owner decision of 2026-11-21 (#560).
fn scope_row(
    scope: Hash,
    owner_timeline: TimelineId,
    pass_timeline: TimelineId,
    profile: &CommunityDurableProfileV1<'_>,
) -> Fallible<Value> {
    let owner = community_catalogue_owner_reference_v1(pass_timeline, GENERATION)?;
    let retention = encode(&Value::Array(
        [HORIZON, 1, HORIZON, HORIZON]
            .into_iter()
            .map(|value| Value::Integer(value.into()))
            .collect(),
    ))?;
    let lease = adr_h("RetentionPolicy", &retention);
    assert_eq!(profile.retention_policy_digest(), lease);
    Ok(Value::Array(vec![
        bytes(scope.as_bytes()),
        bytes(&id(owner_timeline)),
        bytes(owner.as_bytes()),
        bytes(lease.as_bytes()),
        Value::Integer(HORIZON.into()),
    ]))
}

fn scope_set(rows: Vec<Value>) -> Fallible<Hash> {
    Ok(adr_h("ScopeSet", &encode(&Value::Array(rows))?))
}

const fn bindings<'a>(
    registrations: &'a [Hash],
    authority: &'a [(TimelineId, Hash)],
) -> CommunityObservationBindingsV1<'a> {
    CommunityObservationBindingsV1 {
        store_incarnation: INCARNATION,
        producer_ordinal: 9,
        source_registrations: registrations,
        scope_binding_digest: hash(0x80),
        provenance_digest: hash(0x81),
        source_proof_digest: Hash::zero(),
        authority_rows: authority,
    }
}

fn authority_digest(rows: &[(TimelineId, Hash)]) -> Fallible<Hash> {
    let rows = rows
        .iter()
        .map(|(timeline, request)| {
            Value::Array(vec![bytes(&id(*timeline)), bytes(request.as_bytes())])
        })
        .collect();
    Ok(adr_h("EventSourceAuthority", &encode(&Value::Array(rows))?))
}

#[test]
fn an_empty_timeline_yields_the_genesis_cut_with_one_source_genesis_input() -> TestResult {
    let history = history(0, EVENT_TYPE, None)?;
    let installed = Installed::new(vec![RULE])?;
    assert_eq!(history.chain[0], Blake3Hasher.genesis_hash());
    let sources = prepare(&history, &installed, honest(&history, history.root))??;
    assert_eq!(sources.event_sources().count(), 0);
    assert_eq!(sources.owning_timelines(), [history.root]);
    let value = CommunityObservationValueV1::from_canonical_cbor(sources.observation_value())?;
    assert_eq!(value.as_input().observation_bytes, OBSERVATION);
    assert_eq!(value.digest(), sources.observation_value_digest());
    let authority = [(history.root, hash(0x90))];
    let records = finished(&sources, bindings(&[], &authority))?;
    let proof = CommunityObservationSourceV1::from_canonical_cbor(&records.source_proof)?;
    assert_eq!(proof.from_seq(), 0);
    assert_eq!(proof.as_input().through_seq, 0);
    assert!(proof.as_input().event_rows.is_empty());
    assert_eq!(proof.as_input().scope_union_digest, scope_set(Vec::new())?);
    assert_eq!(
        proof.as_input().authority_request_digest,
        authority_digest(&authority)?
    );
    assert_eq!(proof.as_input().observation_value_digest, value.digest());
    assert_eq!(
        records.source_proof_digest,
        adr_h("CPE1", &records.source_proof)
    );
    assert!(records.input_groups.is_empty());
    let node = CommunityNativeNodeV1::from_canonical_cbor(&records.observation_node)?;
    assert!(node.as_input().kind == CommunityNativeNodeKindV1::Observation);
    assert_eq!(node.as_input().content.record_magic, *b"COV1");
    assert_eq!(
        node.as_input().authorization_digest,
        authority_digest(&authority)?
    );
    let CommunityInputIndexV1::Direct(inputs) = node.as_input().input_index else {
        return Err("direct".into());
    };
    let inputs: Vec<_> = inputs.iter().collect::<Result<_, _>>()?;
    assert!(
        inputs
            == [CommunityTypedInputRefV1::SourceGenesis {
                timeline: history.root,
                genesis_chain_hash: history.chain[0],
            }]
    );
    assert!(records.observation_reference == node.reference());
    Ok(())
}

#[test]
fn a_full_prefix_mints_one_exact_ces1_per_event_and_the_cpe1_rows() -> TestResult {
    let history = history(3, EVENT_TYPE, None)?;
    let root = history.root;
    let installed = Installed::new(vec![RULE])?;
    let catalogue = installed.catalogue()?;
    let members = installed.members()?;
    let profile = profile(&members, catalogue.digest())?;
    let sources = prepare(&history, &installed, honest(&history, root))??;
    let stored = &history.events;
    let row = scope_row(hash(0x70), root, root, &profile)?;
    let scope = scope_set(vec![row])?;
    let owner = community_catalogue_owner_reference_v1(root, GENERATION)?;
    let ces1: Vec<Vec<u8>> = sources.event_sources().map(<[u8]>::to_vec).collect();
    assert_eq!(ces1.len(), 3);
    for (bytes, event) in ces1.iter().zip(stored) {
        let source = CommunityEventSourceV1::from_canonical_cbor(bytes)?;
        let fields = source.as_input();
        assert_eq!(fields.timeline, root);
        assert_eq!(fields.logical_seq, event.seq.as_u64());
        assert_eq!(fields.event_id, event.id.inner().to_bytes());
        assert_eq!(fields.payload_hash, event.payload_hash);
        assert_eq!(
            fields.event_envelope_digest,
            history.chain[usize::try_from(event.seq.as_u64())?]
        );
        assert_eq!(fields.owner_reference, owner);
        assert_eq!(fields.source_scope_binding_digest, scope);
        assert_eq!(fields.source_schema_rule, RULE);
        assert!(fields.required_key_dependencies.is_empty());
        assert_eq!(fields.admitted_policy_digest, catalogue.digest());
        assert_eq!(fields.evidence_not_after_micros, HORIZON);
    }
    let registrations = [hash(0xa1), hash(0xa2), hash(0xa3)];
    let authority = [(root, hash(0x90))];
    let records = finished(&sources, bindings(&registrations, &authority))?;
    let proof = CommunityObservationSourceV1::from_canonical_cbor(&records.source_proof)?;
    let input = proof.as_input();
    assert_eq!((proof.from_seq(), input.through_seq), (1, 3));
    assert_eq!(input.scope_union_digest, scope);
    for ((row, registration), bytes) in input.event_rows.iter().zip(registrations).zip(&ces1) {
        assert_eq!(row.source.artifact_digest, adr_h("CES1", bytes));
        assert_eq!(row.source.registration_address, registration);
        assert_eq!(row.source.owner_reference, owner);
        assert_eq!(row.source.source_scope_binding_digest, scope);
    }
    let consumers = encode(&Value::Array(vec![bytes(hash(0x50).as_bytes())]))?;
    assert_eq!(
        proof.recorded_consumer_set_digest(),
        adr_h("RecordedConsumerSet", &consumers)
    );
    let node = CommunityNativeNodeV1::from_canonical_cbor(&records.observation_node)?;
    let CommunityInputIndexV1::Direct(inputs) = node.as_input().input_index else {
        return Err("direct".into());
    };
    assert_eq!(inputs.len(), 3);
    Ok(())
}

#[test]
fn a_fork_child_names_parent_owned_sources_and_needs_both_scopes() -> TestResult {
    let history = history(2, EVENT_TYPE, Some(2))?;
    let child = history.child.ok_or("child")?;
    let installed = Installed::new(vec![RULE])?;
    let sources = prepare(&history, &installed, honest(&history, child))??;
    for bytes in sources.event_sources() {
        assert_eq!(
            CommunityEventSourceV1::from_canonical_cbor(bytes)?
                .as_input()
                .timeline,
            history.root
        );
    }
    let mut owners = vec![history.root, child];
    owners.sort_by_key(|timeline| id(*timeline));
    assert_eq!(sources.owning_timelines(), owners.as_slice());
    let authority: Vec<_> = owners.iter().map(|owner| (*owner, hash(0x90))).collect();
    let records = finished(&sources, bindings(&[hash(1), hash(2)], &authority))?;
    let proof = CommunityObservationSourceV1::from_canonical_cbor(&records.source_proof)?;
    assert_eq!(
        proof.as_input().authority_request_digest,
        authority_digest(&authority)?
    );
    assert_eq!(
        sources
            .finish(bindings(&[hash(1), hash(2)], &authority[..1]))
            .err(),
        Some(Error::InvalidBinding)
    );
    for edit in [
        |input: &mut CommunityObservationMaterializationInputV1| {
            input.timeline_scopes.pop();
        },
        |input: &mut CommunityObservationMaterializationInputV1| {
            input.timeline_scopes.push((TimelineId::new(), hash(0x72)));
        },
        |input: &mut CommunityObservationMaterializationInputV1| {
            let first = input.timeline_scopes[0];
            input.timeline_scopes.push(first);
        },
        |input: &mut CommunityObservationMaterializationInputV1| {
            input.timeline_scopes[0].1 = Hash::zero();
        },
        |input: &mut CommunityObservationMaterializationInputV1| {
            input.events[0].owning_timeline = input.timeline;
        },
    ] {
        let mut input = honest(&history, child);
        edit(&mut input);
        assert_eq!(
            prepare(&history, &installed, input)?.err(),
            Some(Error::EvidenceUnavailable)
        );
    }
    Ok(())
}

#[test]
fn every_row_head_catalogue_and_encoder_mismatch_refuses_with_12() -> TestResult {
    type Edit = fn(&mut CommunityObservationMaterializationInputV1);
    let history = history(3, EVENT_TYPE, None)?;
    let root = history.root;
    let installed = Installed::new(vec![RULE])?;
    let edits: [Edit; 7] = [
        |input| input.events[1].payload_hash = hash(0xee),
        |input| input.events[1].event_id = [0xee; 16],
        |input| input.events[1].logical_seq = 3,
        |input| input.events.swap(0, 1),
        |input| {
            input.events.pop();
        },
        |input| {
            input.through_seq = 2;
            input.events.pop();
        },
        |input| input.observation_artifact_ref.schema_id = ENCODER + 1,
    ];
    for edit in edits {
        let mut input = honest(&history, root);
        edit(&mut input);
        assert_eq!(
            prepare(&history, &installed, input)?.err(),
            Some(Error::EvidenceUnavailable)
        );
    }
    // An Event type the catalogue does not pin, and a pinned row whose
    // extractor rule is not the V1 native-event rule.
    for rules in [
        vec![CommunitySourceSchemaRuleV1 {
            schema_version: 2,
            ..RULE
        }],
        vec![CommunitySourceSchemaRuleV1 {
            extractor_rule_version: 2,
            ..RULE
        }],
        vec![CommunitySourceSchemaRuleV1 {
            extractor_rule: "pos.community.other",
            ..RULE
        }],
    ] {
        let other = Installed::new(rules)?;
        assert_eq!(
            prepare(&history, &other, honest(&history, root))?.err(),
            Some(Error::EvidenceUnavailable)
        );
    }
    // A catalogue that is not the CDP1-pinned one.
    let catalogue = installed.catalogue()?;
    let members = installed.members()?;
    let foreign = profile(&members, hash(0x99))?;
    assert_eq!(
        prepare_community_observation_v1(
            &history.domain,
            CommunityObservationInstallationV1 {
                profile: &foreign,
                source_catalogue: catalogue,
                observation_schema_id: ENCODER,
            },
            pass(),
            &CommunityObservationMaterializationV1::new(&SEAL, honest(&history, root)),
        )
        .err(),
        Some(Error::EvidenceUnavailable)
    );
    // An unknown Timeline.
    let mut input = honest(&history, root);
    input.timeline = TimelineId::new();
    assert_eq!(
        prepare(&history, &installed, input)?.err(),
        Some(Error::EvidenceUnavailable)
    );
    Ok(())
}

#[test]
fn the_fold_cost_and_row_bounds_refuse_with_14_before_any_recheck() -> TestResult {
    let history = history(0, EVENT_TYPE, None)?;
    let installed = Installed::new(vec![RULE])?;
    let at = |through_seq: u64,
              consumers: Vec<CommunityObservationConsumerV1>|
     -> Fallible<Option<Error>> {
        let mut input = honest(&history, history.root);
        input.through_seq = through_seq;
        input.consumers = consumers;
        Ok(prepare(&history, &installed, input)?.err())
    };
    // One consumer at 10 ms: 1,199 Events fit 12 s exactly and reach the
    // re-check (12); 1,200 exceed it (14). I83.
    let ten = vec![consumer(0x50, Duration::from_millis(10))];
    assert_eq!(at(1_199, ten.clone())?, Some(Error::EvidenceUnavailable));
    assert_eq!(at(1_200, ten)?, Some(Error::CapacityExhausted));
    // 64 consumers at 250 ms exceed the budget even for an empty cut.
    let many: Vec<_> = (0..64)
        .map(|byte| consumer(byte, Duration::from_millis(250)))
        .collect();
    assert_eq!(at(0, many)?, Some(Error::CapacityExhausted));
    // 4,096 rows reach the re-check; 4,097 are refused (I63).
    let free = vec![consumer(0x50, Duration::from_nanos(1))];
    assert_eq!(at(4_096, free.clone())?, Some(Error::EvidenceUnavailable));
    assert_eq!(at(4_097, free)?, Some(Error::CapacityExhausted));
    Ok(())
}

#[test]
fn a_prefix_over_256_events_groups_its_inputs_by_input_index_nodes() -> TestResult {
    let history = history(300, EVENT_TYPE, None)?;
    let installed = Installed::new(vec![RULE])?;
    let mut input = honest(&history, history.root);
    input.consumers = vec![consumer(0x50, Duration::from_micros(1))];
    let sources = prepare(&history, &installed, input)??;
    let registrations: Vec<Hash> = (1..=300_u16)
        .map(|index| {
            let mut bytes = [0xab; 32];
            bytes[..2].copy_from_slice(&index.to_be_bytes());
            Hash::from_bytes(bytes)
        })
        .collect();
    let authority = [(history.root, hash(0x90))];
    let records = finished(&sources, bindings(&registrations, &authority))?;
    assert_eq!(records.input_groups.len(), 2);
    for (ordinal, minted) in (0_u32..).zip(&records.input_groups) {
        let node = CommunityNativeNodeV1::from_canonical_cbor(&minted.node)?;
        assert!(node.as_input().kind == CommunityNativeNodeKindV1::InputIndex);
        assert_eq!(node.as_input().node_ordinal, ordinal);
    }
    let node = CommunityNativeNodeV1::from_canonical_cbor(&records.observation_node)?;
    assert_eq!(node.as_input().node_ordinal, 2);
    let CommunityInputIndexV1::Grouped {
        total_leaf_count, ..
    } = node.as_input().input_index
    else {
        return Err("grouped".into());
    };
    assert_eq!(total_leaf_count, 300);
    assert_eq!(
        sources
            .finish(bindings(&registrations[1..], &authority))
            .err(),
        Some(Error::InvalidBinding)
    );
    Ok(())
}

#[test]
fn stage_inputs_that_cannot_mint_their_records_are_refused() -> TestResult {
    let history = history(1, EVENT_TYPE, None)?;
    let installed = Installed::new(vec![RULE])?;
    // A COV1 reference whose length is not the payload's.
    let mut input = honest(&history, history.root);
    input.observation_artifact_ref.byte_length += 1;
    assert_eq!(
        prepare(&history, &installed, input)?.err(),
        Some(Error::InvalidBinding)
    );
    // A zero reservation cannot derive M_id.
    let catalogue = installed.catalogue()?;
    let members = installed.members()?;
    let profile = profile(&members, catalogue.digest())?;
    let installation = CommunityObservationInstallationV1 {
        profile: &profile,
        source_catalogue: catalogue,
        observation_schema_id: ENCODER,
    };
    assert_eq!(
        prepare_community_observation_v1(
            &history.domain,
            installation,
            CommunityObservationPassV1 {
                generation: GENERATION,
                reservation_operation_id: [0; 16],
            },
            &CommunityObservationMaterializationV1::new(&SEAL, honest(&history, history.root)),
        )
        .err(),
        Some(Error::InvalidBinding)
    );
    let sources = prepare(&history, &installed, honest(&history, history.root))??;
    // A zero `read` request digest, and a zero CES1 registration address.
    assert_eq!(
        sources
            .finish(bindings(&[hash(1)], &[(history.root, Hash::zero())]))
            .err(),
        Some(Error::InvalidBinding)
    );
    assert_eq!(
        sources
            .finish(bindings(&[Hash::zero()], &[(history.root, hash(0x90))]))
            .err(),
        Some(Error::InvalidBinding)
    );
    // A zero CSB1 digest refuses the Observation CPN1.
    let registrations = [hash(1)];
    let authority = [(history.root, hash(0x90))];
    let mut zero_scope = bindings(&registrations, &authority);
    zero_scope.scope_binding_digest = Hash::zero();
    assert_eq!(
        finished(&sources, zero_scope).err(),
        Some(Error::InvalidBinding)
    );
    assert_eq!(
        sources.operation_id(),
        community_observation_materialization_id_v1(history.root, RESERVATION)?
    );
    Ok(())
}

#[test]
fn the_sealed_consumer_list_must_be_an_admitted_set_before_its_cost_is_trusted() -> TestResult {
    let history = history(0, EVENT_TYPE, None)?;
    let installed = Installed::new(vec![RULE])?;
    let with = |through_seq: u64,
                consumers: Vec<CommunityObservationConsumerV1>|
     -> Fallible<Option<Error>> {
        let mut input = honest(&history, history.root);
        input.through_seq = through_seq;
        input.consumers = consumers;
        Ok(prepare(&history, &installed, input)?.err())
    };
    let max = Duration::from_millis(250);
    let one_ns = Duration::from_nanos(1);
    // 250 ms is the admitted maximum; one nanosecond over, a zero bound, no
    // consumer, 65 consumers, and an unsorted or repeated list are refused.
    assert_eq!(with(0, vec![consumer(0x50, max)])?, None);
    for consumers in [
        vec![consumer(0x50, max + one_ns)],
        vec![consumer(0x50, Duration::ZERO)],
        Vec::new(),
        (0..65).map(|byte| consumer(byte, one_ns)).collect(),
        vec![consumer(0x52, one_ns), consumer(0x51, one_ns)],
        vec![consumer(0x51, one_ns), consumer(0x51, one_ns)],
    ] {
        assert_eq!(with(0, consumers)?, Some(Error::EvidenceUnavailable));
    }
    let sixty_four: Vec<_> = (0..64).map(|byte| consumer(byte, one_ns)).collect();
    assert_eq!(with(0, sixty_four)?, None);
    // The cost rounds up to whole microseconds: 1,200 callbacks of
    // 10 ms + 1 ns exceed 12 s, though each bound floors to 10,000 µs.
    assert_eq!(
        with(
            1_199,
            vec![consumer(0x50, Duration::from_millis(10) + one_ns)]
        )?,
        Some(Error::CapacityExhausted)
    );
    // A sub-microsecond bound still costs at least one microsecond in total.
    assert_eq!(with(0, vec![consumer(0x50, one_ns)])?, None);
    Ok(())
}

/// A store whose root holds one Event of `event_type` and `payload` bytes.
fn single(event_type: &str, payload: usize) -> Fallible<History> {
    let mut store = MemoryStore::new();
    store.bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open()))?;
    let root = store.create_timeline("root")?.id();
    let events = store.append(
        root,
        &[EventDraft::new(
            EntityId::new(),
            Kind::new(event_type),
            CanonicalBytes::from_vec(vec![7; payload]),
        )],
    )?;
    Ok(History {
        domain: MemoryCommunityDomainV1::new(
            store,
            INCARNATION,
            MemoryTrustedClockAuthorityV1::new(),
        )?,
        root,
        child: None,
        cut: 0,
        events,
        chain: Vec::new(),
        stitched: Vec::new(),
    })
}

#[test]
fn history_reads_are_bounded_by_the_owner_read_bounds_and_fork_depth() -> TestResult {
    // Owner 2026-11-21 (#560): a 1 MiB payload per Event, a 128-byte Event
    // type and a Fork depth of 64.
    let installed = Installed::new(vec![RULE])?;
    let exact = single(EVENT_TYPE, 1 << 20)?;
    assert!(prepare(&exact, &installed, honest(&exact, exact.root))?.is_ok());
    let over = single(EVENT_TYPE, (1 << 20) + 1)?;
    assert_eq!(
        prepare(&over, &installed, honest(&over, over.root))?.err(),
        Some(Error::CapacityExhausted)
    );
    let long_text = "t".repeat(128);
    let long = long_text.as_str();
    let long_rule = Installed::new(vec![CommunitySourceSchemaRuleV1 {
        event_type: long,
        ..RULE
    }])?;
    let at_limit = single(long, 1)?;
    assert!(prepare(&at_limit, &long_rule, honest(&at_limit, at_limit.root))?.is_ok());
    let too_long = single(&"t".repeat(129), 1)?;
    assert_eq!(
        prepare(&too_long, &installed, honest(&too_long, too_long.root))?.err(),
        Some(Error::EvidenceUnavailable)
    );
    // 64 nested Forks are read; a 65th is refused before reading.
    let mut store = MemoryStore::new();
    store.bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open()))?;
    let root = store.create_timeline("root")?.id();
    let mut chain = vec![root];
    for depth in 1..=65 {
        let parent = chain[chain.len() - 1];
        chain.push(
            store
                .fork(parent, Seq::ZERO, &format!("fork-{depth}"))?
                .id(),
        );
    }
    let deep = History {
        domain: MemoryCommunityDomainV1::new(
            store,
            INCARNATION,
            MemoryTrustedClockAuthorityV1::new(),
        )?,
        root,
        child: None,
        cut: 0,
        events: Vec::new(),
        chain: Vec::new(),
        stitched: Vec::new(),
    };
    assert!(prepare(&deep, &installed, honest(&deep, chain[64]))?.is_ok());
    assert_eq!(
        prepare(&deep, &installed, honest(&deep, chain[65]))?.err(),
        Some(Error::EvidenceUnavailable)
    );
    Ok(())
}

#[test]
fn an_empty_fork_child_names_its_fork_chain_root_genesis() -> TestResult {
    let history = history(0, EVENT_TYPE, Some(0))?;
    let child = history.child.ok_or("child")?;
    let installed = Installed::new(vec![RULE])?;
    let sources = prepare(&history, &installed, honest(&history, child))??;
    assert_eq!(sources.owning_timelines(), [child]);
    let authority = [(child, hash(0x90))];
    let records = finished(&sources, bindings(&[], &authority))?;
    let node = CommunityNativeNodeV1::from_canonical_cbor(&records.observation_node)?;
    let CommunityInputIndexV1::Direct(inputs) = node.as_input().input_index else {
        return Err("direct".into());
    };
    let inputs: Vec<_> = inputs.iter().collect::<Result<_, _>>()?;
    assert!(
        inputs
            == [CommunityTypedInputRefV1::SourceGenesis {
                timeline: history.root,
                genesis_chain_hash: Blake3Hasher.genesis_hash(),
            }]
    );
    // The root, which owns no Event of the empty cut, needs no scope ref.
    let mut extra = honest(&history, child);
    extra.timeline_scopes.push((history.root, hash(0x71)));
    assert_eq!(
        prepare(&history, &installed, extra)?.err(),
        Some(Error::EvidenceUnavailable)
    );
    Ok(())
}

#[test]
fn quote_terms_measure_the_minted_records_at_the_widest_producer_ordinal() -> TestResult {
    // Revision 10, R10.3(3) and (5): the Observation row's nodes, edges and
    // bytes, derived from the decoded stage-2 records minted at the widest
    // producer ordinal, not from the row formula. Revision 11, R11.1(4),
    // R11.2(4), R11.3(3) and R11.4(2): its closure records, cohort keys and
    // scope rows. Revision 13, R13.1(3): its ARD1 rows.
    let installed = Installed::new(vec![RULE])?;
    for events in [0, 1, 300] {
        let history = history(events, EVENT_TYPE, None)?;
        let mut input = honest(&history, history.root);
        input.consumers = vec![consumer(0x50, Duration::from_micros(1))];
        let sources = prepare(&history, &installed, input)??;
        let registrations = vec![hash(0xcc); events];
        let authority = [(history.root, hash(0x90))];
        let mut widest = bindings(&registrations, &authority);
        widest.producer_ordinal = u64::MAX;
        let records = finished(&sources, widest)?;
        let observation = CommunityNativeNodeV1::from_canonical_cbor(&records.observation_node)?;
        assert_eq!(observation.as_input().producer_ordinal, u64::MAX);
        // Each node's input count, from its decoded input index.
        let inputs = |node: &CommunityNativeNodeV1<'_>| match node.as_input().input_index {
            CommunityInputIndexV1::Direct(inputs) => inputs.len() as u64,
            CommunityInputIndexV1::Grouped { groups, .. } => groups.len() as u64,
            CommunityInputIndexV1::Empty => 0,
        };
        let mut nodes = 1;
        let mut edges = inputs(&observation);
        let mut leaves = Vec::new();
        for minted in &records.input_groups {
            let node = CommunityNativeNodeV1::from_canonical_cbor(&minted.node)?;
            nodes += 1;
            edges += inputs(&node);
            leaves.push(inputs(&node));
        }
        let bytes = sources.event_sources().map(<[u8]>::len).sum::<usize>()
            + sources.observation_value().len()
            + records.source_proof.len()
            + records
                .input_groups
                .iter()
                .map(|minted| minted.group.len() + minted.node.len())
                .sum::<usize>()
            + records.observation_node.len();
        let sizes = CommunityProtectionSizesV1::new(history.root, GENERATION)?;
        for retain in [false, true] {
            let quote = sources.quote_terms(&sizes, |_| retain)?;
            let terms = quote.observation;
            assert_eq!(terms.terms.nodes, nodes);
            assert_eq!(terms.terms.edges, edges);
            assert_eq!(terms.terms.bytes, bytes as u64);
            assert_eq!(terms.node_ordinal, observation.as_input().node_ordinal);
            // Closure records: new CES1s and the COV1 with no children, the
            // Observation CPN1 → COV1 and its inputs (a genesis ref has no
            // registration), and each group pair → its CIB1 and leaves.
            let mut expected = CommunityPassGraphTermsV1::default();
            if !retain {
                for source in sources.event_sources() {
                    expected = expected.plus(sizes.record(source.len() as u64, 0));
                }
            }
            expected = expected.plus(sizes.record(sources.observation_value().len() as u64, 0));
            let registered = if events == 0 { 0 } else { inputs(&observation) };
            expected =
                expected.plus(sizes.record(records.observation_node.len() as u64, 1 + registered));
            for (minted, leaves) in records.input_groups.iter().zip(&leaves) {
                expected = expected
                    .plus(sizes.record(minted.group.len() as u64, 0))
                    .plus(sizes.record(minted.node.len() as u64, 1 + leaves));
            }
            // One CES1 cohort key when a CES1 is new, and always the union
            // cohort key: the metadata key makes 2 + cohorts.
            let cohorts = u64::from(!retain && events > 0);
            expected.keys = 1 + cohorts;
            assert_eq!(quote.graph, expected);
            assert_eq!(quote.keys, 2 + cohorts);
            // Revision 13, R13.1(3) and R13.3: the ARD1 rows are the new
            // CES1s, the COV1, the Observation CPN1, each CIB1 and its
            // InputIndex CPN1, and the CPE1: E + 3 + 2g when minted fresh.
            let fresh = if retain { 0 } else { events as u64 };
            let groups = records.input_groups.len() as u64;
            assert_eq!(quote.erasure_rows, fresh + 3 + 2 * groups);
            let scope: Vec<_> = quote.scope.iter().map(|row| row.source_timeline).collect();
            if events == 0 {
                assert!(scope.is_empty());
            } else {
                assert_eq!(scope, [history.root]);
            }
        }
    }
    Ok(())
}

/// A CES1 an earlier materialization holds, named by its logical digest.
fn held(
    sources: &CommunityObservationSourcesV1,
    index: usize,
) -> Fallible<CommunityRetainedSourceV1> {
    let digest = sources
        .event_sources()
        .nth(index)
        .map(|bytes| adr_h("CES1", bytes))
        .ok_or("a row")?;
    Ok(CommunityRetainedSourceV1 {
        digest,
        edge: edge(digest, hash(0xd0)),
        owner_reference: hash(0xd1),
        source_scope_binding_digest: hash(0xd2),
        evidence_not_after_micros: u64::MAX,
    })
}

/// The stage-1 sources, stage-2 records and token of `input`, with the CES1
/// rows at `retained` held by an earlier materialization.
fn minted_token_of(
    history: &History,
    input: CommunityObservationMaterializationInputV1,
    retained: &[usize],
) -> Fallible<(
    CommunityObservationSourcesV1,
    CommunityObservationRecordsV1,
    CommunityMintedObservationV1,
)> {
    let installed = Installed::new(vec![RULE])?;
    let rows = input.events.len();
    let sources = prepare(history, &installed, input)??;
    let registrations = vec![hash(0xcc); rows];
    let authority: Vec<_> = sources
        .owning_timelines()
        .iter()
        .map(|owner| (*owner, hash(0x90)))
        .collect();
    let records = finished(&sources, bindings(&registrations, &authority))?;
    let sizes = CommunityProtectionSizesV1::new(history.root, GENERATION)?;
    let held = retained
        .iter()
        .map(|index| held(&sources, *index))
        .collect::<Fallible<Vec<_>>>()?;
    let token = sources.minted(&sizes, &held, &records)?;
    Ok((sources, records, token))
}

/// The publisher's input for the root's cut, whose consumer is cheap enough
/// for any prefix.
fn cheap(history: &History) -> CommunityObservationMaterializationInputV1 {
    let mut input = honest(history, history.root);
    input.consumers = vec![consumer(0x50, Duration::from_micros(1))];
    input
}

/// The counts and bytes `records` add, less the CES1 rows in `retained`.
fn actual_bytes(
    sources: &CommunityObservationSourcesV1,
    records: &CommunityObservationRecordsV1,
    retained: &[usize],
) -> u64 {
    let fresh: usize = sources
        .event_sources()
        .enumerate()
        .filter(|(index, _)| !retained.contains(index))
        .map(|(_, bytes)| bytes.len())
        .sum();
    let rest = sources.observation_value().len()
        + records.source_proof.len()
        + records
            .input_groups
            .iter()
            .map(|minted| minted.group.len() + minted.node.len())
            .sum::<usize>()
        + records.observation_node.len();
    (fresh + rest) as u64
}

#[test]
fn a_minted_token_carries_the_quote_and_the_actual_additions() -> TestResult {
    // The counters grow by the records the Reserve adds, not by the quote's
    // upper bound; the closure terms and scope rows are the quote's. The cases
    // hold nothing, one row of three and every row.
    for (events, retained) in [
        (0, vec![]),
        (1, vec![]),
        (3, vec![]),
        (3, vec![1]),
        (3, vec![0, 1, 2]),
        (300, vec![5, 299]),
    ] {
        let history = history(events, EVENT_TYPE, None)?;
        let input = cheap(&history);
        let (sources, records, token) = minted_token_of(&history, input, &retained)?;
        let held: Vec<_> = retained
            .iter()
            .map(|index| held(&sources, *index).map(|source| source.digest))
            .collect::<Fallible<_>>()?;
        let sizes = CommunityProtectionSizesV1::new(history.root, GENERATION)?;
        let quote = sources.quote_terms(&sizes, |digest| held.contains(&digest))?;
        assert!(token.reference == records.observation_reference);
        assert_eq!(token.graph, quote.graph);
        assert_eq!(token.rows, quote.erasure_rows);
        assert!(token.scope == quote.scope);
        assert_eq!(token.not_after_micros, HORIZON);
        let digest = CommunityTypedInputRefV1::Native(records.observation_reference).digest();
        assert_eq!(token.scope_reference, digest);
        let counts = token.additions;
        let groups = records.input_groups.len() as u64;
        assert_eq!(counts.nodes, 1 + groups);
        assert_eq!(counts.edges, events.max(1) as u64 + groups);
        assert_eq!(counts.declared_inputs, 0);
        assert_eq!(
            counts.encoded_record_bytes,
            actual_bytes(&sources, &records, &retained)
        );
        // Holding a row saves exactly that row's CES1 bytes.
        let (_, _, whole) = minted_token_of(&history, cheap(&history), &[])?;
        let saved: usize = retained
            .iter()
            .filter_map(|index| sources.event_sources().nth(*index))
            .map(<[u8]>::len)
            .sum();
        assert_eq!(
            whole.additions.encoded_record_bytes - counts.encoded_record_bytes,
            saved as u64
        );
    }
    Ok(())
}

#[test]
fn a_retained_ces1_that_is_no_row_of_the_cut_is_refused() -> TestResult {
    let history = history(2, EVENT_TYPE, None)?;
    let mut stranger = {
        let (sources, _, _) = minted_token_of(&history, honest(&history, history.root), &[])?;
        held(&sources, 0)?
    };
    stranger.digest = hash(0xee);
    let installed = Installed::new(vec![RULE])?;
    let sources = prepare(&history, &installed, honest(&history, history.root))??;
    let authority = [(history.root, hash(0x90))];
    let records = finished(&sources, bindings(&[hash(1), hash(2)], &authority))?;
    let sizes = CommunityProtectionSizesV1::new(history.root, GENERATION)?;
    assert_eq!(
        sources.minted(&sizes, &[stranger], &records).err(),
        Some(Error::InvalidBinding)
    );
    Ok(())
}

#[test]
fn a_cohort_key_is_supplied_only_for_a_timeline_with_a_fresh_ces1() -> TestResult {
    let installed = Installed::new(vec![RULE])?;
    let full = history(3, EVENT_TYPE, None)?;
    let sources = prepare(&full, &installed, cheap(&full))??;
    let every: Vec<_> = (0..3)
        .map(|index| held(&sources, index))
        .collect::<Fallible<_>>()?;
    assert_eq!(sources.fresh_timelines(&[]), [full.root]);
    assert_eq!(sources.fresh_timelines(&every[..2]), [full.root]);
    assert!(sources.fresh_timelines(&every).is_empty());
    let empty = history(0, EVENT_TYPE, None)?;
    let none = prepare(&empty, &installed, cheap(&empty))??;
    assert!(none.fresh_timelines(&[]).is_empty());
    Ok(())
}

#[test]
fn a_fork_with_events_names_only_the_timelines_with_a_fresh_ces1() -> TestResult {
    let history = grown_history(2, EVENT_TYPE, (Some(2), 2))?;
    let child = history.child.ok_or("child")?;
    let installed = Installed::new(vec![RULE])?;
    let sources = prepare(&history, &installed, honest_stitched(&history)?)??;
    let owned = |indexes: &[usize]| -> Fallible<Vec<CommunityRetainedSourceV1>> {
        indexes.iter().map(|index| held(&sources, *index)).collect()
    };
    let mut both = vec![history.root, child];
    both.sort_by_key(|timeline| id(*timeline));
    assert_eq!(sources.fresh_timelines(&owned(&[0, 2])?), both);
    assert_eq!(sources.fresh_timelines(&owned(&[0, 1])?), [child]);
    assert_eq!(sources.fresh_timelines(&owned(&[2, 3])?), [history.root]);
    assert!(sources.fresh_timelines(&owned(&[0, 1, 2, 3])?).is_empty());
    Ok(())
}

#[test]
fn a_reserve_takes_its_token_and_keys_from_stage_one_and_refuses_a_short_ces1() -> TestResult {
    let history = history(3, EVENT_TYPE, None)?;
    let (sources, records, token) = minted_token_of(&history, cheap(&history), &[1])?;
    let sizes = CommunityProtectionSizesV1::new(history.root, GENERATION)?;
    let kept = [held(&sources, 1)?];
    let reserve = sources.reserve_minted(&sizes, (&kept, u64::MAX), &records)?;
    assert_eq!(
        reserve.token.additions.encoded_record_bytes,
        token.additions.encoded_record_bytes
    );
    assert_eq!(reserve.token.rows, token.rows);
    assert_eq!(reserve.fresh_timelines, [history.root]);
    let short = [CommunityRetainedSourceV1 {
        evidence_not_after_micros: 9,
        ..kept[0]
    }];
    assert!(sources
        .reserve_minted(&sizes, (&short, 9), &records)
        .is_ok());
    assert_eq!(
        sources.reserve_minted(&sizes, (&short, 10), &records).err(),
        Some(Error::EvidenceExpired)
    );
    let stranger = [CommunityRetainedSourceV1 {
        digest: hash(0xee),
        ..kept[0]
    }];
    assert_eq!(
        sources
            .reserve_minted(&sizes, (&stranger, 0), &records)
            .err(),
        Some(Error::InvalidBinding)
    );
    Ok(())
}

/// The chain hash at each seq `0..=len` of the stitched prefix, folded from
/// the pinned Hasher's genesis.
fn folded(events: &[Event]) -> Vec<Hash> {
    let mut chain = vec![Blake3Hasher.genesis_hash()];
    for event in events {
        let previous = chain[chain.len() - 1];
        chain.push(Blake3Hasher.hash_event(
            &previous,
            event.id.to_string().as_bytes(),
            &event.payload,
        ));
    }
    chain
}

/// A root of two Events, a child forked at 2 with one Event of its own and a
/// grandchild forked at 3 with one more: the grandchild's stitched prefix.
fn deep_history() -> Fallible<(History, TimelineId)> {
    let mut store = MemoryStore::new();
    store.bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open()))?;
    let root = store.create_timeline("root")?.id();
    store.append(root, &drafts_of(2, EVENT_TYPE))?;
    let child = store.fork(root, Seq::from_u64(2), "child")?.id();
    store.append(child, &drafts_of(1, EVENT_TYPE))?;
    let grandchild = store.fork(child, Seq::from_u64(3), "grandchild")?.id();
    store.append(grandchild, &drafts_of(1, EVENT_TYPE))?;
    let read = |timeline, to| {
        store.read(
            timeline,
            SeqRange {
                from: Seq::from_u64(1),
                to: Some(Seq::from_u64(to)),
            },
        )
    };
    let events = read(root, 2)?;
    let stitched = read(grandchild, 4)?;
    let chain = folded(&events);
    Ok((
        History {
            domain: MemoryCommunityDomainV1::new(
                store,
                INCARNATION,
                MemoryTrustedClockAuthorityV1::new(),
            )?,
            root,
            child: Some(grandchild),
            cut: 3,
            events,
            chain,
            stitched,
        },
        child,
    ))
}

#[test]
fn a_minted_token_keeps_the_cut_stage_one_read() -> TestResult {
    // T's chain hash at its cut and every Fork-prefix source's at its
    // immutable Fork cut, read from the domain's own history.
    let history = history(3, EVENT_TYPE, None)?;
    let (sources, _, token) = minted_token_of(&history, honest(&history, history.root), &[])?;
    assert_eq!(sources.cut().through_seq, token.cut.through_seq);
    assert_eq!(sources.cut().chain_heads, token.cut.chain_heads);
    assert_eq!(token.cut.through_seq, 3);
    assert_eq!(token.cut.chain_heads, [(history.root, 3, history.chain[3])]);
    let forked = self::history(2, EVENT_TYPE, Some(2))?;
    let child = forked.child.ok_or("child")?;
    let (_, _, token) = minted_token_of(&forked, honest(&forked, child), &[])?;
    assert_eq!(token.cut.through_seq, 2);
    assert_eq!(
        token.cut.chain_heads,
        [
            (forked.root, 2, forked.chain[2]),
            (child, 2, forked.chain[2])
        ]
    );
    Ok(())
}

#[test]
fn a_fork_child_with_its_own_events_cuts_at_the_fork_and_at_its_head() -> TestResult {
    // Through_seq passes the Fork cut: the source keeps its Fork cut, T its
    // own head.
    let history = grown_history(2, EVENT_TYPE, (Some(2), 2))?;
    let child = history.child.ok_or("child")?;
    let (_, _, token) = minted_token_of(&history, honest_stitched(&history)?, &[])?;
    let chain = folded(&history.stitched);
    assert_eq!(token.cut.through_seq, 4);
    assert_eq!(
        token.cut.chain_heads,
        [(history.root, 2, chain[2]), (child, 4, chain[4])]
    );
    Ok(())
}

#[test]
fn a_three_deep_fork_chain_keeps_one_cut_per_source() -> TestResult {
    let (deep, child) = deep_history()?;
    let grandchild = deep.child.ok_or("grandchild")?;
    let mut input = honest_stitched(&deep)?;
    for row in &mut input.events {
        row.owning_timeline = match row.logical_seq {
            1..=2 => deep.root,
            3 => child,
            _ => grandchild,
        };
    }
    input.timeline_scopes = vec![
        (deep.root, hash(0x71)),
        (child, hash(0x72)),
        (grandchild, hash(0x70)),
    ];
    let (_, _, token) = minted_token_of(&deep, input, &[])?;
    let chain = folded(&deep.stitched);
    assert_eq!(token.cut.through_seq, 4);
    assert_eq!(
        token.cut.chain_heads,
        [
            (deep.root, 2, chain[2]),
            (child, 3, chain[3]),
            (grandchild, 4, chain[4])
        ]
    );
    Ok(())
}

const fn evidence_input<'a>(
    registrations: &'a [Hash],
    authority: &'a [(TimelineId, Hash)],
) -> CommunityObservationEvidenceInputV1<'a> {
    CommunityObservationEvidenceInputV1 {
        store_incarnation: INCARNATION,
        source_registrations: registrations,
        authority_rows: authority,
        budget_identity: hash(0x66),
    }
}

/// `finish` over `bindings` with the CPE1 digest the same registrations and
/// authority rows give, as the evidence of the pipeline would bind.
fn finished(
    sources: &CommunityObservationSourcesV1,
    bindings: CommunityObservationBindingsV1<'_>,
) -> Result<CommunityObservationRecordsV1, Error> {
    let evidence = sources.evidence(CommunityObservationEvidenceInputV1 {
        store_incarnation: bindings.store_incarnation,
        source_registrations: bindings.source_registrations,
        authority_rows: bindings.authority_rows,
        budget_identity: hash(0x66),
    })?;
    sources.finish(CommunityObservationBindingsV1 {
        source_proof_digest: evidence.source_proof_digest,
        ..bindings
    })
}

/// Stage 2's bindings carrying the evidence's CSB1, CPV1 and CPE1 digests.
const fn bound<'a>(
    evidence: &CommunityObservationEvidenceV1,
    registrations: &'a [Hash],
    authority: &'a [(TimelineId, Hash)],
) -> CommunityObservationBindingsV1<'a> {
    CommunityObservationBindingsV1 {
        scope_binding_digest: evidence.scope_binding_digest,
        provenance_digest: evidence.provenance_digest,
        source_proof_digest: evidence.source_proof_digest,
        ..bindings(registrations, authority)
    }
}

/// A three-Event prefix with its evidence and the stage-2 records bound to it.
struct EvidenceCase {
    evidence: CommunityObservationEvidenceV1,
    records: CommunityObservationRecordsV1,
    operation_id: [u8; 16],
    catalogue_digest: Hash,
    execution_profile_digest: Hash,
    scope: Hash,
    root: TimelineId,
}

fn evidence_case() -> Fallible<EvidenceCase> {
    let history = history(3, EVENT_TYPE, None)?;
    let root = history.root;
    let installed = Installed::new(vec![RULE])?;
    let catalogue = installed.catalogue()?;
    let members = installed.members()?;
    let profile = profile(&members, catalogue.digest())?;
    let sources = prepare(&history, &installed, honest(&history, root))??;
    let registrations = [hash(0xa1), hash(0xa2), hash(0xa3)];
    let authority = [(root, hash(0x90))];
    let evidence = sources.evidence(evidence_input(&registrations, &authority))?;
    let records = sources.finish(bound(&evidence, &registrations, &authority))?;
    Ok(EvidenceCase {
        evidence,
        records,
        operation_id: sources.operation_id(),
        catalogue_digest: catalogue.digest(),
        execution_profile_digest: profile.as_input().execution_profile_digest,
        scope: scope_set(vec![scope_row(hash(0x70), root, root, &profile)?])?,
        root,
    })
}

/// The typed-input digests the Observation CPN1 of `case` lists, in its order.
fn node_inputs(case: &EvidenceCase) -> Fallible<Vec<Hash>> {
    let node = CommunityNativeNodeV1::from_canonical_cbor(&case.records.observation_node)?;
    let CommunityInputIndexV1::Direct(inputs) = node.as_input().input_index else {
        return Err("direct".into());
    };
    Ok(inputs
        .iter()
        .map(|input| input.map(CommunityTypedInputRefV1::digest))
        .collect::<Result<Vec<_>, _>>()?)
}

/// R9.7 (erratum candidate): the CSB1 is a `Control` record of `M_id` over
/// `H(CPE1)`, covering each CES1 input with its own scope set and listing the
/// materialization's distinct scope rows.
#[test]
fn the_materialization_csb1_covers_each_ces1_input_with_its_scope() -> TestResult {
    let case = evidence_case()?;
    let csb = CommunityScopeBindingV1::from_canonical_cbor(&case.evidence.scope_binding)?;
    let fields = csb.as_input();
    assert_eq!(fields.store_incarnation, INCARNATION);
    assert_eq!(
        (fields.timeline, fields.generation),
        (case.root, GENERATION)
    );
    assert!(fields.operation == CommunityArtifactOperationV1::Control(case.operation_id));
    assert_eq!(fields.input_identity, case.records.source_proof_digest);
    let mut expected: Vec<_> = node_inputs(&case)?
        .iter()
        .map(|digest| (*digest, case.scope))
        .collect();
    expected.sort();
    let rows: Vec<_> = fields
        .coverage_rows
        .iter()
        .map(|row| row.map(|row| (row.typed_input_ref_digest, row.scope_set_digest)))
        .collect::<Result<_, _>>()?;
    assert_eq!(rows, expected);
    let members = fields.scope_members.to_canonical_cbor()?;
    assert_eq!(adr_h("ScopeSet", &members), case.scope);
    assert_eq!(fields.policy_revision, case.catalogue_digest);
    assert_eq!(fields.evidence_not_after_micros, HORIZON);
    assert_eq!(csb.digest(), case.evidence.scope_binding_digest);
    Ok(())
}

/// R9.7 (erratum candidate): the CPV1 names the Observation's typed inputs
/// as its source roots, the CDP1 execution profile as its rule bundle and
/// the pass's CBQ1 as its budget, and the CPN1 and the CMI1 producers bind
/// the evidence.
#[test]
fn the_materialization_cpv1_roots_at_the_observation_inputs_and_binds_the_cpn1() -> TestResult {
    let case = evidence_case()?;
    let cpv = CommunityOriginalProvenanceV1::from_canonical_cbor(&case.evidence.provenance)?;
    let fields = cpv.as_input();
    assert!(fields.operation == CommunityArtifactOperationV1::Control(case.operation_id));
    assert_eq!(fields.input_identity, case.records.source_proof_digest);
    assert_eq!(
        fields.scope_binding_digest,
        case.evidence.scope_binding_digest
    );
    let roots: Vec<_> = fields
        .source_root_refs
        .iter()
        .map(|root| root.map(CommunityTypedInputRefV1::digest))
        .collect::<Result<_, _>>()?;
    assert_eq!(roots, node_inputs(&case)?);
    assert_eq!(fields.rule_bundle_digest, case.execution_profile_digest);
    assert_eq!(fields.budget_identity, hash(0x66));
    assert_eq!(cpv.digest(), case.evidence.provenance_digest);
    assert_eq!(
        case.evidence.source_proof_digest,
        adr_h("CPE1", &case.records.source_proof)
    );
    let node = CommunityNativeNodeV1::from_canonical_cbor(&case.records.observation_node)?;
    assert_eq!(
        node.as_input().scope_binding_digest,
        case.evidence.scope_binding_digest
    );
    assert_eq!(
        node.as_input().provenance_digest,
        case.evidence.provenance_digest
    );
    assert!(case.records.value_producer() == CommunityProducerBindingV1::Native(node.reference()));
    assert!(
        case.records.control_producer()
            == CommunityProducerBindingV1::Control(case.records.source_proof_digest)
    );
    Ok(())
}

/// The empty cut's one `SourceGenesis` input covers the empty scope and is
/// the only source root.
#[test]
fn an_empty_cut_covers_its_genesis_input_with_the_empty_scope() -> TestResult {
    let history = history(0, EVENT_TYPE, None)?;
    let installed = Installed::new(vec![RULE])?;
    let sources = prepare(&history, &installed, honest(&history, history.root))??;
    let authority = [(history.root, hash(0x90))];
    let evidence = sources.evidence(evidence_input(&[], &authority))?;
    let genesis = CommunityTypedInputRefV1::SourceGenesis {
        timeline: history.root,
        genesis_chain_hash: history.chain[0],
    };
    let csb = CommunityScopeBindingV1::from_canonical_cbor(&evidence.scope_binding)?;
    let rows: Vec<_> = csb
        .as_input()
        .coverage_rows
        .iter()
        .map(|row| row.map(|row| (row.typed_input_ref_digest, row.scope_set_digest)))
        .collect::<Result<_, _>>()?;
    assert_eq!(rows, [(genesis.digest(), scope_set(Vec::new())?)]);
    assert_eq!(csb.as_input().scope_members.len(), 0);
    let cpv = CommunityOriginalProvenanceV1::from_canonical_cbor(&evidence.provenance)?;
    let roots: Vec<_> = cpv
        .as_input()
        .source_root_refs
        .iter()
        .collect::<Result<_, _>>()?;
    assert!(roots == [genesis]);
    assert_eq!(cpv.as_input().budget_identity, hash(0x66));
    let records = sources.finish(bound(&evidence, &[], &authority))?;
    assert_eq!(records.source_proof_digest, evidence.source_proof_digest);
    let node = CommunityNativeNodeV1::from_canonical_cbor(&records.observation_node)?;
    let CommunityInputIndexV1::Direct(inputs) = node.as_input().input_index else {
        return Err("direct".into());
    };
    let inputs: Vec<_> = inputs.iter().collect::<Result<_, _>>()?;
    assert!(inputs == [genesis]);
    Ok(())
}

/// Registrations that do not match the rows, or authority rows that are not
/// one per owning Timeline, cannot be bound.
#[test]
fn evidence_inputs_that_do_not_match_the_cut_are_refused() -> TestResult {
    let history = history(3, EVENT_TYPE, None)?;
    let installed = Installed::new(vec![RULE])?;
    let sources = prepare(&history, &installed, honest(&history, history.root))??;
    let registrations = [hash(0xa1), hash(0xa2), hash(0xa3)];
    let authority = [(history.root, hash(0x90))];
    assert!(sources
        .evidence(evidence_input(&registrations, &authority))
        .is_ok());
    let wrong_owner = [(TimelineId::new(), hash(0x90))];
    let extra = [authority[0], (TimelineId::new(), hash(0x91))];
    let long = [hash(0xa1), hash(0xa2), hash(0xa3), hash(0xa4)];
    for (registrations, authority) in [
        (&registrations[1..], &authority[..]),
        (&registrations[..], &authority[..0]),
        (&registrations[..], &wrong_owner[..]),
        (&registrations[..], &extra[..]),
        (&long[..], &authority[..]),
    ] {
        assert!(matches!(
            sources
                .evidence(evidence_input(registrations, authority))
                .err(),
            Some(Error::InvalidBinding)
        ));
    }
    Ok(())
}

/// A child that commits Events after its fork point has two owning
/// Timelines: each input is covered by its own owner's scope set (not the
/// union), the scope members are the distinct rows in CSM1 order, and both
/// owners' authority rows are accepted.
#[test]
fn a_child_with_its_own_events_covers_each_input_by_its_owner() -> TestResult {
    let history = grown_history(3, EVENT_TYPE, (Some(2), 2))?;
    let (root, child) = (history.root, history.child.ok_or("a child")?);
    let installed = Installed::new(vec![RULE])?;
    let catalogue = installed.catalogue()?;
    let members = installed.members()?;
    let profile = profile(&members, catalogue.digest())?;
    let sources = prepare(&history, &installed, honest_stitched(&history)?)??;
    let mut owners = vec![root, child];
    owners.sort_by_key(|timeline| id(*timeline));
    assert_eq!(sources.owning_timelines(), owners.as_slice());
    let registrations = [hash(0xa1), hash(0xa2), hash(0xa3), hash(0xa4)];
    let authority: Vec<_> = owners.iter().map(|owner| (*owner, hash(0x90))).collect();
    let evidence = sources.evidence(evidence_input(&registrations, &authority))?;
    let records = sources.finish(bound(&evidence, &registrations, &authority))?;
    let proof = CommunityObservationSourceV1::from_canonical_cbor(&records.source_proof)?;
    let root_row = scope_row(hash(0x71), root, child, &profile)?;
    let child_row = scope_row(hash(0x70), child, child, &profile)?;
    let (root_scope, child_scope) = (
        scope_set(vec![root_row.clone()])?,
        scope_set(vec![child_row.clone()])?,
    );
    assert_ne!(root_scope, child_scope);
    let mut expected: Vec<_> = proof
        .as_input()
        .event_rows
        .iter()
        .map(|row| {
            (
                row.source.typed_ref().digest(),
                row.source.source_scope_binding_digest,
            )
        })
        .collect();
    expected.sort();
    let scopes: Vec<_> = expected.iter().map(|(_, scope)| *scope).collect();
    assert!(scopes.contains(&root_scope) && scopes.contains(&child_scope));
    assert_eq!(
        scopes.iter().filter(|scope| **scope == root_scope).count(),
        2
    );
    let csb = CommunityScopeBindingV1::from_canonical_cbor(&evidence.scope_binding)?;
    let rows: Vec<_> = csb
        .as_input()
        .coverage_rows
        .iter()
        .map(|row| row.map(|row| (row.typed_input_ref_digest, row.scope_set_digest)))
        .collect::<Result<_, _>>()?;
    assert_eq!(rows, expected);
    // CSM1 row order: the child's row (scope reference 0x70) before the
    // root's (0x71), each once although the root owns two inputs.
    let union = scope_set(vec![child_row, root_row])?;
    let members = csb.as_input().scope_members.to_canonical_cbor()?;
    assert_eq!(adr_h("ScopeSet", &members), union);
    assert_eq!(proof.as_input().scope_union_digest, union);
    Ok(())
}

/// `finish` refuses a CPE1 that does not hash to the `input_identity` the
/// evidence bound, so evidence from other registrations cannot be misbound.
#[test]
fn finish_refuses_evidence_of_other_registrations() -> TestResult {
    let history = history(3, EVENT_TYPE, None)?;
    let installed = Installed::new(vec![RULE])?;
    let sources = prepare(&history, &installed, honest(&history, history.root))??;
    let authority = [(history.root, hash(0x90))];
    let same = [hash(0xa1), hash(0xa2), hash(0xa3)];
    let other = [hash(0xb1), hash(0xb2), hash(0xb3)];
    let evidence = sources.evidence(evidence_input(&same, &authority))?;
    let records = sources.finish(bound(&evidence, &same, &authority))?;
    assert_eq!(records.source_proof_digest, evidence.source_proof_digest);
    assert_eq!(
        sources.finish(bound(&evidence, &other, &authority)).err(),
        Some(Error::InvalidBinding)
    );
    Ok(())
}

/// The CSB1 and the CPV1 refuse a zero store incarnation and a zero budget
/// identity. Each input differs from the honest one in one field: the zero
/// incarnation is refused by the CSB1, which is built first, and the zero
/// budget identity passes the CSB1 (it carries no budget) and is refused by
/// the CPV1. Both are `InvalidBinding`, so the refusing record is told by
/// construction, not by the error.
#[test]
fn evidence_records_refuse_zero_identities() -> TestResult {
    let history = history(3, EVENT_TYPE, None)?;
    let installed = Installed::new(vec![RULE])?;
    let sources = prepare(&history, &installed, honest(&history, history.root))??;
    let registrations = [hash(0xa1), hash(0xa2), hash(0xa3)];
    let authority = [(history.root, hash(0x90))];
    let honest = evidence_input(&registrations, &authority);
    let no_incarnation = CommunityObservationEvidenceInputV1 {
        store_incarnation: [0; 16],
        ..honest
    };
    let no_budget = CommunityObservationEvidenceInputV1 {
        budget_identity: Hash::zero(),
        ..honest
    };
    for input in [no_incarnation, no_budget] {
        assert!(matches!(
            sources.evidence(input).err(),
            Some(Error::InvalidBinding)
        ));
    }
    Ok(())
}

const fn object(byte: u8) -> CommunityObjectBindingV1 {
    CommunityObjectBindingV1 {
        object_address: hash(byte),
        artifact_digest: hash(byte.wrapping_add(0x40)),
        registration_address: hash(byte.wrapping_add(0x80)),
    }
}

const fn decision_row(byte: u8, authority_timeline: TimelineId) -> CommunityDecisionRowV1 {
    CommunityDecisionRowV1 {
        decision_digest: hash(byte),
        request_digest: hash(byte.wrapping_add(0x10)),
        leaf_grant_id: hash(byte.wrapping_add(0x20)),
        authority_timeline,
        head_seq: 3,
        revocation_epoch: 0,
        policy_revision: hash(0x32),
    }
}

/// The registrations and authority rows the evidence of these tests was
/// built over.
type Cut<'a> = (&'a [Hash], &'a [(TimelineId, Hash)]);

const fn authority_input<'a>(
    objects: &'a [CommunityObjectBindingV1],
    rows: &'a [CommunityDecisionRowV1],
    (source_registrations, authority_rows): Cut<'a>,
) -> CommunityObservationAuthorityInputV1<'a> {
    CommunityObservationAuthorityInputV1 {
        objects,
        inventory_generation: 4,
        current_premise_digest: hash(0x44),
        decision_rows: rows,
        recipient_identity_digest: hash(0x45),
        clock_bound: CommunityClockBoundV1 {
            reservation_id: 1,
            reservation_sample_micros: 500,
            decision_bound_micros: 600,
        },
        source_registrations,
        authority_rows,
    }
}

/// R9.7 (erratum candidate): the materialization's CAU1 is a `Control`
/// record of `M_id` over `H(CPE1)`, with its objects and the pass's decision
/// rows in strict ascending order whatever order the pipeline supplies.
#[test]
fn the_materialization_cau1_is_a_control_record_over_its_cpe1() -> TestResult {
    let history = history(3, EVENT_TYPE, None)?;
    let installed = Installed::new(vec![RULE])?;
    let sources = prepare(&history, &installed, honest(&history, history.root))??;
    let registrations = [hash(0xa1), hash(0xa2), hash(0xa3)];
    let authority = [(history.root, hash(0x90))];
    let evidence = sources.evidence(evidence_input(&registrations, &authority))?;
    let objects = [object(3), object(1), object(2)];
    let rows = [
        decision_row(2, history.root),
        decision_row(0x80, history.root),
        decision_row(1, history.root),
    ];
    let minted = sources.authority(
        &evidence,
        authority_input(&objects, &rows, (&registrations, &authority)),
    )?;
    let cau = CommunityAuthorityEvidenceV1::from_canonical_cbor(&minted.evidence)?;
    let fields = cau.as_input();
    assert_eq!(fields.store_incarnation, INCARNATION);
    assert_eq!(
        (fields.timeline, fields.generation),
        (history.root, GENERATION)
    );
    assert!(fields.operation == CommunityArtifactOperationV1::Control(sources.operation_id()));
    assert_eq!(fields.input_identity, evidence.source_proof_digest);
    let sorted_objects: Vec<_> = [object(1), object(2), object(3)].to_vec();
    assert!(fields.object_bindings == sorted_objects);
    let sorted_rows = [
        decision_row(1, history.root),
        decision_row(2, history.root),
        decision_row(0x80, history.root),
    ];
    assert!(fields.decision_rows == sorted_rows);
    assert_eq!(fields.inventory_generation, 4);
    assert_eq!(fields.current_premise_digest, hash(0x44));
    assert_eq!(fields.recipient_identity_digest, hash(0x45));
    assert_eq!(fields.clock_bound.reservation_id, 1);
    assert_eq!(fields.clock_bound.reservation_sample_micros, 500);
    assert_eq!(fields.clock_bound.decision_bound_micros, 600);
    assert_eq!(fields.evidence_not_after_micros, HORIZON);
    assert_eq!(cau.digest(), minted.evidence_digest);
    Ok(())
}

/// The three-Event materialization of the CAU1 refusal tests.
struct AuthorityCase {
    sources: CommunityObservationSourcesV1,
    evidence: CommunityObservationEvidenceV1,
    registrations: [Hash; 3],
    authority: [(TimelineId, Hash); 1],
    root: TimelineId,
}

fn authority_case() -> Fallible<AuthorityCase> {
    let history = history(3, EVENT_TYPE, None)?;
    let installed = Installed::new(vec![RULE])?;
    let sources = prepare(&history, &installed, honest(&history, history.root))??;
    let registrations = [hash(0xa1), hash(0xa2), hash(0xa3)];
    let authority = [(history.root, hash(0x90))];
    let evidence = sources.evidence(evidence_input(&registrations, &authority))?;
    Ok(AuthorityCase {
        sources,
        evidence,
        registrations,
        authority,
        root: history.root,
    })
}

/// The CAU1 of `case` over `objects` and `rows`.
fn authority_error(
    case: &AuthorityCase,
    objects: &[CommunityObjectBindingV1],
    rows: &[CommunityDecisionRowV1],
) -> Option<Error> {
    let cut = (&case.registrations[..], &case.authority[..]);
    case.sources
        .authority(&case.evidence, authority_input(objects, rows, cut))
        .err()
}

/// A repeated or zero decision row, no decision row, more than 2048 decision
/// rows, a repeated or zero object and more than 2048 objects cannot be
/// bound; exactly 2048 objects and 2048 rows can.
#[test]
fn the_materialization_cau1_refuses_malformed_rows_and_keeps_its_bounds() -> TestResult {
    let case = authority_case()?;
    // The row whose request digest is the authority row's `read` request.
    let row = decision_row(0x80, case.root);
    let objects = [object(1)];
    let address = |index: u16| {
        let mut bytes = [1_u8; 32];
        bytes[..2].copy_from_slice(&index.to_be_bytes());
        Hash::from_bytes(bytes)
    };
    let many = |count: u16| -> Vec<_> {
        (0..count)
            .map(|index| CommunityObjectBindingV1 {
                object_address: address(index),
                ..object(1)
            })
            .collect()
    };
    let rows = |count: u16| -> Vec<_> {
        (0..count)
            .map(|index| CommunityDecisionRowV1 {
                decision_digest: address(index),
                ..row
            })
            .collect()
    };
    let same_address = [
        object(1),
        CommunityObjectBindingV1 {
            artifact_digest: hash(0x71),
            ..object(1)
        },
    ];
    let zero_object = [CommunityObjectBindingV1 {
        registration_address: Hash::zero(),
        ..object(1)
    }];
    let zero_row = CommunityDecisionRowV1 {
        leaf_grant_id: Hash::zero(),
        ..row
    };
    let mut repeated = many(2048);
    repeated.push(repeated[0]);
    assert_eq!(authority_error(&case, &many(2048), &[row]), None);
    assert_eq!(authority_error(&case, &objects, &rows(2048)), None);
    for (objects, decisions, expected) in [
        (&objects[..], vec![row, row], Error::InvalidBinding),
        (&objects[..], vec![zero_row], Error::InvalidBinding),
        (&objects[..], Vec::new(), Error::BoundsExceeded),
        (&objects[..], rows(2049), Error::BoundsExceeded),
        (&same_address[..], vec![row], Error::InvalidBinding),
        (&zero_object[..], vec![row], Error::InvalidBinding),
        (&many(2049)[..], vec![row], Error::BoundsExceeded),
        (&repeated[..], vec![row], Error::InvalidBinding),
    ] {
        assert_eq!(authority_error(&case, objects, &decisions), Some(expected));
    }
    Ok(())
}

/// The CAU1's decision rows hold the R9.5 `read` request digest its CPE1
/// commits to (the authority row's), each alone: rows of other requests, or no
/// read row among the execute rows, refuse; the read row is admitted.
#[test]
fn the_materialization_cau1_needs_the_read_row_its_cpe1_commits_to() -> TestResult {
    let case = authority_case()?;
    let objects = [object(1)];
    let read = decision_row(0x80, case.root);
    let other = decision_row(1, case.root);
    assert_eq!(authority_error(&case, &objects, &[read]), None);
    assert_eq!(authority_error(&case, &objects, &[read, other]), None);
    assert_eq!(
        authority_error(&case, &objects, &[other]),
        Some(Error::InvalidBinding)
    );
    Ok(())
}

/// Evidence of another cut is refused: the CAU1 recomputes `H(CPE1)` from the
/// registrations and authority rows it is given, so other registrations or a
/// tampered authority row give another digest, and a cut that does not match
/// the materialization (a short registration list, no authority row) cannot
/// be rebuilt at all.
#[test]
fn the_materialization_cau1_refuses_evidence_of_another_cut() -> TestResult {
    let case = authority_case()?;
    let other = [hash(0xb1), hash(0xb2), hash(0xb3)];
    let tampered = [(case.root, hash(0x91))];
    let objects = [object(1)];
    let rows = [decision_row(1, case.root)];
    for cut in [
        (&other[..], &case.authority[..]),
        (&case.registrations[..], &tampered[..]),
        (&case.registrations[1..], &case.authority[..]),
        (&case.registrations[..], &case.authority[..0]),
    ] {
        assert_eq!(
            case.sources
                .authority(&case.evidence, authority_input(&objects, &rows, cut))
                .err(),
            Some(Error::InvalidBinding)
        );
    }
    Ok(())
}

/// The COB1 commitment every record of the batch tests binds.
const COB: Hash = Hash::from_bytes([0x77; 32]);

/// The facts a batch is held to.
#[derive(Clone, Copy)]
struct Expect {
    root: TimelineId,
    operation_id: [u8; 16],
    cover: Hash,
    provenance: Hash,
    authority: Hash,
}

/// A protected materialization of three Events: the CES1s under their own
/// scope cover and every other record under the CSB1.
struct Minted {
    ces_key: CommunityArtifactProtectorV1,
    union_key: CommunityArtifactProtectorV1,
    ces: Vec<CommunityProtectedRecordV1>,
    cov: CommunityProtectedRecordV1,
    proof: CommunityProtectedRecordV1,
    node: CommunityProtectedRecordV1,
    cover: Hash,
    scope: Hash,
    authority: Hash,
    operation_id: [u8; 16],
    root: TimelineId,
    /// The plaintexts of the COV1 and the Observation CPN1, for protecting
    /// variants of them.
    cov_bytes: Vec<u8>,
    node_bytes: Vec<u8>,
    ces_bytes: Vec<Vec<u8>>,
    proof_bytes: Vec<u8>,
    /// The CAR1 host provenance of the CPN1s: the evidence's CPV1 digest.
    provenance: Hash,
}

fn cohort_key(
    root: TimelineId,
    operation_id: [u8; 16],
    (cover, scope): (Hash, Hash),
    kinds: &[CommunityArtifactKindV1],
) -> Fallible<CommunityArtifactProtectorV1> {
    Ok(CommunityArtifactProtectorV1::provision(
        &SEAL,
        CommunityProtectionCohortV1 {
            parent_operation: CommunityArtifactOperationV1::Control(operation_id),
            timeline: root,
            generation: GENERATION,
            purpose: CommunityArtifactPurposeV1::ExecutionState,
            scope_set_digest: scope,
            scope_cover_digest: cover,
            evidence_not_after_micros: HORIZON,
            allowed_record_kinds: kinds.iter().fold(
                CommunityRecordKindsV1::empty().with(CommunityArtifactKindV1::ClassificationProof),
                |allowed, kind| allowed.with(*kind),
            ),
            member_slots: CommunityMemberSlotsV1::empty(),
            authority_request_digest: hash(0x44),
        },
    )?)
}

/// The kinds a CES1 cohort key allows.
const CES_KINDS: [CommunityArtifactKindV1; 1] = [CommunityArtifactKindV1::ExecutionProvenance];

/// The kinds the union key allows: the COV1's, the others' and the CIB1's.
const UNION_KINDS: [CommunityArtifactKindV1; 3] = [
    CommunityArtifactKindV1::PreparedInvocation,
    CommunityArtifactKindV1::ExecutionProvenance,
    CommunityArtifactKindV1::BoundedRecordBundle,
];

/// The `TimelineReplay` child edge of a CES1 or record, by identity.
const fn edge(digest: Hash, address: Hash) -> ArtifactChildEdgeV1 {
    ArtifactChildEdgeV1 {
        artifact_class: ErasureArtifactClassV1::TimelineReplay,
        artifact_digest: digest,
        registration_address: address,
        required: true,
    }
}

const fn edge_of(record: &CommunityProtectedRecordV1) -> ArtifactChildEdgeV1 {
    edge(
        record.registration().fields().artifact_digest,
        record.registration().address(),
    )
}

fn sorted(mut edges: Vec<ArtifactChildEdgeV1>) -> Vec<ArtifactChildEdgeV1> {
    edges.sort_by_key(|edge| {
        (
            edge.artifact_class,
            edge.artifact_digest,
            edge.registration_address,
        )
    });
    edges
}

/// Protect `plaintext` as `kind` with `provenance` and the child `edges`.
fn protect_kind(
    key: &mut CommunityArtifactProtectorV1,
    kind: CommunityArtifactKindV1,
    plaintext: &[u8],
    (provenance, edges): (Hash, Vec<ArtifactChildEdgeV1>),
) -> Fallible<CommunityProtectedRecordV1> {
    Ok(key.protect(
        kind,
        plaintext,
        CommunityRecordEvidenceV1 {
            owner_binding_digest: COB,
            host_provenance_digest: provenance,
            children: &sorted(edges),
        },
    )?)
}

/// A CES1 protected with its own logical digest as CAR1 provenance
/// (erratum item 14).
fn protect_ces(
    key: &mut CommunityArtifactProtectorV1,
    plaintext: &[u8],
) -> Fallible<CommunityProtectedRecordV1> {
    let provenance = CommunityEventSourceV1::from_canonical_cbor(plaintext)?.digest();
    protect_record(key, plaintext, (provenance, &[]))
}

/// A COV1 as its record kind, 2.
fn protect_cov(
    key: &mut CommunityArtifactProtectorV1,
    plaintext: &[u8],
    provenance: Hash,
) -> Fallible<CommunityProtectedRecordV1> {
    protect_kind(
        key,
        CommunityArtifactKindV1::PreparedInvocation,
        plaintext,
        (provenance, Vec::new()),
    )
}

fn protect_record(
    key: &mut CommunityArtifactProtectorV1,
    plaintext: &[u8],
    (provenance, children): (Hash, &[&CommunityProtectedRecordV1]),
) -> Fallible<CommunityProtectedRecordV1> {
    let edges = children.iter().map(|child| edge_of(child)).collect();
    protect_kind(
        key,
        CommunityArtifactKindV1::ExecutionProvenance,
        plaintext,
        (provenance, edges),
    )
}

/// The record input of `record`.
fn record_input(record: &CommunityProtectedRecordV1) -> CommunityArtifactRecordInputV1<'_> {
    CommunityArtifactRecordInputV1 {
        object: record.object(),
        registration: record.registration(),
    }
}

impl Minted {
    const fn expect(&self) -> Expect {
        Expect {
            root: self.root,
            operation_id: self.operation_id,
            cover: self.cover,
            provenance: self.provenance,
            authority: self.authority,
        }
    }
}

fn mint_batch() -> Fallible<Minted> {
    mint_with(3, None)
}

/// A minted materialization of `events` Events whose CES1 key covers with
/// `ces_cover` instead of the CES1's own scope.
fn mint_with(events: usize, ces_cover: Option<Hash>) -> Fallible<Minted> {
    let history = history(events, EVENT_TYPE, None)?;
    let root = history.root;
    let installed = Installed::new(vec![RULE])?;
    let members = installed.members()?;
    let catalogue = installed.catalogue()?;
    let profile = profile(&members, catalogue.digest())?;
    let sources = prepare(&history, &installed, honest(&history, root))??;
    let scope = scope_set(vec![scope_row(hash(0x70), root, root, &profile)?])?;
    let operation_id = sources.operation_id();
    let mut ces_key = cohort_key(
        root,
        operation_id,
        (ces_cover.unwrap_or(scope), scope),
        &CES_KINDS,
    )?;
    let ces = sources
        .event_sources()
        .map(|bytes| protect_ces(&mut ces_key, bytes))
        .collect::<Fallible<Vec<_>>>()?;
    let registrations: Vec<Hash> = ces
        .iter()
        .map(|record| record.registration().address())
        .collect();
    let authority = [(root, hash(0x90))];
    let evidence = sources.evidence(evidence_input(&registrations, &authority))?;
    let records = sources.finish(bound(&evidence, &registrations, &authority))?;
    let cover = evidence.scope_binding_digest;
    let mut union_key = cohort_key(root, operation_id, (cover, scope), &UNION_KINDS)?;
    let provenance = evidence.provenance_digest;
    let cov = protect_cov(&mut union_key, sources.observation_value(), provenance)?;
    let proof = protect_record(&mut union_key, &records.source_proof, (provenance, &[]))?;
    let mut children = vec![&cov];
    children.extend(ces.iter());
    let node = protect_record(
        &mut union_key,
        &records.observation_node,
        (provenance, &children),
    )?;
    Ok(Minted {
        ces_key,
        union_key,
        ces,
        cov,
        proof,
        node,
        cover,
        scope,
        authority: authority_digest(&authority)?,
        operation_id,
        root,
        cov_bytes: sources.observation_value().to_vec(),
        node_bytes: records.observation_node.to_vec(),
        ces_bytes: sources.event_sources().map(<[u8]>::to_vec).collect(),
        proof_bytes: records.source_proof.to_vec(),
        provenance,
    })
}

/// The extractor's verdict over `records` of `minted` under `keys`.
fn extract_under(
    expect: Expect,
    (records, retained): (&[&CommunityProtectedRecordV1], &[CommunityRetainedSourceV1]),
    keys: &[&CommunityArtifactProtectorV1],
) -> Result<usize, Error> {
    let inputs: Vec<_> = records.iter().map(|record| record_input(record)).collect();
    extract_inputs(expect, (&inputs, retained), keys)
}

/// The extractor's verdict over record `inputs`, with the heads equal.
fn extract_inputs(
    expect: Expect,
    (inputs, retained): (
        &[CommunityArtifactRecordInputV1<'_>],
        &[CommunityRetainedSourceV1],
    ),
    keys: &[&CommunityArtifactProtectorV1],
) -> Result<usize, Error> {
    let input = CommunityObservationBatchInputV1 {
        store_incarnation: INCARNATION,
        timeline: expect.root,
        generation: GENERATION,
        operation_id: expect.operation_id,
        owner_binding_digest: COB,
        scope_cover_digest: expect.cover,
        provenance_digest: expect.provenance,
        authority_request_digest: expect.authority,
        records: inputs,
        retained_sources: retained,
        current_head: hash(0x10),
        expected_head: hash(0x10),
    };
    prepare_community_artifact_batch_v1(
        &SEAL,
        CommunityArtifactBatchFormV1::Observation(input),
        keys,
    )
    .map(|batch| batch.records().len())
}

/// [`extract_under`] with the keys of `minted`.
fn extract_batch(
    minted: &Minted,
    records: &[&CommunityProtectedRecordV1],
    retained: &[CommunityRetainedSourceV1],
) -> Result<usize, Error> {
    extract_under(
        minted.expect(),
        (records, retained),
        &[&minted.ces_key, &minted.union_key],
    )
}

fn whole(minted: &Minted) -> Vec<&CommunityProtectedRecordV1> {
    let mut records: Vec<_> = minted.ces.iter().collect();
    records.extend([&minted.cov, &minted.proof, &minted.node]);
    records
}

/// The CES1 `record` of `minted` as a retained source.
fn retained_source(minted: &Minted, index: usize) -> Fallible<CommunityRetainedSourceV1> {
    Ok(CommunityRetainedSourceV1 {
        digest: adr_h("CES1", &minted.ces_bytes[index]),
        edge: edge_of(&minted.ces[index]),
        owner_reference: community_catalogue_owner_reference_v1(minted.root, GENERATION)?,
        source_scope_binding_digest: minted.scope,
        evidence_not_after_micros: u64::MAX,
    })
}

/// R9.7 (erratum items 10-12): one materialization's records are admitted as
/// one batch, and a CES1 an earlier materialization holds is listed as a
/// child without being republished. The second-materialization reuse case is
/// covered through this retained path: a second real materialization over the
/// same history cannot be built, because the store's Logical Head must equal
/// the cut's `through_seq`, so a retained CES1 stands for one minted earlier.
#[test]
fn a_whole_materialization_is_admitted_by_the_observation_extractor() -> TestResult {
    let minted = mint_batch()?;
    assert_eq!(extract_batch(&minted, &whole(&minted), &[]), Ok(6));
    // The first CES1 is retained: not republished, still listed.
    let retained = [retained_source(&minted, 0)?];
    let mut without: Vec<_> = whole(&minted);
    without.remove(0);
    assert_eq!(extract_batch(&minted, &without, &retained), Ok(5));
    // Without it listed, the Observation CPN1's child cannot be resolved.
    assert_eq!(
        extract_batch(&minted, &without, &[]),
        Err(Error::InvalidBinding)
    );
    // A retained CES1 that the batch also holds is ambiguous.
    assert_eq!(
        extract_batch(&minted, &whole(&minted), &retained),
        Err(Error::InvalidBinding)
    );
    Ok(())
}

/// A retained CES1 is the record the ref names: another registration
/// address, owner, scope, class or an optional edge is refused.
#[test]
fn a_retained_source_must_be_the_record_the_ref_names() -> TestResult {
    let minted = mint_batch()?;
    let mut without: Vec<_> = whole(&minted);
    without.remove(0);
    let honest = retained_source(&minted, 0)?;
    let forged = [
        CommunityRetainedSourceV1 {
            edge: edge(honest.edge.artifact_digest, hash(0x12)),
            ..honest
        },
        CommunityRetainedSourceV1 {
            owner_reference: hash(0x13),
            ..honest
        },
        CommunityRetainedSourceV1 {
            source_scope_binding_digest: hash(0x14),
            ..honest
        },
        CommunityRetainedSourceV1 {
            edge: ArtifactChildEdgeV1 {
                artifact_class: ErasureArtifactClassV1::CausalTrace,
                ..honest.edge
            },
            ..honest
        },
        CommunityRetainedSourceV1 {
            edge: ArtifactChildEdgeV1 {
                required: false,
                ..honest.edge
            },
            ..honest
        },
    ];
    for retained in forged {
        assert_eq!(
            extract_batch(&minted, &without, &[retained]),
            Err(Error::InvalidBinding)
        );
    }
    Ok(())
}

/// A stale head, no key, an unrelated key, more than 2048 records and a bad
/// set of records are refused.
#[test]
fn the_observation_extractor_refuses_a_stale_head_a_bad_key_and_a_bad_set() -> TestResult {
    let minted = mint_batch()?;
    let all = whole(&minted);
    let without = |skip: usize| -> Vec<_> {
        all.iter()
            .enumerate()
            .filter(|(index, _)| *index != skip)
            .map(|(_, record)| *record)
            .collect()
    };
    // The COV1 (index 3), the CPE1 (4) and the Observation CPN1 (5) are each
    // required; a CES1 (0) is a child of the node.
    for skip in [3, 4, 5, 0] {
        assert_eq!(
            extract_batch(&minted, &without(skip), &[]),
            Err(Error::InvalidBinding)
        );
    }
    // A repeated record, a second CPE1 and no record at all.
    let mut twice = whole(&minted);
    twice.push(&minted.cov);
    let mut two_proofs = whole(&minted);
    two_proofs.push(&minted.proof);
    for records in [twice, two_proofs, Vec::new()] {
        assert_eq!(
            extract_batch(&minted, &records, &[]),
            Err(Error::InvalidBinding)
        );
    }
    // More records than the CAU1 can bind objects for, before anything is
    // authenticated.
    let inputs = vec![record_input(&minted.cov); 2049];
    assert_eq!(
        extract_inputs(minted.expect(), (&inputs, &[]), &[]),
        Err(Error::BoundsExceeded)
    );
    // Without the keys no record authenticates; a key of another
    // materialization is refused whatever it protects.
    assert_eq!(
        extract_under(minted.expect(), (&all, &[]), &[]),
        Err(Error::EvidenceUnavailable)
    );
    let stranger = cohort_key(
        minted.root,
        [0x31; 16],
        (minted.cover, minted.scope),
        &UNION_KINDS,
    )?;
    assert_eq!(
        extract_under(
            minted.expect(),
            (&all, &[]),
            &[&minted.ces_key, &minted.union_key, &stranger]
        ),
        Err(Error::InvalidBinding)
    );
    Ok(())
}

/// A head that is not the Reserve's predecessor head gives `StaleFrontier`,
/// before any record is read.
#[test]
fn the_observation_extractor_refuses_a_stale_head() -> TestResult {
    let minted = mint_batch()?;
    let all = whole(&minted);
    let inputs: Vec<_> = all.iter().map(|record| record_input(record)).collect();
    let stale = CommunityObservationBatchInputV1 {
        store_incarnation: INCARNATION,
        timeline: minted.root,
        generation: GENERATION,
        operation_id: minted.operation_id,
        owner_binding_digest: COB,
        scope_cover_digest: minted.cover,
        provenance_digest: minted.provenance,
        authority_request_digest: minted.authority,
        records: &inputs,
        retained_sources: &[],
        current_head: hash(0x10),
        expected_head: hash(0x11),
    };
    let form = CommunityArtifactBatchFormV1::Observation(stale);
    assert_eq!(
        prepare_community_artifact_batch_v1(&SEAL, form, &[&minted.ces_key, &minted.union_key])
            .err(),
        Some(Error::StaleFrontier)
    );
    Ok(())
}

/// A CES1 under a cover that is not its own scope, a COV1 under the CES1
/// cover, a record of the wrong kind or family, an Observation CPN1 over the
/// wrong children and a record under another owner binding are refused, each
/// with every other record unchanged.
#[test]
fn the_observation_extractor_binds_each_record_to_its_cover_kind_children_and_owner() -> TestResult
{
    let mut minted = mint_batch()?;
    let provenance = minted.provenance;
    let mut cover_key = cohort_key(
        minted.root,
        minted.operation_id,
        (minted.scope, minted.scope),
        &UNION_KINDS,
    )?;
    let cov_in_ces_cover = protect_cov(&mut cover_key, &minted.cov_bytes, provenance)?;
    let cov_as_bundle = protect_kind(
        &mut minted.union_key,
        CommunityArtifactKindV1::BoundedRecordBundle,
        &minted.cov_bytes,
        (provenance, Vec::new()),
    )?;
    let cov_as_provenance =
        protect_record(&mut minted.union_key, &minted.cov_bytes, (provenance, &[]))?;
    let node_without_children = protect_record(
        &mut minted.union_key,
        &minted.node_bytes,
        (provenance, &[&minted.cov]),
    )?;
    let other_owner = minted.union_key.protect(
        CommunityArtifactKindV1::PreparedInvocation,
        &minted.cov_bytes,
        CommunityRecordEvidenceV1 {
            owner_binding_digest: hash(0x79),
            host_provenance_digest: provenance,
            children: &[],
        },
    )?;
    // The COV1 is index 3 and the Observation CPN1 index 5 of a whole batch;
    // the cover key is supplied only for the COV1 it protects, so that no
    // other variant is refused for an unused key.
    for (index, variant, covered) in [
        (3, &cov_in_ces_cover, true),
        (3, &cov_as_bundle, false),
        (3, &cov_as_provenance, false),
        (5, &node_without_children, false),
        (3, &other_owner, false),
    ] {
        let mut records = whole(&minted);
        records[index] = variant;
        let mut keys = vec![&minted.ces_key, &minted.union_key];
        if covered {
            keys.push(&cover_key);
        }
        assert_eq!(
            extract_under(minted.expect(), (&records, &[]), &keys),
            Err(Error::InvalidBinding)
        );
    }
    Ok(())
}

/// A record too short to name its family and an unknown family are refused
/// with `InvalidBinding` beside a complete materialization, and a known
/// family over a malformed plain record is refused too.
#[test]
fn the_observation_extractor_refuses_unknown_short_and_malformed_records() -> TestResult {
    let mut minted = mint_batch()?;
    let provenance = minted.provenance;
    let samples: [&[u8]; 7] = [
        b"abc",
        b"\x82\x44ABCDEF",
        b"\x82\x44COV1garbage",
        b"\x82\x44CES1garbage",
        b"\x82\x44CPE1garbage",
        b"\x82\x44CIB1garbage",
        b"\x82\x44CPN1garbage",
    ];
    let mut strays = Vec::new();
    for sample in samples {
        strays.push(protect_record(
            &mut minted.union_key,
            sample,
            (provenance, &[]),
        )?);
    }
    let verdicts: Vec<_> = strays
        .iter()
        .map(|stray| {
            let mut records = whole(&minted);
            records.push(stray);
            extract_batch(&minted, &records, &[])
        })
        .collect();
    assert_eq!(verdicts[0], Err(Error::InvalidBinding));
    assert_eq!(verdicts[1], Err(Error::InvalidBinding));
    // A decode refusal of the reader of each family: the encoding.
    assert!(verdicts[2..]
        .iter()
        .all(|verdict| *verdict == Err(Error::InvalidEncoding)));
    assert_eq!(extract_batch(&minted, &whole(&minted), &[]), Ok(6));
    Ok(())
}

/// A key no record names is refused: the keys are exactly the ones the
/// records need, so a third cohort key beside the two that protected them
/// refuses, and the two admit.
#[test]
fn a_key_no_record_names_is_refused() -> TestResult {
    let minted = mint_batch()?;
    let extra = cohort_key(
        minted.root,
        minted.operation_id,
        (hash(0x61), minted.scope),
        &CES_KINDS,
    )?;
    let records = whole(&minted);
    let keys = [&minted.ces_key, &minted.union_key];
    assert_eq!(
        extract_under(minted.expect(), (&records, &[]), &keys),
        Ok(6)
    );
    let more = [keys[0], keys[1], &extra];
    assert_eq!(
        extract_under(minted.expect(), (&records, &[]), &more),
        Err(Error::InvalidBinding)
    );
    Ok(())
}

/// A CES1 nothing lists is outside the closure of the Observation CPN1, so a
/// batch holding it is refused with every listed record consistent.
#[test]
fn a_ces1_nothing_lists_is_refused_by_the_closure() -> TestResult {
    let mut minted = mint_batch()?;
    let (stray, _) = reprotect_ces1(&mut minted.ces_key, &minted.ces_bytes[0], |fields| {
        fields.event_id = [9; 16];
    })?;
    let mut records = whole(&minted);
    assert_eq!(extract_batch(&minted, &records, &[]), Ok(6));
    records.push(&stray);
    assert_eq!(
        extract_batch(&minted, &records, &[]),
        Err(Error::InvalidBinding)
    );
    Ok(())
}

/// The Control form still refuses every record of a materialization.
#[test]
fn the_control_form_refuses_observation_records() -> TestResult {
    let minted = mint_batch()?;
    let all = whole(&minted);
    let inputs: Vec<_> = all.iter().map(|record| record_input(record)).collect();
    let form = CommunityArtifactBatchFormV1::Control(CommunityControlBatchInputV1 {
        timeline: minted.root,
        generation: GENERATION,
        owner_binding_digest: COB,
        records: &inputs,
        graph_root: None,
        current_head: None,
        expected_head: None,
    });
    assert_eq!(
        prepare_community_artifact_batch_v1(&SEAL, form, &[&minted.ces_key, &minted.union_key])
            .err(),
        Some(Error::InvalidBinding)
    );
    Ok(())
}

/// The CES1 child edges an `InputIndex` CPN1's own typed inputs name.
fn leaf_edges(node_bytes: &[u8]) -> Fallible<Vec<ArtifactChildEdgeV1>> {
    let node = CommunityNativeNodeV1::from_canonical_cbor(node_bytes)?;
    let CommunityInputIndexV1::Direct(inputs) = node.as_input().input_index else {
        return Err("direct".into());
    };
    let refs: Vec<_> = inputs.iter().collect::<Result<_, _>>()?;
    Ok(refs
        .iter()
        .filter_map(|reference| match reference {
            CommunityTypedInputRefV1::Artifact {
                artifact_digest,
                registration_address,
                ..
            } => Some(edge(*artifact_digest, *registration_address)),
            _ => None,
        })
        .collect())
}

/// A 300-Event cut's materialization: its COV1, CPE1, the two CIB1 groups,
/// the two `InputIndex` CPN1s and the Observation CPN1 protected, with every
/// CES1 retained.
struct Grouped {
    expect: Expect,
    key: CommunityArtifactProtectorV1,
    retained: Vec<CommunityRetainedSourceV1>,
    /// `[cov, proof, bundle0, bundle1, node0, node1, observation]`.
    batch: Vec<CommunityProtectedRecordV1>,
    /// The plaintexts of each group and its `InputIndex` CPN1, and of the
    /// Observation CPN1.
    groups: Vec<(Vec<u8>, Vec<u8>)>,
    observation_bytes: Vec<u8>,
    provenance: Hash,
}

fn grouped_fixture() -> Fallible<Grouped> {
    let history = history(300, EVENT_TYPE, None)?;
    let root = history.root;
    let installed = Installed::new(vec![RULE])?;
    let members = installed.members()?;
    let catalogue = installed.catalogue()?;
    let profile = profile(&members, catalogue.digest())?;
    let sources = prepare(&history, &installed, honest(&history, root))??;
    let scope = scope_set(vec![scope_row(hash(0x70), root, root, &profile)?])?;
    let address = |index: usize| {
        let mut bytes = [3_u8; 32];
        bytes[..8].copy_from_slice(&index.to_be_bytes());
        Hash::from_bytes(bytes)
    };
    let registrations: Vec<Hash> = (0..300).map(address).collect();
    let authority = [(root, hash(0x90))];
    let evidence = sources.evidence(evidence_input(&registrations, &authority))?;
    let records = sources.finish(bound(&evidence, &registrations, &authority))?;
    let owner = community_catalogue_owner_reference_v1(root, GENERATION)?;
    let retained: Vec<_> = sources
        .event_sources()
        .zip(&registrations)
        .map(|(bytes, registration)| CommunityRetainedSourceV1 {
            digest: adr_h("CES1", bytes),
            edge: edge(adr_h("CES1", bytes), *registration),
            owner_reference: owner,
            source_scope_binding_digest: scope,
            evidence_not_after_micros: u64::MAX,
        })
        .collect();
    let operation_id = sources.operation_id();
    let cover = evidence.scope_binding_digest;
    let mut key = cohort_key(root, operation_id, (cover, scope), &UNION_KINDS)?;
    let provenance = evidence.provenance_digest;
    let cov = protect_cov(&mut key, sources.observation_value(), provenance)?;
    let proof = protect_record(&mut key, &records.source_proof, (provenance, &[]))?;
    let mut bundles = Vec::new();
    let mut nodes = Vec::new();
    for minted in &records.input_groups {
        let (group, node) = (&minted.group, &minted.node);
        let bundle = protect_kind(
            &mut key,
            CommunityArtifactKindV1::BoundedRecordBundle,
            group,
            (provenance, Vec::new()),
        )?;
        let mut edges = leaf_edges(node)?;
        edges.push(edge_of(&bundle));
        let kind = CommunityArtifactKindV1::ExecutionProvenance;
        nodes.push(protect_kind(&mut key, kind, node, (provenance, edges))?);
        bundles.push(bundle);
    }
    let mut edges: Vec<_> = nodes.iter().map(edge_of).collect();
    edges.push(edge_of(&cov));
    let observation = protect_kind(
        &mut key,
        CommunityArtifactKindV1::ExecutionProvenance,
        &records.observation_node,
        (provenance, edges),
    )?;
    let mut batch = vec![cov, proof];
    batch.extend(bundles);
    batch.extend(nodes);
    batch.push(observation);
    Ok(Grouped {
        expect: Expect {
            root,
            operation_id,
            cover,
            provenance,
            authority: authority_digest(&authority)?,
        },
        key,
        retained,
        batch,
        groups: records
            .input_groups
            .iter()
            .map(|minted| (minted.group.to_vec(), minted.node.to_vec()))
            .collect(),
        observation_bytes: records.observation_node.to_vec(),
        provenance,
    })
}

/// The verdict over `grouped`'s batch with `swap` replacing the records at
/// the given indices.
fn grouped_verdict(
    grouped: &Grouped,
    swap: &[(usize, &CommunityProtectedRecordV1)],
) -> Result<usize, Error> {
    let mut refs: Vec<_> = grouped.batch.iter().collect();
    for (index, record) in swap {
        refs[*index] = record;
    }
    extract_under(grouped.expect, (&refs, &grouped.retained), &[&grouped.key])
}

/// A cut of more than 256 Events names its CES1s through `InputIndex` CPN1s
/// and CIB1 groups; the CES1s are retained, so only the groups, their nodes,
/// the COV1, the CPE1 and the Observation CPN1 are in the batch.
#[test]
fn a_grouped_cut_is_admitted_with_its_groups_and_retained_sources() -> TestResult {
    let mut grouped = grouped_fixture()?;
    assert_eq!(grouped_verdict(&grouped, &[]), Ok(7));
    // A leaf ref naming another registration address is refused.
    grouped.retained[7].edge.registration_address = hash(0x15);
    assert_eq!(grouped_verdict(&grouped, &[]), Err(Error::InvalidBinding));
    Ok(())
}

/// A scalar edit of a CIB1 group's fields.
type GroupEdit = for<'a> fn(&mut CommunityInputGroupInputV1<'a>);

/// `grouped`'s first group edited, its `InputIndex` CPN1 and the Observation
/// CPN1 rebuilt over it: `(bundle0, node0, observation)`.
fn forged_first_group(
    grouped: &mut Grouped,
    edit: GroupEdit,
) -> Fallible<[CommunityProtectedRecordV1; 3]> {
    let group = CommunityInputGroupV1::from_canonical_cbor(&grouped.groups[0].0)?;
    let mut fields = *group.as_input();
    edit(&mut fields);
    let group = CommunityInputGroupV1::new(fields)?;
    let provenance = grouped.provenance;
    let bundle = protect_kind(
        &mut grouped.key,
        CommunityArtifactKindV1::BoundedRecordBundle,
        &group.to_canonical_cbor(),
        (provenance, Vec::new()),
    )?;
    let node = CommunityNativeNodeV1::from_canonical_cbor(&grouped.groups[0].1)?;
    let mut input = *node.as_input();
    input.content.logical_digest = group.digest();
    let node = CommunityNativeNodeV1::new(input)?;
    let mut edges = leaf_edges(&grouped.groups[0].1)?;
    edges.push(edge_of(&bundle));
    let kind = CommunityArtifactKindV1::ExecutionProvenance;
    let node_record = protect_kind(
        &mut grouped.key,
        kind,
        &node.to_canonical_cbor(),
        (provenance, edges),
    )?;
    let second = CommunityNativeNodeV1::from_canonical_cbor(&grouped.groups[1].1)?;
    let observation = CommunityNativeNodeV1::from_canonical_cbor(&grouped.observation_bytes)?;
    let mut input = *observation.as_input();
    let references = [node.reference(), second.reference()];
    input.input_index = CommunityInputIndexV1::Grouped {
        groups: CommunityNativeNodeReferencesV1::from_references(&references),
        total_leaf_count: 300,
    };
    let edges = vec![
        edge_of(&node_record),
        edge_of(&grouped.batch[5]),
        edge_of(&grouped.batch[0]),
    ];
    let observation = protect_kind(
        &mut grouped.key,
        kind,
        &CommunityNativeNodeV1::new(input)?.to_canonical_cbor(),
        (provenance, edges),
    )?;
    Ok([bundle, node_record, observation])
}

/// The CIB1 group binds the Timeline and generation of the batch, each alone:
/// its `InputIndex` CPN1 and the Observation CPN1 are rebuilt over the
/// changed group, and an unchanged group rebuilt the same way is admitted.
#[test]
fn the_observation_extractor_binds_a_cib1_group_to_its_timeline_and_generation() -> TestResult {
    let mut grouped = grouped_fixture()?;
    let edits: [(GroupEdit, Result<usize, Error>); 3] = [
        (|_| {}, Ok(7)),
        (
            |fields| fields.timeline = TimelineId::new(),
            Err(Error::InvalidBinding),
        ),
        (
            |fields| fields.generation = [0xee; 16],
            Err(Error::InvalidBinding),
        ),
    ];
    for (edit, verdict) in edits {
        let [bundle, node, observation] = forged_first_group(&mut grouped, edit)?;
        let swap = [(2, &bundle), (4, &node), (6, &observation)];
        assert_eq!(grouped_verdict(&grouped, &swap), verdict);
    }
    Ok(())
}

/// A leaf no `InputIndex` CPN1 of the fixture holds.
const OTHER_LEAF: [CommunityTypedInputRefV1<'static>; 1] = [CommunityTypedInputRefV1::Artifact {
    owner_reference: hash(0x11),
    artifact_class: ErasureArtifactClassV1::TimelineReplay,
    artifact_digest: hash(0x12),
    registration_address: hash(0x13),
    source_scope_binding_digest: hash(0x14),
}];

/// A leaf that is no CES1 ref: a native node reference.
const NATIVE_LEAF: [CommunityTypedInputRefV1<'static>; 1] = [CommunityTypedInputRefV1::Native(
    CommunityNativeNodeReferenceV1 {
        store_incarnation: [1; 16],
        producer_ordinal: 1,
        node_ordinal: 1,
        node_digest: hash(0x13),
    },
)];

/// A CIB1 records its group: its leaves are the direct inputs of the
/// `InputIndex` CPN1 whose content it is, and its consumer content is the
/// Observation CPN1's content. Each is changed alone, with the CPN1s rebuilt
/// over the changed group; the unchanged group is admitted.
#[test]
fn a_cib1_group_must_record_the_inputs_and_consumer_of_its_input_index() -> TestResult {
    let mut grouped = grouped_fixture()?;
    let edits: [(GroupEdit, Result<usize, Error>); 4] = [
        (|_| {}, Ok(7)),
        (
            |fields| fields.leaves = CommunityTypedInputRefsV1::from_references(&NATIVE_LEAF),
            Err(Error::InvalidBinding),
        ),
        (
            |fields| fields.consumer_content.logical_digest = hash(0x21),
            Err(Error::InvalidBinding),
        ),
        (
            |fields| fields.leaves = CommunityTypedInputRefsV1::from_references(&OTHER_LEAF),
            Err(Error::InvalidBinding),
        ),
    ];
    for (edit, verdict) in edits {
        let [bundle, node, observation] = forged_first_group(&mut grouped, edit)?;
        let swap = [(2, &bundle), (4, &node), (6, &observation)];
        assert_eq!(grouped_verdict(&grouped, &swap), verdict);
    }
    Ok(())
}

/// The native references of `grouped`'s two `InputIndex` CPN1s.
fn group_references(grouped: &Grouped) -> Fallible<[CommunityNativeNodeReferenceV1; 2]> {
    let reference = |index: usize| -> Fallible<CommunityNativeNodeReferenceV1> {
        Ok(CommunityNativeNodeV1::from_canonical_cbor(&grouped.groups[index].1)?.reference())
    };
    Ok([reference(0)?, reference(1)?])
}

/// `grouped`'s Observation CPN1 over its honest groups, with `references` and
/// `total` as its grouped input index.
fn observation_over(
    grouped: &mut Grouped,
    (references, node_edges): (&[CommunityNativeNodeReferenceV1], [ArtifactChildEdgeV1; 2]),
    total: u64,
) -> Fallible<CommunityProtectedRecordV1> {
    let honest = CommunityNativeNodeV1::from_canonical_cbor(&grouped.observation_bytes)?;
    let mut input = *honest.as_input();
    input.input_index = CommunityInputIndexV1::Grouped {
        groups: CommunityNativeNodeReferencesV1::from_references(references),
        total_leaf_count: total,
    };
    let edges = vec![node_edges[0], node_edges[1], edge_of(&grouped.batch[0])];
    protect_kind(
        &mut grouped.key,
        CommunityArtifactKindV1::ExecutionProvenance,
        &CommunityNativeNodeV1::new(input)?.to_canonical_cbor(),
        (grouped.provenance, edges),
    )
}

/// The Observation CPN1 names each group by its whole native reference and
/// declares the number of leaves its groups hold, each changed alone.
#[test]
fn an_observation_cpn1_names_its_groups_by_whole_reference_and_leaf_total() -> TestResult {
    let mut grouped = grouped_fixture()?;
    let honest = group_references(&grouped)?;
    let mut earlier = honest;
    earlier[0].producer_ordinal -= 1;
    let cases = [
        (honest, 300, Ok(7)),
        (earlier, 300, Err(Error::InvalidBinding)),
        (honest, 299, Err(Error::InvalidBinding)),
    ];
    for (references, total, verdict) in cases {
        let node_edges = [edge_of(&grouped.batch[4]), edge_of(&grouped.batch[5])];
        let observation = observation_over(&mut grouped, (&references, node_edges), total)?;
        assert_eq!(grouped_verdict(&grouped, &[(6, &observation)]), verdict);
    }
    Ok(())
}

/// A retained CES1 is listed as a required `TimelineReplay` child: with the
/// CPN1's ARD1 listing the very same edge, so that only the edge's `required`
/// flag differs, a non-required retained CES1 is refused.
#[test]
fn a_retained_ces1_must_be_a_required_timeline_replay_record() -> TestResult {
    let mut minted = mint_batch()?;
    for (required, verdict) in [(true, Ok(5)), (false, Err(Error::InvalidBinding))] {
        let mut retained = retained_source(&minted, 0)?;
        retained.edge.required = required;
        let mut edges: Vec<_> = minted.ces[1..].iter().map(edge_of).collect();
        edges.extend([edge_of(&minted.cov), retained.edge]);
        let node = protect_kind(
            &mut minted.union_key,
            CommunityArtifactKindV1::ExecutionProvenance,
            &minted.node_bytes,
            (minted.provenance, edges),
        )?;
        let mut records = whole(&minted);
        records.remove(0);
        records[4] = &node;
        assert_eq!(extract_batch(&minted, &records, &[retained]), verdict);
    }
    Ok(())
}

/// Every record but a CES1 carries the CAR1 provenance of the Observation
/// CPN1: a CPE1 under any other digest is refused, the only difference.
#[test]
fn the_cpe1_carries_the_provenance_of_the_observation_cpn1() -> TestResult {
    let mut minted = mint_batch()?;
    for (provenance, verdict) in [
        (minted.provenance, Ok(6)),
        (hash(0x79), Err(Error::InvalidBinding)),
    ] {
        let proof = protect_record(
            &mut minted.union_key,
            &minted.proof_bytes,
            (provenance, &[]),
        )?;
        let mut records = whole(&minted);
        records[4] = &proof;
        assert_eq!(extract_batch(&minted, &records, &[]), verdict);
    }
    Ok(())
}

/// The 300 leaf refs of `grouped`'s groups in canonical order.
fn leaf_refs(grouped: &Grouped) -> Vec<CommunityTypedInputRefV1<'static>> {
    let mut refs: Vec<_> = grouped
        .retained
        .iter()
        .map(|retained| CommunityTypedInputRefV1::Artifact {
            owner_reference: retained.owner_reference,
            artifact_class: ErasureArtifactClassV1::TimelineReplay,
            artifact_digest: retained.digest,
            registration_address: retained.edge.registration_address,
            source_scope_binding_digest: retained.source_scope_binding_digest,
        })
        .collect();
    refs.sort_by_key(ref_order);
    refs
}

/// The CIB1 over `chunk`, as the fixture's groups record their consumer, and
/// its digest.
fn bundle_of(
    grouped: &mut Grouped,
    chunk: &[CommunityTypedInputRefV1<'_>],
) -> Fallible<(CommunityProtectedRecordV1, Hash)> {
    let template = CommunityInputGroupV1::from_canonical_cbor(&grouped.groups[0].0)?;
    let leaves = CommunityTypedInputRefsV1::from_references(chunk);
    let fields = CommunityInputGroupInputV1 {
        leaves,
        ..*template.as_input()
    };
    let group = CommunityInputGroupV1::new(fields)?;
    let bundle = protect_kind(
        &mut grouped.key,
        CommunityArtifactKindV1::BoundedRecordBundle,
        &group.to_canonical_cbor(),
        (grouped.provenance, Vec::new()),
    )?;
    Ok((bundle, group.digest()))
}

/// The `InputIndex` CPN1 of the fixture's node `index` over `chunk` and the
/// CIB1 `bundle` of digest `digest`, with its reference.
fn node_of(
    grouped: &mut Grouped,
    (index, chunk, class): (
        usize,
        &[CommunityTypedInputRefV1<'_>],
        RecordedDependencyClassV1,
    ),
    (digest, bundle): (Hash, &CommunityProtectedRecordV1),
) -> Fallible<(CommunityProtectedRecordV1, CommunityNativeNodeReferenceV1)> {
    let honest = CommunityNativeNodeV1::from_canonical_cbor(&grouped.groups[index].1)?;
    let mut input = *honest.as_input();
    input.content.logical_digest = digest;
    input.dependency_class = class;
    input.input_index =
        CommunityInputIndexV1::Direct(CommunityTypedInputRefsV1::from_references(chunk));
    let node = CommunityNativeNodeV1::new(input)?;
    let mut edges: Vec<_> = chunk
        .iter()
        .map(|leaf| edge(ref_order(leaf).2, ref_order(leaf).3))
        .collect();
    edges.push(edge_of(bundle));
    let record = protect_kind(
        &mut grouped.key,
        CommunityArtifactKindV1::ExecutionProvenance,
        &node.to_canonical_cbor(),
        (grouped.provenance, edges),
    )?;
    Ok((record, node.reference()))
}

/// A group of `chunk`: its CIB1, and its `InputIndex` CPN1 of the node
/// `index` of the honest fixture over the same leaves, with the reference.
fn group_of(
    grouped: &mut Grouped,
    (index, class): (usize, RecordedDependencyClassV1),
    chunk: &[CommunityTypedInputRefV1<'_>],
) -> Fallible<(
    [CommunityProtectedRecordV1; 2],
    CommunityNativeNodeReferenceV1,
)> {
    let (bundle, digest) = bundle_of(grouped, chunk)?;
    let (record, reference) = node_of(grouped, (index, chunk, class), (digest, &bundle))?;
    Ok(([bundle, record], reference))
}

/// `grouped` regrouped into the two `chunks` of leaves, every record rebuilt
/// over them and the Observation CPN1 declaring `total` leaves: the swaps of
/// `[bundle0, bundle1, node0, node1, observation]` into the batch.
fn regrouped(
    grouped: &mut Grouped,
    chunks: (
        &[CommunityTypedInputRefV1<'_>],
        &[CommunityTypedInputRefV1<'_>],
    ),
    (total, class): (u64, RecordedDependencyClassV1),
) -> Fallible<Vec<(usize, CommunityProtectedRecordV1)>> {
    let endogenous = RecordedDependencyClassV1::EndogenousRecomputed;
    let ([bundle0, node0], first) = group_of(grouped, (0, class), chunks.0)?;
    let ([bundle1, node1], second) = group_of(grouped, (1, endogenous), chunks.1)?;
    let node_edges = [edge_of(&node0), edge_of(&node1)];
    let observation = observation_over(grouped, (&[first, second], node_edges), total)?;
    Ok(vec![
        (2, bundle0),
        (3, bundle1),
        (4, node0),
        (5, node1),
        (6, observation),
    ])
}

/// The groups of an Observation CPN1 are the consecutive 256-leaf chunks of
/// one strictly ascending list, only the last chunk shorter (ADR-129 section
/// 3): a short first group, a leaf out of order across groups and a leaf
/// repeated across groups are each refused with every record rebuilt over
/// them, so only the partition differs; the honest chunks are admitted.
#[test]
fn the_groups_of_an_observation_cpn1_partition_its_sorted_leaves() -> TestResult {
    let mut grouped = grouped_fixture()?;
    let leaves = leaf_refs(&grouped);
    let mut crossed = leaves.clone();
    crossed.swap(255, 256);
    let mut repeated = leaves.clone();
    repeated[256] = leaves[255];
    let cases = [
        (&leaves, 256, Ok(7)),
        (&leaves, 255, Err(Error::InvalidBinding)),
        (&crossed, 256, Err(Error::InvalidBinding)),
        (&repeated, 256, Err(Error::InvalidBinding)),
    ];
    for (list, first, verdict) in cases {
        let endogenous = RecordedDependencyClassV1::EndogenousRecomputed;
        let swaps = regrouped(&mut grouped, list.split_at(first), (300, endogenous))?;
        let swap: Vec<_> = swaps
            .iter()
            .map(|(index, record)| (*index, record))
            .collect();
        assert_eq!(grouped_verdict(&grouped, &swap), verdict);
    }
    Ok(())
}

/// A leaf repeated across two groups is refused by the partition alone: the
/// retained CES1 the repeat displaces is dropped from the retained set, so no
/// unlisted record or unresolved child can refuse the batch instead.
#[test]
fn a_leaf_repeated_across_groups_is_refused_by_the_partition_alone() -> TestResult {
    let mut grouped = grouped_fixture()?;
    let leaves = leaf_refs(&grouped);
    let CommunityTypedInputRefV1::Artifact {
        artifact_digest: displaced,
        ..
    } = leaves[256]
    else {
        return Err("artifact leaf".into());
    };
    grouped
        .retained
        .retain(|retained| retained.digest != displaced);
    let mut repeated = leaves.clone();
    repeated[256] = leaves[255];
    let endogenous = RecordedDependencyClassV1::EndogenousRecomputed;
    let swaps = regrouped(&mut grouped, repeated.split_at(256), (300, endogenous))?;
    let swap: Vec<_> = swaps
        .iter()
        .map(|(index, record)| (*index, record))
        .collect();
    assert_eq!(grouped_verdict(&grouped, &swap), Err(Error::InvalidBinding));
    Ok(())
}

/// The first CES1 of `minted` as an earlier materialization holds it under
/// `class`, with the ref of it the Observation CPN1 names it by.
fn retained_under(
    minted: &Minted,
    class: ErasureArtifactClassV1,
) -> Fallible<(CommunityRetainedSourceV1, CommunityTypedInputRefV1<'static>)> {
    let mut retained = retained_source(minted, 0)?;
    retained.edge.artifact_class = class;
    let reference = CommunityTypedInputRefV1::Artifact {
        owner_reference: retained.owner_reference,
        artifact_class: class,
        artifact_digest: retained.digest,
        registration_address: retained.edge.registration_address,
        source_scope_binding_digest: retained.source_scope_binding_digest,
    };
    Ok((retained, reference))
}

/// The Observation CPN1 of `minted` naming its first CES1 by `reference` and
/// listing `retained`'s edge for it, over the other CES1s and the COV1.
fn listing_retained(
    minted: &mut Minted,
    retained: &CommunityRetainedSourceV1,
    reference: CommunityTypedInputRefV1<'static>,
) -> Fallible<CommunityProtectedRecordV1> {
    let bytes = node_bytes_over(&minted.node_bytes, retained.digest, reference)?;
    let mut edges: Vec<_> = minted.ces[1..].iter().map(edge_of).collect();
    edges.extend([edge_of(&minted.cov), retained.edge]);
    protect_kind(
        &mut minted.union_key,
        CommunityArtifactKindV1::ExecutionProvenance,
        &bytes,
        (minted.provenance, edges),
    )
}

/// An `InputIndex` CPN1 has the consumer's Endogenous class: a presentation
/// or fixed-policy class is refused, each alone, with every record rebuilt.
#[test]
fn an_input_index_cpn1_must_be_endogenous() -> TestResult {
    let mut grouped = grouped_fixture()?;
    let leaves = leaf_refs(&grouped);
    let cases = [
        (RecordedDependencyClassV1::EndogenousRecomputed, Ok(7)),
        (
            RecordedDependencyClassV1::PresentationOnly,
            Err(Error::InvalidBinding),
        ),
        (
            RecordedDependencyClassV1::FixedPolicy,
            Err(Error::InvalidBinding),
        ),
    ];
    for (class, verdict) in cases {
        let swaps = regrouped(&mut grouped, leaves.split_at(256), (300, class))?;
        let swap: Vec<_> = swaps
            .iter()
            .map(|(index, record)| (*index, record))
            .collect();
        assert_eq!(grouped_verdict(&grouped, &swap), verdict);
    }
    Ok(())
}

/// `SourceGenesis` is no leaf of a CIB1: the last group's CIB1 lists it beside
/// the CES1 refs its `InputIndex` CPN1 holds, and is refused.
#[test]
fn a_cib1_leaf_that_is_source_genesis_is_refused() -> TestResult {
    let mut grouped = grouped_fixture()?;
    let leaves = leaf_refs(&grouped);
    let (head, tail) = leaves.split_at(256);
    let mut with = tail.to_vec();
    with.push(CommunityTypedInputRefV1::SourceGenesis {
        timeline: grouped.expect.root,
        genesis_chain_hash: hash(0x31),
    });
    let endogenous = RecordedDependencyClassV1::EndogenousRecomputed;
    let ([bundle0, node0], first) = group_of(&mut grouped, (0, endogenous), head)?;
    let (bundle1, digest) = bundle_of(&mut grouped, &with)?;
    let (node1, second) = node_of(&mut grouped, (1, tail, endogenous), (digest, &bundle1))?;
    let node_edges = [edge_of(&node0), edge_of(&node1)];
    let observation = observation_over(&mut grouped, (&[first, second], node_edges), 300)?;
    let swap = [
        (2, &bundle0),
        (3, &bundle1),
        (4, &node0),
        (5, &node1),
        (6, &observation),
    ];
    assert_eq!(grouped_verdict(&grouped, &swap), Err(Error::InvalidBinding));
    Ok(())
}

/// `SourceGenesis` is the sole input of an empty cut's Observation CPN1: one
/// beside the CES1 inputs of a cut with rows is refused.
#[test]
fn a_source_genesis_input_beside_ces1_inputs_is_refused() -> TestResult {
    let mut minted = mint_batch()?;
    let node_bytes = minted.node_bytes.clone();
    let honest = CommunityNativeNodeV1::from_canonical_cbor(&node_bytes)?;
    let CommunityInputIndexV1::Direct(inputs) = honest.as_input().input_index else {
        return Err("direct".into());
    };
    let mut refs: Vec<_> = inputs.iter().collect::<Result<_, _>>()?;
    refs.push(CommunityTypedInputRefV1::SourceGenesis {
        timeline: minted.root,
        genesis_chain_hash: hash(0x31),
    });
    let mut input = *honest.as_input();
    input.input_index =
        CommunityInputIndexV1::Direct(CommunityTypedInputRefsV1::from_references(&refs));
    let node = protect_node(&mut minted, input)?;
    assert_eq!(with_node(&minted, &node), Err(Error::InvalidBinding));
    Ok(())
}

/// The record bound is inclusive: exactly 2048 records pass it and are judged by
/// the rest (`InvalidBinding`), 2049 exceed it.
#[test]
fn the_record_bound_is_2048_inclusive() -> TestResult {
    let minted = mint_batch()?;
    let keys = [&minted.ces_key, &minted.union_key];
    let inputs = |count: usize| -> Vec<_> {
        std::iter::repeat_with(|| record_input(&minted.cov))
            .take(count)
            .collect()
    };
    assert_eq!(
        extract_inputs(minted.expect(), (&inputs(2048), &[]), &keys),
        Err(Error::InvalidBinding)
    );
    assert_eq!(
        extract_inputs(minted.expect(), (&inputs(2049), &[]), &keys),
        Err(Error::BoundsExceeded)
    );
    Ok(())
}

/// A retained CES1 is a `TimelineReplay` record: with the CPN1's ref and its
/// ARD1 edge both naming another class it is refused (a CPE1 row is always
/// `TimelineReplay`, so the CPE1 refuses it too; the retained edge's own class
/// is isolated by `a_retained_source_must_be_the_record_the_ref_names`).
#[test]
fn a_retained_ces1_of_another_class_is_refused() -> TestResult {
    let mut minted = mint_batch()?;
    let classes = [
        (ErasureArtifactClassV1::TimelineReplay, Ok(5)),
        (
            ErasureArtifactClassV1::CausalTrace,
            Err(Error::InvalidBinding),
        ),
    ];
    for (class, verdict) in classes {
        let (retained, reference) = retained_under(&minted, class)?;
        let node = listing_retained(&mut minted, &retained, reference)?;
        let mut records = whole(&minted);
        records.remove(0);
        records[4] = &node;
        assert_eq!(extract_batch(&minted, &records, &[retained]), verdict);
    }
    Ok(())
}

/// An Observation CPN1 with no inputs lists only its COV1, and is refused
/// over a CPE1 that has rows.
#[test]
fn an_observation_cpn1_with_an_empty_input_index_is_refused_over_a_cpe1_with_rows() -> TestResult {
    let mut minted = mint_batch()?;
    let node_bytes = minted.node_bytes.clone();
    let honest = CommunityNativeNodeV1::from_canonical_cbor(&node_bytes)?;
    let mut input = *honest.as_input();
    input.input_index = CommunityInputIndexV1::Empty;
    let bytes = CommunityNativeNodeV1::new(input)?.to_canonical_cbor();
    let node = protect_record(
        &mut minted.union_key,
        &bytes,
        (minted.provenance, &[&minted.cov]),
    )?;
    let records = [&minted.cov, &minted.proof, &node];
    assert_eq!(
        extract_under(minted.expect(), (&records, &[]), &[&minted.union_key]),
        Err(Error::InvalidBinding)
    );
    Ok(())
}

/// A CES1 under a cover that is not its own source scope is refused, with
/// every other record of the materialization consistent with it (its CPN1
/// names the very record that was protected), so only the cover differs.
#[test]
fn a_ces1_under_another_cover_is_refused_by_the_cover_alone() -> TestResult {
    let minted = mint_with(3, Some(hash(0x5a)))?;
    assert_eq!(
        extract_batch(&minted, &whole(&minted), &[]),
        Err(Error::InvalidBinding)
    );
    let honest = mint_batch()?;
    assert_eq!(extract_batch(&honest, &whole(&honest), &[]), Ok(6));
    Ok(())
}

/// A scalar edit of a CPN1's fields.
type NodeEdit = for<'a> fn(&mut CommunityNativeNodeInputV1<'a>);

/// The honest Observation CPN1 of `minted` with `input` instead of its
/// fields, over the same COV1 and CES1 children.
fn protect_node(
    minted: &mut Minted,
    input: CommunityNativeNodeInputV1<'_>,
) -> Fallible<CommunityProtectedRecordV1> {
    let bytes = CommunityNativeNodeV1::new(input)?.to_canonical_cbor();
    let mut children = vec![&minted.cov];
    children.extend(minted.ces.iter());
    protect_record(
        &mut minted.union_key,
        &bytes,
        (minted.provenance, &children),
    )
}

/// `minted` with its Observation CPN1 (index 5) replaced by `node`.
fn with_node(minted: &Minted, node: &CommunityProtectedRecordV1) -> Result<usize, Error> {
    let mut records = whole(minted);
    records[5] = node;
    extract_batch(minted, &records, &[])
}

/// Each single field of the Observation CPN1 that the batch binds, a
/// content family that is not the COV1, an unknown node kind, a typed input
/// that is not a CES1 and an empty input index are refused, one at a time.
#[test]
fn the_observation_extractor_binds_each_field_of_the_observation_cpn1() -> TestResult {
    let mut minted = mint_batch()?;
    let node_bytes = minted.node_bytes.clone();
    let honest = CommunityNativeNodeV1::from_canonical_cbor(&node_bytes)?;
    let edits: [NodeEdit; 10] = [
        |input| input.store_incarnation = [0x0b; 16],
        |input| input.timeline = TimelineId::new(),
        |input| input.generation = [0xee; 16],
        |input| input.scope_binding_digest = hash(0x61),
        |input| input.authorization_digest = hash(0x62),
        |input| input.provenance_digest = hash(0x63),
        |input| input.evidence_not_after_micros = HORIZON - 1,
        |input| input.content.record_magic = *b"CIB1",
        |input| input.kind = CommunityNativeNodeKindV1::HostProgress,
        |input| input.input_index = CommunityInputIndexV1::Empty,
    ];
    for edit in edits {
        let mut input = *honest.as_input();
        edit(&mut input);
        let node = protect_node(&mut minted, input)?;
        assert_eq!(with_node(&minted, &node), Err(Error::InvalidBinding));
    }
    let earlier = CommunityNativeNodeReferenceV1 {
        producer_ordinal: honest.as_input().producer_ordinal - 1,
        node_ordinal: 0,
        node_digest: hash(0x21),
        ..honest.reference()
    };
    let foreign = [CommunityTypedInputRefV1::Native(earlier)];
    let mut input = *honest.as_input();
    input.input_index =
        CommunityInputIndexV1::Direct(CommunityTypedInputRefsV1::from_references(&foreign));
    let node = protect_node(&mut minted, input)?;
    assert_eq!(with_node(&minted, &node), Err(Error::InvalidBinding));
    Ok(())
}

/// A scalar edit of a CPE1's fields.
type SourceEdit = fn(&mut CommunityObservationSourceInputV1);

/// A scalar edit of a COV1's fields.
type ValueEdit = for<'a> fn(&mut CommunityObservationValueInputV1<'a>);

/// The CPE1 binds the Timeline, generation, `M_id` and authority of the
/// batch, each alone (no record names it, so only its own checks can refuse).
#[test]
fn the_observation_extractor_binds_each_field_of_the_cpe1() -> TestResult {
    let mut minted = mint_batch()?;
    let proof_bytes = minted.proof_bytes.clone();
    let proof = CommunityObservationSourceV1::from_canonical_cbor(&proof_bytes)?;
    let edits: [SourceEdit; 5] = [
        |input| input.timeline = TimelineId::new(),
        |input| input.generation = [0xee; 16],
        |input| input.operation_id = [0x42; 16],
        |input| input.authority_request_digest = hash(0x64),
        |input| input.evidence_not_after_micros = HORIZON - 1,
    ];
    for edit in edits {
        let mut input = proof.as_input().clone();
        edit(&mut input);
        let bytes = CommunityObservationSourceV1::new(input)?.to_canonical_cbor();
        let record = protect_record(&mut minted.union_key, &bytes, (minted.provenance, &[]))?;
        let mut records = whole(&minted);
        records[4] = &record;
        assert_eq!(
            extract_batch(&minted, &records, &[]),
            Err(Error::InvalidBinding)
        );
    }
    Ok(())
}

/// The COV1 binds the Timeline, generation and `M_id`, each alone: the CPN1
/// and the CPE1's value digest are rebuilt over the changed COV1, so only the
/// COV1's own check refuses. A COV1 of other bytes that the CPE1 does not name
/// is refused by the CPE1.
#[test]
fn the_observation_extractor_binds_each_field_of_the_cov1() -> TestResult {
    let mut minted = mint_batch()?;
    let (cov_bytes, node_bytes) = (minted.cov_bytes.clone(), minted.node_bytes.clone());
    let honest = CommunityObservationValueV1::from_canonical_cbor(&cov_bytes)?;
    let node = CommunityNativeNodeV1::from_canonical_cbor(&node_bytes)?;
    let edits: [(ValueEdit, bool); 4] = [
        (|input| input.timeline = TimelineId::new(), true),
        (|input| input.generation = [0xee; 16], true),
        (|input| input.operation_id = [0x42; 16], true),
        // The same length, so only the observation the CPE1 names differs.
        (|input| input.observation_bytes = b"observatioN", false),
    ];
    for (edit, named) in edits {
        let mut value = *honest.as_input();
        edit(&mut value);
        let value = CommunityObservationValueV1::new(value)?;
        let cov = protect_cov(
            &mut minted.union_key,
            &value.to_canonical_cbor(),
            minted.provenance,
        )?;
        let mut input = *node.as_input();
        input.content.logical_digest = value.digest();
        let mut children = vec![&cov];
        children.extend(minted.ces.iter());
        let bytes = CommunityNativeNodeV1::new(input)?.to_canonical_cbor();
        let rebuilt = protect_record(
            &mut minted.union_key,
            &bytes,
            (minted.provenance, &children),
        )?;
        let proof = {
            let honest = CommunityObservationSourceV1::from_canonical_cbor(&minted.proof_bytes)?;
            let mut fields = honest.as_input().clone();
            if named {
                fields.observation_value_digest = value.digest();
            }
            let bytes = CommunityObservationSourceV1::new(fields)?.to_canonical_cbor();
            protect_record(&mut minted.union_key, &bytes, (minted.provenance, &[]))?
        };
        let mut records = whole(&minted);
        records[3] = &cov;
        records[4] = &proof;
        records[5] = &rebuilt;
        assert_eq!(
            extract_batch(&minted, &records, &[]),
            Err(Error::InvalidBinding)
        );
    }
    Ok(())
}

/// A second Observation CPN1, in either order, is refused: a materialization
/// has exactly one (a second COV1 is only reachable through a grouped node,
/// which this fixture cannot build).
#[test]
fn the_observation_extractor_refuses_a_second_observation_or_cov1() -> TestResult {
    let mut minted = mint_batch()?;
    let node_bytes = minted.node_bytes.clone();
    let honest = CommunityNativeNodeV1::from_canonical_cbor(&node_bytes)?;
    let mut input = *honest.as_input();
    input.node_ordinal += 1;
    let second = protect_node(&mut minted, input)?;
    let mut after = whole(&minted);
    after.push(&second);
    let mut before = whole(&minted);
    before.insert(0, &second);
    for records in [after, before] {
        assert_eq!(
            extract_batch(&minted, &records, &[]),
            Err(Error::InvalidBinding)
        );
    }
    Ok(())
}

/// An empty cut (no CES1, the `SourceGenesis` input) is admitted.
#[test]
fn an_empty_cut_is_admitted_by_the_observation_extractor() -> TestResult {
    let minted = mint_with(0, None)?;
    let records = whole(&minted);
    // No CES1: the CES1 cohort key protected nothing, so it is not supplied.
    assert_eq!(
        extract_under(minted.expect(), (&records, &[]), &[&minted.union_key]),
        Ok(3)
    );
    Ok(())
}

/// A fork child's batch: the CES1s owned by the parent and by the child sit
/// under two per-owner cohort keys, each under its owner's source scope; a
/// child-owned CES1 under the parent's key is refused. `wrong` protects the
/// third CES1 (the first the child owns) under the parent's key.
/// A fork child's expectation, its records and its three cohort keys.
type Forked = (
    Expect,
    Vec<CommunityProtectedRecordV1>,
    [CommunityArtifactProtectorV1; 3],
);

fn mint_forked(wrong: bool) -> Fallible<Forked> {
    let history = grown_history(3, EVENT_TYPE, (Some(2), 2))?;
    let (root, child) = (history.root, history.child.ok_or("a child")?);
    let installed = Installed::new(vec![RULE])?;
    let members = installed.members()?;
    let catalogue = installed.catalogue()?;
    let profile = profile(&members, catalogue.digest())?;
    let sources = prepare(&history, &installed, honest_stitched(&history)?)??;
    let root_scope = scope_set(vec![scope_row(hash(0x71), root, child, &profile)?])?;
    let child_scope = scope_set(vec![scope_row(hash(0x70), child, child, &profile)?])?;
    let operation_id = sources.operation_id();
    let mut root_key = cohort_key(child, operation_id, (root_scope, root_scope), &CES_KINDS)?;
    let mut child_key = cohort_key(child, operation_id, (child_scope, child_scope), &CES_KINDS)?;
    let mut batch = Vec::new();
    for (index, bytes) in sources.event_sources().enumerate() {
        let key = if index >= 2 && !(wrong && index == 2) {
            &mut child_key
        } else {
            &mut root_key
        };
        batch.push(protect_ces(key, bytes)?);
    }
    let registrations: Vec<Hash> = batch
        .iter()
        .map(|record| record.registration().address())
        .collect();
    let mut owners = [root, child];
    owners.sort_by_key(|owner| id(*owner));
    let authority: Vec<_> = owners.iter().map(|owner| (*owner, hash(0x90))).collect();
    let evidence = sources.evidence(evidence_input(&registrations, &authority))?;
    let records = sources.finish(bound(&evidence, &registrations, &authority))?;
    let mut union_key = cohort_key(
        child,
        operation_id,
        (evidence.scope_binding_digest, root_scope),
        &UNION_KINDS,
    )?;
    let provenance = evidence.provenance_digest;
    let cov = protect_cov(&mut union_key, sources.observation_value(), provenance)?;
    let proof = protect_record(&mut union_key, &records.source_proof, (provenance, &[]))?;
    let mut children = vec![&cov];
    children.extend(batch.iter());
    let node = protect_record(
        &mut union_key,
        &records.observation_node,
        (provenance, &children),
    )?;
    batch.extend([cov, proof, node]);
    let expect = Expect {
        root: child,
        operation_id,
        cover: evidence.scope_binding_digest,
        provenance: evidence.provenance_digest,
        authority: authority_digest(&authority)?,
    };
    Ok((expect, batch, [root_key, child_key, union_key]))
}

/// R9.10 and erratum item 11: a fork child's CES1s are of two owning
/// Timelines, each under its own per-owner cohort key and scope cover.
#[test]
fn a_fork_childs_batch_holds_both_owners_ces1s_under_their_own_keys() -> TestResult {
    let (expect, batch, keys) = mint_forked(false)?;
    let records: Vec<_> = batch.iter().collect();
    let refs: Vec<_> = keys.iter().collect();
    assert_eq!(extract_under(expect, (&records, &[]), &refs), Ok(7));
    let (expect, batch, keys) = mint_forked(true)?;
    let records: Vec<_> = batch.iter().collect();
    let refs: Vec<_> = keys.iter().collect();
    assert_eq!(
        extract_under(expect, (&records, &[]), &refs),
        Err(Error::InvalidBinding)
    );
    Ok(())
}

/// A scalar edit of a CES1's fields.
type SourceFieldEdit = for<'a> fn(&mut CommunityEventSourceInputV1<'a>);

/// A CES1 ref naming `record` as owned by `owner` under `scope`.
const fn ces_ref(
    record: &CommunityProtectedRecordV1,
    (logical, owner, scope): (Hash, Hash, Hash),
) -> CommunityTypedInputRefV1<'static> {
    CommunityTypedInputRefV1::Artifact {
        owner_reference: owner,
        artifact_class: ErasureArtifactClassV1::TimelineReplay,
        artifact_digest: logical,
        registration_address: record.registration().address(),
        source_scope_binding_digest: scope,
    }
}

/// The first CES1 of `minted` with `edit` applied, protected again under
/// `key`, and the ref the Observation CPN1 must hold for it.
fn reprotect_ces1(
    key: &mut CommunityArtifactProtectorV1,
    honest_bytes: &[u8],
    edit: SourceFieldEdit,
) -> Fallible<(
    CommunityProtectedRecordV1,
    CommunityTypedInputRefV1<'static>,
)> {
    let honest = CommunityEventSourceV1::from_canonical_cbor(honest_bytes)?;
    let mut fields = honest.as_input().clone();
    edit(&mut fields);
    let forged = CommunityEventSourceV1::new(fields)?;
    let record = protect_ces(key, &forged.to_canonical_cbor())?;
    let facts = (
        forged.digest(),
        forged.as_input().owner_reference,
        forged.as_input().source_scope_binding_digest,
    );
    let reference = ces_ref(&record, facts);
    Ok((record, reference))
}

/// The key of a CES1 ref in the CPN1's canonical order: the encoding orders
/// the fields as owner, class, digest, registration address and scope.
const fn ref_order(
    reference: &CommunityTypedInputRefV1<'_>,
) -> (Hash, ErasureArtifactClassV1, Hash, Hash, Hash) {
    match reference {
        CommunityTypedInputRefV1::Artifact {
            owner_reference,
            artifact_class,
            artifact_digest,
            registration_address,
            source_scope_binding_digest,
        } => (
            *owner_reference,
            *artifact_class,
            *artifact_digest,
            *registration_address,
            *source_scope_binding_digest,
        ),
        _ => (
            Hash::zero(),
            ErasureArtifactClassV1::TimelineReplay,
            Hash::zero(),
            Hash::zero(),
            Hash::zero(),
        ),
    }
}

/// The Observation CPN1 plaintext of `node_bytes` with the ref of the CES1
/// `replaced` (by its logical digest) replaced by `reference`.
fn node_bytes_over(
    node_bytes: &[u8],
    replaced: Hash,
    reference: CommunityTypedInputRefV1<'_>,
) -> Fallible<Vec<u8>> {
    let node = CommunityNativeNodeV1::from_canonical_cbor(node_bytes)?;
    let CommunityInputIndexV1::Direct(inputs) = node.as_input().input_index else {
        return Err("direct".into());
    };
    let mut refs: Vec<_> = inputs.iter().collect::<Result<_, _>>()?;
    let target = refs
        .iter()
        .position(|candidate| ref_order(candidate).2 == replaced)
        .ok_or("the ref of the replaced CES1")?;
    refs[target] = reference;
    refs.sort_by_key(ref_order);
    let mut input = *node.as_input();
    input.input_index =
        CommunityInputIndexV1::Direct(CommunityTypedInputRefsV1::from_references(&refs));
    Ok(CommunityNativeNodeV1::new(input)?
        .to_canonical_cbor()
        .to_vec())
}

/// The Observation CPN1 of `minted` rebuilt over `record` as its first CES1
/// under `reference`, so that every binding between the records is
/// re-derived.
fn node_over(
    minted: &mut Minted,
    record: &CommunityProtectedRecordV1,
    reference: CommunityTypedInputRefV1<'static>,
) -> Fallible<CommunityProtectedRecordV1> {
    let replaced = adr_h("CES1", &minted.ces_bytes[0]);
    let bytes = node_bytes_over(&minted.node_bytes, replaced, reference)?;
    let mut children = vec![&minted.cov, record];
    children.extend(minted.ces[1..].iter());
    protect_record(
        &mut minted.union_key,
        &bytes,
        (minted.provenance, &children),
    )
}

/// The CPE1 of `minted` with its first row naming the CES1 `reference` names,
/// protected again.
fn proof_over(
    minted: &mut Minted,
    reference: CommunityTypedInputRefV1<'static>,
) -> Fallible<CommunityProtectedRecordV1> {
    let CommunityTypedInputRefV1::Artifact {
        owner_reference,
        artifact_digest,
        registration_address,
        source_scope_binding_digest,
        ..
    } = reference
    else {
        return Err("an artifact ref".into());
    };
    let honest = CommunityObservationSourceV1::from_canonical_cbor(&minted.proof_bytes)?;
    let mut input = honest.as_input().clone();
    input.event_rows[0].source = CommunityEventSourceRefV1 {
        owner_reference,
        artifact_digest,
        registration_address,
        source_scope_binding_digest,
    };
    let bytes = CommunityObservationSourceV1::new(input)?.to_canonical_cbor();
    protect_record(&mut minted.union_key, &bytes, (minted.provenance, &[]))
}

/// `minted` with its first CES1 replaced by one `edit`ed, and its CPE1 row and
/// Observation CPN1 rebuilt over that CES1's own ref, so that only what `edit`
/// changed can differ: `[ces, proof, node]`.
fn forged_first_ces1(
    minted: &mut Minted,
    edit: SourceFieldEdit,
) -> Fallible<[CommunityProtectedRecordV1; 3]> {
    let (record, reference) = reprotect_ces1(&mut minted.ces_key, &minted.ces_bytes[0], edit)?;
    let proof = proof_over(minted, reference)?;
    let node = node_over(minted, &record, reference)?;
    Ok([record, proof, node])
}

/// A CES1 of another owner, or of another horizon than its header, is
/// refused with the CPE1 row and the CPN1 rebuilt over it, so that only that
/// field differs;
/// an edit that changes neither is admitted, proving the rest consistent.
#[test]
fn the_observation_extractor_binds_a_ces1_to_its_owner_and_horizon_alone() -> TestResult {
    let mut minted = mint_batch()?;
    let edits: [(SourceFieldEdit, Result<usize, Error>); 3] = [
        (|_| {}, Ok(6)),
        (
            |fields| fields.owner_reference = hash(0x66),
            Err(Error::InvalidBinding),
        ),
        (
            |fields| fields.evidence_not_after_micros = HORIZON - 1,
            Err(Error::InvalidBinding),
        ),
    ];
    for (edit, verdict) in edits {
        let [ces, proof, node] = forged_first_ces1(&mut minted, edit)?;
        let mut records = whole(&minted);
        records[0] = &ces;
        records[4] = &proof;
        records[5] = &node;
        assert_eq!(extract_batch(&minted, &records, &[]), verdict);
    }
    Ok(())
}

/// A CES1 whose CAR1 provenance is not its own logical digest is refused,
/// with the CPN1 rebuilt over it so that only the provenance differs: the
/// materialization's CPV1 (the other records' provenance) and a stray digest
/// are refused, its own digest is admitted. The CPE1 row and the CPN1 are
/// rebuilt over the protected CES1.
#[test]
fn the_observation_extractor_binds_a_ces1_to_its_own_digest_as_provenance() -> TestResult {
    let mut minted = mint_batch()?;
    let own = adr_h("CES1", &minted.ces_bytes[0]);
    let owner = community_catalogue_owner_reference_v1(minted.root, GENERATION)?;
    let cases = [
        (own, Ok(6)),
        (minted.provenance, Err(Error::InvalidBinding)),
        (hash(0x78), Err(Error::InvalidBinding)),
    ];
    for (provenance, verdict) in cases {
        let ces = protect_record(&mut minted.ces_key, &minted.ces_bytes[0], (provenance, &[]))?;
        let reference = ces_ref(&ces, (own, owner, minted.scope));
        let proof = proof_over(&mut minted, reference)?;
        let node = node_over(&mut minted, &ces, reference)?;
        let mut records = whole(&minted);
        records[0] = &ces;
        records[4] = &proof;
        records[5] = &node;
        assert_eq!(extract_batch(&minted, &records, &[]), verdict);
    }
    Ok(())
}

/// A retained CES1 of another owner is refused, with the CPE1 row, the CPN1's
/// ref and the retained entry all naming that owner so that only the owner
/// differs; the
/// derived owner is admitted.
#[test]
fn a_retained_source_must_be_of_the_batchs_catalogue_owner() -> TestResult {
    let mut minted = mint_batch()?;
    let derived = community_catalogue_owner_reference_v1(minted.root, GENERATION)?;
    for (owner, verdict) in [(derived, Ok(5)), (hash(0x66), Err(Error::InvalidBinding))] {
        let first = &minted.ces[0];
        let logical = adr_h("CES1", &minted.ces_bytes[0]);
        let reference = ces_ref(first, (logical, owner, minted.scope));
        let bytes = node_bytes_over(&minted.node_bytes, logical, reference)?;
        let mut children = vec![&minted.cov];
        children.extend(minted.ces.iter());
        let node = protect_record(
            &mut minted.union_key,
            &bytes,
            (minted.provenance, &children),
        )?;
        let retained = CommunityRetainedSourceV1 {
            owner_reference: owner,
            ..retained_source(&minted, 0)?
        };
        let proof = proof_over(&mut minted, reference)?;
        let mut records = whole(&minted);
        records.remove(0);
        records[3] = &proof;
        records[4] = &node;
        assert_eq!(extract_batch(&minted, &records, &[retained]), verdict);
    }
    Ok(())
}

/// The three facts a record's CMI1 binds beside its identities: magic,
/// logical digest, plaintext length, and the producer.
type Cmi1Facts = ([u8; 4], Hash, usize, CommunityProducerBindingV1);

/// A materialization protected through the production API, before its COA1s
/// and CMI1s.
struct Pipeline {
    sources: CommunityObservationSourcesV1,
    records: CommunityObservationRecordsV1,
    evidence: CommunityObservationEvidenceV1,
    protected: CommunityObservationProtectedV1,
    keys: [CommunityArtifactProtectorV1; 2],
    expect: Expect,
    retained: Vec<CommunityRetainedSourceV1>,
    scope: Hash,
    cau: Hash,
}

/// The prepared sources of `events` Events of the root Timeline, with the
/// CES1 scope set.
fn minted_sources(events: usize) -> Fallible<(CommunityObservationSourcesV1, TimelineId, Hash)> {
    let history = history(events, EVENT_TYPE, None)?;
    let root = history.root;
    let installed = Installed::new(vec![RULE])?;
    let members = installed.members()?;
    let catalogue = installed.catalogue()?;
    let profile = profile(&members, catalogue.digest())?;
    let sources = prepare(&history, &installed, honest(&history, root))??;
    let scope = scope_set(vec![scope_row(hash(0x70), root, root, &profile)?])?;
    Ok((sources, root, scope))
}

/// The first CES1 as an earlier materialization registered it, when
/// `retain_first`.
fn earlier_sources(
    sources: &CommunityObservationSourcesV1,
    key: &mut CommunityArtifactProtectorV1,
    retain_first: bool,
    (root, scope): (TimelineId, Hash),
) -> Fallible<Vec<CommunityRetainedSourceV1>> {
    let Some(first) = sources.event_sources().next().filter(|_| retain_first) else {
        return Ok(Vec::new());
    };
    let record = protect_ces(key, first)?;
    Ok(vec![CommunityRetainedSourceV1 {
        digest: adr_h("CES1", first),
        edge: edge_of(&record),
        owner_reference: community_catalogue_owner_reference_v1(root, GENERATION)?,
        source_scope_binding_digest: scope,
        evidence_not_after_micros: u64::MAX,
    }])
}

/// The three steps of the production staging API up to the CAU1, over
/// `events` Events, with the first CES1 retained when `retain_first`.
fn pipeline(events: usize, retain_first: bool) -> Fallible<Pipeline> {
    pipeline_with(events, retain_first, |_| {})
}

/// [`pipeline`] over the records `tamper` changed after stage 2.
fn pipeline_with(
    events: usize,
    retain_first: bool,
    tamper: fn(&mut CommunityObservationRecordsV1),
) -> Fallible<Pipeline> {
    let (sources, root, scope) = minted_sources(events)?;
    let operation_id = sources.operation_id();
    let mut ces_key = cohort_key(root, operation_id, (scope, scope), &CES_KINDS)?;
    let retained = earlier_sources(&sources, &mut ces_key, retain_first, (root, scope))?;
    let mut ces_keys = [CommunityObservationSourceKeyV1 {
        timeline: root,
        key: &mut ces_key,
    }];
    let held = sources.protect_sources(&mut ces_keys, &retained, COB)?;
    let registrations = held.registrations();
    let authority = [(root, hash(0x90))];
    let evidence = sources.evidence(evidence_input(&registrations, &authority))?;
    let mut records = sources.finish(bound(&evidence, &registrations, &authority))?;
    tamper(&mut records);
    let (cover, provenance) = (evidence.scope_binding_digest, evidence.provenance_digest);
    let mut union_key = cohort_key(root, operation_id, (cover, scope), &UNION_KINDS)?;
    let mut union = CommunityObservationUnionKeyV1 {
        key: &mut union_key,
        owner_binding_digest: COB,
    };
    let protected = sources.protect_records(&mut union, &evidence, held, &records)?;
    let objects = protected.objects();
    let rows = [decision_row(0x80, root)];
    let cut = (&registrations[..], &authority[..]);
    let cau = sources
        .authority(&evidence, authority_input(&objects, &rows, cut))?
        .evidence_digest;
    Ok(Pipeline {
        sources,
        records,
        evidence,
        protected,
        keys: [ces_key, union_key],
        expect: Expect {
            root,
            operation_id,
            cover,
            provenance,
            authority: authority_digest(&authority)?,
        },
        retained,
        scope,
        cau,
    })
}

/// The staging names no digest or reference the records' own bytes do not
/// give: the CPE1's digest, the Observation CPN1's reference, a group's CIB1
/// digest and its `InputIndex` node's reference, each changed alone, refuse
/// before any record is protected.
#[test]
fn staging_refuses_digests_that_are_not_those_of_the_records_bytes() {
    let direct: [fn(&mut CommunityObservationRecordsV1); 2] = [
        |records| records.source_proof_digest = hash(0x31),
        |records| records.observation_reference.node_ordinal += 1,
    ];
    let grouped: [fn(&mut CommunityObservationRecordsV1); 2] = [
        |records| records.input_groups[0].group_digest = hash(0x31),
        |records| records.input_groups[0].node_reference.node_ordinal += 1,
    ];
    for (events, edits) in [(3, direct), (300, grouped)] {
        for edit in edits {
            let refused = pipeline_with(events, false, edit).err();
            let error = refused
                .as_deref()
                .and_then(|error| error.downcast_ref::<Error>());
            assert_eq!(error, Some(&Error::InvalidBinding));
        }
    }
}

const fn stage_input(authority_evidence_digest: Hash) -> CommunityObservationStageInputV1 {
    CommunityObservationStageInputV1 {
        store_incarnation: INCARNATION,
        inventory_generation: 4,
        authority_evidence_digest,
    }
}

/// What each staged record's CMI1 binds, in staging order: the new CES1s,
/// the COV1 (produced by the Observation CPN1), the CPE1, each group's CIB1
/// and `InputIndex` CPN1, and the Observation CPN1 (erratum item 13).
fn cmi1_facts(case: &Pipeline, new_sources: std::ops::Range<usize>) -> Vec<Cmi1Facts> {
    let control = CommunityProducerBindingV1::Control(case.evidence.source_proof_digest);
    let mut facts: Vec<Cmi1Facts> = case
        .sources
        .event_sources()
        .enumerate()
        .filter(|(index, _)| new_sources.contains(index))
        .map(|(_, bytes)| (*b"CES1", adr_h("CES1", bytes), bytes.len(), control))
        .collect();
    facts.push((
        *b"COV1",
        case.sources.observation_value_digest(),
        case.sources.observation_value().len(),
        CommunityProducerBindingV1::Native(case.records.observation_reference),
    ));
    facts.push((
        *b"CPE1",
        case.evidence.source_proof_digest,
        case.records.source_proof.len(),
        control,
    ));
    for minted in &case.records.input_groups {
        facts.push((*b"CIB1", minted.group_digest, minted.group.len(), control));
        facts.push((
            *b"CPN1",
            minted.node_reference.node_digest,
            minted.node.len(),
            control,
        ));
    }
    facts.push((
        *b"CPN1",
        case.records.observation_reference.node_digest,
        case.records.observation_node.len(),
        control,
    ));
    facts
}

/// A CMI1 binds its record's magic, logical digest, plaintext length,
/// producer and scope: a CES1's own source scope, the materialization's CSB1
/// for every other record (`covers` is `(source scope, CSB1)`).
fn check_cmi1_identity(
    cmi: &CommunityMaterializationV1,
    (magic, logical, length, producer): Cmi1Facts,
    covers: (Hash, Hash),
) {
    let fields = cmi.as_input();
    assert_eq!(
        (fields.record_magic, fields.logical_record_digest),
        (magic, logical)
    );
    assert_eq!(fields.plaintext_length, length as u64);
    assert!(fields.producer == producer);
    let cover = if magic == *b"CES1" {
        covers.0
    } else {
        covers.1
    };
    assert_eq!(fields.scope_binding_digest, cover);
}

/// A CMI1 names its record's own ARD1, object, owner, class, digest and
/// horizon, and the COA1 of that record.
fn check_cmi1_reference(cmi: &CommunityMaterializationV1, record: &CommunityStagedRecordV1) {
    let fields = cmi.as_input();
    let reference = fields.materialization;
    let protected = record.protected();
    let registration = protected.registration().fields();
    assert_eq!(reference.owner_reference, registration.owner_reference);
    assert_eq!(reference.artifact_class, registration.artifact_class);
    assert_eq!(reference.artifact_digest, registration.artifact_digest);
    assert_eq!(fields.evidence_not_after_micros, HORIZON);
    assert_eq!(reference.attestation_address, record.admission().digest());
    assert_eq!(reference.object_address, protected.object_address());
    assert_eq!(
        reference.registration_address,
        protected.registration().address()
    );
}

/// A COA1 admits its record's own object under the CAU1 and the inventory
/// generation, with the CMI1's horizon.
fn check_coa1(cmi: &CommunityMaterializationV1, record: &CommunityStagedRecordV1, cau: Hash) {
    let coa = record.admission().as_input();
    assert_eq!(
        coa.protected_object_address,
        record.protected().object_address()
    );
    assert_eq!(coa.authority_evidence_digest, cau);
    assert_eq!(coa.admission_inventory_generation, 4);
    assert_eq!(
        coa.evidence_not_after_micros,
        cmi.as_input().evidence_not_after_micros
    );
}

/// The objects step 2 hands the CAU1 are the COW1 and ARD1 bindings of the
/// staged records, in step 2's order.
fn check_objects(objects: &[CommunityObjectBindingV1], staged: &CommunityStagedObservationV1) {
    let expected: Vec<_> = staged
        .records()
        .iter()
        .map(|record| {
            let protected = record.protected();
            CommunityObjectBindingV1 {
                object_address: protected.object_address(),
                artifact_digest: protected.registration().fields().artifact_digest,
                registration_address: protected.registration().address(),
            }
        })
        .collect();
    assert!(!expected.is_empty());
    assert!(objects == expected);
}

/// Every staged record's CMI1 binds its own facts, the CAU1 and the COA1 it
/// names, and the extractor admits the batch (so each CES1's provenance is
/// its own digest, and every other record's the CPV1).
fn check_staged(
    case: Pipeline,
    new_sources: std::ops::Range<usize>,
    admitted: usize,
) -> TestResult {
    let empty = new_sources.is_empty();
    let facts = cmi1_facts(&case, new_sources);
    let objects = case.protected.objects();
    let staged = case
        .sources
        .stage(&SEAL, case.protected, stage_input(case.cau))?;
    assert_eq!(staged.records().len(), facts.len());
    check_objects(&objects, &staged);
    let batch = staged.batch_records();
    // An empty cut protects no CES1, so its CES1 key is not supplied.
    let keys: Vec<_> = if empty {
        vec![&case.keys[1]]
    } else {
        vec![&case.keys[0], &case.keys[1]]
    };
    assert_eq!(
        extract_inputs(case.expect, (&batch, &case.retained), &keys),
        Ok(admitted)
    );
    for (record, expected) in staged.records().iter().zip(facts) {
        let cmi = CommunityMaterializationV1::from_canonical_cbor(record.materialization())?;
        check_cmi1_identity(&cmi, expected, (case.scope, case.expect.cover));
        check_cmi1_reference(&cmi, record);
        check_coa1(&cmi, record, case.cau);
    }
    Ok(())
}

/// R9.7 (erratum items 13 and 14): a staged materialization's records are
/// admitted by the extractor, each new record has a COA1 over its own object
/// and the CAU1, and a CMI1 that names that COA1 with the producer item 13
/// gives: the Observation CPN1 for the COV1, the control request `H(CPE1)`
/// for the rest.
#[test]
fn a_staged_materialization_is_admitted_with_its_coa1s_and_cmi1s() -> TestResult {
    check_staged(pipeline(3, false)?, 0..3, 6)
}

/// A CES1 an earlier materialization holds is listed as a child, and is
/// neither protected again nor given a COA1 or a CMI1.
#[test]
fn a_retained_ces1_is_not_republished_or_staged() -> TestResult {
    check_staged(pipeline(3, true)?, 1..3, 5)
}

/// A cut over 256 Events is staged with its CIB1 groups and `InputIndex`
/// CPN1s, each over the leaves of its own canonical chunk, and the extractor
/// admits the 300 CES1s, the COV1, the CPE1, two groups, two `InputIndex`
/// CPN1s and the Observation CPN1.
#[test]
fn a_grouped_cut_is_staged_with_its_groups_and_input_index_nodes() -> TestResult {
    check_staged(pipeline(300, false)?, 0..300, 307)
}

/// The empty cut is staged with no CES1: its COV1, CPE1 and Observation
/// CPN1 over the genesis input.
#[test]
fn an_empty_cut_is_staged_without_a_ces1() -> TestResult {
    check_staged(pipeline(0, false)?, 0..0, 3)
}

/// A fresh CES1 whose owning Timeline has no key cannot be protected.
#[test]
fn a_fresh_ces1_needs_the_key_of_its_owning_timeline() -> TestResult {
    let (sources, _, _) = minted_sources(3)?;
    assert_eq!(
        sources.protect_sources(&mut [], &[], COB).err(),
        Some(Error::InvalidBinding)
    );
    Ok(())
}

/// The stage input of a pipeline.
type InputOf = fn(&Pipeline) -> CommunityObservationStageInputV1;

/// A zero CAU1 digest cannot be admitted, and a zero store incarnation
/// cannot be bound by a CMI1; the honest input stages.
#[test]
fn staging_refuses_a_zero_authority_digest_and_a_zero_store_incarnation() -> TestResult {
    let cases: [(InputOf, Option<Error>); 3] = [
        (|case| stage_input(case.cau), None),
        (|_| stage_input(Hash::zero()), Some(Error::InvalidBinding)),
        (
            |case| CommunityObservationStageInputV1 {
                store_incarnation: [0; 16],
                ..stage_input(case.cau)
            },
            Some(Error::InvalidBinding),
        ),
    ];
    for (input_of, refusal) in cases {
        let case = pipeline(3, false)?;
        let input = input_of(&case);
        assert_eq!(
            case.sources.stage(&SEAL, case.protected, input).err(),
            refusal
        );
    }
    Ok(())
}

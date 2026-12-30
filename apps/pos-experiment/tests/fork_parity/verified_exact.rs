//! The parity suite's Fork case: one committed expected stream that the Fork
//! must reach with a `VerifiedExact` verdict under both deterministic
//! profiles.
//!
//! `ordinary.json` fixes the parent history and lists the content of the
//! ordinary society Fork. Its values are the accepted numbers, not a copy of
//! a run: [`ACCEPTED`] states them again and the payloads must decode to them.
//!
//! The stream is built as a recomputed run builds it: a fixed Timeline id and
//! zero Event ids. The engine's checkpoint Events are left out, because their
//! payloads cover the plan and so differ between the profiles. The first Tick
//! is committed by admission and has none, so there is one fewer than there
//! are Ticks.

use std::collections::{BTreeMap, HashMap};
use std::num::NonZeroU64;

use pos_conformance::authoritative_comparison::AuthoritativeStreamV1;
use pos_conformance::verification_execution::{
    authoritative_stream, trust_signature_evidence_v1, ResultHeader,
};
use pos_conformance::{
    ArtifactClosureStatusV1, ArtifactRevocationStatusV1, ExecutionModeV1, ExecutionProfileV1,
    ProfileSupportStatusV1, ReplayClaimV1, ReproManifestV1, ReproVerificationRequestV1,
    ReproducibilityClassV1, TrustRootStatusV1, TrustSnapshotContinuityV1, VerificationOutcomeV1,
    VerificationPreflightEvidenceV1, VerificationPreflightInputV1,
    DRAFT_TRUST_POLICY_OPERATOR_KEY_V1,
};
use pos_core::{
    CanonicalBytes, EntityId, Event, EventId, Hash, Kind, SchemaVersion, Seq, SeqRange,
    StateRegistry, TimelineId, WallTime,
};
use pos_experiment::profile_recomputation::RECOMPUTED_TIMELINE_ID_V1;
use pos_experiment::society_scenario::{SocietyInterventionValuesV1, SocietyPlanVariantV1};
use pos_plugin_society::decode_signal;
use pos_runtime::counterfactual::COUNTERFACTUAL_CHECKPOINT_EVENT_TYPE_V1;
use pos_store::memory::MemoryStore;
use pos_store::sqlite::SqliteStore;
use serde::Deserialize;
use ulid::Ulid;

use super::{
    exact_evaluation, fork, fork_id, fork_point, recompute, root_id, scenario, trust_snapshot,
    Backend, Host, TestResult,
};

const CASE: &[u8] = include_bytes!("ordinary.json");

/// The accepted area values of the ordinary Fork, per Fork Tick as (A, B, C).
const ACCEPTED: [[f64; 3]; 3] = [
    [0.25, 0.0, 0.0],
    [0.25, 0.125, 0.0],
    [0.25, 0.125, 0.093_75],
];

/// Rows 5 and 6: the deterministic profile of each mode.
const PROFILES: [(&str, ExecutionModeV1); 2] = [
    ("deterministic-local-v1", ExecutionModeV1::Local),
    ("deterministic-air-gapped-v1", ExecutionModeV1::AirGapped),
];

#[derive(Deserialize)]
struct Case {
    parent: Parent,
    events: Vec<Listed>,
}

#[derive(Deserialize)]
struct Parent {
    timeline: u64,
    fork: u64,
    entity: u64,
    cut_tick: u64,
    cut_seq: u64,
}

#[derive(Deserialize)]
struct Listed {
    seq: u64,
    event_type: String,
    schema_version: u32,
    payload: String,
}

fn case() -> TestResult<Case> {
    Ok(serde_json::from_slice(CASE)?)
}

fn bytes(hex: &str) -> TestResult<Vec<u8>> {
    (0..hex.len())
        .step_by(2)
        .map(|at| Ok(u8::from_str_radix(&hex[at..at + 2], 16)?))
        .collect()
}

/// The Event that `listed` describes; the stream reads none of the other
/// fields.
fn listed_event(entity: EntityId, listed: &Listed) -> TestResult<Event> {
    assert_eq!(listed.schema_version, SchemaVersion::V1.as_u32());
    Ok(Event {
        id: EventId::new(),
        entity,
        event_type: Kind::new(listed.event_type.clone()),
        payload: CanonicalBytes::from_vec(bytes(&listed.payload)?),
        wall_time: WallTime::from_micros(0),
        seq: Seq::from_u64(listed.seq),
        causation_id: None,
        correlation_id: None,
        schema_version: SchemaVersion::V1,
        signature: None,
        signature_identity: None,
        origin: None,
        payload_hash: Hash::from_bytes([0; 32]),
    })
}

/// The committed expected Events.
fn expected_events() -> TestResult<Vec<Event>> {
    let case = case()?;
    let entity = EntityId::from_ulid(Ulid::from(u128::from(case.parent.entity)));
    case.events
        .iter()
        .map(|listed| listed_event(entity, listed))
        .collect()
}

/// The compared stream of `events`: everything but the checkpoint Events.
fn stream(events: &[Event]) -> TestResult<AuthoritativeStreamV1> {
    let kept: Vec<Event> = events
        .iter()
        .filter(|event| event.event_type.as_str() != COUNTERFACTUAL_CHECKPOINT_EVENT_TYPE_V1)
        .cloned()
        .collect();
    let no_projections = HashMap::<String, StateRegistry>::new();
    Ok(authoritative_stream(
        RECOMPUTED_TIMELINE_ID_V1,
        &kept,
        &no_projections,
        |_| [0; 16],
    )?)
}

fn profile(profile_id: &str) -> TestResult<ExecutionProfileV1> {
    let bytes = pos_conformance::draft_execution_profile_bytes_v1(profile_id)?;
    Ok(ExecutionProfileV1::from_canonical_cbor(&bytes)?)
}

/// The Events of the ordinary Fork of the fixed parent history, recomputed
/// under `profile_id`.
fn forked<B: Backend>(profile_id: &str) -> TestResult<Vec<Event>> {
    let case = case()?;
    let scenario = scenario();
    let mut fork = fork::<B>(&scenario)?;
    let cut = fork.history.cut;
    assert_eq!(
        (cut.tick, cut.last_seq.as_u64()),
        (case.parent.cut_tick, case.parent.cut_seq)
    );
    let timeline = |id: u64| TimelineId::from_ulid(Ulid::from(u128::from(id)));
    assert_eq!(
        (root_id(), fork_id()),
        (timeline(case.parent.timeline), timeline(case.parent.fork))
    );
    let mut point = fork_point(cut)?;
    point.ticks = NonZeroU64::new(u64::try_from(ACCEPTED.len())?).ok_or("no Ticks")?;
    let profile = profile(profile_id)?;
    point.execution_profile =
        pos_conformance::counterfactual::plan::PlanExecutionProfileRefV1::from_execution_profile_v1(
            &profile,
        )?;
    let host = Host {
        plan: SocietyPlanVariantV1::Ordinary.plan(&point)?,
        profile,
        snapshot: trust_snapshot()?,
        claim: exact_evaluation()?,
        values: SocietyInterventionValuesV1::of_variants(),
    };
    let (recomputed, _) = recompute(&mut fork, &host)?;
    assert_eq!(recomputed.run.failure, None);
    let after_cut = SeqRange::from_seq(Seq::from_u64(cut.last_seq.as_u64() + 1));
    Ok(fork.history.store.read(fork_id(), after_cut)?)
}

/// The verdict of `actual` against the committed case under `profile_id`.
fn verdict(
    (profile_id, mode): (&str, ExecutionModeV1),
    actual: &[Event],
) -> TestResult<VerificationOutcomeV1> {
    let execution_profile = profile(profile_id)?;
    let trust_policy_snapshot = trust_snapshot()?;
    let class = ReproducibilityClassV1::CrossProfileConformance;
    let trust_digest = trust_policy_snapshot.digest()?;
    let case_digest = *blake3::hash(CASE).as_bytes();
    let manifest = ReproManifestV1 {
        format_version: 1,
        input_digest: case_digest,
        execution_mode: mode,
        fork_cut_seq: Some(case()?.parent.cut_seq),
        seed: 0,
        resource_limit: 1,
        network_enabled: false,
        reproducibility_class: class,
        execution_profile: execution_profile.profile_id.clone(),
        execution_profile_digest: execution_profile.profile_digest,
        trust_policy_snapshot_digest: trust_digest,
        artifact_closure_digest: case_digest,
        evaluator_digest: [9; 32],
        replay_claim: ReplayClaimV1::Exact,
        plugin_versions: BTreeMap::new(),
        scenario_room_digest: [13; 32],
        scheduler_digest: [14; 32],
        budget_digest: [15; 32],
    };
    let encoded = pos_crypto::canonical::encode(&manifest)?;
    let manifest_digest = *blake3::hash(encoded.as_slice()).as_bytes();
    let request = ReproVerificationRequestV1 {
        request_digest: [1; 32],
        manifest_digest,
        reproducibility_class: class,
        execution_profile_digest: execution_profile.profile_digest,
        trust_policy_snapshot_digest: trust_digest,
        artifact_closure_digest: case_digest,
        evaluator_digest: [9; 32],
        report_bytes_limit: 1024,
    };
    let canonical_request_bytes = request.to_canonical_cbor()?;
    let preflight = VerificationPreflightInputV1 {
        request: &request,
        canonical_request_bytes: &canonical_request_bytes,
        canonical_request_digest: request.digest()?,
        manifest: &manifest,
        execution_profile: &execution_profile,
        trust_policy_snapshot: &trust_policy_snapshot,
        evidence: VerificationPreflightEvidenceV1 {
            trust_root: TrustRootStatusV1::Known,
            trust_signature: trust_signature_evidence_v1(
                &trust_policy_snapshot,
                &DRAFT_TRUST_POLICY_OPERATOR_KEY_V1,
            ),
            artifact_revocation: ArtifactRevocationStatusV1::Clear,
            trust_continuity: TrustSnapshotContinuityV1 {
                previous_epoch: None,
                previous_snapshot_digest: None,
            },
            artifact_closure: ArtifactClosureStatusV1::Complete,
            profile_support: ProfileSupportStatusV1::Supported,
        },
    };
    let header = ResultHeader::new(&preflight, None, None, Some(case_digest));
    let outcome = header.compare(
        ReplayClaimV1::Exact,
        &stream(&expected_events()?)?,
        &stream(actual)?,
    )?;
    assert_eq!(
        outcome.result.execution_profile_digest,
        execution_profile.profile_digest
    );
    Ok(outcome.result.verification_outcome)
}

fn both_profiles_are_verified_exact<B: Backend>() -> TestResult {
    for row in PROFILES {
        let events = forked::<B>(row.0)?;
        let checkpoints = events
            .iter()
            .filter(|event| event.event_type.as_str() == COUNTERFACTUAL_CHECKPOINT_EVENT_TYPE_V1)
            .count();
        assert_eq!(checkpoints, ACCEPTED.len() - 1);
        assert_eq!(events.len(), case()?.events.len() + checkpoints);
        assert_eq!(verdict(row, &events)?, VerificationOutcomeV1::VerifiedExact);
    }
    Ok(())
}

#[test]
fn memory_fork_is_verified_exact_under_both_profiles() -> TestResult {
    both_profiles_are_verified_exact::<MemoryStore>()
}

#[test]
fn sqlite_fork_is_verified_exact_under_both_profiles() -> TestResult {
    both_profiles_are_verified_exact::<SqliteStore>()
}

#[test]
fn the_expected_payloads_hold_the_accepted_values() -> TestResult {
    let values = expected_events()?
        .iter()
        .map(|event| decode_signal(event.payload.as_slice()).map(|signal| signal.value))
        .collect::<Result<Vec<_>, _>>()?;
    assert_eq!(values, ACCEPTED.concat());
    Ok(())
}

/// A way for a run to differ from the committed case.
type Change = fn(Vec<Event>) -> Vec<Event>;

fn another_event_type(mut events: Vec<Event>) -> Vec<Event> {
    let mut extra = events[0].clone();
    extra.event_type = Kind::new("counterfactual.checkpoint.extra");
    extra.seq = Seq::from_u64(100);
    events.push(extra);
    events
}

fn a_changed_payload_byte(mut events: Vec<Event>) -> Vec<Event> {
    let mut payload = events[0].payload.as_slice().to_vec();
    if let Some(last) = payload.last_mut() {
        *last ^= 1;
    }
    events[0].payload = CanonicalBytes::from_vec(payload);
    events
}

fn a_missing_event(mut events: Vec<Event>) -> Vec<Event> {
    events.remove(0);
    events
}

fn a_changed_order(mut events: Vec<Event>) -> Vec<Event> {
    let (first, second) = (events[0].seq, events[1].seq);
    events[0].seq = second;
    events[1].seq = first;
    events
}

#[test]
fn a_run_that_differs_from_the_case_is_diverged() -> TestResult {
    let changes: [Change; 4] = [
        another_event_type,
        a_changed_payload_byte,
        a_missing_event,
        a_changed_order,
    ];
    assert_eq!(
        verdict(PROFILES[0], &expected_events()?)?,
        VerificationOutcomeV1::VerifiedExact
    );
    for change in changes {
        assert_eq!(
            verdict(PROFILES[0], &change(expected_events()?))?,
            VerificationOutcomeV1::Diverged
        );
    }
    Ok(())
}

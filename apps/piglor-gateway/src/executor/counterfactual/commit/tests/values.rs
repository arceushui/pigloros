use pos_conformance::counterfactual::plan::FrozenArtifactDescriptorV1;
use pos_runtime::counterfactual::coordinator::{
    CounterfactualFrozenArtifactsV1, FrozenArtifactAvailabilityV1,
};
use pos_runtime::CounterfactualInterventionValueReadPortV1;

use super::*;
use crate::executor::counterfactual::host_inputs::frozen::INTERVENTION_VALUE_SCHEMA_ID;

type Change = fn(&mut ClaimRecordV1);

/// The canonical CBOR of 1,500,000 and of -1.
const LARGE: [u8; 5] = [0x1a, 0x00, 0x16, 0xe3, 0x60];
const MINUS_ONE: [u8; 1] = [0x20];

fn digest_of(value: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"PiglorOS.GatewayInterventionValue.v1\0");
    hasher.update(value);
    *hasher.finalize().as_bytes()
}

fn availability(
    values: &GatewayInterventionValuesV1,
    schema_id: u32,
    artifact_digest: [u8; 32],
) -> FrozenArtifactAvailabilityV1 {
    values.availability(&FrozenArtifactDescriptorV1 {
        schema_id,
        artifact_digest,
        authorization_digest: [2; 32],
        provenance_digest: [3; 32],
    })
}

/// Only the value schema and a held digest, both together, are `Present`.
fn assert_available(values: &GatewayInterventionValuesV1, held: [u8; 32]) {
    let cases = [
        (
            INTERVENTION_VALUE_SCHEMA_ID,
            held,
            FrozenArtifactAvailabilityV1::Present,
        ),
        (1, held, FrozenArtifactAvailabilityV1::Missing),
        (
            INTERVENTION_VALUE_SCHEMA_ID,
            [0; 32],
            FrozenArtifactAvailabilityV1::Missing,
        ),
    ];
    for (schema_id, digest, expected) in cases {
        assert_eq!(availability(values, schema_id, digest), expected);
    }
}

fn sqlite() -> (tempfile::TempDir, Fixture) {
    let directory = must(tempfile::tempdir());
    let path = directory.path().join("store.db").display().to_string();
    let host = host_over(StoreConfig::Sqlite { path });
    (directory, Fixture::over(host, QuotaLimitsV1::SERVED))
}

fn valued_request() -> ForkRequestV1 {
    let second = InterventionRequestV1 {
        ordinal: 1,
        ..intervention(-1)
    };
    ForkRequestV1 {
        interventions: vec![intervention(1_500_000), second],
        ..fork_request("first")
    }
}

fn refusal_for(
    fixture: &mut Fixture,
    entity: EntityId,
    claim: &ClaimRecordV1,
) -> InterventionValuesErrorV1 {
    let loaded = GatewayInterventionValuesV1::load(&mut fixture.host, entity, claim);
    must(loaded.err().ok_or("loaded"))
}

fn refusal(fixture: &mut Fixture, claim: &ClaimRecordV1) -> InterventionValuesErrorV1 {
    refusal_for(fixture, expected_entity(0x01, "key"), claim)
}

fn assert_resolves(
    fixture: &mut Fixture,
    request: CommitRequestV1,
    schemas: Vec<Vec<u32>>,
    values: &[&[u8]],
) {
    let mut answer = admitted();
    answer.schema_ids = schemas;
    let command = command_of("key", request);
    let committed = must(fixture.run(&mut inputs_with(Ok(answer)), &limits(), &command));
    let entity = fixture.claims()[0].entity;
    let loaded = must(GatewayInterventionValuesV1::load(
        &mut fixture.host,
        entity,
        &committed.claim,
    ));
    let port: &dyn CounterfactualInterventionValueReadPortV1 = &loaded;
    for value in values {
        assert_eq!(
            must(port.value_bytes(&digest_of(value))),
            Some(value.to_vec())
        );
        assert_available(&loaded, digest_of(value));
    }
    assert_eq!(must(port.value_bytes(&[0; 32])), None);
}

fn assert_fork_values(fixture: &mut Fixture) {
    assert_resolves(
        fixture,
        CommitRequestV1::Fork(valued_request()),
        vec![vec![7, 7]],
        &[&LARGE, &MINUS_ONE],
    );
}

fn assert_ensemble_values(fixture: &mut Fixture) {
    assert_resolves(
        fixture,
        CommitRequestV1::Ensemble(ensemble_request()),
        vec![vec![7], vec![7]],
        &[&[0x01], &[0x02]],
    );
}

#[test]
fn a_fork_claim_resolves_the_exact_value_bytes() {
    assert_fork_values(&mut Fixture::new());
}

#[test]
fn a_fork_claim_over_sqlite_resolves_the_exact_value_bytes() {
    let (_directory, mut fixture) = sqlite();
    assert_fork_values(&mut fixture);
}

#[test]
fn an_ensemble_claim_resolves_the_values_of_every_member() {
    assert_ensemble_values(&mut Fixture::new());
}

#[test]
fn an_ensemble_claim_over_sqlite_resolves_the_values_of_every_member() {
    let (_directory, mut fixture) = sqlite();
    assert_ensemble_values(&mut fixture);
}

/// A claim whose content reference names a new Event of the actor root.
fn naming(
    fixture: &mut Fixture,
    claim: &ClaimRecordV1,
    entity: EntityId,
    event_type: &str,
    payload: Vec<u8>,
) -> ClaimRecordV1 {
    let event_id = must(append(
        &mut fixture.host,
        actor_results_root(Ulid::from(ACTOR), 1),
        (entity, event_type, payload),
        100,
    ));
    let mut named = claim.clone();
    named.request_content_ref.event_id = event_id;
    named
}

/// A canonical content record whose request no longer has its digest.
fn altered(content: &StoredContentV1) -> Vec<u8> {
    let mut altered = content.clone();
    if let StoredContentV1::Fork(fork) = &mut altered {
        fork.request.interventions = vec![intervention(2)];
    }
    must(altered.to_payload())
}

fn assert_missing(fixture: &mut Fixture, claim: &ClaimRecordV1) {
    let mut absent = claim.clone();
    absent.request_content_ref.event_id = Ulid::from(1_u128);
    assert_eq!(
        refusal(fixture, &absent),
        InterventionValuesErrorV1::Missing
    );
}

fn assert_corrupt_references(fixture: &mut Fixture, claim: &ClaimRecordV1) {
    let changes: [Change; 2] = [
        |claim| claim.request_content_ref.timeline_id = Ulid::from(1_u128),
        |claim| claim.kind = CounterfactualKindV1::Ensemble,
    ];
    for change in changes {
        let mut named = claim.clone();
        change(&mut named);
        assert_eq!(refusal(fixture, &named), InterventionValuesErrorV1::Corrupt);
    }
}

fn assert_corrupt_events(fixture: &mut Fixture, committed: &CommittedClaimV1) {
    let intact = must(committed.content.to_payload());
    let events = [
        ("other.v1", intact),
        (CONTENT_EVENT_TYPE, vec![0xff]),
        (CONTENT_EVENT_TYPE, altered(&committed.content)),
    ];
    for (event_type, payload) in events {
        let entity = expected_entity(0x01, "key");
        let named = naming(fixture, &committed.claim, entity, event_type, payload);
        assert_eq!(refusal(fixture, &named), InterventionValuesErrorV1::Corrupt);
    }
}

/// A claim of the same actor and kind that names the content of `first`.
fn assert_other_claim_content(fixture: &mut Fixture, first: &ClaimRecordV1) {
    let mut second = fixture.commit(&command("other")).claim;
    second.request_content_ref = first.request_content_ref.clone();
    assert_eq!(
        refusal_for(fixture, expected_entity(0x01, "other"), &second),
        InterventionValuesErrorV1::Corrupt
    );
}

fn assert_refusals(mut fixture: Fixture) {
    let unopened = expected_claim(
        CounterfactualKindV1::Fork,
        1,
        EventId::from_ulid(Ulid::from(1_u128)),
    );
    assert_eq!(
        refusal(&mut fixture, &unopened),
        InterventionValuesErrorV1::Missing
    );
    let committed = fixture.commit(&command("key"));
    assert_missing(&mut fixture, &committed.claim);
    assert_corrupt_references(&mut fixture, &committed.claim);
    assert_corrupt_events(&mut fixture, &committed);
    assert_other_claim_content(&mut fixture, &committed.claim);
    fixture
        .host
        .freeze_timeline_for_test(actor_results_root(Ulid::from(ACTOR), 1));
    assert_eq!(
        refusal(&mut fixture, &committed.claim),
        InterventionValuesErrorV1::Erased
    );
}

#[test]
fn missing_corrupt_and_erased_content_fail_closed() {
    assert_refusals(Fixture::new());
}

#[test]
fn missing_corrupt_and_erased_content_fail_closed_over_sqlite() {
    let (_directory, fixture) = sqlite();
    assert_refusals(fixture);
}

#[test]
fn a_claim_that_disagrees_with_its_content_is_corrupt() {
    let mut fixture = Fixture::new();
    let committed = fixture.commit(&command("key"));
    let changes: [Change; 6] = [
        |claim| claim.preview_id = Ulid::from(1_u128),
        |claim| claim.profile_id = "another-profile".to_owned(),
        |claim| claim.parent_cut.timeline_id = Ulid::from(1_u128),
        |claim| claim.parent_cut.seq += 1,
        |claim| claim.horizon_ticks = 0,
        |claim| claim.member_count = 2,
    ];
    for change in changes {
        let mut claim = committed.claim.clone();
        change(&mut claim);
        assert_eq!(
            refusal(&mut fixture, &claim),
            InterventionValuesErrorV1::Corrupt
        );
    }
}

#[test]
fn an_ensemble_record_that_disagrees_with_its_members_is_corrupt() {
    let mut fixture = Fixture::new();
    let request = CommitRequestV1::Ensemble(ensemble_request());
    let committed = fixture.commit(&command_of("key", request));
    let entity = expected_entity(0x02, "key");
    let mut claim = committed.claim.clone();
    claim.member_count = 3;
    assert_eq!(
        refusal_for(&mut fixture, entity, &claim),
        InterventionValuesErrorV1::Corrupt
    );
    let mut altered = committed.content.clone();
    if let StoredContentV1::Ensemble(ensemble) = &mut altered {
        ensemble.ensemble_plan_digest = [9; 32];
    }
    let payload = must(altered.to_payload());
    let named = naming(
        &mut fixture,
        &committed.claim,
        entity,
        CONTENT_EVENT_TYPE,
        payload,
    );
    assert_eq!(
        refusal_for(&mut fixture, entity, &named),
        InterventionValuesErrorV1::Corrupt
    );
}

#[test]
fn a_refused_read_keeps_its_cause() {
    let stale = ErasureHostErrorV1::StaleGeneration;
    let quarantined = ConsentAuthorityErrorV1::Quarantined;
    let cases = [
        (
            ConsentSnapshotReadErrorV1::Host(stale),
            InterventionValuesErrorV1::Host(stale),
        ),
        (
            ConsentSnapshotReadErrorV1::Read(ErasureHostErrorV1::AccessFrozen),
            InterventionValuesErrorV1::Erased,
        ),
        (
            ConsentSnapshotReadErrorV1::Authority(quarantined),
            InterventionValuesErrorV1::Authority(quarantined),
        ),
    ];
    for (error, expected) in cases {
        assert_eq!(InterventionValuesErrorV1::from(error), expected);
    }
}

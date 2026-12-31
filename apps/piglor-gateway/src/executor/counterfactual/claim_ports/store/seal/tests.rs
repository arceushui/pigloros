use std::sync::Arc;

use pos_core::{counterfactual_requests_timeline, EntityId, EventId, TimelineId};
use pos_store::StoreConfig;
use ulid::Ulid;

use super::{
    super::tests::{append_event, open_host, record, root, seed, stored_claim_of},
    *,
};
use crate::{
    counterfactual_service::tests::{actor_root_takes_one, recount},
    executor::counterfactual::{
        claim_ports::StoredClaimV1,
        claim_records::ParentCheckV1,
        claim_run::ClaimStorePortsV1,
        commit::{ACTOR_ROOT_NAME, CONTENT_EVENT_TYPE},
        host::{open_requests_timeline, REQUEST_EVENT_TYPE},
        quota::QuotaRefusalV1,
        records::{
            replicate_ensemble_id, ConditionV1, CounterfactualKindV1, EnsembleContentV1,
            EnsembleForkRequestV1, EnsembleRequestV1, EnsembleResultRecordV1, EventRefV1,
            FailureV1, ForkProvenanceV1, InterventionRequestV1, MeasureRequestV1,
            MeasuresOutcomeV1, MemberLabelsV1, RequestedClaimV1,
        },
    },
    Gateway,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const FORK: u128 = 0x44;

fn fork() -> TimelineId {
    TimelineId::from_ulid(Ulid::from(FORK))
}

/// An Ensemble of two conditions that measures one body when `measured`.
fn content(measured: bool) -> Result<EnsembleContentV1, Box<dyn std::error::Error>> {
    let member = |condition| EnsembleForkRequestV1 {
        label: "member".to_owned(),
        condition,
        interventions: vec![InterventionRequestV1 {
            effective_tick: 5,
            ordinal: 0,
            target_entity_id: Ulid::from(9_u128),
            field: "price".to_owned(),
            value_micro: 1,
            rationale: None,
        }],
    };
    let measure = MeasureRequestV1 {
        state_schema_id: "world.body.v1".to_owned(),
        entity_id: Ulid::from(9_u128),
        field: "pos_x".to_owned(),
    };
    let request = EnsembleRequestV1 {
        preview_id: Ulid::from(6_u128),
        parent_cut: record(EventId::new()).parent_cut,
        horizon_ticks: 10,
        profile_id: "deterministic-local-v1".to_owned(),
        forks: vec![
            member(ConditionV1::Ordinary),
            member(ConditionV1::Adversarial),
        ],
        measures: measured.then_some(measure).into_iter().collect(),
    };
    let plan = EnsemblePlanRecordV1::launch(
        &request,
        replicate_ensemble_id(Ulid::from(0x0e_u128)),
        &[[1; 32], [2; 32]],
    );
    Ok(EnsembleContentV1 {
        request_digest: request
            .request_digest()
            .map_err(|error| format!("{error:?}"))?,
        request,
        ensemble_plan_digest: plan.digest(),
        plan,
        consent_epoch: 42,
        consent_decision_digest: [0x77; 32],
        replay_claim: RequestedClaimV1::StructuralOnly,
    })
}

/// A Gateway whose store holds one Ensemble claim of two members.
fn ensemble(measured: bool) -> Result<(Gateway, Arc<StoredClaimV1>), Box<dyn std::error::Error>> {
    let mut host = open_host(StoreConfig::Memory);
    open_requests_timeline(&mut host).map_err(|error| format!("{error:?}"))?;
    let actor = record(EventId::new()).actor_entity_id;
    host.command_sender()?.create_owned_root_with_id(
        root(),
        ACTOR_ROOT_NAME,
        EntityId::from_ulid(actor),
    )?;
    let payload = content(measured)?
        .to_payload()
        .map_err(|error| format!("{error:?}"))?;
    let content_event = append_event(&mut host, root(), CONTENT_EVENT_TYPE, payload);
    let mut claim = record(content_event);
    claim.kind = CounterfactualKindV1::Ensemble;
    claim.member_count = 2;
    claim.request_content_ref = EventRefV1 {
        timeline_id: root().inner(),
        event_id: content_event.inner(),
    };
    let payload = claim.to_payload().map_err(|error| format!("{error:?}"))?;
    let requests = counterfactual_requests_timeline();
    let claimed = append_event(&mut host, requests, REQUEST_EVENT_TYPE, payload);
    let stored = stored_claim_of(&mut host, claimed.inner());
    let gateway = Gateway::unprotected_for_harness(host)?;
    Ok((gateway, Arc::new(stored)))
}

fn ports<'a>(gateway: &'a Gateway, claim: &Arc<StoredClaimV1>) -> GatewayClaimStoreV1<'a> {
    GatewayClaimStoreV1::new(gateway, Arc::clone(claim), ParentCheckV1::Skip)
}

fn failed(claim: &StoredClaimV1, member: u8) -> MemberResultV1 {
    MemberResultV1 {
        claim_event_id: claim.claim_event_id,
        member,
        state: MemberStateV1::Failed,
        timeline_id: None,
        fork_generation: None,
        committed_through_tick: None,
        suffix_digest: None,
        cfr1_digest: None,
        failure: Some(FailureV1 {
            code: "append-conflict".to_owned(),
            retryable: false,
        }),
        fork_provenance: None,
        labels: MemberLabelsV1::RECOMPUTED,
        ensemble: None,
    }
}

fn complete(claim: &StoredClaimV1, member: u8) -> MemberResultV1 {
    MemberResultV1 {
        state: MemberStateV1::Complete,
        timeline_id: Some(Ulid::from(FORK)),
        fork_generation: Some(1),
        committed_through_tick: Some(10),
        suffix_digest: Some([0x5a; 32]),
        cfr1_digest: Some([0x5b; 32]),
        failure: None,
        fork_provenance: Some(ForkProvenanceV1 {
            descriptor_hash: [0x66; 32],
            parent_logical_head_seq: 1,
            parent_logical_head_digest: [0x67; 32],
            tick_boundary_seq: 1,
            scheduler_seed: [0x77; 32],
            plugin_composition_hash: [0x88; 32],
        }),
        ..failed(claim, member)
    }
}

async fn append(gateway: &Gateway, claim: &Arc<StoredClaimV1>, results: [MemberResultV1; 2]) {
    let mut ports = ports(gateway, claim);
    for result in &results {
        assert_eq!(ports.append_result(result).await, Ok(()));
    }
    drop(ports);
}

async fn stored(ports: &GatewayClaimStoreV1<'_>) -> Option<EnsembleResultRecordV1> {
    ports
        .on_claim(read_ensemble_result_record)
        .await
        .ok()
        .flatten()
}

async fn freeze(gateway: &Gateway, timeline: TimelineId) {
    let frozen = gateway
        .store
        .run_on_host(move |host| host.freeze_timeline_for_test(timeline))
        .await;
    assert!(matches!(frozen, Ok(Some(()))));
}

#[test]
fn a_refusal_names_the_step_it_stops() {
    assert_eq!(step_of(WriteRefusalV1::Erased), ResultStepV1::ActorErased);
    assert_eq!(step_of(WriteRefusalV1::Stale), ResultStepV1::Stale);
    assert_eq!(step_of(WriteRefusalV1::Refused), ResultStepV1::Unwritten);
    assert_eq!(
        content_refusal(CommitErrorV1::Deleted),
        WriteRefusalV1::Erased
    );
    let stale = pos_core::ErasureHostErrorV1::ModeBindingStale;
    assert_eq!(
        content_refusal(CommitErrorV1::Host(stale)),
        WriteRefusalV1::Stale
    );
    assert_eq!(
        content_refusal(CommitErrorV1::Internal),
        WriteRefusalV1::Refused
    );
}

#[tokio::test]
async fn only_an_ensemble_whose_members_ended_is_sealed_once() -> TestResult {
    let mut host = open_host(StoreConfig::Memory);
    let fork_claim = Arc::new(seed(&mut host));
    let fork_gateway = Gateway::unprotected_for_harness(host)?;
    let step = ports(&fork_gateway, &fork_claim)
        .write_ensemble_result()
        .await;
    assert_eq!(step, ResultStepV1::Unwritten);
    let step = GatewayClaimStoreV1::corrupt(&fork_gateway)
        .write_ensemble_result()
        .await;
    assert_eq!(step, ResultStepV1::Unwritten);
    fork_gateway.shutdown().await?;
    drop(fork_gateway);

    let (gateway, claim) = ensemble(false)?;
    let mut sealing = ports(&gateway, &claim);
    assert_eq!(
        sealing.write_ensemble_result().await,
        ResultStepV1::Unwritten
    );
    append(&gateway, &claim, [failed(&claim, 0), failed(&claim, 1)]).await;
    assert_eq!(stored(&sealing).await, None);
    assert_eq!(sealing.write_ensemble_result().await, ResultStepV1::Written);
    let record = stored(&sealing).await;
    assert_eq!(record.as_ref().map(|record| record.members.len()), Some(2));
    assert_eq!(sealing.write_ensemble_result().await, ResultStepV1::Written);
    assert_eq!(stored(&sealing).await, record);
    drop(sealing);
    gateway.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn an_unwritten_result_keeps_room_in_the_actor_root() -> TestResult {
    let (mut gateway, claim) = ensemble(false)?;
    append(&gateway, &claim, [failed(&claim, 0), failed(&claim, 1)]).await;
    let full = Err(QuotaRefusalV1::ActorRoot);
    // One slot for the claim, one for its member and one for the result.
    recount(&mut gateway).await;
    assert_eq!(actor_root_takes_one(&gateway, &claim, 2), full);
    assert_eq!(actor_root_takes_one(&gateway, &claim, 3), Ok(()));
    let step = ports(&gateway, &claim).write_ensemble_result().await;
    assert_eq!(step, ResultStepV1::Written);
    assert_eq!(actor_root_takes_one(&gateway, &claim, 2), Ok(()));
    assert_eq!(actor_root_takes_one(&gateway, &claim, 1), full);
    // A restart finds the stored result.
    recount(&mut gateway).await;
    assert_eq!(actor_root_takes_one(&gateway, &claim, 2), Ok(()));
    gateway.shutdown().await?;
    drop(gateway);
    Ok(())
}

#[tokio::test]
async fn a_full_actor_root_leaves_the_result_unwritten() -> TestResult {
    let (mut gateway, claim) = ensemble(false)?;
    append(&gateway, &claim, [failed(&claim, 0), failed(&claim, 1)]).await;
    gateway.limits.max_events_per_timeline = 1;
    let mut sealing = ports(&gateway, &claim);
    assert_eq!(
        sealing.write_ensemble_result().await,
        ResultStepV1::Unwritten
    );
    assert_eq!(stored(&sealing).await, None);
    drop(sealing);
    gateway.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn an_erased_actor_root_gets_no_result() -> TestResult {
    let (gateway, claim) = ensemble(false)?;
    append(&gateway, &claim, [failed(&claim, 0), failed(&claim, 1)]).await;
    freeze(&gateway, root()).await;
    let step = ports(&gateway, &claim).write_ensemble_result().await;
    assert_eq!(step, ResultStepV1::ActorErased);
    let unread = ports(&gateway, &claim)
        .unread_measures(ReadStopV1::Erased)
        .await;
    assert_eq!(unread, Err(ResultStepV1::ActorErased));
    gateway.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn an_erased_fork_fails_the_measures() -> TestResult {
    let (gateway, claim) = ensemble(true)?;
    let results = [complete(&claim, 0), failed(&claim, 1)];
    append(&gateway, &claim, results).await;
    let child = fork();
    let opened = gateway
        .store
        .run_on_host(move |host| {
            host.command_sender()
                .and_then(|mut commands| commands.open_root_timeline(child, "child"))
                .is_ok()
        })
        .await;
    assert!(matches!(opened, Ok(Some(true))), "{opened:?}");
    freeze(&gateway, child).await;
    let mut sealing = ports(&gateway, &claim);
    assert_eq!(sealing.write_ensemble_result().await, ResultStepV1::Written);
    let outcome = stored(&sealing).await.map(|record| record.measures_outcome);
    assert_eq!(
        outcome,
        Some(MeasuresOutcomeV1::Failed("input-deleted".to_owned()))
    );
    drop(sealing);
    gateway.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn each_stopped_measure_read_has_its_step() -> TestResult {
    let (gateway, claim) = ensemble(true)?;
    let sealing = ports(&gateway, &claim);
    let inconsistent = MeasureReadingV1::Failed("internal-safe-failure");
    for (stop, answer) in [
        (ReadStopV1::Unread, Err(ResultStepV1::Unwritten)),
        (ReadStopV1::Stale, Err(ResultStepV1::Stale)),
        (ReadStopV1::Held, Err(ResultStepV1::Held)),
        (ReadStopV1::Inconsistent, Ok(inconsistent)),
        (
            ReadStopV1::Erased,
            Ok(MeasureReadingV1::Failed("input-deleted")),
        ),
    ] {
        assert_eq!(sealing.unread_measures(stop).await, answer);
    }
    drop(sealing);
    gateway.shutdown().await?;
    Ok(())
}

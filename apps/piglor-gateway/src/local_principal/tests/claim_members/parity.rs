//! One Fork and one Ensemble run under the paired deterministic profiles of
//! Local and Air-Gapped, and leave the same recomputed history.

use pos_core::{EventReadBounds, SchemaVersion, Seq, SeqRange};
use pos_runtime::counterfactual::coordinator::COUNTERFACTUAL_CHECKPOINT_EVENT_TYPE_V1;

use super::*;
use crate::executor::counterfactual::records::{
    ConditionV1, EnsembleForkRequestV1, EnsembleRequestV1, FailureV1,
};
use crate::mode_profile::GatewayModeProfileIdV1;

/// One mode, with the deterministic profile it serves.
struct SideV1 {
    mode: GatewayModeProfileIdV1,
    profile_id: &'static str,
    bindings: Change,
}

const LOCAL: SideV1 = SideV1 {
    mode: GatewayModeProfileIdV1::Local,
    profile_id: LOCAL_PROFILE,
    bindings: real_bindings,
};

const AIR_GAPPED: SideV1 = SideV1 {
    mode: GatewayModeProfileIdV1::AirGapped,
    profile_id: "deterministic-air-gapped-v1",
    bindings: air_gapped_bindings,
};

fn air_gapped_bindings(admitted: &mut AdmittedInputsV1) {
    bind_profile(admitted, AIR_GAPPED.profile_id);
}

/// The content of one recomputed Event, without what the store assigns.
type ContentV1 = (EntityId, Kind, CanonicalBytes, SchemaVersion);

/// What one member's run leaves that both modes must give alike.
#[derive(Debug, PartialEq)]
struct SharedV1 {
    member: u8,
    state: MemberStateV1,
    committed_through_tick: Option<u64>,
    failure: Option<FailureV1>,
    replay_claim: ReplayClaimV1,
    /// The Fork's own Events in order; `None` is the checkpoint that ends a
    /// Tick, whose bytes name the plan.
    events: Vec<Option<ContentV1>>,
}

/// What one mode's run of one claim leaves.
#[derive(Debug)]
struct RunV1 {
    shared: Vec<SharedV1>,
    profile_digests: Vec<[u8; 32]>,
}

fn fork_request(profile_id: &str) -> CommitRequestV1 {
    let mut forked = request();
    if let CommitRequestV1::Fork(fork) = &mut forked {
        profile_id.clone_into(&mut fork.profile_id);
    }
    forked
}

fn ensemble_request(profile_id: &str) -> CommitRequestV1 {
    let intervention = |value_micro| InterventionRequestV1 {
        effective_tick: 1,
        ordinal: 0,
        target_entity_id: Ulid::from(ENTITY),
        field: FIELD.to_owned(),
        value_micro,
        rationale: None,
    };
    let forks = [(ConditionV1::Ordinary, 7), (ConditionV1::Adversarial, 8)]
        .map(|(condition, value_micro)| EnsembleForkRequestV1 {
            label: "member".to_owned(),
            condition,
            interventions: vec![intervention(value_micro)],
        })
        .to_vec();
    CommitRequestV1::Ensemble(EnsembleRequestV1 {
        preview_id: Ulid::from(6_u128),
        parent_cut: ParentCutV1 {
            timeline_id: parent().inner(),
            seq: 2,
        },
        horizon_ticks: 3,
        profile_id: profile_id.to_owned(),
        forks,
    })
}

/// The Events `fork` holds after the parent cut.
async fn recomputed(lab: &Lab, fork: Ulid) -> Vec<Option<ContentV1>> {
    let fork = TimelineId::from_ulid(fork);
    let read = lab
        .gateway
        .store
        .run_on_host(move |host| {
            host.read_sender().and_then(|mut reads| {
                reads.read_bounded(
                    fork,
                    SeqRange::from_seq(Seq::from_u64(3)),
                    EventReadBounds::new(4_096, 64, 1, 64),
                )
            })
        })
        .await;
    must(must(must(read).ok_or("no erasure host")))
        .into_iter()
        .map(|event| {
            (event.event_type.as_str() != COUNTERFACTUAL_CHECKPOINT_EVENT_TYPE_V1).then_some((
                event.entity,
                event.event_type,
                event.payload,
                event.schema_version,
            ))
        })
        .collect()
}

/// Run the claim of `request` on a host of `config` bound to the mode of
/// `side`, and read back what it stored.
async fn run_of(
    config: StoreConfig,
    side: &SideV1,
    request: CommitRequestV1,
    members: u8,
) -> TestResult<RunV1> {
    let participants = vec![participant(ENTITY, RoomParticipantKindV1::Persona)];
    let sources = Sources::in_mode(fork_host(config), participants, side.mode);
    // Binding the result before `?` keeps both drop-order lints satisfied.
    let closed = {
        let lab = pinned_lab(sources, request, side.bindings)?;
        let run = read_run(&lab, members).await;
        lab.close().await.map(|()| run)
    };
    let run = closed?;
    Ok(run)
}

/// Run the claim of `lab` and read back what it stored.
async fn read_run(lab: &Lab, members: u8) -> RunV1 {
    let claim_event_id = lab.claim.claim_event_id;
    let mut ports = lab.ports(Script::default());
    let work = HostWorkV1::Counterfactual {
        claim_event_id,
        members,
    };
    let outcome = ClaimDispatcherV1::<NoReplay>::new(None)
        .run(work, &mut ports, &mut NoPause)
        .await;
    assert_eq!(outcome, ClaimOutcomeV1::Marked);
    let mut written = must(ports.written_results().await);
    drop(ports);
    written.sort_by_key(|result| result.member);
    assert_eq!(written.len(), usize::from(members));
    let mut run = RunV1 {
        shared: Vec::new(),
        profile_digests: Vec::new(),
    };
    for result in written {
        let sealed = sealed(lab, result.member).await;
        let fork = must(result.timeline_id.ok_or("a complete member has a Fork"));
        run.profile_digests.push(sealed.execution_profile_digest);
        run.shared.push(SharedV1 {
            member: result.member,
            state: result.state,
            committed_through_tick: result.committed_through_tick,
            failure: result.failure,
            replay_claim: sealed.replay_claim,
            events: recomputed(lab, fork).await,
        });
    }
    run
}

async fn assert_modes_agree(request: fn(&str) -> CommitRequestV1, members: u8) -> TestResult {
    for config in [StoreConfig::Memory, StoreConfig::SqliteInMemory] {
        let local = run_of(config.clone(), &LOCAL, request(LOCAL.profile_id), members).await?;
        let asked = request(AIR_GAPPED.profile_id);
        let air_gapped = run_of(config, &AIR_GAPPED, asked, members).await?;
        assert_eq!(local.shared, air_gapped.shared);
        // The two runs did run under different profiles.
        assert_ne!(local.profile_digests, air_gapped.profile_digests);
        for member in &local.shared {
            assert_eq!(member.state, MemberStateV1::Complete);
            assert_eq!(member.events.iter().flatten().count(), 3);
        }
    }
    Ok(())
}

#[tokio::test]
async fn a_fork_recomputes_the_same_events_in_both_modes() -> TestResult {
    assert_modes_agree(fork_request, 1).await
}

#[tokio::test]
async fn an_ensemble_recomputes_the_same_events_in_both_modes() -> TestResult {
    assert_modes_agree(ensemble_request, 2).await
}

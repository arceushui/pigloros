use std::{
    fmt::Debug,
    io::Write as _,
    num::NonZeroU64,
    sync::{Arc, RwLock},
};

use pos_core::{EntityId, ForkGenerationV1, TimelineId};
use pos_store::StoreConfig;
use ulid::Ulid;

use super::*;
use crate::executor::counterfactual::records::{
    ClaimRecordV1, ConsentRefsV1, CounterfactualKindV1, EventRefV1, ParentCutV1, RoomRevisionRefV1,
};
use crate::Gateway;

fn must<T, E: Debug>(result: Result<T, E>) -> T {
    result.unwrap_or_else(|error| {
        drop(writeln!(
            std::io::stderr().lock(),
            "fixture failure: {error:?}"
        ));
        std::panic::resume_unwind(Box::new(format!("{error:?}")))
    })
}

fn claim() -> Arc<StoredClaimV1> {
    Arc::new(StoredClaimV1 {
        claim_event_id: Ulid::from(12_u128),
        entity: EntityId::from_ulid(Ulid::from(0x0e_u128)),
        record: ClaimRecordV1 {
            kind: CounterfactualKindV1::Fork,
            principal_id: Ulid::from(3_u128),
            actor_entity_id: Ulid::from(0x52_u128),
            preview_id: Ulid::from(6_u128),
            scenario_room: RoomRevisionRefV1 {
                room_id: Ulid::from(8_u128),
                revision: 2,
                provenance_digest: [0x4b; 32],
            },
            parent_cut: ParentCutV1 {
                timeline_id: Ulid::from(7_u128),
                seq: 9,
            },
            horizon_ticks: 10,
            profile_id: "deterministic-local-v1".to_owned(),
            profile_digest: [0x44; 32],
            trust_policy_digest: [0x45; 32],
            consent_refs: ConsentRefsV1 {
                room: Ulid::from(21_u128),
                grant: Ulid::from(22_u128),
            },
            member_count: 1,
            request_content_ref: EventRefV1 {
                timeline_id: Ulid::from(10_u128),
                event_id: Ulid::from(11_u128),
            },
            mode_profile_digest: [0x4c; 32],
        },
    })
}

/// A Gateway over a host with no authorizer, so no step gets the fence.
fn gateway() -> Gateway {
    let host = must(ErasureExecutionHostV1::open_with_authority(
        StoreConfig::Memory,
        &pos_runtime::ErasureCoordinatorCompositionV1::closed(),
        pos_core::ErasureRecoveryLimitsV1::compiled_maximum(),
    ));
    must(Gateway::unprotected_for_harness(host))
}

fn setup(registries: Arc<dyn ForkRegistryPortV1>) -> Arc<MemberRunSetupV1> {
    Arc::new(MemberRunSetupV1 {
        registries,
        inputs: Arc::new(UninstalledMemberPortsV1),
        timelines: Arc::new(RwLock::default()),
        tick_budget: NonZeroU64::MIN,
    })
}

fn committed() -> ForkGenerationV1 {
    ForkGenerationV1 {
        fork: TimelineId::from_ulid(Ulid::from(9_u128)),
        generation: 1,
    }
}

#[tokio::test]
async fn a_build_with_nothing_installed_is_an_incompatible_profile() {
    let gateway = gateway();
    let mut member = GatewayMemberPortsV1::new(
        &gateway,
        claim(),
        0,
        Some(committed()),
        None,
        ClaimRoomV1::default(),
        setup(Arc::new(UninstalledMemberPortsV1)),
    );
    assert!(UninstalledMemberPortsV1
        .fork_registry(claim().claim_ref(), &[])
        .is_none());
    assert_eq!(
        member.fork_step().await,
        Err(ForkRefusalV1::Check(NOT_INSTALLED))
    );
    assert_eq!(
        member.rebuild_step().await,
        Err(ResumeStepRefusalV1::Read(ResumeRefusalV1::Member(
            NOT_INSTALLED
        )))
    );
    drop(member);
    must(gateway.shutdown().await);
    drop(gateway);
}

/// Member inputs whose read panics.
struct Panicking;

impl MemberInputsPortV1 for Panicking {
    fn member_inputs(&self, _: ClaimRefV1<'_>, _: u8) -> Option<MemberInputsV1> {
        std::panic::resume_unwind(Box::new("member inputs"))
    }
}

#[tokio::test]
async fn an_inputs_read_that_panics_is_an_internal_failure() {
    let gateway = gateway();
    let panicking = Arc::new(MemberRunSetupV1 {
        registries: Arc::new(UninstalledMemberPortsV1),
        inputs: Arc::new(Panicking),
        timelines: Arc::new(RwLock::default()),
        tick_budget: NonZeroU64::MIN,
    });
    let mut member = GatewayMemberPortsV1::new(
        &gateway,
        claim(),
        0,
        Some(committed()),
        None,
        ClaimRoomV1::default(),
        panicking,
    );
    assert_eq!(
        member.fork_step().await,
        Err(ForkRefusalV1::Check(INTERNAL_ANSWER))
    );
    assert_eq!(
        member.rebuild_step().await,
        Err(ResumeStepRefusalV1::Read(ResumeRefusalV1::Member(
            INTERNAL_ANSWER
        )))
    );
    drop(member);
    must(gateway.shutdown().await);
    drop(gateway);
}

#[tokio::test]
async fn a_step_without_the_fence_runs_no_store_command() {
    let gateway = gateway();
    let mut member = GatewayMemberPortsV1::new(
        &gateway,
        claim(),
        0,
        None,
        None,
        ClaimRoomV1::default(),
        setup(Arc::new(UninstalledMemberPortsV1)),
    );
    assert_eq!(
        member.load_receipt(1).await,
        Err(ResumeStepRefusalV1::Guard(GuardFailureV1::StalePin))
    );
    assert_eq!(
        member.verify_recorded_graph().await,
        Err(GuardFailureV1::StalePin)
    );
    assert!(!member.host_poisoned().await);
    assert!(!member.input_erased().await);
    // A closed executor answers both probes as not found.
    must(gateway.shutdown().await);
    assert!(!member.host_poisoned().await);
    assert!(!member.input_erased().await);
    drop(member);
    drop(gateway);
}

#[tokio::test]
async fn a_step_whose_room_does_not_read_takes_no_fence() {
    let gateway = gateway();
    must(gateway.shutdown().await);
    let mut member = GatewayMemberPortsV1::new(
        &gateway,
        claim(),
        0,
        None,
        None,
        ClaimRoomV1::default(),
        setup(Arc::new(UninstalledMemberPortsV1)),
    );
    assert_eq!(
        member.verify_recorded_graph().await,
        Err(GuardFailureV1::StalePin)
    );
    drop(member);
    drop(gateway);
}

#[test]
fn drivers_draft_about_every_participant_but_personas() {
    use RoomParticipantKindV1::{Agent, Persona, Society, WorldBody};
    let entity = |id: u128| EntityId::from_ulid(Ulid::from(id));
    let participant = |(id, kind): (u128, RoomParticipantKindV1)| RoomParticipantV1 {
        entity_id: entity(id),
        kind,
    };
    let room = [(2, Persona), (3, Agent), (4, Society), (5, WorldBody)].map(participant);
    let allowed: Vec<EntityId> = non_personas(&room).collect();
    assert_eq!(allowed, [3, 4, 5].map(entity));
    let read = RoomParticipantsV1::Listed(room.to_vec());
    assert_eq!(listed(&read), &room[..]);
    assert!(listed(&RoomParticipantsV1::Unavailable).is_empty());
}

#[test]
fn a_stale_room_read_stops_the_process() {
    let stale = GuardFailureV1::Step(StepFailureV1::StaleStop);
    assert_eq!(room_refused(WriteRefusalV1::Stale), stale);
    let refused = room_refused(WriteRefusalV1::Refused);
    assert_eq!(refused, GuardFailureV1::StalePin);
}

#[test]
fn a_dropped_step_abandons_its_blocking_work() {
    let step = AbandonOnDrop::default();
    let abandoned = Arc::clone(&step.0);
    assert!(!abandoned.load(Ordering::SeqCst));
    drop(step);
    assert!(abandoned.load(Ordering::SeqCst));
}

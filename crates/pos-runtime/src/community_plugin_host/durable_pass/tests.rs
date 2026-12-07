//! The pass worker over a scripted member invoker.

use pos_core::community_lifecycle::{
    ArtifactRefV1, CommunityPreparedInvocationInputV1, CommunityPreparedInvocationV1, FieldRefV1,
    GuestPluginErrorV1, PluginErrorCodeV1, TimelinePositionV1,
};
use pos_crypto::plugin_execution::DeterministicBudgetV1;
use pos_store::community::CommunityWorkerLimitsV1;

use super::super::{EventDraftV1, TraceAnnotationV1};
use super::*;

type TestResult = Result<(), Box<dyn std::error::Error>>;
thread_local! {
    static LOG_ERASURE: std::cell::RefCell<Option<Vec<usize>>> =
        const { std::cell::RefCell::new(None) };
}

pub(super) fn observe_log_erasure(log: &[OperationalLogRecord]) {
    LOG_ERASURE.with_borrow_mut(|seen| {
        *seen = Some(log.iter().map(|record| record.message.len()).collect());
    });
}

type Answer = Result<InvocationReportV1<PluginOutputV1>, CommunityPluginHostErrorV1>;

const INVOCATION_ID: [u8; 16] = [3; 16];

const fn reference(index: u32) -> ArtifactRefV1 {
    ArtifactRefV1 {
        schema_id: index,
        byte_length: 40,
        digest: [7; 32],
    }
}

fn prepared_input() -> CommunityPreparedInvocationInputV1<'static> {
    CommunityPreparedInvocationInputV1 {
        member_binding_digest: Hash::from_bytes([2; 32]),
        invocation_id: INVOCATION_ID,
        timeline_position: TimelinePositionV1 {
            timeline_id: [1; 16],
            seq: 300,
            tick: 7,
            scheduler_position: 2,
        },
        output_base_ordinal: 2,
        principal_ref: reference(1),
        authorization_ref: reference(2),
        observation_snapshot_ref: reference(3),
        observation_bytes: b"observation",
        prior_state_schema_digest: [5; 32],
        prior_state_bytes: b"prior",
        execution_profile_digest: [13; 32],
        trust_policy_snapshot_digest: [14; 32],
        deterministic_budget_id: "budget-a",
        deterministic_random_domain: [15; 32],
        provenance_root: [16; 32],
        simulation_time: 1_000,
        watchdog_epochs: 3,
    }
}

const fn limits() -> CommunityWorkerLimitsV1 {
    CommunityWorkerLimitsV1 {
        state_schema_digest: Hash::from_bytes([5; 32]),
        effective: DeterministicBudgetV1 {
            memory_bytes: 1,
            fuel: 1,
            host_calls: 1,
            event_count: 0,
            event_bytes: 0,
            state_bytes: 1,
            log_calls: 0,
            log_bytes: 0,
        },
    }
}

const fn metering() -> MeteringV1 {
    MeteringV1 {
        startup_fuel: 1,
        call_fuel: 2,
        memory_bytes: 3,
        host_calls: 4,
    }
}

fn sealed(mut output: PluginOutputV1) -> PluginOutputV1 {
    output.output_digest = plugin_output_digest_v1(&output);
    output
}

fn output(invocation_id: [u8; 16]) -> PluginOutputV1 {
    sealed(PluginOutputV1 {
        invocation_id,
        event_drafts: Vec::new(),
        next_state_schema: [5; 32],
        next_state_bytes: b"next".to_vec(),
        trace_annotations: vec![
            TraceAnnotationV1 {
                annotation_schema_id: 1,
                canonical_bytes: vec![1],
                dependency_digests: Vec::new(),
            },
            TraceAnnotationV1 {
                annotation_schema_id: 2,
                canonical_bytes: vec![2],
                dependency_digests: Vec::new(),
            },
        ],
        consumed_dependencies: Vec::new(),
        output_digest: [0; 32],
    })
}

fn report(
    result: Result<PluginOutputV1, GuestPluginErrorV1>,
) -> InvocationReportV1<PluginOutputV1> {
    InvocationReportV1 {
        result,
        metering: metering(),
        operational_log: Vec::new(),
    }
}

struct Scripted {
    answer: Option<Answer>,
    seen: Vec<(usize, Hash, PluginInvocationV1, InvocationOptionsV1)>,
}

impl Scripted {
    const fn new(answer: Answer) -> Self {
        Self {
            answer: Some(answer),
            seen: Vec::new(),
        }
    }
}

impl CommunityMemberInvokerV1 for Scripted {
    fn invoke(
        &mut self,
        roster_index: usize,
        member_binding_digest: Hash,
        invocation: &PluginInvocationV1,
        options: InvocationOptionsV1,
    ) -> Answer {
        self.seen.push((
            roster_index,
            member_binding_digest,
            invocation.clone(),
            options,
        ));
        self.answer
            .take()
            .unwrap_or(Err(CommunityPluginHostErrorV1::InvalidInvocation))
    }
}

fn run(
    answer: Answer,
) -> Result<
    (
        Result<CommunityPassWorkerOutputV1, CommunityWorkerFailureV1>,
        Scripted,
    ),
    Box<dyn std::error::Error>,
> {
    let prepared = CommunityPreparedInvocationV1::new(prepared_input())?;
    let request = CommunityWorkerRequestV1 {
        roster_index: 4,
        prepared: &prepared,
        limits: limits(),
    };
    let mut worker = CommunityDurablePassWorkerV1::new(Scripted::new(answer));
    let result = worker.invoke(&request);
    Ok((result, worker.invoker))
}

#[test]
fn a_prepared_invocation_runs_as_the_host_invocation() -> TestResult {
    let (result, invoker) = run(Ok(report(Ok(output(INVOCATION_ID)))))?;
    let produced = result.map_err(|_| "worker failed")?;
    assert_eq!(produced.state_schema_digest, Hash::from_bytes([5; 32]));
    assert_eq!(produced.state.as_slice(), b"next");
    assert_eq!(
        produced.validated_output_digest,
        Hash::from_bytes(plugin_output_digest_v1(&output(INVOCATION_ID)))
    );
    assert_eq!(produced.metering, metering());
    assert_eq!(produced.validated_annotation_count, 2);
    let [(index, digest, invocation, options)] = invoker.seen.as_slice() else {
        return Err("one invocation expected".into());
    };
    assert_eq!(*index, 4);
    assert_eq!(*digest, Hash::from_bytes([2; 32]));
    assert_eq!(
        *invocation,
        PluginInvocationV1 {
            invocation_id: INVOCATION_ID,
            timeline_position: prepared_input().timeline_position,
            output_base_ordinal: 2,
            principal_ref: reference(1),
            authorization_decision: reference(2),
            observation_snapshot: reference(3),
            observation_bytes: b"observation".to_vec(),
            prior_state_schema: [5; 32],
            prior_state_bytes: b"prior".to_vec(),
            execution_profile_digest: [13; 32],
            trust_policy_snapshot_digest: [14; 32],
            deterministic_budget_id: "budget-a".to_owned(),
            deterministic_random_domain: [15; 32],
            provenance_root: [16; 32],
        }
    );
    assert_eq!(
        *options,
        InvocationOptionsV1 {
            host_inputs: HostInputs {
                simulation_time: 1_000
            },
            watchdog_epochs: 3,
        }
    );
    Ok(())
}

#[test]
fn a_host_error_is_a_host_failure() -> TestResult {
    let host = CommunityPluginHostErrorV1::FuelExhausted;
    let (result, _) = run(Err(host))?;
    assert_eq!(result.err(), Some(CommunityWorkerFailureV1::host(host)));
    Ok(())
}

#[test]
fn a_guest_error_is_a_guest_declared_failure() -> TestResult {
    let error = GuestPluginErrorV1 {
        code: PluginErrorCodeV1::InvalidState(FieldRefV1 {
            schema_id: 1,
            field_ordinal: 2,
        }),
        canonical_coordinate: None,
        related_digest: Some([6; 32]),
    };
    let (result, _) = run(Ok(report(Err(error.clone()))))?;
    assert_eq!(
        result.err(),
        Some(CommunityWorkerFailureV1::guest_declared(error))
    );
    Ok(())
}

#[test]
fn an_output_for_another_invocation_is_invalid() -> TestResult {
    let (result, _) = run(Ok(report(Ok(output([4; 16])))))?;
    assert_eq!(
        result.err(),
        Some(CommunityWorkerFailureV1::host(
            CommunityPluginHostErrorV1::InvalidGuestOutput
        ))
    );
    Ok(())
}

#[test]
fn an_output_with_event_drafts_is_invalid() -> TestResult {
    let mut produced = output(INVOCATION_ID);
    produced.event_drafts.push(EventDraftV1 {
        event_schema_id: 1,
        entity_id: [1; 16],
        event_type: "a.b".to_owned(),
        canonical_payload: Vec::new(),
        dependency_digests: Vec::new(),
    });
    let (result, _) = run(Ok(report(Ok(sealed(produced)))))?;
    assert_eq!(
        result.err(),
        Some(CommunityWorkerFailureV1::host(
            CommunityPluginHostErrorV1::InvalidGuestOutput
        ))
    );
    Ok(())
}

#[test]
fn an_output_with_a_wrong_digest_is_invalid() -> TestResult {
    let mut produced = output(INVOCATION_ID);
    produced.output_digest = [0; 32];
    let (result, _) = run(Ok(report(Ok(produced))))?;
    assert_eq!(
        result.err(),
        Some(CommunityWorkerFailureV1::host(
            CommunityPluginHostErrorV1::InvalidGuestOutput
        ))
    );
    Ok(())
}

#[test]
fn an_output_with_consumed_dependencies_is_unsupported() -> TestResult {
    let mut produced = output(INVOCATION_ID);
    produced.consumed_dependencies.push([8; 32]);
    let (result, _) = run(Ok(report(Ok(sealed(produced)))))?;
    assert_eq!(
        result.err(),
        Some(CommunityWorkerFailureV1::host(
            CommunityPluginHostErrorV1::UnsupportedSchema
        ))
    );
    Ok(())
}

#[test]
fn an_unrecordable_guest_error_is_invalid_output() -> TestResult {
    let error = GuestPluginErrorV1 {
        code: PluginErrorCodeV1::DeterministicBudgetExhausted,
        canonical_coordinate: Some(vec![0; 129]),
        related_digest: None,
    };
    let (result, _) = run(Ok(report(Err(error))))?;
    assert_eq!(
        result.err(),
        Some(CommunityWorkerFailureV1::host(
            CommunityPluginHostErrorV1::InvalidGuestOutput
        ))
    );
    Ok(())
}

#[test]
fn the_operational_log_is_wiped_when_the_report_is_settled() -> TestResult {
    let mut answered = report(Ok(output(INVOCATION_ID)));
    answered.operational_log = ["secret-a", "secret-b"]
        .map(|message| OperationalLogRecord {
            category: 1,
            message: message.to_owned(),
        })
        .to_vec();
    LOG_ERASURE.with_borrow_mut(Option::take);
    let (result, _) = run(Ok(answered))?;
    assert!(result.is_ok());
    assert_eq!(LOG_ERASURE.with_borrow_mut(Option::take), Some(vec![0, 0]));
    Ok(())
}

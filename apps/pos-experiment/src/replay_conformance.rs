//! The replay-conformance subject adapter (ADR-062 Revision 8 slice R4,
//! #1222; section 3.1 option A).
//!
//! [`run()`] reads one EAI1 attempt, runs the sub-cases of its payload
//! through the `RecordedReplay` ([`pos_conformance::recorded_replay`]) and
//! `ProfileRecomputation` / `CrossProfileConformance`
//! ([`crate::profile_recomputation`]) execution steps, and writes one EAO1
//! observation; the `pos-experiment` binary only wires the process's
//! standard streams to it. [`run_with_store()`] is the same with the store a
//! recomputation host opens (the test entry for a host that cannot start).
//!
//! The order of checks:
//! 1. The EAI1 stream decodes, else there is no EAO1 stream and the exit code
//!    is non-zero.
//! 2. The claim layer is `replay-conformance` and the mode is Local or
//!    Air-Gapped, else the result is `Unavailable` with zero usage. Every
//!    manifest of the attempt carries that Execution Mode, except a
//!    cross-profile leg's, which carries its own profile's mode (#1266).
//! 3. The BLAKE3 of the schema member is the digest pinned for the family
//!    (provider contract 2.0.0), and
//! 4. an auxiliary member is the family's `RCS1` composite: otherwise the
//!    attempt is not executed (no EAO1 stream, a non-zero exit). There is no
//!    reader for provider contract 1.0.0, so its attempts are not executed.
//! 5. A payload that violates the grammar of the `payload` module is the failure
//!    `payload-invalid`.
//! 6. An Air-Gapped attempt runs the `deterministic-air-gapped-v1` semantics:
//!    no network and the bundled trust snapshot. A network attempt (an
//!    attempt that is granted network, or a sub-case whose manifest enables
//!    it) is the failure `network-denied`, before any leg runs.
//! 7. Each sub-case runs one leg per profile on the host's EPF1 table and
//!    bundled TPS1 (the `execute` module); an operational host or codec failure makes
//!    the attempt `Unavailable`.
//! 8. A `canonical-output` family (positive, deletion-redaction,
//!    independent-evaluation) outputs its record of every sub-case and leg,
//!    which equals the oracle only when every leg is as expected. A
//!    `namespaced-failure` family returns its family failure when every leg
//!    is as expected, else `subcase-mismatch`.
//!
//! [`executor_declaration()`] is the adapter's exact ADR-068 `FixtureExecutorV1`
//! declaration, which the composition root hands to the independent
//! evaluator (ADR-062 Revision 8 provider dispatch).
//!
//! [`pair_report()`] runs the Local and the Air-Gapped attempt of one case
//! (ADR-062 Revision 8 slice R5, #1224) and reports both against the same
//! expected-result record, with the manifest and `VRR1` of every leg; it
//! labels the Air-Gapped results Local-relaxation engineering evidence.
//!
//! The adapter meters one execution step per leg and the Event count: every
//! Event the attempt folds, replayed or recomputed (a run refused before its
//! fold counts none). Its other usage counters are 0. It is compiled only with the `test-support` feature: the run uses
//! the open fixture erasure gate and the generated Plugin registration of
//! the Experiment host. Results are Local-relaxation engineering evidence,
//! not hosted conformance.

use std::io::{Read, Write};
use std::process::ExitCode;

use pos_conformance::ExecutionModeV1;
use pos_reference::adapter_transport::{read_attempt, write_observation};
use pos_reference::evaluator::{
    CaseAttempt, FixtureExecutorV1, ResourceUsage, SubjectObservation, SubjectResult,
};
use pos_reference::evaluator_domain::{ClaimLayer, ExecutionMode, FixtureFamily};
use pos_reference::evaluator_protocol::SubjectAdapterKind;
use pos_reference::profile::{NamespacedFailure, ProviderKey};
use pos_store::StoreConfig;

mod execute;
mod pair;
mod payload;
mod schema_digests;

pub use pair::{
    pair_report, LegEvidenceV1, ModeEvidenceV1, PairErrorV1, PairReportV1, AIR_GAPPED_EVIDENCE,
};
pub use payload::SCHEMA_ID;

/// The provider ID of every failure the adapter returns.
pub const PROVIDER_ID: &str = "pigloros.fixture.replay-conformance";

/// The contract version of every failure the adapter returns.
pub const CONTRACT_VERSION: &str = "2.0.0";

/// The ABI major version of the provider contract the adapter implements.
pub const ABI_MAJOR: u16 = 1;

/// The ABI minor version of the provider contract the adapter implements.
pub const ABI_MINOR: u16 = 0;

/// The fixture capabilities whose semantics the adapter's sub-case runs
/// implement.
pub const CAPABILITY_IDS: [&str; 5] = [
    "consume-execution-steps",
    "mutate-subject",
    "read-public-bundle",
    "redact-synthetic-subject",
    "verify-release-admission",
];

/// The exact ADR-068 executor declaration of this adapter, reached as the
/// implementation `implementation_digest` (provenance only).
///
/// It names the exact provider key, the `exported-artifact` subject adapter,
/// the pinned schema digest of every family and the capabilities the adapter
/// implements; the composition root hands it to the evaluator.
#[must_use]
pub fn executor_declaration(implementation_digest: [u8; 32]) -> FixtureExecutorV1 {
    let mut pinned = [[0; 32]; 7];
    for family in FixtureFamily::ALL {
        pinned[usize::from(family.code())] = schema_digests::pinned_digest(*family);
    }
    FixtureExecutorV1 {
        provider: ProviderKey {
            provider_id: PROVIDER_ID.to_owned(),
            contract_version: CONTRACT_VERSION.to_owned(),
            abi_major: ABI_MAJOR,
            abi_minor: ABI_MINOR,
        },
        subject_adapter: SubjectAdapterKind::ExportedArtifact,
        schema_digests: pinned,
        implementation_digest,
        capability_ids: CAPABILITY_IDS.map(str::to_owned).to_vec(),
    }
}

/// The code of the failure for a payload that violates the grammar. It
/// equals no oracle.
pub const PAYLOAD_INVALID: &str = "payload-invalid";

/// The code of the failure for a case in which a leg was not as expected.
/// It equals no oracle.
pub const SUBCASE_MISMATCH: &str = "subcase-mismatch";

/// The code of the failure for a network attempt in an Air-Gapped attempt.
/// It equals no oracle.
pub const NETWORK_DENIED: &str = "network-denied";

/// Why the adapter wrote no observation.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum AdapterRunErrorV1 {
    /// The EAI1 stream did not decode.
    #[error("the EAI1 attempt stream is invalid")]
    Wire,
    /// The attempt is not executed: its schema member or its composite is
    /// wrong.
    #[error("the attempt is not executed")]
    NotExecuted,
    /// The EAO1 stream could not be written.
    #[error("the EAO1 observation stream could not be written")]
    Output,
}

impl AdapterRunErrorV1 {
    /// The exit code of the process.
    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            Self::Wire => 2,
            Self::NotExecuted => 3,
            Self::Output => 4,
        }
    }
}

/// The exit code of a run: success, or the code of the error.
#[must_use]
pub fn exit_code(result: Result<(), AdapterRunErrorV1>) -> ExitCode {
    result.map_or_else(|error| ExitCode::from(error.code()), |()| ExitCode::SUCCESS)
}

/// Read one EAI1 stream from `reader`, execute it, and write one EAO1 stream
/// to `writer`. Recomputation hosts keep their store in memory.
///
/// # Errors
/// Returns the reason no observation was written, as [`run_with_store()`].
pub fn run(reader: impl Read, writer: impl Write) -> Result<(), AdapterRunErrorV1> {
    run_with_store(&StoreConfig::Memory, reader, writer)
}

/// Read one EAI1 stream from `reader`, execute it with recomputation hosts
/// that open `store_config`, and write one EAO1 stream to `writer`.
///
/// # Errors
/// Returns [`AdapterRunErrorV1::Wire`] for an EAI1 stream that does not
/// decode, [`AdapterRunErrorV1::NotExecuted`] for a wrong schema member or a
/// missing composite, and [`AdapterRunErrorV1::Output`] when the EAO1 stream
/// cannot be written.
pub fn run_with_store(
    store_config: &StoreConfig,
    reader: impl Read,
    writer: impl Write,
) -> Result<(), AdapterRunErrorV1> {
    read_attempt(reader)
        .or(Err(AdapterRunErrorV1::Wire))
        .and_then(|attempt| {
            execute_attempt(store_config, &attempt).ok_or(AdapterRunErrorV1::NotExecuted)
        })
        .and_then(|execution| {
            write_observation(writer, &execution.observation).or(Err(AdapterRunErrorV1::Output))
        })
}

/// The payload `family` text of a family.
const fn family_text(family: FixtureFamily) -> &'static str {
    match family {
        FixtureFamily::Positive => "positive",
        FixtureFamily::Denied => "denied",
        FixtureFamily::Malformed => "malformed",
        FixtureFamily::ResourceExhaustion => "resource-exhaustion",
        FixtureFamily::DeletionRedaction => "deletion-redaction",
        FixtureFamily::Downgrade => "downgrade",
        FixtureFamily::IndependentEvaluation => "independent-evaluation",
    }
}

/// The failure code of a `namespaced-failure` family, `None` for a
/// `canonical-output` family (the family contract of `fixtures/conformance`).
const fn failure_code(family: FixtureFamily) -> Option<&'static str> {
    match family {
        FixtureFamily::Denied => Some("capability-denied"),
        FixtureFamily::Malformed => Some("malformed-payload"),
        FixtureFamily::ResourceExhaustion => Some("resource-limit"),
        FixtureFamily::Downgrade => Some("incompatible-contract"),
        FixtureFamily::Positive
        | FixtureFamily::DeletionRedaction
        | FixtureFamily::IndependentEvaluation => None,
    }
}

fn failure(code: &str) -> SubjectResult {
    SubjectResult::Failure(NamespacedFailure {
        owner_id: PROVIDER_ID.to_owned(),
        contract_version: CONTRACT_VERSION.to_owned(),
        code_id: code.to_owned(),
    })
}

/// What one attempt observed, with the manifest and `VRR1` of every leg it
/// ran (none when it ran no leg).
struct AttemptExecutionV1 {
    observation: SubjectObservation,
    legs: Vec<LegEvidenceV1>,
}

/// An execution that ran no leg and has no usage.
fn unmeasured(result: SubjectResult) -> AttemptExecutionV1 {
    AttemptExecutionV1 {
        observation: SubjectObservation {
            result,
            usage: ResourceUsage::default(),
        },
        legs: Vec::new(),
    }
}

/// Checks (2) to (4) of the order: `None` is an attempt that is not
/// executed.
fn execute_attempt(
    store_config: &StoreConfig,
    attempt: &CaseAttempt,
) -> Option<AttemptExecutionV1> {
    let mode = match attempt.mode {
        ExecutionMode::Local => Some(ExecutionModeV1::Local),
        ExecutionMode::AirGapped => Some(ExecutionModeV1::AirGapped),
        ExecutionMode::Replay | ExecutionMode::Fork => None,
    };
    let Some(mode) = mode.filter(|_| attempt.claim_layer == ClaimLayer::ReplayConformance) else {
        return Some(unmeasured(SubjectResult::Unavailable));
    };
    let pinned = schema_digests::pinned_digest(attempt.family);
    payload::find_composite(&attempt.auxiliary)
        .filter(|_| blake3::hash(&attempt.schema.bytes).as_bytes() == &pinned)
        .map(|members| decide(store_config, attempt, mode, &members))
}

/// Checks (5) to (8) of the order.
fn decide(
    store_config: &StoreConfig,
    attempt: &CaseAttempt,
    mode: ExecutionModeV1,
    members: &payload::MembersV1,
) -> AttemptExecutionV1 {
    let family = family_text(attempt.family);
    payload::parse(&attempt.payload.bytes, family, members).map_or_else(
        || unmeasured(failure(PAYLOAD_INVALID)),
        |subcases| {
            let network = attempt.network_allowed
                || subcases
                    .iter()
                    .any(|subcase| subcase.manifest.network_enabled);
            if mode == ExecutionModeV1::AirGapped && network {
                return unmeasured(failure(NETWORK_DENIED));
            }
            let records: Option<Vec<(payload::RecordV1, Vec<LegEvidenceV1>, bool)>> =
                execute::HostV1::install().and_then(|host| {
                    subcases
                        .iter()
                        .map(|subcase| {
                            execute::run_subcase(
                                &host,
                                subcase,
                                attempt.fixture_digest,
                                mode,
                                store_config,
                            )
                            .map(|(record, evidence)| {
                                let matched = record.legs == subcase.expect;
                                (record, evidence, matched)
                            })
                        })
                        .collect()
                });
            records.map_or_else(
                || unmeasured(SubjectResult::Unavailable),
                |records| {
                    let legs: usize = records.iter().map(|(record, _, _)| record.legs.len()).sum();
                    let events: u64 = records
                        .iter()
                        .map(|(record, _, _)| record.folded_events)
                        .sum();
                    let matched = records.iter().all(|(_, _, matched)| *matched);
                    let (records, evidence): (Vec<payload::RecordV1>, Vec<Vec<LegEvidenceV1>>) =
                        records
                            .into_iter()
                            .map(|(record, evidence, _)| (record, evidence))
                            .unzip();
                    let result = failure_code(attempt.family).map_or_else(
                        || {
                            SubjectResult::Output(payload::output_record(
                                &attempt.case_id,
                                family,
                                &records,
                            ))
                        },
                        |code| failure(if matched { code } else { SUBCASE_MISMATCH }),
                    );
                    AttemptExecutionV1 {
                        observation: SubjectObservation {
                            result,
                            usage: ResourceUsage {
                                event_count: events,
                                execution_steps: u64::try_from(legs).unwrap_or(u64::MAX),
                                ..ResourceUsage::default()
                            },
                        },
                        legs: evidence.into_iter().flatten().collect(),
                    }
                },
            )
        },
    )
}

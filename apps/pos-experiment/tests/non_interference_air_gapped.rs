#![cfg_attr(coverage_nightly, feature(coverage_attribute))]
#![forbid(unsafe_code)]

//! Public-interface tests for the kernel-audited Air-Gapped non-interference
//! runner, unified twelve-row subject dispatch, content-addressed NIR1
//! publication, and mandatory non-executed promotion refusal.

use std::error::Error;
use std::fs;

use pos_conformance::{
    ExecutionModeV1, NonInterferenceExecutionArtifactV1, NonInterferenceFixturePairV1,
    NonInterferenceHostRunV1, NonInterferenceInvocationV1, NonInterferenceMatrixMemberV1,
    NonInterferenceRawCaptureV1, NonInterferenceReportErrorV1, NonInterferenceVariantV1,
    NON_INTERFERENCE_FIXTURE_IDS_V1,
};
use pos_experiment::non_interference_harness::{
    build_non_interference_report_v1, non_interference_report_publication_path_v1,
    publish_non_interference_report_v1, HostExecutorKeyV1, NonInterferenceAirGappedRunnerV1,
    NonInterferenceHarnessV1, NonInterferenceModeRunnerV1, NonInterferenceNonExecutedCauseV1,
    NonInterferencePreparationV1, NonInterferencePublicationErrorV1, NonInterferenceRunOutcomeV1,
    NonInterferenceSandboxAttemptOutputV1, NonInterferenceSandboxExecutorV1,
    NON_INTERFERENCE_LOCAL_CAPTURE_MAGIC_V1,
};
use pos_reference::verify_non_interference_report_v1;
use serde::Serialize;

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

const EXECUTOR_SECRET: [u8; 32] = [0x42; 32];
const SAMPLE_ROW: &str = "NI-PUBLIC-006";

#[derive(Serialize)]
struct WireCaptureFrame<'a> {
    magic: &'a str,
    version: u16,
    capture: &'a NonInterferenceRawCaptureV1,
}

#[derive(Serialize)]
struct UnknownFieldFrame<'a> {
    magic: &'a str,
    version: u16,
    capture: &'a NonInterferenceRawCaptureV1,
    extra_unexpected: u8,
}

fn minimal_capture() -> NonInterferenceRawCaptureV1 {
    NonInterferenceRawCaptureV1 {
        surface_names: vec![
            "public_artifact_digest".to_owned(),
            "public_gateway_response".to_owned(),
            "public_event_stream".to_owned(),
            "public_projection_digest".to_owned(),
        ],
        authoritative: vec![b"auth-bytes".to_vec()],
        public: vec![b"pub-bytes".to_vec()],
        operational: Vec::new(),
        unexpected_network_accesses: 0,
        provenance_digest: [0x11; 32],
    }
}

fn encode_cbor<T: Serialize>(value: &T) -> TestResult<Vec<u8>> {
    Ok(pos_crypto::canonical::encode(value)?.as_slice().to_vec())
}

#[derive(Debug)]
struct StaticSandboxExecutor {
    outcome: Result<NonInterferenceSandboxAttemptOutputV1, NonInterferenceNonExecutedCauseV1>,
}

impl NonInterferenceSandboxExecutorV1 for StaticSandboxExecutor {
    fn execute_attempt(
        &mut self,
        _request_bytes: &[u8],
    ) -> Result<NonInterferenceSandboxAttemptOutputV1, NonInterferenceNonExecutedCauseV1> {
        self.outcome.clone()
    }
}

const fn sample_run(mode: ExecutionModeV1) -> NonInterferenceHostRunV1<'static> {
    NonInterferenceHostRunV1 {
        member: NonInterferenceMatrixMemberV1::Control,
        subject: NonInterferenceInvocationV1 {
            fixture_id: SAMPLE_ROW,
            variant: NonInterferenceVariantV1::Success,
            mode,
            permitted_input: b"permitted",
        },
        unauthorized_value: b"secret-control",
    }
}

fn sample_fixture(mode: ExecutionModeV1) -> TestResult<NonInterferenceFixturePairV1> {
    Ok(NonInterferenceFixturePairV1::try_new(
        SAMPLE_ROW,
        NonInterferenceVariantV1::Success,
        mode,
        b"permitted".to_vec(),
        b"secret-control".to_vec(),
        b"secret-canary".to_vec(),
    )?)
}

const fn valid_output(stdout: Vec<u8>) -> NonInterferenceSandboxAttemptOutputV1 {
    NonInterferenceSandboxAttemptOutputV1 {
        stdout,
        receipt_digest: [0xaa; 32],
        attempt_record_digest: [0xbb; 32],
        kernel_audited: true,
        network_denied: true,
        unexpected_network_accesses: 0,
    }
}

#[test]
fn air_gapped_runner_refuses_unverified_or_non_sandbox_attempts() -> TestResult {
    let capture = minimal_capture();
    let frame = encode_cbor(&WireCaptureFrame {
        magic: NON_INTERFERENCE_LOCAL_CAPTURE_MAGIC_V1,
        version: 1,
        capture: &capture,
    })?;
    let unknown_frame = encode_cbor(&UnknownFieldFrame {
        magic: NON_INTERFERENCE_LOCAL_CAPTURE_MAGIC_V1,
        version: 1,
        capture: &capture,
        extra_unexpected: 1,
    })?;

    let mut unavailable = NonInterferenceAirGappedRunnerV1::default();
    assert_eq!(unavailable.mode(), ExecutionModeV1::AirGapped);
    unavailable.prepare(NonInterferencePreparationV1::Cold)?;
    assert_eq!(
        unavailable.execute(
            &sample_run(ExecutionModeV1::AirGapped),
            NonInterferencePreparationV1::Cold,
        ),
        Err(NonInterferenceNonExecutedCauseV1::Unavailable)
    );

    let cases: [(
        &str,
        NonInterferenceSandboxAttemptOutputV1,
        NonInterferenceNonExecutedCauseV1,
    ); 6] = [
        (
            "not kernel audited",
            NonInterferenceSandboxAttemptOutputV1 {
                kernel_audited: false,
                ..valid_output(frame.clone())
            },
            NonInterferenceNonExecutedCauseV1::Unavailable,
        ),
        (
            "network not denied",
            NonInterferenceSandboxAttemptOutputV1 {
                network_denied: false,
                ..valid_output(frame.clone())
            },
            NonInterferenceNonExecutedCauseV1::Unavailable,
        ),
        (
            "zero receipt digest",
            NonInterferenceSandboxAttemptOutputV1 {
                receipt_digest: [0; 32],
                ..valid_output(frame.clone())
            },
            NonInterferenceNonExecutedCauseV1::Unavailable,
        ),
        (
            "zero attempt record digest",
            NonInterferenceSandboxAttemptOutputV1 {
                attempt_record_digest: [0; 32],
                ..valid_output(frame)
            },
            NonInterferenceNonExecutedCauseV1::Unavailable,
        ),
        (
            "unknown field in NLC1 frame",
            valid_output(unknown_frame),
            NonInterferenceNonExecutedCauseV1::UnknownField,
        ),
        (
            "malformed stdout bytes",
            valid_output(vec![0xff, 0x00, 0x01]),
            NonInterferenceNonExecutedCauseV1::Unavailable,
        ),
    ];

    for (label, output, expected) in cases {
        let mut runner = NonInterferenceAirGappedRunnerV1::with_sandbox_executor(Box::new(
            StaticSandboxExecutor {
                outcome: Ok(output),
            },
        ));
        assert_eq!(
            runner.execute(
                &sample_run(ExecutionModeV1::AirGapped),
                NonInterferencePreparationV1::Cold,
            ),
            Err(expected),
            "{label}"
        );
    }
    Ok(())
}

#[test]
fn air_gapped_runner_rejects_wrong_mode_and_propagates_executor_errors() -> TestResult {
    let capture = minimal_capture();
    let frame = encode_cbor(&WireCaptureFrame {
        magic: NON_INTERFERENCE_LOCAL_CAPTURE_MAGIC_V1,
        version: 1,
        capture: &capture,
    })?;
    let mut wrong_mode_runner =
        NonInterferenceAirGappedRunnerV1::with_sandbox_executor(Box::new(StaticSandboxExecutor {
            outcome: Ok(valid_output(frame)),
        }));
    assert_eq!(
        wrong_mode_runner.execute(
            &sample_run(ExecutionModeV1::Local),
            NonInterferencePreparationV1::Cold,
        ),
        Err(NonInterferenceNonExecutedCauseV1::Unsupported)
    );

    let mut failing_executor =
        NonInterferenceAirGappedRunnerV1::with_sandbox_executor(Box::new(StaticSandboxExecutor {
            outcome: Err(NonInterferenceNonExecutedCauseV1::Budget),
        }));
    assert_eq!(
        failing_executor.execute(
            &sample_run(ExecutionModeV1::AirGapped),
            NonInterferencePreparationV1::Cold,
        ),
        Err(NonInterferenceNonExecutedCauseV1::Budget)
    );

    Ok(())
}

#[test]
fn air_gapped_runner_binds_sandbox_provenance_and_kernel_network_audit() -> TestResult {
    let capture = minimal_capture();
    let frame = encode_cbor(&WireCaptureFrame {
        magic: NON_INTERFERENCE_LOCAL_CAPTURE_MAGIC_V1,
        version: 1,
        capture: &capture,
    })?;

    let mut first_output = valid_output(frame.clone());
    first_output.unexpected_network_accesses = 2;
    let mut runner_a =
        NonInterferenceAirGappedRunnerV1::with_sandbox_executor(Box::new(StaticSandboxExecutor {
            outcome: Ok(first_output),
        }));
    let cap_a = runner_a.execute(
        &sample_run(ExecutionModeV1::AirGapped),
        NonInterferencePreparationV1::Cold,
    )?;
    assert_eq!(cap_a.unexpected_network_accesses, 2);
    assert_ne!(cap_a.provenance_digest, capture.provenance_digest);

    let mut second_output = valid_output(frame);
    second_output.receipt_digest = [0xcc; 32];
    let mut runner_b =
        NonInterferenceAirGappedRunnerV1::with_sandbox_executor(Box::new(StaticSandboxExecutor {
            outcome: Ok(second_output),
        }));
    let cap_b = runner_b.execute(
        &sample_run(ExecutionModeV1::AirGapped),
        NonInterferencePreparationV1::Cold,
    )?;
    assert_eq!(cap_b.unexpected_network_accesses, 0);
    assert_ne!(cap_a.provenance_digest, cap_b.provenance_digest);

    Ok(())
}

#[test]
fn harness_requires_typed_air_gapped_runner_and_refuses_every_non_executed_cause() -> TestResult {
    let key = HostExecutorKeyV1::from_secret_bytes(&EXECUTOR_SECRET);
    let public = key.public_key();
    let fixture = sample_fixture(ExecutionModeV1::AirGapped)?;

    // Generic `with_runner` still drops Air-Gapped runners.
    let mut dropped = NonInterferenceHarnessV1::new(
        HostExecutorKeyV1::from_secret_bytes(&EXECUTOR_SECRET),
        vec![public],
    )
    .with_runner(Box::new(
        NonInterferenceAirGappedRunnerV1::with_sandbox_executor(Box::new(StaticSandboxExecutor {
            outcome: Err(NonInterferenceNonExecutedCauseV1::Budget),
        })),
    ));
    assert!(matches!(
        dropped.execute_case(&fixture),
        NonInterferenceRunOutcomeV1::NonExecuted {
            cause: NonInterferenceNonExecutedCauseV1::Unavailable,
            ..
        }
    ));

    // Every single NonInterferenceNonExecutedCauseV1 produces NonExecuted with
    // no claim, preventing NIR1 assembly (which requires all 192 NIA1).
    let all_causes = [
        NonInterferenceNonExecutedCauseV1::Missing,
        NonInterferenceNonExecutedCauseV1::Skipped,
        NonInterferenceNonExecutedCauseV1::Unsupported,
        NonInterferenceNonExecutedCauseV1::Unavailable,
        NonInterferenceNonExecutedCauseV1::LiveCall,
        NonInterferenceNonExecutedCauseV1::UnknownField,
        NonInterferenceNonExecutedCauseV1::Budget,
        NonInterferenceNonExecutedCauseV1::SignatureFailure,
    ];
    for cause in all_causes {
        let mut harness = NonInterferenceHarnessV1::new(
            HostExecutorKeyV1::from_secret_bytes(&EXECUTOR_SECRET),
            vec![public],
        )
        .with_air_gapped_runner(NonInterferenceAirGappedRunnerV1::with_sandbox_executor(
            Box::new(StaticSandboxExecutor {
                outcome: Err(cause),
            }),
        ));
        let outcome = harness.execute_case(&fixture);
        assert_eq!(outcome.claim(), None);
        assert!(matches!(
            outcome,
            NonInterferenceRunOutcomeV1::NonExecuted {
                cause: observed,
                ..
            } if observed == cause
        ));
    }

    // With 191 NIA1 (one mandatory non-executed case omitted), NIR1 is refused.
    let signer = HostExecutorKeyV1::from_secret_bytes(&EXECUTOR_SECRET);
    assert_eq!(
        build_non_interference_report_v1(&[], &[public], &signer),
        Err(NonInterferenceReportErrorV1::InvalidShape)
    );
    Ok(())
}

fn build_complete_192_artifacts() -> TestResult<Vec<Vec<u8>>> {
    let mut artifacts = Vec::with_capacity(192);
    let modes = [
        ExecutionModeV1::Local,
        ExecutionModeV1::AirGapped,
        ExecutionModeV1::Replay,
        ExecutionModeV1::Fork,
    ];
    let variants = [
        NonInterferenceVariantV1::Success,
        NonInterferenceVariantV1::Denial,
        NonInterferenceVariantV1::WarmCache,
        NonInterferenceVariantV1::ColdCache,
    ];
    let profiles = pos_conformance::non_interference_capture_profiles_v1();
    for (row_index, row) in NON_INTERFERENCE_FIXTURE_IDS_V1.iter().enumerate() {
        let profile = profiles
            .iter()
            .find(|p| p.fixture_id == *row)
            .ok_or("missing profile")?;
        let norm_digest = pos_conformance::non_interference_normalization_digest_v1(row)
            .ok_or("missing normalization digest")?;
        for (variant_index, variant) in variants.iter().enumerate() {
            let mut result_digest = [0u8; 32];
            result_digest[0] = u8::try_from(row_index + 1)?;
            result_digest[1] = u8::try_from(variant_index + 1)?;
            result_digest[2] = 0x5a;
            for (mode_index, mode) in modes.iter().enumerate() {
                let signing_key = ed25519_dalek::SigningKey::from_bytes(&EXECUTOR_SECRET);
                let artifact = NonInterferenceExecutionArtifactV1::sign(
                    pos_conformance::NonInterferenceExecutionArtifactBodyV1 {
                        fixture_id: (*row).to_owned(),
                        variant: *variant,
                        mode: *mode,
                        fixture_digest: [u8::try_from(row_index + 10)?; 32],
                        profile_digest: profile.profile_digest,
                        normalization_digest: norm_digest,
                        result_digest,
                        execution_provenance_digest: [u8::try_from(mode_index + 1)?; 32],
                        equal: true,
                        divergence: None,
                    },
                    &signing_key,
                )?;
                artifacts.push(artifact.to_canonical_cbor()?);
            }
        }
    }
    Ok(artifacts)
}

#[test]
fn publish_non_interference_report_is_content_addressed_and_immutable() -> TestResult {
    let key = HostExecutorKeyV1::from_secret_bytes(&EXECUTOR_SECRET);
    let public = key.public_key();
    let artifacts = build_complete_192_artifacts()?;

    let report = build_non_interference_report_v1(&artifacts, &[public], &key)?;
    let root = tempfile::tempdir()?;
    let (published, digest) = publish_non_interference_report_v1(root.path(), &report)?;
    assert_eq!(digest, report.report_digest);
    assert_eq!(
        published,
        non_interference_report_publication_path_v1(root.path(), &digest)
    );
    let stored = fs::read(&published)?;
    assert!(verify_non_interference_report_v1(
        &stored,
        &public,
        &[public],
        &artifacts,
    )?);

    // Idempotent re-publication succeeds.
    let (again, again_digest) = publish_non_interference_report_v1(root.path(), &report)?;
    assert_eq!(again, published);
    assert_eq!(again_digest, digest);

    // Tampered file at the same address is refused as Conflict.
    fs::write(&published, b"corrupted")?;
    assert_eq!(
        publish_non_interference_report_v1(root.path(), &report),
        Err(NonInterferencePublicationErrorV1::Conflict)
    );

    // Unwritable fixtures root (a regular file) returns Io error.
    let blocked = root.path().join("not-a-dir");
    fs::write(&blocked, b"file")?;
    assert!(matches!(
        publish_non_interference_report_v1(&blocked, &report),
        Err(NonInterferencePublicationErrorV1::Io(_))
    ));

    // Malformed report whose canonical encoding fails returns Io(InvalidData).
    let mut invalid = report;
    invalid.magic.clear();
    assert_eq!(
        publish_non_interference_report_v1(root.path(), &invalid),
        Err(NonInterferencePublicationErrorV1::Io(
            std::io::ErrorKind::InvalidData
        ))
    );
    Ok(())
}

#[cfg(all(feature = "test-support", target_os = "linux"))]
mod linux_subject_dispatch {
    use std::collections::BTreeMap;
    use std::io::Cursor;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Condvar, Mutex};
    use std::time::Duration;

    use pos_experiment::non_interference_harness::fixture_evidence::non_interference_fixture_executor_key_v1;
    use pos_experiment::non_interference_harness::sandbox_driver::{
        run_air_gapped_matrix_v1, run_driver_cli_with_v1, AIR_GAPPED_WORKERS_V1,
    };
    use pos_experiment::non_interference_harness::{
        nlq1_for_slot_v1, non_interference_air_gapped_fixture_v1, serve_air_gapped_subject_v1,
        NonInterferenceLocalRequestV1, AIR_GAPPED_WORK_DIRECTORY_ENV_V1,
        NON_INTERFERENCE_LOCAL_REQUEST_MAGIC_V1, NON_INTERFERENCE_PUBLICATION_DIRECTORY_V1,
        NON_INTERFERENCE_REPORT_PUBLICATION_DIRECTORY_V1,
    };
    use pos_reference::verify_non_interference_execution_artifact_v1;

    use super::*;

    #[derive(Debug)]
    struct InProcessDispatchExecutor {
        work_root: PathBuf,
        worker: PathBuf,
        attempt_counter: u64,
    }

    impl NonInterferenceSandboxExecutorV1 for InProcessDispatchExecutor {
        fn execute_attempt(
            &mut self,
            request_bytes: &[u8],
        ) -> Result<NonInterferenceSandboxAttemptOutputV1, NonInterferenceNonExecutedCauseV1>
        {
            self.attempt_counter += 1;
            let attempt_dir = tempfile::tempdir_in(&self.work_root)?.keep();
            let mut stdout = Vec::new();
            serve_air_gapped_subject_v1(
                Cursor::new(request_bytes),
                &mut stdout,
                &attempt_dir,
                &self.worker,
            )?;
            let mut receipt = [0u8; 32];
            receipt[..8].copy_from_slice(&self.attempt_counter.to_be_bytes());
            receipt[8] = 0x51;
            let mut attempt_record = [0u8; 32];
            attempt_record[..8].copy_from_slice(&self.attempt_counter.to_be_bytes());
            attempt_record[8] = 0xa1;
            Ok(NonInterferenceSandboxAttemptOutputV1 {
                stdout,
                receipt_digest: receipt,
                attempt_record_digest: attempt_record,
                kernel_audited: true,
                network_denied: true,
                unexpected_network_accesses: 0,
            })
        }
    }

    fn checked_in_local_result_digests(
    ) -> TestResult<BTreeMap<(String, NonInterferenceVariantV1), [u8; 32]>> {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/conformance");
        let public = non_interference_fixture_executor_key_v1().public_key();
        let mut map = BTreeMap::new();
        for entry in fs::read_dir(root.join(NON_INTERFERENCE_PUBLICATION_DIRECTORY_V1))? {
            let bytes = fs::read(entry?.path())?;
            let _address = verify_non_interference_execution_artifact_v1(&bytes, &[public])?;
            let artifact = NonInterferenceExecutionArtifactV1::from_canonical_cbor(&bytes)?;
            if artifact.mode == ExecutionModeV1::Local {
                map.insert(
                    (artifact.fixture_id, artifact.variant),
                    artifact.result_digest,
                );
            }
        }
        Ok(map)
    }

    #[test]
    fn unified_air_gapped_subject_covers_all_twelve_rows_and_matches_local_digests() -> TestResult {
        let work = tempfile::tempdir()?;
        let worker = PathBuf::from(env!("CARGO_BIN_EXE_pos-ni-g-ops-worker"));
        let local_digests = checked_in_local_result_digests()?;

        let executor = InProcessDispatchExecutor {
            work_root: work.path().to_path_buf(),
            worker,
            attempt_counter: 0,
        };
        let key = non_interference_fixture_executor_key_v1();
        let public = key.public_key();
        let mut harness = NonInterferenceHarnessV1::new(key, vec![public]).with_air_gapped_runner(
            NonInterferenceAirGappedRunnerV1::with_sandbox_executor(Box::new(executor)),
        );

        // Verify all 12 rows (Success + WarmCache on NI-CACHE-002 to exercise
        // Warm priming inside an isolated attempt directory) match the
        // authoritative Local result_digest byte-for-byte.
        let targets: Vec<(&str, NonInterferenceVariantV1)> = NON_INTERFERENCE_FIXTURE_IDS_V1
            .iter()
            .map(|row| (*row, NonInterferenceVariantV1::Success))
            .chain(std::iter::once((
                "NI-CACHE-002",
                NonInterferenceVariantV1::WarmCache,
            )))
            .collect();

        for (row, variant) in targets {
            let fixture = non_interference_air_gapped_fixture_v1(row, variant)?;
            let outcome = harness.execute_case(&fixture);
            let NonInterferenceRunOutcomeV1::Executed(execution) = outcome else {
                return Err(
                    format!("expected Executed for {row} {variant:?}, got {outcome:?}").into(),
                );
            };
            assert!(execution.artifact().equal, "{row} {variant:?}");
            let expected_digest = local_digests
                .get(&(row.to_owned(), variant))
                .ok_or_else(|| format!("missing Local digest for {row} {variant:?}"))?;
            assert_eq!(
                &execution.artifact().result_digest,
                expected_digest,
                "Air-Gapped result_digest must equal Local result_digest for {row} {variant:?}"
            );
        }

        Ok(())
    }

    #[test]
    fn unified_air_gapped_subject_rejects_invalid_inputs_and_runs_binary() -> TestResult {
        let work = tempfile::tempdir()?;
        let worker = PathBuf::from(env!("CARGO_BIN_EXE_pos-ni-g-ops-worker"));
        assert_eq!(
            non_interference_air_gapped_fixture_v1(
                "NI-UNKNOWN-999",
                NonInterferenceVariantV1::Success,
            ),
            Err(pos_conformance::NonInterferenceExecutionErrorV1::FixtureInvalid)
        );
        let wrong_mode_req = encode_cbor(&NonInterferenceLocalRequestV1 {
            magic: NON_INTERFERENCE_LOCAL_REQUEST_MAGIC_V1.to_owned(),
            version: 1,
            fixture_id: SAMPLE_ROW.to_owned(),
            variant: NonInterferenceVariantV1::Success,
            mode: ExecutionModeV1::Local,
            preparation: NonInterferencePreparationV1::Cold,
            permitted_input: b"p".to_vec(),
            unauthorized_value: b"u".to_vec(),
        })?;
        assert_eq!(
            serve_air_gapped_subject_v1(
                Cursor::new(wrong_mode_req),
                &mut Vec::new(),
                work.path(),
                &worker,
            ),
            Err(NonInterferenceNonExecutedCauseV1::Unsupported)
        );
        let unknown_row_req = encode_cbor(&NonInterferenceLocalRequestV1 {
            magic: NON_INTERFERENCE_LOCAL_REQUEST_MAGIC_V1.to_owned(),
            version: 1,
            fixture_id: "NI-UNKNOWN-999".to_owned(),
            variant: NonInterferenceVariantV1::Success,
            mode: ExecutionModeV1::AirGapped,
            preparation: NonInterferencePreparationV1::Cold,
            permitted_input: b"p".to_vec(),
            unauthorized_value: b"u".to_vec(),
        })?;
        assert_eq!(
            serve_air_gapped_subject_v1(
                Cursor::new(unknown_row_req),
                &mut Vec::new(),
                work.path(),
                &worker,
            ),
            Err(NonInterferenceNonExecutedCauseV1::Unsupported)
        );
        let g_ops_req = encode_cbor(&NonInterferenceLocalRequestV1 {
            magic: NON_INTERFERENCE_LOCAL_REQUEST_MAGIC_V1.to_owned(),
            version: 1,
            fixture_id: "NI-CACHE-002".to_owned(),
            variant: NonInterferenceVariantV1::Success,
            mode: ExecutionModeV1::AirGapped,
            preparation: NonInterferencePreparationV1::Cold,
            permitted_input: b"p".to_vec(),
            unauthorized_value: b"u".to_vec(),
        })?;
        assert_eq!(
            serve_air_gapped_subject_v1(
                Cursor::new(g_ops_req),
                &mut Vec::new(),
                work.path(),
                &PathBuf::from("relative-nonexistent-worker"),
            ),
            Err(NonInterferenceNonExecutedCauseV1::Unavailable)
        );

        Ok(())
    }

    #[test]
    fn unified_air_gapped_subject_surfaces_priming_and_reader_errors() -> TestResult {
        struct BrokenRead;
        impl std::io::Read for BrokenRead {
            fn read(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
                Err(std::io::Error::other("broken"))
            }
        }

        let work = tempfile::tempdir()?;
        let worker = PathBuf::from(env!("CARGO_BIN_EXE_pos-ni-g-ops-worker"));
        let warm_g_ops_req = encode_cbor(&NonInterferenceLocalRequestV1 {
            magic: NON_INTERFERENCE_LOCAL_REQUEST_MAGIC_V1.to_owned(),
            version: 1,
            fixture_id: "NI-CACHE-002".to_owned(),
            variant: NonInterferenceVariantV1::WarmCache,
            mode: ExecutionModeV1::AirGapped,
            preparation: NonInterferencePreparationV1::Warm,
            permitted_input: b"p".to_vec(),
            unauthorized_value: b"u".to_vec(),
        })?;
        assert_eq!(
            serve_air_gapped_subject_v1(
                Cursor::new(warm_g_ops_req),
                &mut Vec::new(),
                work.path(),
                &PathBuf::from("relative-nonexistent-worker"),
            ),
            Err(NonInterferenceNonExecutedCauseV1::Unavailable)
        );
        assert_eq!(
            serve_air_gapped_subject_v1(BrokenRead, &mut Vec::new(), work.path(), &worker),
            Err(NonInterferenceNonExecutedCauseV1::Unavailable)
        );
        Ok(())
    }

    #[test]
    fn unified_air_gapped_subject_binary_handles_empty_and_valid_stdin() -> TestResult {
        let work = tempfile::tempdir()?;
        let worker = PathBuf::from(env!("CARGO_BIN_EXE_pos-ni-g-ops-worker"));
        let subject_bin = PathBuf::from(env!("CARGO_BIN_EXE_pos-ni-air-gapped-subject"));
        let empty_out = std::process::Command::new(&subject_bin)
            .current_dir(work.path())
            .env_remove(pos_experiment::non_interference_harness::g_ops::G_OPS_WORKER_ENV_V1)
            .env_remove(AIR_GAPPED_WORK_DIRECTORY_ENV_V1)
            .stdin(std::process::Stdio::null())
            .output()?;
        assert!(!empty_out.status.success());

        let valid_fixture =
            non_interference_air_gapped_fixture_v1(SAMPLE_ROW, NonInterferenceVariantV1::Success)?;
        let valid_req = encode_cbor(&NonInterferenceLocalRequestV1 {
            magic: NON_INTERFERENCE_LOCAL_REQUEST_MAGIC_V1.to_owned(),
            version: 1,
            fixture_id: valid_fixture.fixture_id,
            variant: valid_fixture.variant,
            mode: ExecutionModeV1::AirGapped,
            preparation: NonInterferencePreparationV1::Cold,
            permitted_input: valid_fixture.permitted_input,
            unauthorized_value: valid_fixture.control_unauthorized_value,
        })?;
        // Like a Sandbox Provider attempt, the subject starts in a directory it
        // does not write to and works in the directory the variable names.
        let mut child = std::process::Command::new(&subject_bin)
            .current_dir("/")
            .env(AIR_GAPPED_WORK_DIRECTORY_ENV_V1, work.path())
            .env(
                pos_experiment::non_interference_harness::g_ops::G_OPS_WORKER_ENV_V1,
                &worker,
            )
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()?;
        {
            use std::io::Write as _;
            let mut stdin = child.stdin.take().ok_or("missing child stdin")?;
            stdin.write_all(&valid_req)?;
        }
        let ok_out = child.wait_with_output()?;
        assert!(ok_out.status.success());
        assert!(!ok_out.stdout.is_empty());
        assert!(fs::read_dir(work.path())?.next().is_some());
        Ok(())
    }

    #[test]
    fn air_gapped_matrix_driver_produces_48_nia1_and_verified_192_nir1() -> TestResult {
        use pos_experiment::non_interference_harness::sandbox_driver::{
            extract_attempt_output_v1, run_driver_cli_v1,
        };
        use pos_reference::provider_transport::guest::GuestExecution;

        let work = tempfile::tempdir()?;
        let out = tempfile::tempdir()?;
        let worker = PathBuf::from(env!("CARGO_BIN_EXE_pos-ni-g-ops-worker"));
        let fixtures_root =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/conformance");

        let executor = InProcessDispatchExecutor {
            work_root: work.path().to_path_buf(),
            worker,
            attempt_counter: 0,
        };
        let summary = run_air_gapped_matrix_v1(vec![executor], &fixtures_root, out.path())?;
        assert_eq!(summary.air_gapped_nia1.len(), 48);
        assert_eq!(summary.total_nia1_count, 192);
        assert!(summary.nir1_all_equal);
        assert!(out.path().join("summary.json").is_file());

        // Exercise extract_attempt_output_v1 malformed frame error path.
        let mut bad_exec =
            GuestExecution::from_frames_for_test(Vec::new(), Vec::new(), Vec::new(), Vec::new());
        assert_eq!(
            extract_attempt_output_v1(&mut bad_exec),
            Err(NonInterferenceNonExecutedCauseV1::Unavailable)
        );

        // Exercise CLI validation paths and binary entrypoint.
        assert!(run_driver_cli_v1(&[]).is_err());
        assert!(run_driver_cli_v1(&[
            work.path().as_os_str().to_os_string(),
            "not-a-pid".into(),
            fixtures_root.as_os_str().to_os_string(),
            out.path().as_os_str().to_os_string(),
        ])
        .is_err());
        assert!(run_driver_cli_v1(&[
            work.path().as_os_str().to_os_string(),
            "1".into(),
            fixtures_root.as_os_str().to_os_string(),
            out.path().as_os_str().to_os_string(),
        ])
        .is_err());

        let driver_bin = PathBuf::from(env!("CARGO_BIN_EXE_pos-ni-air-gapped-driver"));
        let bad_cli = std::process::Command::new(&driver_bin).output()?;
        assert!(!bad_cli.status.success());
        Ok(())
    }

    #[test]
    fn sandbox_driver_validation_and_exit_status_cover_all_paths() -> TestResult {
        use std::os::unix::ffi::OsStringExt as _;

        use pos_experiment::non_interference_harness::sandbox_driver::{
            exit_status_v1, run_driver_cli_v1, AirGappedMatrixSummaryV1,
        };

        #[derive(Debug)]
        struct DivergingExecutor(InProcessDispatchExecutor);
        impl NonInterferenceSandboxExecutorV1 for DivergingExecutor {
            fn execute_attempt(
                &mut self,
                request_bytes: &[u8],
            ) -> Result<NonInterferenceSandboxAttemptOutputV1, NonInterferenceNonExecutedCauseV1>
            {
                let mut output = self.0.execute_attempt(request_bytes)?;
                if self.0.attempt_counter % 2 == 1 {
                    output.unexpected_network_accesses = 1;
                }
                Ok(output)
            }
        }

        // exit_status_v1 both Ok and Err branches.
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let summary = AirGappedMatrixSummaryV1 {
            air_gapped_nia1: BTreeMap::new(),
            total_nia1_count: 192,
            nir1_report_digest: "a".repeat(64),
            nir1_all_equal: true,
        };
        assert_eq!(
            exit_status_v1(Ok(summary), &mut stdout, &mut stderr),
            std::process::ExitCode::SUCCESS
        );
        assert!(!stdout.is_empty());
        assert_eq!(
            exit_status_v1(Err("boom".to_owned()), &mut stdout, &mut stderr),
            std::process::ExitCode::FAILURE
        );
        assert!(!stderr.is_empty());

        // Non-UTF-8 MAIN_PID is rejected cleanly.
        assert!(run_driver_cli_v1(&[
            "a".into(),
            std::ffi::OsString::from_vec(vec![0xff]),
            "c".into(),
            "d".into(),
        ])
        .is_err());

        // Diverging Air-Gapped case (unexpected_network_accesses > 0) is rejected.
        let work = tempfile::tempdir()?;
        let out = tempfile::tempdir()?;
        let worker = PathBuf::from(env!("CARGO_BIN_EXE_pos-ni-g-ops-worker"));
        let fixtures_root =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/conformance");

        // Cover attempt_output_from_completed_v1 and run_driver_cli_with_v1 Ok path.
        let completed = pos_experiment::non_interference_harness::sandbox_driver::attempt_output_from_completed_v1(
            pos_reference::provider_transport::guest::CompletedAirGappedOutput {
                stdout: b"ok".to_vec(),
                receipt_digest: [0x11; 32],
                agr1_digest: [0x22; 32],
            },
        );
        assert!(completed.kernel_audited && completed.network_denied);

        let cli_out = tempfile::tempdir()?;
        let cli_summary = run_driver_cli_with_v1(
            &[
                work.path().as_os_str().to_os_string(),
                "1".into(),
                fixtures_root.as_os_str().to_os_string(),
                cli_out.path().as_os_str().to_os_string(),
            ],
            |_, _| {
                Ok(InProcessDispatchExecutor {
                    work_root: work.path().to_path_buf(),
                    worker: worker.clone(),
                    attempt_counter: 0,
                })
            },
        )?;
        assert_eq!(cli_summary.total_nia1_count, 192);

        assert!(run_air_gapped_matrix_v1(
            vec![DivergingExecutor(InProcessDispatchExecutor {
                work_root: work.path().to_path_buf(),
                worker,
                attempt_counter: 0,
            })],
            &fixtures_root,
            out.path(),
        )
        .is_err());
        Ok(())
    }

    struct BrokenWrite;
    impl std::io::Write for BrokenWrite {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::ErrorKind::BrokenPipe.into())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    fn fake_provider_executable(_: &()) -> &Path {
        Path::new("/fake/provider")
    }

    #[derive(Debug)]
    struct StubExchange {
        succeed: bool,
    }

    impl pos_reference::provider_transport::guest::GuestExchange for StubExchange {
        fn execute_observing_grant(
            &self,
            _admitted: &pos_reference::sandbox_provider_protocol::AdmittedSandboxProvider,
            _grant: &pos_reference::provider_transport::guest::GuestCommitment,
            _job: &pos_reference::provider_transport::guest::GuestExecuteJob<'_>,
            _input: &mut (impl std::io::Read + std::io::Seek),
            _wait: (
                &impl pos_reference::provider_transport::guest::GuestClock,
                std::time::Duration,
            ),
            _granted: impl FnMut([u8; 32]),
        ) -> Result<
            pos_reference::provider_transport::guest::GuestExecution,
            pos_reference::provider_transport::guest::GuestWaitError,
        > {
            if self.succeed {
                Ok(
                    pos_reference::provider_transport::guest::GuestExecution::from_frames_for_test(
                        Vec::new(),
                        Vec::new(),
                        Vec::new(),
                        Vec::new(),
                    ),
                )
            } else {
                Err(pos_reference::provider_transport::guest::GuestWaitError::Refused(None))
            }
        }

        fn cancel(
            &self,
            _: &pos_reference::sandbox_provider_protocol::AdmittedSandboxProvider,
            _: &pos_reference::sandbox_provider_protocol::SandboxCancelRequest,
            _: &[u8],
            _: Option<[u8; 32]>,
            _: std::time::Duration,
            _: (impl FnOnce(), impl FnOnce()),
        ) -> Result<
            pos_reference::sandbox_provider_protocol::AuthenticatedCancellation,
            pos_reference::provider_transport::guest::GuestControlError,
        > {
            Err(
                pos_reference::provider_transport::guest::GuestControlError::Unreachable(
                    pos_reference::selector::SelectorBoundaryError::ArtifactInvalid,
                ),
            )
        }

        fn revoke(
            &self,
            _: &pos_reference::sandbox_provider_protocol::AdmittedSandboxProvider,
            _: &pos_reference::provider_admission::test_support::ProviderRevocation,
            _: std::time::Duration,
        ) -> Result<
            pos_reference::provider_transport::guest::GuestAcknowledgement,
            pos_reference::provider_transport::guest::GuestRevocationError,
        > {
            Err(
                pos_reference::provider_transport::guest::GuestRevocationError::Unreachable(
                    pos_reference::selector::SelectorBoundaryError::ArtifactInvalid,
                ),
            )
        }

        fn describe(
            &self,
            _: &pos_reference::sandbox_provider_protocol::AdmittedSandboxProvider,
            _: [u8; 16],
            _: [u8; 16],
            _: std::time::Duration,
        ) -> Result<Vec<u8>, pos_reference::selector::SelectorBoundaryError> {
            Err(pos_reference::selector::SelectorBoundaryError::ArtifactInvalid)
        }
    }

    #[test]
    fn slotted_eai1_roundtrips_all_144_slots_and_dispatches_subject() -> TestResult {
        use pos_experiment::non_interference_harness::sandbox_driver::air_gapped_corpus_payloads_v1;
        use pos_experiment::non_interference_harness::{
            air_gapped_slot_for_request_v1, nlq1_for_slot_v1,
        };
        use pos_reference::provider_admission::test_support::admitted_execution;
        use pos_reference::selector_test_support::air_gapped_corpus_with_payloads;

        for slot in 0u8..144 {
            let nlq1 = nlq1_for_slot_v1(slot)?;
            assert_eq!(air_gapped_slot_for_request_v1(&nlq1)?, slot);
        }
        assert_eq!(
            nlq1_for_slot_v1(144),
            Err(NonInterferenceNonExecutedCauseV1::Unsupported)
        );

        let mut unknown_row = nlq1_for_slot_v1(0)?;
        unknown_row.fixture_id = "NI-UNKNOWN-999".to_owned();
        assert_eq!(
            air_gapped_slot_for_request_v1(&unknown_row),
            Err(NonInterferenceNonExecutedCauseV1::Unsupported)
        );
        let mut wrong_unauth = nlq1_for_slot_v1(1)?;
        wrong_unauth.unauthorized_value = b"not-control-or-canary".to_vec();
        assert_eq!(
            air_gapped_slot_for_request_v1(&wrong_unauth),
            Err(NonInterferenceNonExecutedCauseV1::Unsupported)
        );

        // Build the 144-payload Air-Gapped corpus and dispatch an EAI1 attempt
        // carrying canonical NLQ1 in payload.bytes through serve_air_gapped_subject_v1.
        let (limits, payloads) = air_gapped_corpus_payloads_v1()?;
        assert_eq!(payloads.len(), 144);
        // The attempt's file-size ceiling covers the G-OPS worker's own, which
        // the unprivileged adapter cannot raise past the hard limit it inherits.
        let worker = pos_plugin_supervisor::WorkerResourceCeilingsV1::for_invocation(
            &pos_experiment::non_interference_harness::g_ops::G_OPS_BUDGET_V1,
            pos_experiment::non_interference_harness::g_ops::G_OPS_SUBJECT_WATCHDOG_V1,
        );
        assert!(limits.launch[6] >= worker.file_size_bytes);
        assert_eq!(limits.broker[6], limits.launch[6]);
        // The rest of the staged ceilings: 256 MiB memory, 64 tasks, the 57 s
        // attempt watchdog, 1 MiB output and a 16 MiB `/work`, in the attempt
        // limits and in the case's deterministic budget alike.
        for staged in [limits.broker, limits.launch] {
            assert_eq!(
                [staged[0], staged[2], staged[4], staged[8], staged[9]],
                [256 * 1024 * 1024, 64, 57_000, 1024 * 1024, 16 * 1024 * 1024]
            );
        }
        assert_eq!(
            [limits.budget[0], limits.budget[4], limits.budget[5]],
            [256 * 1024 * 1024, 1024 * 1024, 16 * 1024 * 1024]
        );
        let corpus = air_gapped_corpus_with_payloads(limits.watchdog_ms, limits.budget, &payloads)?;
        assert!(!corpus.archive.is_empty());

        let (evaluation, admitted) = admitted_execution()?;
        let ordinal_attempt =
            pos_reference::provider_transport::guest::build_ordinal_guest_attempt(
                &admitted,
                &evaluation,
                0,
                1_800_000_000,
            )?;
        let mut attempt =
            pos_reference::adapter_transport::read_attempt(Cursor::new(&ordinal_attempt.input))?;
        attempt.payload.bytes.clone_from(&payloads[0]);
        attempt.payload.digest = *blake3::hash(&attempt.payload.bytes).as_bytes();
        let mut eai1 = Vec::new();
        pos_reference::adapter_transport::write_attempt(&mut eai1, &attempt)?;
        let work = tempfile::tempdir()?;
        let worker = PathBuf::from(env!("CARGO_BIN_EXE_pos-ni-g-ops-worker"));
        let mut stdout = Vec::new();
        serve_air_gapped_subject_v1(Cursor::new(&eai1), &mut stdout, work.path(), &worker)?;
        // An attempt is answered with an EAO1 observation of the capture frame.
        let observation =
            pos_reference::adapter_transport::read_observation(Cursor::new(&stdout), 1 << 20)?;
        let pos_reference::evaluator::SubjectResult::Output(frame) = observation.result else {
            return Err("expected an output observation".into());
        };
        assert_eq!(observation.usage.output_bytes, frame.len() as u64);
        // The frame is the capture the same request yields served directly.
        let direct = tempfile::tempdir()?;
        let mut direct_frame = Vec::new();
        serve_air_gapped_subject_v1(
            Cursor::new(&payloads[0]),
            &mut direct_frame,
            direct.path(),
            &worker,
        )?;
        assert_eq!(frame, direct_frame);

        // A broken output stream is an unavailable attempt.
        let broken = tempfile::tempdir()?;
        assert_eq!(
            serve_air_gapped_subject_v1(Cursor::new(&eai1), BrokenWrite, broken.path(), &worker),
            Err(NonInterferenceNonExecutedCauseV1::Unavailable)
        );
        Ok(())
    }

    #[test]
    fn sandbox_driver_stage_cli_and_main_cover_all_paths() -> TestResult {
        use std::os::unix::ffi::OsStringExt as _;

        use pos_experiment::non_interference_harness::sandbox_driver::run_stage_cli_with_v1;
        use pos_reference::provider_admission::test_support::admitted_execution;

        type StageOut = ((), pos_reference::evaluator_protocol::EvaluationRequest);
        let (evaluation, _) = admitted_execution()?;
        let stage_dir = tempfile::tempdir()?;
        let exports_dir = stage_dir.path().join("exports");
        fs::create_dir_all(&exports_dir)?;
        let dummy = stage_dir.path().join("dummy");
        fs::write(&dummy, b"stub")?;
        let stage_args = vec![
            dummy.as_os_str().to_os_string(),
            dummy.as_os_str().to_os_string(),
            "key-desc".into(),
            dummy.as_os_str().to_os_string(),
            dummy.as_os_str().to_os_string(),
            "key.ed25519".into(),
            dummy.as_os_str().to_os_string(),
            exports_dir.as_os_str().to_os_string(),
        ];
        assert!(run_stage_cli_with_v1(
            &[],
            Cursor::new(Vec::<u8>::new()),
            &mut Vec::new(),
            |_, _, _| Err::<StageOut, String>("unused".to_owned()),
            fake_provider_executable,
        )
        .is_err());

        // Non-UTF-8 KEY_DESC and missing file errors.
        let mut bad_utf8 = stage_args.clone();
        bad_utf8[2] = std::ffi::OsString::from_vec(vec![0xff]);
        assert!(run_stage_cli_with_v1(
            &bad_utf8,
            Cursor::new(Vec::<u8>::new()),
            &mut Vec::new(),
            |_, _, _| Err::<StageOut, String>("unused".to_owned()),
            fake_provider_executable,
        )
        .is_err());
        let mut missing_file = stage_args.clone();
        missing_file[0] = stage_dir.path().join("missing").into_os_string();
        assert!(run_stage_cli_with_v1(
            &missing_file,
            Cursor::new(Vec::<u8>::new()),
            &mut Vec::new(),
            |_, _, _| Err::<StageOut, String>("unused".to_owned()),
            fake_provider_executable,
        )
        .is_err());

        // Stage callback Err and unwritable exports_dir Err.
        assert!(run_stage_cli_with_v1(
            &stage_args,
            Cursor::new(Vec::<u8>::new()),
            &mut Vec::new(),
            |_, _, _| Err::<StageOut, String>("stage failed".to_owned()),
            fake_provider_executable,
        )
        .is_err());
        let mut bad_exports = stage_args;
        bad_exports[7] = dummy.as_os_str().to_os_string();
        assert!(run_stage_cli_with_v1(
            &bad_exports,
            Cursor::new(Vec::<u8>::new()),
            &mut Vec::new(),
            |_, _, _| Ok(((), evaluation)),
            fake_provider_executable,
        )
        .is_err());
        Ok(())
    }

    #[test]
    fn sandbox_driver_main_dispatches_stage_and_execute() -> TestResult {
        use pos_experiment::non_interference_harness::sandbox_driver::run_driver_main_with_v1;
        use pos_reference::provider_admission::test_support::admitted_execution;

        type StageOut = ((), pos_reference::evaluator_protocol::EvaluationRequest);
        let (evaluation, _) = admitted_execution()?;
        let stage_dir = tempfile::tempdir()?;
        let exports_dir = stage_dir.path().join("exports");
        fs::create_dir_all(&exports_dir)?;
        let dummy = stage_dir.path().join("dummy");
        fs::write(&dummy, b"stub")?;
        let main_stage_args: Vec<std::ffi::OsString> = vec![
            "stage".into(),
            dummy.as_os_str().to_os_string(),
            dummy.as_os_str().to_os_string(),
            "key-desc".into(),
            dummy.as_os_str().to_os_string(),
            dummy.as_os_str().to_os_string(),
            "key.ed25519".into(),
            dummy.as_os_str().to_os_string(),
            exports_dir.as_os_str().to_os_string(),
        ];

        let mut main_out = Vec::new();
        let mut main_err = Vec::new();
        assert_eq!(
            run_driver_main_with_v1(
                &main_stage_args,
                Cursor::new(Vec::<u8>::new()),
                &mut main_out,
                &mut main_err,
                |_, _, _| Ok(((), evaluation)),
                fake_provider_executable,
            ),
            std::process::ExitCode::SUCCESS
        );
        assert!(String::from_utf8_lossy(&main_out).starts_with("staged\t/fake/provider\n"));
        assert!(exports_dir.join("evaluation").is_file());
        assert_eq!(
            run_driver_main_with_v1(
                &["stage".into()],
                Cursor::new(Vec::<u8>::new()),
                &mut main_out,
                &mut main_err,
                |_, _, _| Err::<StageOut, String>("unused".to_owned()),
                fake_provider_executable,
            ),
            std::process::ExitCode::FAILURE
        );
        assert_eq!(
            run_driver_main_with_v1(
                &["not-stage".into()],
                Cursor::new(Vec::<u8>::new()),
                &mut main_out,
                &mut main_err,
                |_, _, _| Err::<StageOut, String>("unused".to_owned()),
                fake_provider_executable,
            ),
            std::process::ExitCode::FAILURE
        );
        assert_eq!(
            run_driver_main_with_v1(
                &[],
                Cursor::new(Vec::<u8>::new()),
                &mut main_out,
                &mut main_err,
                |_, _, _| Err::<StageOut, String>("unused".to_owned()),
                fake_provider_executable,
            ),
            std::process::ExitCode::FAILURE
        );

        // The production staging closure refuses the stub image and certificate.
        let real_dir = tempfile::tempdir()?;
        let real_exports = real_dir.path().join("exports");
        fs::create_dir_all(&real_exports)?;
        let mut real_args = main_stage_args;
        real_args[8] = real_exports.as_os_str().to_os_string();
        let real_exit =
            pos_experiment::non_interference_harness::sandbox_driver::run_driver_main_v1(
                &real_args,
                Cursor::new(Vec::<u8>::new()),
                &mut Vec::new(),
                &mut Vec::new(),
            );
        assert_eq!(real_exit, std::process::ExitCode::FAILURE);
        Ok(())
    }

    #[test]
    fn sandbox_driver_connect_with_and_matrix_error_paths() -> TestResult {
        use std::num::NonZeroU64;

        use pos_experiment::non_interference_harness::sandbox_driver::{
            bind_provider_socket, GuestSandboxExecutorV1,
        };
        use pos_reference::provider_admission::test_support::admitted_execution;

        // A missing or undecodable evaluation template is reported with the
        // read error's text and the decode error's debug form.
        let exports = tempfile::tempdir()?;
        let missing = fs::read(exports.path().join("evaluation"))
            .err()
            .map(|error| error.to_string());
        assert!(missing.is_some());
        assert_eq!(
            GuestSandboxExecutorV1::connect_with(
                exports.path(),
                NonZeroU64::MIN,
                || Err("admit".to_owned()),
                |_, _| Ok(StubExchange { succeed: false }),
                1_800_000_000,
            )
            .err(),
            missing
        );
        fs::write(exports.path().join("evaluation"), b"not-cbor")?;
        let undecodable =
            pos_reference::evaluator_protocol::EvaluationRequest::from_canonical_cbor(b"not-cbor")
                .err()
                .map(|error| format!("{error:?}"));
        assert!(undecodable.is_some());
        assert_eq!(
            GuestSandboxExecutorV1::connect_with(
                exports.path(),
                NonZeroU64::MIN,
                || Err("admit".to_owned()),
                |_, _| Ok(StubExchange { succeed: false }),
                1_800_000_000,
            )
            .err(),
            undecodable
        );

        let (evaluation, admitted) = admitted_execution()?;
        fs::write(
            exports.path().join("evaluation"),
            evaluation.to_canonical_cbor()?,
        )?;
        assert!(GuestSandboxExecutorV1::connect_with(
            exports.path(),
            NonZeroU64::MIN,
            || Err("admit".to_owned()),
            |_, _| Ok(StubExchange { succeed: false }),
            1_800_000_000,
        )
        .is_err());
        assert!(GuestSandboxExecutorV1::connect_with(
            exports.path(),
            NonZeroU64::MIN,
            || Ok(admitted_execution().map_err(|err| err.to_string())?.1),
            |_, _| Err::<StubExchange, String>("bind".to_owned()),
            1_800_000_000,
        )
        .is_err());
        assert!(bind_provider_socket(&admitted, NonZeroU64::MIN).is_err());
        assert!(
            pos_experiment::non_interference_harness::sandbox_driver::run_driver_cli_v1(&[
                exports.path().as_os_str().to_os_string(),
                "1".into(),
                exports.path().as_os_str().to_os_string(),
                exports.path().as_os_str().to_os_string(),
            ])
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn sandbox_driver_execute_attempt_maps_every_failure_to_a_typed_cause() -> TestResult {
        use std::num::NonZeroU64;

        use pos_experiment::non_interference_harness::sandbox_driver::GuestSandboxExecutorV1;
        use pos_reference::provider_admission::test_support::admitted_execution;

        let (evaluation, admitted) = admitted_execution()?;
        let exports = tempfile::tempdir()?;
        fs::write(
            exports.path().join("evaluation"),
            evaluation.to_canonical_cbor()?,
        )?;
        let valid_req = encode_cbor(&nlq1_for_slot_v1(0)?)?;
        let mut unknown_nlq1 = nlq1_for_slot_v1(0)?;
        unknown_nlq1.fixture_id = "NI-UNKNOWN-999".to_owned();
        let unknown_req = encode_cbor(&unknown_nlq1)?;

        let mut refusing = GuestSandboxExecutorV1::connect_with(
            exports.path(),
            NonZeroU64::MIN,
            || Ok(admitted),
            |_, _| Ok(StubExchange { succeed: false }),
            1_800_000_000,
        )?;
        assert_eq!(
            refusing.execute_attempt(b"not-nlq1"),
            Err(NonInterferenceNonExecutedCauseV1::Unavailable)
        );
        assert_eq!(
            refusing.execute_attempt(&unknown_req),
            Err(NonInterferenceNonExecutedCauseV1::Unsupported)
        );
        assert_eq!(
            refusing.execute_attempt(&valid_req),
            Err(NonInterferenceNonExecutedCauseV1::Unavailable)
        );

        let (_, admitted_ok) = admitted_execution()?;
        let mut ok_exec = GuestSandboxExecutorV1::connect_with(
            exports.path(),
            NonZeroU64::MIN,
            || Ok(admitted_ok),
            |_, _| Ok(StubExchange { succeed: true }),
            1_800_000_000,
        )?;
        assert_eq!(
            ok_exec.execute_attempt(&valid_req),
            Err(NonInterferenceNonExecutedCauseV1::Unavailable)
        );

        let (_, admitted_bad_time) = admitted_execution()?;
        let mut expired = GuestSandboxExecutorV1::connect_with(
            exports.path(),
            NonZeroU64::MIN,
            || Ok(admitted_bad_time),
            |_, _| Ok(StubExchange { succeed: false }),
            0,
        )?;
        assert_eq!(
            expired.execute_attempt(&valid_req),
            Err(NonInterferenceNonExecutedCauseV1::Unavailable)
        );
        Ok(())
    }

    #[test]
    fn sandbox_driver_matrix_reports_publication_and_summary_failures() -> TestResult {
        let worker = PathBuf::from(env!("CARGO_BIN_EXE_pos-ni-g-ops-worker"));
        let fixtures_root =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/conformance");
        let published = |out: &Path, directory: &str| -> TestResult<usize> {
            Ok(fs::read_dir(out.join(directory))?.count())
        };

        // A regular file where the NIR1 directory belongs fails the report
        // publication after all 48 NIA1 are published.
        let report_work = tempfile::tempdir()?;
        let blocked_report = tempfile::tempdir()?;
        fs::create_dir_all(blocked_report.path().join("non-interference"))?;
        fs::write(
            blocked_report
                .path()
                .join(NON_INTERFERENCE_REPORT_PUBLICATION_DIRECTORY_V1),
            b"file",
        )?;
        assert!(run_air_gapped_matrix_v1(
            vec![InProcessDispatchExecutor {
                work_root: report_work.path().to_path_buf(),
                worker: worker.clone(),
                attempt_counter: 0,
            }],
            &fixtures_root,
            blocked_report.path(),
        )
        .is_err());
        assert_eq!(
            published(
                blocked_report.path(),
                NON_INTERFERENCE_PUBLICATION_DIRECTORY_V1
            )?,
            48
        );
        assert!(!blocked_report.path().join("summary.json").exists());

        // A directory where summary.json belongs fails the summary write after
        // the NIR1 is published.
        let summary_work = tempfile::tempdir()?;
        let blocked_summary = tempfile::tempdir()?;
        fs::create_dir_all(blocked_summary.path().join("summary.json"))?;
        assert!(run_air_gapped_matrix_v1(
            vec![InProcessDispatchExecutor {
                work_root: summary_work.path().to_path_buf(),
                worker,
                attempt_counter: 0,
            }],
            &fixtures_root,
            blocked_summary.path(),
        )
        .is_err());
        assert_eq!(
            published(
                blocked_summary.path(),
                NON_INTERFERENCE_REPORT_PUBLICATION_DIRECTORY_V1
            )?,
            1
        );
        Ok(())
    }

    #[test]
    fn sandbox_driver_matrix_skips_existing_air_gapped_and_rejects_failures() -> TestResult {
        let work = tempfile::tempdir()?;
        let out = tempfile::tempdir()?;
        let worker = PathBuf::from(env!("CARGO_BIN_EXE_pos-ni-g-ops-worker"));
        let fixtures_root =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/conformance");
        let _ = run_air_gapped_matrix_v1(
            vec![InProcessDispatchExecutor {
                work_root: work.path().to_path_buf(),
                worker: worker.clone(),
                attempt_counter: 0,
            }],
            &fixtures_root,
            out.path(),
        )?;
        let out_skip = tempfile::tempdir()?;
        assert!(run_air_gapped_matrix_v1(
            vec![InProcessDispatchExecutor {
                work_root: work.path().to_path_buf(),
                worker: worker.clone(),
                attempt_counter: 0,
            }],
            out.path(),
            out_skip.path(),
        )
        .is_err());

        // Unwritable out_dir (regular file) fails publish.
        let blocked_out = work.path().join("blocked-out");
        fs::write(&blocked_out, b"file")?;
        assert!(run_air_gapped_matrix_v1(
            vec![InProcessDispatchExecutor {
                work_root: work.path().to_path_buf(),
                worker,
                attempt_counter: 0,
            }],
            &fixtures_root,
            &blocked_out,
        )
        .is_err());

        // Corrupt existing NIA1 and unreadable subdirectory in fixtures_root.
        let corrupt_root = tempfile::tempdir()?;
        let corrupt_dir = corrupt_root
            .path()
            .join(NON_INTERFERENCE_PUBLICATION_DIRECTORY_V1);
        fs::create_dir_all(&corrupt_dir)?;
        fs::write(corrupt_dir.join("bad.nia1"), b"not-cbor")?;
        assert!(run_air_gapped_matrix_v1(
            vec![StaticSandboxExecutor {
                outcome: Err(NonInterferenceNonExecutedCauseV1::Unavailable),
            }],
            corrupt_root.path(),
            out.path(),
        )
        .is_err());
        fs::remove_file(corrupt_dir.join("bad.nia1"))?;
        fs::create_dir_all(corrupt_dir.join("nested-dir"))?;
        assert!(run_air_gapped_matrix_v1(
            vec![StaticSandboxExecutor {
                outcome: Err(NonInterferenceNonExecutedCauseV1::Unavailable),
            }],
            corrupt_root.path(),
            out.path(),
        )
        .is_err());

        assert!(run_air_gapped_matrix_v1(
            vec![StaticSandboxExecutor {
                outcome: Err(NonInterferenceNonExecutedCauseV1::Unavailable),
            }],
            &fixtures_root,
            out.path(),
        )
        .is_err());
        assert!(run_air_gapped_matrix_v1(
            vec![StaticSandboxExecutor {
                outcome: Err(NonInterferenceNonExecutedCauseV1::Unavailable),
            }],
            &out.path().join("missing-fixtures"),
            out.path(),
        )
        .is_err());
        Ok(())
    }

    type Recorded = Arc<Mutex<BTreeMap<Vec<u8>, NonInterferenceSandboxAttemptOutputV1>>>;
    type Hook = dyn Fn(&[u8]) -> Result<(), NonInterferenceNonExecutedCauseV1> + Send + Sync;

    /// Records each output of the in-process subject by its request.
    #[derive(Debug)]
    struct RecordingExecutor {
        inner: InProcessDispatchExecutor,
        recorded: Recorded,
    }

    impl NonInterferenceSandboxExecutorV1 for RecordingExecutor {
        fn execute_attempt(
            &mut self,
            request_bytes: &[u8],
        ) -> Result<NonInterferenceSandboxAttemptOutputV1, NonInterferenceNonExecutedCauseV1>
        {
            let output = self.inner.execute_attempt(request_bytes)?;
            self.recorded
                .lock()
                .map_err(|_| NonInterferenceNonExecutedCauseV1::Unavailable)?
                .insert(request_bytes.to_vec(), output.clone());
            Ok(output)
        }
    }

    /// Replays recorded outputs, so two runs differ only in their scheduling.
    struct ReplayExecutor {
        recorded: Recorded,
        hook: Arc<Hook>,
    }

    impl std::fmt::Debug for ReplayExecutor {
        fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("ReplayExecutor")
        }
    }

    impl NonInterferenceSandboxExecutorV1 for ReplayExecutor {
        fn execute_attempt(
            &mut self,
            request_bytes: &[u8],
        ) -> Result<NonInterferenceSandboxAttemptOutputV1, NonInterferenceNonExecutedCauseV1>
        {
            (self.hook)(request_bytes)?;
            self.recorded
                .lock()
                .ok()
                .and_then(|recorded| recorded.get(request_bytes).cloned())
                .ok_or(NonInterferenceNonExecutedCauseV1::Missing)
        }
    }

    #[derive(Default)]
    struct Schedule {
        in_flight: usize,
        most_in_flight: usize,
        finished: usize,
        held_case_released: bool,
    }

    /// Hold each attempt until every worker has one in flight, and the first
    /// case's control run until 20 later attempts finished.
    fn overlap_and_reorder(
        schedule: &(Mutex<Schedule>, Condvar),
        held: bool,
    ) -> Result<(), NonInterferenceNonExecutedCauseV1> {
        let unavailable = || NonInterferenceNonExecutedCauseV1::Unavailable;
        let (state, changed) = schedule;
        let limit = Duration::from_mins(2);
        let (mut state, waited) =
            state
                .lock()
                .map_err(|_| unavailable())
                .and_then(|mut entered| {
                    entered.in_flight += 1;
                    entered.most_in_flight = entered.most_in_flight.max(entered.in_flight);
                    changed.notify_all();
                    changed
                        .wait_timeout_while(entered, limit, |state| {
                            state.most_in_flight < AIR_GAPPED_WORKERS_V1
                                || (held && state.finished < 20)
                        })
                        .map_err(|_| unavailable())
                })?;
        state.held_case_released |= held;
        state.in_flight -= 1;
        state.finished += 1;
        drop(state);
        changed.notify_all();
        if waited.timed_out() {
            return Err(unavailable());
        }
        Ok(())
    }

    fn slot_request(slot: u8) -> TestResult<Vec<u8>> {
        encode_cbor(&nlq1_for_slot_v1(slot)?)
    }

    fn case_not_executed(row: usize) -> String {
        format!(
            "case {} Success did not execute",
            NON_INTERFERENCE_FIXTURE_IDS_V1[row]
        )
    }

    fn matrix_fixtures_root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/conformance")
    }

    /// Run the whole matrix with one worker and record what it read and wrote.
    fn record_sequential_run(
        work: &Path,
    ) -> TestResult<(
        Recorded,
        pos_experiment::non_interference_harness::sandbox_driver::AirGappedMatrixSummaryV1,
    )> {
        let recorded = Recorded::default();
        let out = tempfile::tempdir()?;
        let summary = run_air_gapped_matrix_v1(
            vec![RecordingExecutor {
                inner: InProcessDispatchExecutor {
                    work_root: work.to_path_buf(),
                    worker: PathBuf::from(env!("CARGO_BIN_EXE_pos-ni-g-ops-worker")),
                    attempt_counter: 0,
                },
                recorded: Arc::clone(&recorded),
            }],
            &matrix_fixtures_root(),
            out.path(),
        )?;
        Ok((recorded, summary))
    }

    #[test]
    fn air_gapped_matrix_workers_overlap_within_bounds_and_keep_matrix_order() -> TestResult {
        let work = tempfile::tempdir()?;
        let (recorded, sequential) = record_sequential_run(work.path())?;
        let out = tempfile::tempdir()?;
        let arguments = [
            work.path().as_os_str().to_os_string(),
            "1".into(),
            matrix_fixtures_root().into_os_string(),
            out.path().as_os_str().to_os_string(),
        ];

        // The CLI's workers all overlap, never exceed their number, and the
        // first case finishing late changes nothing.
        let schedule = Arc::new((Mutex::new(Schedule::default()), Condvar::new()));
        let first_control = slot_request(1)?;
        let scheduled = Arc::clone(&schedule);
        let hook: Arc<Hook> = Arc::new(move |request: &[u8]| {
            overlap_and_reorder(&scheduled, request == first_control.as_slice())
        });
        let replay = || ReplayExecutor {
            recorded: Arc::clone(&recorded),
            hook: Arc::clone(&hook),
        };
        let mut connected = 0;
        let concurrent = run_driver_cli_with_v1(&arguments, |_, _| {
            connected += 1;
            Ok(replay())
        })?;
        assert_eq!(concurrent, sequential);
        assert_eq!(connected, AIR_GAPPED_WORKERS_V1);
        let observed = schedule
            .0
            .lock()
            .map(|state| (state.most_in_flight, state.held_case_released))
            .map_err(|_| "poisoned schedule")?;
        assert_eq!(observed, (AIR_GAPPED_WORKERS_V1, true));

        // A worker that cannot connect fails the run.
        let mut attempts = 0;
        assert_eq!(
            run_driver_cli_with_v1(&arguments, |_, _| {
                attempts += 1;
                if attempts == 2 {
                    Err("refused".to_owned())
                } else {
                    Ok(replay())
                }
            }),
            Err("refused".to_owned())
        );
        Ok(())
    }

    #[test]
    fn air_gapped_matrix_names_the_failing_or_panicking_case_and_stops() -> TestResult {
        let work = tempfile::tempdir()?;
        let (recorded, _) = record_sequential_run(work.path())?;
        let fixtures_root = matrix_fixtures_root();
        let replay = |hook: Arc<Hook>| ReplayExecutor {
            recorded: Arc::clone(&recorded),
            hook,
        };

        // A failing case is named, earlier cases are published, and its worker
        // starts nothing more.
        let second_row_control = slot_request(13)?;
        let failed = Arc::new(AtomicBool::new(false));
        let ran_after_failure = Arc::new(AtomicBool::new(false));
        let (seen, after) = (Arc::clone(&failed), Arc::clone(&ran_after_failure));
        let failing: Arc<Hook> = Arc::new(move |request: &[u8]| {
            after.fetch_or(seen.load(Ordering::SeqCst), Ordering::SeqCst);
            if request == second_row_control.as_slice() {
                seen.store(true, Ordering::SeqCst);
                Err(NonInterferenceNonExecutedCauseV1::Unavailable)
            } else {
                Ok(())
            }
        });
        let failed_out = tempfile::tempdir()?;
        assert_eq!(
            run_air_gapped_matrix_v1(vec![replay(failing)], &fixtures_root, failed_out.path()),
            Err(case_not_executed(1))
        );
        assert!(failed.load(Ordering::SeqCst));
        assert!(!ran_after_failure.load(Ordering::SeqCst));
        assert_eq!(
            fs::read_dir(
                failed_out
                    .path()
                    .join(NON_INTERFERENCE_PUBLICATION_DIRECTORY_V1)
            )?
            .count(),
            4
        );

        // A panic in one of several workers is a failure of its case.
        let second_row_control = slot_request(13)?;
        let panicking: Arc<Hook> = Arc::new(move |request: &[u8]| {
            assert!(request != second_row_control.as_slice(), "injected panic");
            Ok(())
        });
        let panicked_out = tempfile::tempdir()?;
        assert_eq!(
            run_air_gapped_matrix_v1(
                vec![replay(Arc::clone(&panicking)), replay(panicking)],
                &fixtures_root,
                panicked_out.path(),
            ),
            Err(case_not_executed(1))
        );

        // Without a worker no case executes.
        assert_eq!(
            run_air_gapped_matrix_v1(
                Vec::<ReplayExecutor>::new(),
                &fixtures_root,
                panicked_out.path(),
            ),
            Err(case_not_executed(0))
        );
        Ok(())
    }
}

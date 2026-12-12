use std::error::Error;
use std::ffi::OsString;
use std::num::NonZeroUsize;
use std::os::unix::ffi::OsStringExt as _;
use std::path::Path;

use pos_reference::sandbox_provider_protocol::SandboxExecuteRequest;

use super::{
    interruption_rows, run_execute, unix_seconds, AdmissionCase, ControlCase, ExecuteAction,
    ExecuteCase, QualifiedAction, SignedCase, EVALUATION_FILE, INPUT_FILE, SPX1_FILE,
};
use crate::packaged_conformance::ConformanceError;

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

/// An export directory holding a decodable evaluation, an SPX1 and an input.
fn export() -> TestResult<tempfile::TempDir> {
    export_with(b"spx1 bytes")
}

fn export_with(spx1: &[u8]) -> TestResult<tempfile::TempDir> {
    let directory = tempfile::tempdir()?;
    write_attempt_files(directory.path(), spx1)?;
    Ok(directory)
}

/// The evaluation, SPX1 and input files of one attempt in `directory`.
fn write_attempt_files(directory: &Path, spx1: &[u8]) -> TestResult {
    let corpus = pos_reference::selector_test_support::air_gapped_corpus()?;
    for (name, bytes) in [
        (EVALUATION_FILE, corpus.request.as_slice()),
        (SPX1_FILE, spx1),
        (INPUT_FILE, b"input bytes"),
    ] {
        std::fs::write(directory.join(name), bytes)?;
    }
    Ok(())
}

fn arguments(directory: &Path, pid: &str) -> Vec<OsString> {
    vec![directory.as_os_str().to_owned(), pid.into()]
}

#[test]
fn the_case_reads_the_exported_files_and_the_provider_process() -> TestResult {
    let directory = export()?;
    let case = ExecuteCase::from_arguments(&arguments(directory.path(), "4242"))?;
    assert_eq!(case.spx1, b"spx1 bytes");
    assert_eq!(case.input, b"input bytes");
    assert_eq!(case.main_pid.get(), 4242);
    assert_eq!(case.action, None);
    assert_eq!(
        case.evaluation.to_canonical_cbor()?,
        pos_reference::selector_test_support::air_gapped_corpus()?.request
    );
    Ok(())
}

#[test]
fn the_case_selects_only_explicit_qualification_options() -> TestResult {
    let directory = export()?;
    for (flag, action) in [
        ("--qualify", ExecuteAction::signed(SignedCase::Run)),
        ("--cancel", ExecuteAction::signed(SignedCase::Cancel)),
        ("--fail-input", ExecuteAction::signed(SignedCase::FailInput)),
        (
            "--provider-death",
            ExecuteAction::Qualified(QualifiedAction::ProviderDeath),
        ),
        (
            "--broker-kill",
            ExecuteAction::Qualified(QualifiedAction::BrokerKill),
        ),
        (
            "--signal-adapter",
            ExecuteAction::signed(SignedCase::SignalAdapter),
        ),
        (
            "--cancel-before-release",
            ExecuteAction::Control(ControlCase::CancelBeforeRelease),
        ),
        (
            "--cancel-running",
            ExecuteAction::Control(ControlCase::CancelRunning),
        ),
        (
            "--revoke-running",
            ExecuteAction::Control(ControlCase::RevokeRunning),
        ),
        (
            "--revoked-admission",
            ExecuteAction::Admission(AdmissionCase::RevokedAdmission),
        ),
        (
            "--missing-host-feature",
            ExecuteAction::Admission(AdmissionCase::MissingHostFeature),
        ),
    ] {
        let mut arguments = arguments(directory.path(), "4242");
        arguments.push(flag.into());
        assert_eq!(
            ExecuteCase::from_arguments(&arguments)?.action,
            Some(action)
        );
    }
    Ok(())
}

#[test]
fn the_case_refuses_unusable_arguments() -> TestResult {
    let directory = export()?;
    let path = directory.path();
    let mut not_text = arguments(path, "1");
    not_text[1] = OsString::from_vec(vec![0xff]);
    for wrong in [
        Vec::new(),
        vec![path.as_os_str().to_owned()],
        arguments(path, "0"),
        arguments(path, "-1"),
        arguments(path, "pid"),
        not_text,
    ] {
        assert!(matches!(
            ExecuteCase::from_arguments(&wrong),
            Err(ConformanceError::ExecuteUsage)
        ));
    }
    let mut three = arguments(path, "1");
    three.push("extra".into());
    assert!(matches!(
        ExecuteCase::from_arguments(&three),
        Err(ConformanceError::ExecuteUsage)
    ));
    Ok(())
}

#[test]
fn a_missing_file_is_an_io_error_and_a_bad_evaluation_is_refused() -> TestResult {
    for name in [EVALUATION_FILE, SPX1_FILE, INPUT_FILE] {
        let directory = export()?;
        std::fs::remove_file(directory.path().join(name))?;
        assert!(matches!(
            ExecuteCase::from_arguments(&arguments(directory.path(), "7")),
            Err(ConformanceError::Io(_))
        ));
    }
    let directory = export()?;
    std::fs::write(directory.path().join(EVALUATION_FILE), b"not cbor")?;
    assert!(matches!(
        ExecuteCase::from_arguments(&arguments(directory.path(), "7")),
        Err(ConformanceError::Execute(_))
    ));
    Ok(())
}

/// The SPX1 request of attempt `number` of a concurrent export, whose attempt identity is the
/// number repeated.
fn attempt_spx1(number: usize) -> TestResult<Vec<u8>> {
    let identity = [u8::try_from(number)?; 16];
    Ok(SandboxExecuteRequest::canonical_for_attempt_test(identity)?)
}

/// An export directory of `attempts` attempt directories, each with its own SPX1 bytes.
fn concurrent_export(attempts: usize) -> TestResult<tempfile::TempDir> {
    let directory = tempfile::tempdir()?;
    (1..=attempts).try_for_each(|number| {
        let files = directory.path().join(format!("attempt-{number}"));
        std::fs::create_dir(&files)?;
        write_attempt_files(&files, &attempt_spx1(number)?)
    })?;
    Ok(directory)
}

#[test]
fn a_concurrent_case_reads_its_first_attempt_and_keeps_the_export_directory() -> TestResult {
    let directory = concurrent_export(2)?;
    let mut concurrent = arguments(directory.path(), "4242");
    concurrent.push("--concurrent=2".into());
    let case = ExecuteCase::from_arguments(&concurrent)?;
    assert_eq!(
        case.action,
        Some(ExecuteAction::Concurrent(
            NonZeroUsize::new(2).ok_or("two")?
        ))
    );
    assert_eq!(case.spx1, attempt_spx1(1)?);
    assert_eq!(case.directory, directory.path());

    let flat = export()?;
    let mut missing = arguments(flat.path(), "4242");
    missing.push("--concurrent=2".into());
    assert!(matches!(
        ExecuteCase::from_arguments(&missing),
        Err(ConformanceError::Io(_))
    ));
    for invalid in [
        "--concurrent=0",
        "--concurrent=1",
        "--concurrent=+8",
        "--concurrent=08",
        "--concurrent=9",
        "--concurrent=x",
        "--concurrent=",
        "--concurrent=-1",
    ] {
        let mut wrong = arguments(directory.path(), "4242");
        wrong.push(invalid.into());
        assert!(
            matches!(
                ExecuteCase::from_arguments(&wrong),
                Err(ConformanceError::ExecuteUsage)
            ),
            "{invalid}"
        );
    }
    Ok(())
}

#[test]
fn a_broker_kill_reports_the_rows_of_a_result_the_selector_could_not_read() {
    let lines = [
        "execute\tprovider-died".to_owned(),
        "attempt\t01".to_owned(),
        "agr1\t02".to_owned(),
    ];
    assert_eq!(
        interruption_rows(QualifiedAction::BrokerKill, lines.clone()),
        [
            "execute\texecuted",
            "outcome\tUnavailableAfterAdmission",
            "events\t",
            "agr1\t02",
            "act\tbroker-kill\tdelivered",
        ]
    );
    assert_eq!(
        interruption_rows(QualifiedAction::ProviderDeath, lines.clone()),
        lines
    );
}

#[test]
fn execute_stops_at_the_installation_that_is_not_there() -> TestResult {
    let directory = export()?;
    let mut report = Vec::new();
    let refused = run_execute(&arguments(directory.path(), "7"), &mut report);
    assert!(matches!(refused, Err(ConformanceError::Admission(_))));
    assert!(report.is_empty());
    assert!(matches!(
        run_execute(&[], &mut report),
        Err(ConformanceError::ExecuteUsage)
    ));
    for flag in ["--revoked-admission", "--missing-host-feature"] {
        let mut flagged = arguments(directory.path(), "7");
        flagged.push(flag.into());
        let refused = run_execute(&flagged, &mut report);
        assert!(matches!(refused, Err(ConformanceError::Admission(_))));
        assert!(report.is_empty());
    }
    Ok(())
}

#[test]
fn each_signed_case_reports_its_own_marker() {
    assert_eq!(
        SignedCase::Cancel.report_marker(),
        Some("cancel\tcancelled-and-cleaned")
    );
    assert_eq!(
        SignedCase::SignalAdapter.report_marker(),
        Some("signal\tadapter-killed")
    );
    assert_eq!(SignedCase::Run.report_marker(), None);
    assert_eq!(SignedCase::FailInput.report_marker(), None);
}

#[test]
fn the_clock_reads_seconds_since_the_epoch() {
    // 2023-11-14 is long past, and the value is seconds, not milliseconds.
    assert!(unix_seconds() > 1_700_000_000);
    assert!(unix_seconds() < 100_000_000_000);
}

mod host {
    use std::ffi::OsString;
    use std::io::{self, Write};
    use std::num::NonZeroU64;
    use std::sync::atomic::AtomicBool;
    use std::sync::{Arc, Mutex};

    use pos_reference::provider_admission::test_support::{
        admitted_execution, bootstrap_with_defect, ProviderDefect,
    };
    use pos_reference::provider_transport::guest::{GuestExecuteError, GuestWaitError};
    use pos_reference::sandbox_provider_protocol::{
        SandboxExecuteRequest, SandboxProviderErrorCode, SandboxProviderResult,
    };

    use super::super::{
        admit_case, run_with, Environment as _, ExecuteCase, Installed, SignedCase, ATTEMPT_SPACING,
    };
    use super::fake_exchange::{
        acknowledged, ends, execution, runtime_child, Case, ChildGuard, FakeExchange, FakeHost,
        Frames, RCA1_DIGEST,
    };
    use super::{arguments, attempt_spx1, export_with, EVALUATION_FILE, SPX1_FILE};
    use crate::packaged_conformance::{report_line, ConformanceError};
    use crate::TransientServiceUnitName;

    type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

    const GRANT: [u8; 32] = [0x7e; 32];

    /// An export directory whose evaluation is the one the fake installation admits.
    fn admitted_export(spx1: &[u8]) -> TestResult<tempfile::TempDir> {
        let directory = export_with(spx1)?;
        let (evaluation, _) = admitted_execution().map_err(|error| error.to_string())?;
        std::fs::write(
            directory.path().join(EVALUATION_FILE),
            evaluation.to_canonical_cbor()?,
        )?;
        Ok(directory)
    }

    fn flagged(directory: &std::path::Path, pid: &str, flag: &str) -> Vec<OsString> {
        let mut arguments = arguments(directory, pid);
        arguments.push(flag.into());
        arguments
    }

    fn rows(lines: &[String]) -> Vec<u8> {
        let mut written = Vec::new();
        for line in lines {
            report_line(&mut written, line).ok();
        }
        written
    }

    fn written(error: Result<(), ConformanceError>) -> String {
        error
            .err()
            .map_or_else(|| "succeeded".to_owned(), |error| error.to_string())
    }

    fn refusal(text: &str) -> String {
        format!("the provider exchange could not be set up: {text}")
    }

    fn replying(frames: &Arc<Frames>) -> FakeExchange {
        let frames = Arc::clone(frames);
        FakeExchange::running(move |_, granted| {
            granted(GRANT);
            Ok(frames.execution())
        })
    }

    fn run(
        host: &FakeHost,
        qualified: bool,
        arguments: &[OsString],
    ) -> (Result<(), ConformanceError>, Vec<u8>) {
        let mut report = Vec::new();
        let outcome = run_with(host, qualified, arguments, &mut report);
        (outcome, report)
    }

    #[test]
    fn the_historical_run_writes_the_report_of_the_exchange() -> TestResult {
        let directory = admitted_export(b"spx1 bytes")?;
        let frames = Arc::new(Frames::new()?);
        let host = FakeHost::serving(replying(&frames));
        let (outcome, report) = run(&host, false, &arguments(directory.path(), "4242"));
        assert!(outcome.is_ok());
        let expected = frames
            .execution()
            .report()
            .map_err(|error| error.to_string())?;
        assert_eq!(report, rows(&expected));
        assert_eq!(host.controls(), vec![false]);

        let refused_run = FakeHost::serving(FakeExchange::running(|_, _| {
            Err(GuestWaitError::Refused(None))
        }));
        let (outcome, report) = run(&refused_run, false, &arguments(directory.path(), "4242"));
        assert!(outcome.is_ok());
        assert_eq!(report, b"execute\trefused\tundecodable\n");
        let unreportable =
            FakeHost::serving(FakeExchange::running(|_, _| Ok(execution(b"not a result"))));
        let (_, report) = run(&unreportable, false, &arguments(directory.path(), "4242"));
        assert_eq!(report, b"execute\tunreportable\n");
        Ok(())
    }

    struct Closed;

    impl Write for Closed {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(io::Error::other("closed"))
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn a_run_that_cannot_be_asked_or_reported_ends_with_its_first_failure() -> TestResult {
        let directory = admitted_export(b"spx1 bytes")?;
        let frames = Arc::new(Frames::new()?);
        let arguments = arguments(directory.path(), "4242");
        let mut uninstalled = FakeHost::serving(replying(&frames));
        uninstalled.admits = false;
        let (outcome, report) = run(&uninstalled, false, &arguments);
        assert_eq!(written(outcome), refusal("no installation"));
        assert!(report.is_empty());

        let host = FakeHost::serving(replying(&frames));
        host.exchange.lock().map(|mut slot| slot.clear()).ok();
        let (outcome, _) = run(&host, false, &arguments);
        assert_eq!(written(outcome), refusal("no client"));

        let host = FakeHost::serving(replying(&frames));
        let outcome = run_with(&host, false, &arguments, &mut Closed);
        assert!(matches!(outcome, Err(ConformanceError::Io(_))));

        let mut case = ExecuteCase::from_arguments(&arguments)?;
        case.evaluation.sandbox_requirement = None;
        let host = FakeHost::serving(replying(&frames));
        assert!(matches!(
            admit_case(&host, &case, false),
            Err(ConformanceError::Execute(_))
        ));
        assert!(host.controls().is_empty());
        Ok(())
    }

    #[test]
    fn a_qualified_case_is_refused_unless_the_profile_is_qualified() -> TestResult {
        let directory = admitted_export(b"spx1 bytes")?;
        let frames = Arc::new(Frames::new()?);
        let host = FakeHost::serving(replying(&frames));
        let (outcome, report) = run(
            &host,
            false,
            &flagged(directory.path(), "4242", "--qualify"),
        );
        assert_eq!(
            written(outcome),
            refusal("the selected case requires the qualified evidence profile")
        );
        assert!(report.is_empty());
        assert!(host.controls().is_empty());
        Ok(())
    }

    #[test]
    fn a_verified_case_reports_the_exchange_the_evidence_and_the_case_marker() -> TestResult {
        let spx1 = SandboxExecuteRequest::canonical_for_attempt_test([0x71; 16])?;
        let directory = admitted_export(&spx1)?;
        let frames = Arc::new(Frames::new()?);
        for flag in ["--qualify", "--fail-input"] {
            let host = FakeHost::serving(replying(&frames));
            let (outcome, report) = run(&host, true, &flagged(directory.path(), "4242", flag));
            assert!(outcome.is_ok(), "{flag}");
            let mut expected = frames
                .execution()
                .qualified_report()
                .map_err(|error| error.to_string())?;
            expected.push("bundle-record\tagr1\t00".to_owned());
            expected.push("bundle\tverified".to_owned());
            assert_eq!(report, rows(&expected), "{flag}");
            assert_eq!(host.controls(), vec![false]);
        }
        Ok(())
    }

    #[test]
    fn the_signal_case_reports_its_marker_after_killing_the_released_adapter() -> TestResult {
        let spx1 = SandboxExecuteRequest::canonical_for_attempt_test([0x71; 16])?;
        let directory = admitted_export(&spx1)?;
        let frames = Arc::new(Frames::new()?);
        let (child, pid) = runtime_child()?;
        let child: Arc<Mutex<ChildGuard>> = Arc::new(Mutex::new(child));
        let watched = Arc::clone(&child);
        let replies = Arc::clone(&frames);
        let mut host = FakeHost::serving(FakeExchange::running(move |_, granted| {
            granted(GRANT);
            assert!(ends(&watched));
            Ok(replies.execution())
        }));
        host.runtime = (pid, [0; 32]);
        let (outcome, report) = run(
            &host,
            true,
            &flagged(directory.path(), &pid.to_string(), "--signal-adapter"),
        );
        assert!(outcome.is_ok());
        let mut expected = frames
            .execution()
            .qualified_report()
            .map_err(|error| error.to_string())?;
        expected.extend([
            "bundle-record\tagr1\t00".to_owned(),
            "signal\tadapter-killed".to_owned(),
            "bundle\tverified".to_owned(),
        ]);
        assert_eq!(report, rows(&expected));
        Ok(())
    }

    #[test]
    fn the_cancel_case_asks_for_the_control_client_and_needs_a_cancellation() -> TestResult {
        let spx1 = SandboxExecuteRequest::canonical_for_attempt_test([0x71; 16])?;
        let directory = admitted_export(&spx1)?;
        let frames = Arc::new(Frames::new()?);
        let (_child, pid) = runtime_child()?;
        let mut host = FakeHost::serving(replying(&frames));
        host.runtime = (pid, [0; 32]);
        let (outcome, report) = run(
            &host,
            true,
            &flagged(directory.path(), &pid.to_string(), "--cancel"),
        );
        assert!(outcome.is_err());
        assert!(report.is_empty());
        assert_eq!(host.controls(), vec![true]);
        Ok(())
    }

    #[test]
    fn a_verified_case_fails_with_the_evidence_or_the_report_that_does_not_hold() -> TestResult {
        let directory = admitted_export(b"spx1 bytes")?;
        let frames = Arc::new(Frames::new()?);
        let mut mismatched = FakeHost::serving(replying(&frames));
        mismatched.verified = Err("evidence mismatch".to_owned());
        let (outcome, report) = run(
            &mismatched,
            true,
            &flagged(directory.path(), "4242", "--qualify"),
        );
        assert_eq!(written(outcome), refusal("evidence mismatch"));
        assert!(report.is_empty());

        let garbled = FakeHost::serving(FakeExchange::running(|_, granted| {
            granted(GRANT);
            Ok(execution(b"not a result"))
        }));
        let (outcome, report) = run(
            &garbled,
            true,
            &flagged(directory.path(), "4242", "--qualify"),
        );
        assert!(matches!(outcome, Err(ConformanceError::Execute(_))));
        assert!(report.is_empty());

        let host = FakeHost::serving(replying(&frames));
        let huge = u64::MAX.to_string();
        let (outcome, _) = run(&host, true, &flagged(directory.path(), &huge, "--qualify"));
        assert_eq!(
            written(outcome),
            refusal("out of range integral type conversion attempted")
        );
        Ok(())
    }

    #[test]
    fn the_provider_death_case_reports_the_interrupted_exchange() -> TestResult {
        let attempt = [0x71; 16];
        let spx1 = SandboxExecuteRequest::canonical_for_attempt_test(attempt)?;
        let directory = admitted_export(&spx1)?;
        let (child, pid) = runtime_child()?;
        let digest = *blake3::hash(&std::fs::read(format!("/proc/{pid}/exe"))?).as_bytes();
        let child: Arc<Mutex<ChildGuard>> = Arc::new(Mutex::new(child));
        let watched = Arc::clone(&child);
        let mut host = FakeHost::serving(FakeExchange::running(move |_, granted| {
            granted(GRANT);
            assert!(ends(&watched));
            Err(GuestWaitError::Execute(
                GuestExecuteError::TerminalUnavailable { agr1_digest: GRANT },
            ))
        }));
        host.runtime = (pid, digest);
        let (outcome, report) = run(
            &host,
            true,
            &flagged(directory.path(), &pid.to_string(), "--provider-death"),
        );
        assert!(outcome.is_ok());
        assert_eq!(
            report,
            rows(&[
                "execute\tprovider-died".to_owned(),
                format!("attempt\t{}", crate::hex::lower_hex(&attempt)),
                format!("agr1\t{}", crate::hex::lower_hex(&GRANT)),
            ])
        );
        Ok(())
    }

    #[test]
    fn a_control_case_reports_the_plain_rows_and_its_act() -> TestResult {
        let frames = Arc::new(Frames::new()?);
        let ended = frames.execution();
        let result = SandboxProviderResult::from_canonical_cbor(ended.spy1_bytes())?;
        let (attempt, digest) = (result.attempt_id, result.result_digest());
        let spx1 = SandboxExecuteRequest::canonical_for_attempt_test(attempt)?;
        let directory = admitted_export(&spx1)?;
        let (_child, pid) = runtime_child()?;
        let requested = Arc::new(Mutex::new(None));
        for (flag, act) in [
            ("--cancel-before-release", "cancel-before-release"),
            ("--cancel-running", "cancel"),
            ("--revoke-running", "revoke"),
        ] {
            let frames = Arc::clone(&frames);
            let fake = FakeExchange::running(move |_, granted| {
                granted(GRANT);
                Ok(frames.execution())
            })
            .cancelled(attempt, digest)
            .acknowledging()
            .revoking({
                let requested = Arc::clone(&requested);
                move |revocation, _| {
                    requested
                        .lock()
                        .map(|mut requested| *requested = Some(revocation.request_id()))
                        .ok();
                    Ok(acknowledged(&[attempt]))
                }
            });
            let mut host = FakeHost::serving(fake);
            host.runtime = (pid, [0; 32]);
            let (outcome, report) = run(
                &host,
                false,
                &flagged(directory.path(), &pid.to_string(), flag),
            );
            assert!(outcome.is_ok(), "{flag}: {}", written(outcome));
            let text = String::from_utf8(report)?;
            let lines: Vec<&str> = text.lines().collect();
            let mut expected = vec![format!("act\t{act}\tdelivered")];
            if flag == "--revoke-running" {
                let request = requested.lock().map(|requested| *requested).ok().flatten();
                expected.push(format!(
                    "revoke\t{}\t{}\t{}\tcancelled",
                    crate::hex::lower_hex(&GRANT),
                    crate::hex::lower_hex(&request.unwrap_or_default()),
                    crate::hex::lower_hex(&RCA1_DIGEST),
                ));
            } else {
                expected.push("sca1\trecorded".to_owned());
            }
            assert_eq!(lines.first(), Some(&"execute\texecuted"));
            assert_eq!(lines.get(1), Some(&"outcome\tCancelled"));
            assert_eq!(lines[lines.len() - expected.len()..], expected[..]);
            assert_eq!(host.controls(), vec![true]);
            let waited = host.started_waits.lock().map(|waits| *waits).ok();
            assert_eq!(waited, Some(usize::from(flag != "--cancel-before-release")));
        }
        Ok(())
    }

    #[test]
    fn an_admission_case_reports_its_refusal_request_and_act() -> TestResult {
        let attempt = [0x71; 16];
        let spx1 = SandboxExecuteRequest::canonical_for_attempt_test(attempt)?;
        let request_id = SandboxExecuteRequest::from_canonical_cbor(&spx1)?
            .request
            .request_id;
        let directory = admitted_export(&spx1)?;
        for (flag, code, act) in [
            (
                "--revoked-admission",
                SandboxProviderErrorCode::TrustRevoked,
                "revoke-fixture",
            ),
            (
                "--missing-host-feature",
                SandboxProviderErrorCode::ProviderCapabilityMissing,
                "missing-feature",
            ),
        ] {
            let mut host = FakeHost::serving(replying(&Arc::new(Frames::new()?)));
            host.refusal = Ok(code);
            let (outcome, report) = run(&host, false, &flagged(directory.path(), "1", flag));
            assert!(outcome.is_ok(), "{flag}: {}", written(outcome));
            assert_eq!(
                report,
                rows(&[
                    format!("execute\trefused\t{code:?}"),
                    format!("request\t{}", crate::hex::lower_hex(&request_id)),
                    format!("act\t{act}\tdelivered"),
                ])
            );
            assert!(host.controls().is_empty());
        }
        Ok(())
    }

    #[test]
    fn the_refusal_of_an_installation_is_the_code_of_its_defect() -> TestResult {
        for (defect, code) in [
            (
                ProviderDefect::RevokedReviewer([9; 32]),
                SandboxProviderErrorCode::TrustRevoked,
            ),
            (
                ProviderDefect::HostFeatureFailed,
                SandboxProviderErrorCode::ProviderCapabilityMissing,
            ),
        ] {
            let refused = super::super::refusal_of(bootstrap_with_defect(defect)?);
            assert_eq!(refused.ok(), Some(code));
        }
        let admitted = super::super::refusal_of(bootstrap_with_defect(ProviderDefect::None)?);
        assert!(admitted.is_err());
        Ok(())
    }

    #[test]
    fn an_admission_case_reports_the_observed_refusal_and_fails_when_there_is_none() -> TestResult {
        let spx1 = SandboxExecuteRequest::canonical_for_attempt_test([0x71; 16])?;
        let directory = admitted_export(&spx1)?;
        let arguments = flagged(directory.path(), "1", "--revoked-admission");
        let mut wrong = FakeHost::serving(replying(&Arc::new(Frames::new()?)));
        wrong.refusal = Ok(SandboxProviderErrorCode::ProviderCapabilityMissing);
        let (outcome, report) = run(&wrong, false, &arguments);
        assert!(outcome.is_ok());
        let text = String::from_utf8(report)?;
        assert!(text.starts_with("execute\trefused\tProviderCapabilityMissing\n"));
        let mut admitted = FakeHost::serving(replying(&Arc::new(Frames::new()?)));
        admitted.refusal = Err("the provider was admitted".to_owned());
        let (outcome, _) = run(&admitted, false, &arguments);
        assert_eq!(written(outcome), refusal("the provider was admitted"));
        let unusable = admitted_export(b"not an spx1")?;
        let host = FakeHost::serving(replying(&Arc::new(Frames::new()?)));
        let (outcome, report) = run(
            &host,
            false,
            &flagged(unusable.path(), "1", "--revoked-admission"),
        );
        assert!(outcome.is_err());
        assert!(report.is_empty());
        let host = FakeHost::serving(replying(&Arc::new(Frames::new()?)));
        let outcome = run_with(
            &host,
            false,
            &flagged(directory.path(), "1", "--revoked-admission"),
            &mut Closed,
        );
        assert!(matches!(outcome, Err(ConformanceError::Io(_))));
        Ok(())
    }

    #[test]
    fn a_control_case_fails_when_the_provider_does_not_know_the_attempt() -> TestResult {
        let spx1 = SandboxExecuteRequest::canonical_for_attempt_test([0x71; 16])?;
        let directory = admitted_export(&spx1)?;
        let frames = Arc::new(Frames::new()?);
        let (_child, pid) = runtime_child()?;
        let mut host = FakeHost::serving(replying(&frames));
        host.runtime = (pid, [0; 32]);
        let (outcome, report) = run(
            &host,
            false,
            &flagged(directory.path(), &pid.to_string(), "--cancel-running"),
        );
        assert!(outcome.is_err());
        assert!(report.is_empty());
        Ok(())
    }

    #[test]
    fn a_control_case_fails_when_it_cannot_be_admitted_or_reported() -> TestResult {
        let frames = Frames::new()?;
        let ended = frames.execution();
        let result = SandboxProviderResult::from_canonical_cbor(ended.spy1_bytes())?;
        let (attempt, digest) = (result.attempt_id, result.result_digest());
        let spx1 = SandboxExecuteRequest::canonical_for_attempt_test(attempt)?;
        let directory = admitted_export(&spx1)?;
        let (_child, pid) = runtime_child()?;
        let arguments = flagged(directory.path(), &pid.to_string(), "--cancel-running");

        let mut closed = FakeHost::serving(replying(&Arc::new(Frames::new()?)));
        closed.admits = false;
        assert!(run(&closed, false, &arguments).0.is_err());

        let terminal = ended.spy1_bytes().to_vec();
        let mut unreportable = FakeHost::serving(
            FakeExchange::running(move |_, granted| {
                granted(GRANT);
                Ok(execution(&terminal))
            })
            .cancelled(attempt, digest),
        );
        unreportable.runtime = (pid, [0; 32]);
        let (outcome, report) = run(&unreportable, false, &arguments);
        assert!(outcome.is_err());
        assert!(report.is_empty());
        Ok(())
    }

    /// An export directory of `attempts` attempts whose evaluation the fake installation admits.
    fn admitted_concurrent(attempts: usize) -> TestResult<tempfile::TempDir> {
        let directory = super::concurrent_export(attempts)?;
        let evaluation = admitted_evaluation()?;
        (1..=attempts).try_for_each(|number| {
            std::fs::write(
                directory
                    .path()
                    .join(format!("attempt-{number}"))
                    .join(EVALUATION_FILE),
                &evaluation,
            )
        })?;
        Ok(directory)
    }

    /// The canonical evaluation that the fake installation admits.
    fn admitted_evaluation() -> TestResult<Vec<u8>> {
        let (evaluation, _) = admitted_execution().map_err(|error| error.to_string())?;
        Ok(evaluation.to_canonical_cbor()?)
    }

    #[test]
    fn a_concurrent_run_reports_every_attempt_with_its_interval() -> TestResult {
        let directory = admitted_concurrent(3)?;
        let frames = Arc::new(Frames::new()?);
        let host = FakeHost::serving_all((0..3).map(|_| replying(&frames)).collect());
        let (outcome, report) = run(
            &host,
            false,
            &flagged(directory.path(), "4242", "--concurrent=3"),
        );
        assert!(outcome.is_ok(), "{}", written(outcome));
        assert_eq!(host.controls(), vec![false; 3]);
        let expected = frames
            .execution()
            .report()
            .map_err(|error| error.to_string())?;
        let text = String::from_utf8(report)?;
        let mut lines = text.lines();
        for number in 1_u32..=3 {
            for row in &expected {
                assert_eq!(lines.next(), Some(format!("{number}\t{row}").as_str()));
            }
            let interval = lines.next().ok_or("no interval row")?;
            let fields: Vec<&str> = interval.split('\t').collect();
            assert_eq!(fields.len(), 5, "{interval}");
            assert_eq!(fields[..2], [number.to_string().as_str(), "interval"]);
            let identity = crate::hex::lower_hex(&[u8::try_from(number)?; 16]);
            assert_eq!(fields[4], identity, "{interval}");
            let (started, ended): (u128, u128) = (fields[2].parse()?, fields[3].parse()?);
            assert!(started < ended, "{interval}");
            assert!(
                started >= ATTEMPT_SPACING.saturating_mul(number - 1).as_nanos(),
                "{interval}"
            );
        }
        assert_eq!(lines.next(), None);
        Ok(())
    }

    #[test]
    fn a_concurrent_run_that_cannot_be_prepared_or_reported_ends_with_a_failure() -> TestResult {
        let directory = admitted_concurrent(2)?;
        let frames = Arc::new(Frames::new()?);
        let arguments = flagged(directory.path(), "4242", "--concurrent=2");

        let mut closed = FakeHost::serving_all(vec![replying(&frames), replying(&frames)]);
        closed.admits = false;
        let (outcome, report) = run(&closed, false, &arguments);
        assert_eq!(written(outcome), refusal("no installation"));
        assert!(report.is_empty());

        let (outcome, _) = run(&FakeHost::serving_all(Vec::new()), false, &arguments);
        assert_eq!(written(outcome), refusal("no client"));

        std::fs::write(
            directory.path().join("attempt-2").join(SPX1_FILE),
            b"not an spx1",
        )?;
        let (outcome, report) = run(
            &FakeHost::serving_all(vec![replying(&frames), replying(&frames)]),
            false,
            &arguments,
        );
        assert!(matches!(outcome, Err(ConformanceError::Execute(_))));
        assert!(report.is_empty());
        std::fs::write(
            directory.path().join("attempt-2").join(SPX1_FILE),
            attempt_spx1(2)?,
        )?;

        let missing = flagged(directory.path(), "4242", "--concurrent=3");
        let host = FakeHost::serving_all(vec![replying(&frames)]);
        let (outcome, report) = run(&host, false, &missing);
        assert!(matches!(outcome, Err(ConformanceError::Io(_))));
        assert!(report.is_empty());
        assert!(host.controls().is_empty());

        let host = FakeHost::serving_all(vec![replying(&frames), replying(&frames)]);
        let outcome = run_with(&host, false, &arguments, &mut Closed);
        assert!(matches!(outcome, Err(ConformanceError::Io(_))));

        let stopping = FakeExchange::running(|_, _| {
            std::panic::resume_unwind(Box::new("the attempt stopped"))
        });
        let host = FakeHost::serving_all(vec![stopping, replying(&frames)]);
        let (outcome, _) = run(&host, false, &arguments);
        assert_eq!(
            written(outcome),
            "the provider exchange could not be set up: a concurrent attempt stopped unexpectedly"
        );
        Ok(())
    }

    #[test]
    fn a_concurrent_attempt_that_stops_before_the_release_does_not_hold_the_others() -> TestResult {
        let directory = admitted_concurrent(3)?;
        let frames = Arc::new(Frames::new()?);
        let host = FakeHost::serving_all((0..3).map(|_| replying(&frames)).collect());
        *host.stops_once.lock().map_err(|error| error.to_string())? = true;
        let (outcome, _) = run(
            &host,
            false,
            &flagged(directory.path(), "4242", "--concurrent=3"),
        );
        assert_eq!(
            written(outcome),
            "the provider exchange could not be set up: a concurrent attempt stopped unexpectedly"
        );
        Ok(())
    }

    #[test]
    fn the_broker_kill_case_waits_for_a_started_adapter_and_reports_the_unavailable_exchange(
    ) -> TestResult {
        let attempt = [0x71; 16];
        let spx1 = SandboxExecuteRequest::canonical_for_attempt_test(attempt)?;
        let directory = admitted_export(&spx1)?;
        let (child, pid) = runtime_child()?;
        let digest = *blake3::hash(&std::fs::read(format!("/proc/{pid}/exe"))?).as_bytes();
        let child: Arc<Mutex<ChildGuard>> = Arc::new(Mutex::new(child));
        let watched = Arc::clone(&child);
        let mut host = FakeHost::serving(FakeExchange::running(move |_, granted| {
            granted(GRANT);
            assert!(ends(&watched));
            Err(GuestWaitError::Execute(
                GuestExecuteError::TerminalUnavailable { agr1_digest: GRANT },
            ))
        }));
        host.runtime = (pid, digest);
        let (outcome, report) = run(
            &host,
            true,
            &flagged(directory.path(), &pid.to_string(), "--broker-kill"),
        );
        assert!(outcome.is_ok(), "{}", written(outcome));
        assert_eq!(
            report,
            rows(&[
                "execute\texecuted".to_owned(),
                "outcome\tUnavailableAfterAdmission".to_owned(),
                "events\t".to_owned(),
                format!("agr1\t{}", crate::hex::lower_hex(&GRANT)),
                "act\tbroker-kill\tdelivered".to_owned(),
            ])
        );
        assert_eq!(host.started_waits.lock().map(|waits| *waits).ok(), Some(1));
        assert_eq!(host.controls(), vec![false]);

        let unqualified = FakeHost::serving(replying(&Arc::new(Frames::new()?)));
        let (outcome, report) = run(
            &unqualified,
            false,
            &flagged(directory.path(), "4242", "--broker-kill"),
        );
        assert_eq!(
            written(outcome),
            refusal("the selected case requires the qualified evidence profile")
        );
        assert!(report.is_empty());
        Ok(())
    }

    #[test]
    fn the_installed_environment_hands_each_step_to_the_host() -> TestResult {
        assert!(matches!(
            Installed.admit(),
            Err(ConformanceError::Admission(_))
        ));
        assert!(Installed.now() > 1_700_000_000);
        let case = Case::new([0x71; 16])?;
        for with_control in [true, false] {
            assert!(Installed
                .client(&case.selector, NonZeroU64::MIN, with_control)
                .is_err());
        }
        assert_eq!(
            Installed.runtime_digest(&case.selector),
            case.provider().manifest().binary_digest
        );
        assert!(Installed.observe_runtime().is_err());
        assert!(matches!(
            Installed.admission_refusal(),
            Err(ConformanceError::Admission(_))
        ));
        let unit = TransientServiceUnitName::from_attempt_id([0x71; 16])?;
        assert!(Installed
            .wait_for_adapter(&unit, &AtomicBool::new(true))
            .is_err());
        assert!(Installed
            .wait_for_started_adapter(&unit, &AtomicBool::new(true))
            .is_err());
        let frames = Frames::new()?;
        assert!(Installed
            .check(
                &case.selector,
                &case.grant,
                &frames.execution(),
                std::process::id(),
                SignedCase::Run
            )
            .is_err());
        Ok(())
    }
}

mod signed {
    use std::io::Cursor;
    use std::os::unix::process::ExitStatusExt as _;
    use std::sync::atomic::AtomicBool;
    use std::sync::{Arc, Mutex};

    use super::super::{refused, run_signed, SignedCase};
    use super::fake_exchange::{
        ends, execution, runtime_child, Case, ChildGuard, FakeExchange, TestResult,
    };
    use crate::{MainProcess, TransientServiceUnitName};

    fn run(
        fake: &FakeExchange,
        case: &Case,
        action: SignedCase,
        pid: u32,
    ) -> Result<Vec<u8>, String> {
        run_signed(
            fake,
            case.provider(),
            &case.grant,
            &case.job(),
            Cursor::new(b"input".to_vec()),
            action,
            move |_: &TransientServiceUnitName, _: &AtomicBool| {
                MainProcess::open(pid).map_err(refused)
            },
        )
        .map(|executed| executed.spy1_bytes().to_vec())
        .map_err(|error| error.to_string())
    }

    #[test]
    fn the_plain_and_input_failure_cases_return_the_exchange_unchanged() -> TestResult {
        let case = Case::new([0x51; 16])?;
        let fake = FakeExchange::running(|_, granted| {
            granted([2; 32]);
            Ok(execution(b"plain"))
        });
        for action in [SignedCase::Run, SignedCase::FailInput] {
            assert_eq!(run(&fake, &case, action, 1), Ok(b"plain".to_vec()));
        }
        Ok(())
    }

    #[test]
    fn the_signal_case_kills_the_released_adapter_through_its_process() -> TestResult {
        let case = Case::new([0x51; 16])?;
        let (child, pid) = runtime_child()?;
        let child: Arc<Mutex<ChildGuard>> = Arc::new(Mutex::new(child));
        let watched = Arc::clone(&child);
        let fake = FakeExchange::running(move |_, granted| {
            granted([3; 32]);
            let ended = ends(&watched);
            assert!(ended);
            Ok(execution(b"killed"))
        });
        assert_eq!(
            run(&fake, &case, SignedCase::SignalAdapter, pid),
            Ok(b"killed".to_vec())
        );
        let status = child
            .lock()
            .map(|mut child| child.0.wait())
            .ok()
            .transpose()?;
        assert_eq!(
            status.and_then(|status| status.signal()),
            Some(rustix::process::Signal::KILL.as_raw())
        );
        Ok(())
    }

    #[test]
    fn the_cancel_case_needs_an_authenticated_cancellation() -> TestResult {
        let case = Case::new([0x51; 16])?;
        let (_child, pid) = runtime_child()?;
        let fake = FakeExchange::running(|_, granted| {
            granted([4; 32]);
            Ok(execution(b"not an spy1"))
        });
        assert!(run(&fake, &case, SignedCase::Cancel, pid).is_err());
        Ok(())
    }
}

/// A stand-in for the guest client's exchange calls, and the host fixtures the driver tests share.
pub(super) mod fake_exchange {
    use std::error::Error;
    use std::io::{BufRead as _, Read, Seek};
    use std::num::NonZeroU64;
    use std::process::{Child, Command, Stdio};
    use std::sync::atomic::AtomicBool;
    use std::sync::Mutex;
    use std::time::Duration;

    use pos_reference::evaluator_protocol::EvaluationRequest;
    use pos_reference::provider_admission::test_support::admitted_execution;
    use pos_reference::provider_admission::test_support::ProviderRevocation;
    use pos_reference::provider_transport::guest::{
        GuestAcknowledgement, GuestClock, GuestCommitment, GuestControlError, GuestExchange,
        GuestExecuteJob, GuestExecution, GuestProviderClient, GuestRefusal, GuestRevocationError,
        GuestWaitError,
    };
    use pos_reference::sandbox_provider_protocol::{
        AdmittedSandboxProvider, AuthenticatedCancellation, SandboxCancelRequest,
        SandboxCancelResponse, SandboxCancellationResult, SandboxExecuteRequest,
        SandboxProviderErrorCode, TerminalEvidenceCheck,
    };
    use pos_reference::selector::installation::authority::AdmittedSelectorProvider;
    use pos_reference::selector::SelectorBoundaryError;

    use super::super::provider_death::ManagerIdentity;
    use super::super::released::Exchange;
    use super::super::{refused, ConformanceError, Environment, SignedCase};
    use crate::{MainProcess, TransientServiceUnitName};

    pub(in super::super) type TestResult<T = ()> = Result<T, Box<dyn Error + Send + Sync>>;

    pub(in super::super) trait Staged: Read + Seek {}

    impl<T: Read + Seek> Staged for T {}

    type Run = dyn Fn(&mut dyn Staged, &mut dyn FnMut([u8; 32])) -> Result<GuestExecution, GuestWaitError>
        + Send
        + Sync;
    type Cancel = dyn Fn(&SandboxCancelRequest) -> Result<AuthenticatedCancellation, GuestControlError>
        + Send
        + Sync;
    type Revoke = dyn Fn(&ProviderRevocation, Duration) -> Result<GuestAcknowledgement, GuestRevocationError>
        + Send
        + Sync;
    type Describe = dyn Fn() -> Result<Vec<u8>, SelectorBoundaryError> + Send + Sync;

    pub(in super::super) fn acknowledged(attempts: &[[u8; 16]]) -> GuestAcknowledgement {
        GuestAcknowledgement {
            attempts: attempts.to_vec(),
            digest: RCA1_DIGEST,
        }
    }

    pub(in super::super) const RCA1_DIGEST: [u8; 32] = [0x3c; 32];

    pub(in super::super) struct FakeExchange {
        run: Box<Run>,
        cancel: Box<Cancel>,
        revoke: Box<Revoke>,
        describe: Box<Describe>,
        written: Box<dyn Fn() + Send + Sync>,
        reports_sent: bool,
        acknowledges: bool,
    }

    impl FakeExchange {
        /// An exchange that runs `run` and refuses every cancellation.
        pub(in super::super) fn running(
            run: impl Fn(
                    &mut dyn Staged,
                    &mut dyn FnMut([u8; 32]),
                ) -> Result<GuestExecution, GuestWaitError>
                + Send
                + Sync
                + 'static,
        ) -> Self {
            Self {
                run: Box::new(run),
                cancel: Box::new(|_| Err(GuestControlError::Refused(GuestRefusal::UnknownAttempt))),
                revoke: Box::new(|_, _| Err(GuestRevocationError::Rejected)),
                describe: Box::new(|| Err(SelectorBoundaryError::SelectorUnavailable)),
                written: Box::new(|| {}),
                reports_sent: true,
                acknowledges: false,
            }
        }

        pub(in super::super) fn revoking(
            mut self,
            revoke: impl Fn(
                    &ProviderRevocation,
                    Duration,
                ) -> Result<GuestAcknowledgement, GuestRevocationError>
                + Send
                + Sync
                + 'static,
        ) -> Self {
            self.revoke = Box::new(revoke);
            self
        }

        /// Answer every describe with `sdy1`.
        pub(in super::super) fn describing(mut self, sdy1: Vec<u8>) -> Self {
            self.describe = Box::new(move || Ok(sdy1.clone()));
            self
        }

        /// Never report a cancellation request as sent.
        pub(in super::super) fn unreported(mut self) -> Self {
            self.reports_sent = false;
            self
        }

        /// Report every cancellation as recorded before its answer.
        pub(in super::super) fn acknowledging(mut self) -> Self {
            self.acknowledges = true;
            self
        }

        /// Run `written` when a cancellation request is on the wire, before it is reported sent.
        pub(in super::super) fn writing(
            mut self,
            written: impl Fn() + Send + Sync + 'static,
        ) -> Self {
            self.written = Box::new(written);
            self
        }

        /// Answer every cancellation as cancelled and cleaned, bound to `digest` of `attempt`.
        pub(in super::super) fn cancelled(self, attempt: [u8; 16], digest: [u8; 32]) -> Self {
            self.cancelling(move |_| {
                Ok(AuthenticatedCancellation::from_response_for_test(
                    cancel_answer(
                        SandboxCancellationResult::CancelledAndCleaned,
                        digest,
                        attempt,
                    ),
                    TerminalEvidenceCheck::Unverified,
                ))
            })
        }

        pub(in super::super) fn cancelling(
            mut self,
            cancel: impl Fn(&SandboxCancelRequest) -> Result<AuthenticatedCancellation, GuestControlError>
                + Send
                + Sync
                + 'static,
        ) -> Self {
            self.cancel = Box::new(cancel);
            self
        }
    }

    pub(in super::super) fn cancel_answer(
        result: SandboxCancellationResult,
        terminal_spy1_digest: [u8; 32],
        attempt_id: [u8; 16],
    ) -> SandboxCancelResponse {
        SandboxCancelResponse {
            request_id: [1; 16],
            attempt_id,
            result,
            terminal_spy1_digest,
            runtime_attestation_key_id: String::new(),
            response_digest: [2; 32],
            signature: [3; 64],
        }
    }

    impl GuestExchange for FakeExchange {
        fn execute_observing_grant(
            &self,
            _: &AdmittedSandboxProvider,
            _: &GuestCommitment,
            _: &GuestExecuteJob<'_>,
            input: &mut (impl Read + Seek),
            _: (&impl GuestClock, Duration),
            mut granted: impl FnMut([u8; 32]),
        ) -> Result<GuestExecution, GuestWaitError> {
            (self.run)(input, &mut granted)
        }

        fn cancel(
            &self,
            _: &AdmittedSandboxProvider,
            request: &SandboxCancelRequest,
            _: &[u8],
            _: Option<[u8; 32]>,
            _: Duration,
            (sent, recorded): (impl FnOnce(), impl FnOnce()),
        ) -> Result<AuthenticatedCancellation, GuestControlError> {
            (self.written)();
            self.reports_sent
                .then_some(sent)
                .into_iter()
                .for_each(|sent| sent());
            self.acknowledges
                .then_some(recorded)
                .into_iter()
                .for_each(|recorded| recorded());
            (self.cancel)(request)
        }

        fn revoke(
            &self,
            _: &AdmittedSandboxProvider,
            revocation: &ProviderRevocation,
            timeout: Duration,
        ) -> Result<GuestAcknowledgement, GuestRevocationError> {
            (self.revoke)(revocation, timeout)
        }

        fn describe(
            &self,
            _: &AdmittedSandboxProvider,
            _: [u8; 16],
            _: [u8; 16],
            _: Duration,
        ) -> Result<Vec<u8>, SelectorBoundaryError> {
            (self.describe)()
        }
    }

    /// An admitted provider, its commitment and an SPX1 for one attempt, all held in memory.
    pub(in super::super) struct Case {
        pub(in super::super) selector: AdmittedSelectorProvider,
        pub(in super::super) grant: GuestCommitment,
        pub(in super::super) evaluation: EvaluationRequest,
        pub(in super::super) spx1: Vec<u8>,
    }

    impl Case {
        pub(in super::super) fn new(attempt_id: [u8; 16]) -> Result<Self, String> {
            let (evaluation, selector) = admitted_execution().map_err(|error| error.to_string())?;
            let grant = GuestProviderClient::commitment(&selector, &evaluation, 0, 1_800_000_000)
                .map_err(|error| error.to_string())?;
            let spx1 = SandboxExecuteRequest::canonical_for_attempt_test(attempt_id)
                .map_err(|error| error.to_string())?;
            Ok(Self {
                selector,
                grant,
                evaluation,
                spx1,
            })
        }

        pub(in super::super) fn job(&self) -> GuestExecuteJob<'_> {
            GuestExecuteJob {
                evaluation: &self.evaluation,
                spx1: &self.spx1,
            }
        }

        pub(in super::super) fn provider(&self) -> &AdmittedSandboxProvider {
            self.selector.provider()
        }

        pub(in super::super) fn exchange<'a, Client>(
            &'a self,
            client: &'a Client,
        ) -> Exchange<'a, Client> {
            Exchange {
                client,
                admitted: self.provider(),
                grant: &self.grant,
                job: self.job(),
            }
        }
    }

    pub(in super::super) fn execution(result: &[u8]) -> GuestExecution {
        GuestExecution::from_frames_for_test(
            b"agr1".to_vec(),
            b"spr1".to_vec(),
            result.to_vec(),
            vec![b"sau1".to_vec()],
        )
    }

    pub(in super::super) struct ChildGuard(pub(in super::super) Child);

    impl Drop for ChildGuard {
        fn drop(&mut self) {
            if self.0.try_wait().ok().flatten().is_none() {
                self.0.kill().ok();
            }
            self.0.wait().ok();
        }
    }

    /// A running process that exits on SIGTERM and otherwise waits on its stdin.
    pub(in super::super) fn runtime_child() -> Result<(ChildGuard, u32), String> {
        let mut child = ChildGuard(
            Command::new("/bin/sh")
                .args(["-c", "trap 'exit 0' TERM; printf 'ready\n'; read -r unused"])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .map_err(|error| error.to_string())?,
        );
        let stdout = child.0.stdout.take().ok_or("missing child stdout")?;
        let mut ready = String::new();
        std::io::BufReader::new(stdout)
            .read_line(&mut ready)
            .map_err(|error| error.to_string())?;
        assert_eq!(ready, "ready\n");
        let pid = child.0.id();
        Ok((child, pid))
    }

    /// Whether `child` ends within a few seconds.
    pub(in super::super) fn ends(child: &Mutex<ChildGuard>) -> bool {
        (0..200).any(|_| {
            let ended = child
                .lock()
                .is_ok_and(|mut child| child.0.try_wait().ok().flatten().is_some());
            if !ended {
                std::thread::sleep(Duration::from_millis(50));
            }
            ended
        })
    }

    /// The signed frames of one withdrawn attempt, which decode as a complete execution.
    pub(in super::super) struct Frames {
        grant: Vec<u8>,
        receipt: Vec<u8>,
        result: Vec<u8>,
        audit: Vec<Vec<u8>>,
    }

    impl Frames {
        pub(in super::super) fn new() -> Result<Self, String> {
            let retained =
                crate::RetainedResponse::withdrawn_for_test().map_err(|error| error.to_string())?;
            let wire = retained.response();
            Ok(Self {
                grant: wire.grant.to_vec(),
                receipt: wire.receipt.to_vec(),
                result: wire.result.to_vec(),
                audit: wire.audit.to_vec(),
            })
        }

        pub(in super::super) fn execution(&self) -> GuestExecution {
            GuestExecution::from_frames_for_test(
                self.grant.clone(),
                self.receipt.clone(),
                self.result.clone(),
                self.audit.clone(),
            )
        }
    }

    /// The installation and host of one execute run, served from memory and one child process.
    pub(in super::super) struct FakeHost {
        pub(in super::super) now: u64,
        pub(in super::super) admits: bool,
        pub(in super::super) exchange: Mutex<Vec<FakeExchange>>,
        pub(in super::super) controls: Mutex<Vec<bool>>,
        pub(in super::super) started_waits: Mutex<usize>,
        pub(in super::super) stops_once: Mutex<bool>,
        pub(in super::super) runtime: (u32, [u8; 32]),
        pub(in super::super) verified: Result<Vec<String>, String>,
        pub(in super::super) refusal: Result<SandboxProviderErrorCode, String>,
    }

    impl FakeHost {
        pub(in super::super) fn serving(exchange: FakeExchange) -> Self {
            Self::serving_all(vec![exchange])
        }

        /// A host that gives each client it is asked for one of `exchanges`, last first.
        pub(in super::super) fn serving_all(exchanges: Vec<FakeExchange>) -> Self {
            Self {
                now: 1_800_000_000,
                admits: true,
                exchange: Mutex::new(exchanges),
                controls: Mutex::new(Vec::new()),
                started_waits: Mutex::new(0),
                stops_once: Mutex::new(false),
                runtime: (1, [0; 32]),
                verified: Ok(vec!["bundle-record\tagr1\t00".to_owned()]),
                refusal: Ok(SandboxProviderErrorCode::TrustRevoked),
            }
        }

        fn stop_when_armed(&self) {
            let armed = self
                .stops_once
                .lock()
                .is_ok_and(|mut armed| std::mem::take(&mut *armed));
            let _: Option<()> =
                armed.then(|| std::panic::resume_unwind(Box::new("the host stopped")));
        }

        fn note_control(&self, with_control: bool) {
            self.controls
                .lock()
                .map(|mut seen| seen.push(with_control))
                .ok();
        }

        fn next_exchange(&self) -> Option<FakeExchange> {
            self.exchange.lock().ok().and_then(|mut slot| slot.pop())
        }

        pub(in super::super) fn controls(&self) -> Vec<bool> {
            self.controls
                .lock()
                .map(|seen| seen.clone())
                .unwrap_or_default()
        }
    }

    impl Environment for FakeHost {
        type Client = FakeExchange;

        fn admit(&self) -> Result<AdmittedSelectorProvider, ConformanceError> {
            if self.admits {
                admitted_execution()
                    .map(|(_, admitted)| admitted)
                    .map_err(refused)
            } else {
                Err(refused("no installation"))
            }
        }

        fn now(&self) -> u64 {
            self.now
        }

        fn client(
            &self,
            _: &AdmittedSelectorProvider,
            _: NonZeroU64,
            with_control: bool,
        ) -> Result<FakeExchange, ConformanceError> {
            self.stop_when_armed();
            self.note_control(with_control);
            self.next_exchange().ok_or_else(|| refused("no client"))
        }

        fn runtime_digest(&self, _: &AdmittedSelectorProvider) -> [u8; 32] {
            self.runtime.1
        }

        fn admission_refusal(&self) -> Result<SandboxProviderErrorCode, ConformanceError> {
            self.refusal.clone().map_err(refused)
        }

        fn observe_runtime(&self) -> Result<ManagerIdentity, ConformanceError> {
            ManagerIdentity::for_test(self.runtime.0, 5).map_err(refused)
        }

        fn wait_for_adapter(
            &self,
            _: &TransientServiceUnitName,
            _: &AtomicBool,
        ) -> Result<MainProcess, ConformanceError> {
            MainProcess::open(self.runtime.0).map_err(refused)
        }

        fn wait_for_started_adapter(
            &self,
            unit: &TransientServiceUnitName,
            exchanged: &AtomicBool,
        ) -> Result<MainProcess, ConformanceError> {
            self.started_waits.lock().map(|mut waits| *waits += 1).ok();
            self.wait_for_adapter(unit, exchanged)
        }

        fn check(
            &self,
            _: &AdmittedSelectorProvider,
            _: &GuestCommitment,
            _: &GuestExecution,
            _: u32,
            _: SignedCase,
        ) -> Result<Vec<String>, ConformanceError> {
            self.verified.clone().map_err(refused)
        }
    }
}

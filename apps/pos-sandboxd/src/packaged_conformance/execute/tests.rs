use std::error::Error;
use std::ffi::OsString;
use std::os::unix::ffi::OsStringExt as _;
use std::path::Path;

use super::{
    run_execute, unix_seconds, ExecuteAction, ExecuteCase, SignedCase, EVALUATION_FILE, INPUT_FILE,
    SPX1_FILE,
};
use crate::packaged_conformance::ConformanceError;

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

/// An export directory holding a decodable evaluation, an SPX1 and an input.
fn export() -> TestResult<tempfile::TempDir> {
    let directory = tempfile::tempdir()?;
    let corpus = pos_reference::selector_test_support::air_gapped_corpus()?;
    for (name, bytes) in [
        (EVALUATION_FILE, corpus.request.as_slice()),
        (SPX1_FILE, b"spx1 bytes"),
        (INPUT_FILE, b"input bytes"),
    ] {
        std::fs::write(directory.path().join(name), bytes)?;
    }
    Ok(directory)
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
        ("--qualify", ExecuteAction::Signed(SignedCase::Run)),
        ("--cancel", ExecuteAction::Signed(SignedCase::Cancel)),
        ("--fail-input", ExecuteAction::Signed(SignedCase::FailInput)),
        ("--provider-death", ExecuteAction::ProviderDeath),
        (
            "--signal-adapter",
            ExecuteAction::Signed(SignedCase::SignalAdapter),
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
    Ok(())
}

#[test]
fn the_clock_reads_seconds_since_the_epoch() {
    // 2023-11-14 is long past, and the value is seconds, not milliseconds.
    assert!(unix_seconds() > 1_700_000_000);
    assert!(unix_seconds() < 100_000_000_000);
}

mod signed {
    use std::io::Cursor;
    use std::os::unix::process::ExitStatusExt as _;
    use std::sync::atomic::AtomicBool;
    use std::sync::{Arc, Mutex};

    use super::super::fake_exchange::{
        ends, execution, runtime_child, Case, ChildGuard, FakeExchange, TestResult,
    };
    use super::super::{refused, run_signed, SignedCase};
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

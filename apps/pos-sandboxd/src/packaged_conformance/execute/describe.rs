//! The describe mode of the evidence driver: one SDQ1 against the running provider, with the
//! authenticated SDY1 and the installed SPM1 written as raw files.

use std::ffi::OsString;
use std::io::Write;
use std::num::NonZeroU64;
use std::path::Path;
use std::time::Duration;

use pos_reference::provider_transport::guest::GuestExchange;

use super::{refused, Environment, Installed};
use crate::packaged_conformance::stage::write_export;
use crate::packaged_conformance::{report_line, ConformanceError};

/// The file of the runtime-signed SDY1.
pub(in crate::packaged_conformance) const SDY1_FILE: &str = "sdy1";
/// The file of the installed SPM1.
pub(in crate::packaged_conformance) const SPM1_FILE: &str = "spm1";

const REQUEST_ID: [u8; 16] = *b"pigloros-216-sdq";
const NONCE: [u8; 16] = *b"pigloros-216-non";
const DESCRIBE_TIMEOUT: Duration = Duration::from_secs(30);

/// Describe the provider `arguments` name and write its SDY1 and SPM1 into the export directory.
///
/// # Errors
/// The first [`ConformanceError`] that keeps the describe from being asked, answered or recorded.
pub(in crate::packaged_conformance) fn run_describe(
    arguments: &[OsString],
    report: &mut impl Write,
) -> Result<(), ConformanceError> {
    run_with(&Installed, arguments, report)
}

fn parse(arguments: &[OsString]) -> Result<(&Path, NonZeroU64), ConformanceError> {
    match arguments {
        [directory, main_pid] => main_pid
            .to_str()
            .and_then(|text| text.parse().ok())
            .map(|main_pid| (Path::new(directory), main_pid)),
        _ => None,
    }
    .ok_or(ConformanceError::DescribeUsage)
}

fn run_with<Host: Environment>(
    host: &Host,
    arguments: &[OsString],
    report: &mut impl Write,
) -> Result<(), ConformanceError> {
    let (directory, main_pid) = parse(arguments)?;
    let admitted = host.admit()?;
    let sdy1 = host
        .client(&admitted, main_pid, false)?
        .describe(admitted.provider(), REQUEST_ID, NONCE, DESCRIBE_TIMEOUT)
        .map_err(refused)?;
    write_export(
        directory,
        &[
            (SDY1_FILE, &sdy1),
            (SPM1_FILE, admitted.provider_manifest_bytes()),
        ],
    )?;
    report_line(report, "describe\tcaptured")
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::os::unix::ffi::OsStringExt as _;

    use pos_reference::provider_admission::test_support::admitted_execution;

    use super::super::tests::fake_exchange::{FakeExchange, FakeHost, TestResult};
    use super::*;

    fn arguments(directory: &Path, pid: &str) -> Vec<OsString> {
        vec![directory.as_os_str().to_owned(), pid.into()]
    }

    fn silent() -> FakeExchange {
        FakeExchange::running(|_, _| {
            Err(pos_reference::provider_transport::guest::GuestWaitError::Refused(None))
        })
    }

    #[test]
    fn the_sdy1_and_the_installed_spm1_are_written_as_raw_files() -> TestResult {
        let directory = tempfile::tempdir()?;
        let host = FakeHost::serving(silent().describing(b"sdy1 bytes".to_vec()));
        let mut report = Vec::new();
        run_with(&host, &arguments(directory.path(), "4242"), &mut report)?;
        assert_eq!(report, b"describe\tcaptured\n");
        assert_eq!(
            std::fs::read(directory.path().join(SDY1_FILE))?,
            b"sdy1 bytes"
        );
        let (_, admitted) = admitted_execution().map_err(|error| error.to_string())?;
        assert_eq!(
            std::fs::read(directory.path().join(SPM1_FILE))?,
            admitted.provider_manifest_bytes()
        );
        assert_eq!(host.controls(), vec![false]);
        Ok(())
    }

    #[test]
    fn unusable_arguments_are_a_usage_error() {
        let path = Path::new("/nonexistent");
        let mut not_text = arguments(path, "1");
        not_text[1] = OsString::from_vec(vec![0xff]);
        let mut three = arguments(path, "1");
        three.push("extra".into());
        for wrong in [
            Vec::new(),
            vec![path.as_os_str().to_owned()],
            arguments(path, "0"),
            arguments(path, "pid"),
            not_text,
            three,
        ] {
            assert!(matches!(
                run_with(&FakeHost::serving(silent()), &wrong, &mut Vec::new()),
                Err(ConformanceError::DescribeUsage)
            ));
        }
    }

    #[test]
    fn every_step_that_fails_is_an_error_and_writes_nothing() -> TestResult {
        let directory = tempfile::tempdir()?;
        let arguments = arguments(directory.path(), "4242");
        let mut unadmitted = FakeHost::serving(silent().describing(Vec::new()));
        unadmitted.admits = false;
        for (host, message) in [
            (unadmitted, "no installation"),
            (FakeHost::serving_all(Vec::new()), "no client"),
            (FakeHost::serving(silent()), "selector is unavailable"),
        ] {
            let error = run_with(&host, &arguments, &mut Vec::new())
                .err()
                .map(|error| error.to_string());
            assert!(error.is_some_and(|error| error.contains(message)));
        }
        assert_eq!(std::fs::read_dir(directory.path())?.count(), 0);
        Ok(())
    }

    #[test]
    fn an_existing_file_is_never_overwritten() -> TestResult {
        let directory = tempfile::tempdir()?;
        std::fs::write(directory.path().join(SDY1_FILE), b"old")?;
        let host = FakeHost::serving(silent().describing(b"new".to_vec()));
        let written = run_with(&host, &arguments(directory.path(), "4242"), &mut Vec::new());
        assert!(matches!(written, Err(ConformanceError::Io(_))));
        assert_eq!(std::fs::read(directory.path().join(SDY1_FILE))?, b"old");
        Ok(())
    }

    #[test]
    fn the_installed_provider_is_refused_where_no_installation_exists() -> TestResult {
        let directory = tempfile::tempdir()?;
        assert!(run_describe(&arguments(directory.path(), "4242"), &mut Vec::new()).is_err());
        Ok(())
    }
}

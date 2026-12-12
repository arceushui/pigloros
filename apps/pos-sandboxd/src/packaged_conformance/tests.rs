use std::error::Error;
use std::ffi::OsString;
use std::io::{self, Read, Write};
use std::os::unix::ffi::OsStringExt as _;

use super::{
    concurrent_attempts, describe, exercise, exit_status, release, removal_line, report_line, run,
    runtime, ConformanceCase, ConformanceError, ImageActivationError, Mode, Release,
    SynchronousMode, SystemdAttemptRegistryError,
};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

/// A reader or writer whose every operation fails.
struct Broken;

impl Read for Broken {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::other("broken control input"))
    }
}

impl Write for Broken {
    fn write(&mut self, _: &[u8]) -> io::Result<usize> {
        Err(io::Error::other("broken report"))
    }

    fn flush(&mut self) -> io::Result<()> {
        Err(io::Error::other("broken report"))
    }
}

/// Writes succeed, but every flush fails.
struct Unflushable(Vec<u8>);

impl Write for Unflushable {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        Err(io::Error::other("unflushable report"))
    }
}

fn arguments(values: &[&str]) -> Vec<OsString> {
    values.iter().map(OsString::from).collect()
}

/// `values`, with the argument at `index` replaced by the non-UTF-8 `bytes`.
fn arguments_with(values: &[&str], index: usize, bytes: Vec<u8>) -> Vec<OsString> {
    let mut arguments = arguments(values);
    arguments[index] = OsString::from_vec(bytes);
    arguments
}

fn detached(root: u64, _: &()) -> Release<'_> {
    Box::pin(async move {
        assert_eq!(root, 7);
        Ok(())
    })
}

fn unverified((): (), _: &()) -> Release<'_> {
    Box::pin(async { Err(ImageActivationError::ResourceAbsenceUnverified) })
}

fn never_released((): (), _: &()) -> Release<'_> {
    Box::pin(async { Ok(()) })
}

#[test]
fn arguments_are_image_certificate_description_adapter_and_its_arguments() -> TestResult {
    let directory = tempfile::tempdir()?;
    let files = ["image.raw", "signer.der", "adapter"].map(|name| directory.path().join(name));
    for (file, bytes) in
        files
            .iter()
            .zip([&b"image bytes"[..], b"certificate bytes", b"adapter bytes"])
    {
        std::fs::write(file, bytes)?;
    }
    let [image, certificate, adapter] = files
        .iter()
        .map(|file| file.to_str().ok_or("temporary path"))
        .collect::<Result<Vec<_>, _>>()?[..]
    else {
        return Err("three paths".into());
    };

    let case =
        ConformanceCase::from_arguments(&arguments(&[image, certificate, "CN: 01", adapter]))?;
    assert_eq!(case.image, b"image bytes");
    assert_eq!(case.certificate, b"certificate bytes");
    assert_eq!(case.key_description, "CN: 01");
    assert_eq!(case.adapter, b"adapter bytes");
    assert!(case.adapter_arguments.is_empty());
    let case = ConformanceCase::from_arguments(&arguments(&[
        image,
        certificate,
        "CN: 01",
        adapter,
        "honest",
        "7",
    ]))?;
    assert_eq!(case.adapter_arguments, ["honest", "7"]);

    for wrong in [
        arguments(&[]),
        arguments(&[image, certificate, "CN: 01"]),
        vec![
            image.into(),
            certificate.into(),
            OsString::from_vec(vec![0xff]),
            adapter.into(),
        ],
        vec![
            image.into(),
            certificate.into(),
            "CN: 01".into(),
            adapter.into(),
            OsString::from_vec(vec![0xff]),
        ],
    ] {
        assert!(matches!(
            ConformanceCase::from_arguments(&wrong),
            Err(ConformanceError::Usage)
        ));
    }
    let missing = directory.path().join("missing");
    let missing = missing.to_str().ok_or("temporary path")?;
    // A malformed text argument is a usage error before any file is read, so a missing
    // file beside it does not turn it into an I/O error.
    for malformed in [
        arguments_with(&[missing, certificate, "CN: 01", adapter], 2, vec![0xff]),
        arguments_with(
            &[missing, certificate, "CN: 01", adapter, "honest"],
            4,
            vec![0xff],
        ),
    ] {
        assert!(matches!(
            ConformanceCase::from_arguments(&malformed),
            Err(ConformanceError::Usage)
        ));
    }
    for unreadable in [
        [missing, certificate, adapter],
        [image, missing, adapter],
        [image, certificate, missing],
    ] {
        assert!(matches!(
            ConformanceCase::from_arguments(&arguments(&[
                unreadable[0],
                unreadable[1],
                "CN: 01",
                unreadable[2]
            ])),
            Err(ConformanceError::Io(_))
        ));
    }
    Ok(())
}

#[test]
fn an_image_that_is_not_a_ddi_is_refused_before_staging() {
    let case = ConformanceCase {
        image: b"not a disk image".to_vec(),
        certificate: Vec::new(),
        key_description: "CN: 01".to_owned(),
        adapter: b"adapter".to_vec(),
        adapter_arguments: vec!["honest".to_owned()],
    };
    let refused = case.stage();
    assert!(
        matches!(&refused, Err(ConformanceError::Stage(reason)) if reason.contains("GPT")),
        "{refused:?}"
    );
}

#[tokio::test]
async fn a_mounted_root_is_held_until_control_closes_then_released() -> TestResult {
    let mut report = Vec::new();
    exercise(
        Ok::<_, ImageActivationError>(7_u64),
        |root| format!("{root}\t/run/pigloros/sandbox/attempts/a/root"),
        detached,
        &(),
        b"collector done\n".as_slice(),
        &mut report,
    )
    .await?;
    assert_eq!(
        String::from_utf8(report)?,
        "activation\tmounted\t7\t/run/pigloros/sandbox/attempts/a/root\nrelease\tdetached\n"
    );

    let mut report = Vec::new();
    exercise(
        Ok::<_, ImageActivationError>(()),
        |()| "root".to_owned(),
        unverified,
        &(),
        io::empty(),
        &mut report,
    )
    .await?;
    assert_eq!(
        String::from_utf8(report)?,
        "activation\tmounted\troot\nrelease\tfailed\tResourceAbsenceUnverified\n"
    );
    Ok(())
}

#[tokio::test]
async fn a_refused_activation_has_nothing_to_release() -> TestResult {
    let mut report = Vec::new();
    exercise(
        Err::<(), _>(ImageActivationError::MethodRejected),
        |()| String::new(),
        never_released,
        &(),
        io::empty(),
        &mut report,
    )
    .await?;
    assert_eq!(
        String::from_utf8(report)?,
        "activation\trefused\tMethodRejected\nrelease\tnone\n"
    );
    Ok(())
}

#[tokio::test]
async fn a_broken_report_or_control_input_fails_the_case() {
    let refused = || Err::<(), _>(ImageActivationError::HostFeatureUnavailable);
    let broken_report = exercise(
        refused(),
        |()| String::new(),
        never_released,
        &(),
        io::empty(),
        &mut Broken,
    )
    .await;
    assert!(matches!(broken_report, Err(ConformanceError::Io(_))));
    let broken_control = exercise(
        refused(),
        |()| String::new(),
        never_released,
        &(),
        Broken,
        &mut Vec::new(),
    )
    .await;
    assert!(matches!(broken_control, Err(ConformanceError::Io(_))));
    let mut unflushable = Unflushable(Vec::new());
    assert!(matches!(
        report_line(&mut unflushable, "line"),
        Err(ConformanceError::Io(_))
    ));
    assert_eq!(unflushable.0, b"line\n");
}

#[test]
fn removal_and_exit_status_report_each_outcome() {
    assert_eq!(removal_line(&Ok(())), "removal\tremoved");
    assert_eq!(
        removal_line(&Err(SystemdAttemptRegistryError::UnsafeRegistry)),
        "removal\tfailed\tUnsafeRegistry"
    );

    let mut diagnostics = Vec::new();
    assert_eq!(
        format!("{:?}", exit_status(Ok(()), &mut diagnostics)),
        format!("{:?}", std::process::ExitCode::SUCCESS)
    );
    assert!(diagnostics.is_empty());
    assert_eq!(
        format!(
            "{:?}",
            exit_status(Err(ConformanceError::Usage), &mut diagnostics)
        ),
        format!("{:?}", std::process::ExitCode::FAILURE)
    );
    assert_eq!(
        String::from_utf8_lossy(&diagnostics),
        "pos-sandboxd-conformance: usage: pos-sandboxd-conformance IMAGE CERTIFICATE_DER \
         KEY_DESCRIPTION ADAPTER [ADAPTER_ARGUMENT...]\n"
    );
}

#[test]
fn every_error_names_its_stage() {
    for (error, expected) in [
        (
            ConformanceError::Io(io::Error::other("closed")),
            "conformance I/O failed: closed",
        ),
        (
            ConformanceError::Stage("no GPT".to_owned()),
            "staging the test installation failed: no GPT",
        ),
        (
            ConformanceError::Admission(
                pos_reference::selector::InstallationError::ArtifactInvalid,
            ),
            "provider image admission failed: ",
        ),
        (
            ConformanceError::RuntimeRecovery(
                pos_reference::selector::SelectorBoundaryError::ArtifactInvalid,
            ),
            "stale provider endpoint recovery failed: sandbox selector identity or artifact is invalid",
        ),
        (
            ConformanceError::Registry(SystemdAttemptRegistryError::UnsafeRegistry),
            "the attempt registry failed: unsafe systemd attempt registry",
        ),
    ] {
        assert!(error.to_string().starts_with(expected), "{error}");
    }
}

#[tokio::test]
async fn a_run_stops_at_the_first_step_that_fails() -> TestResult {
    let usage = run(Vec::new(), io::empty(), &mut Vec::new(), describe, release).await;
    assert!(matches!(usage, Err(ConformanceError::Usage)));

    let directory = tempfile::tempdir()?;
    let image = directory.path().join("image.raw");
    std::fs::write(&image, b"not a disk image")?;
    let mut report = Vec::new();
    let staging = run(
        vec![
            image.clone().into(),
            image.clone().into(),
            "CN: 01".into(),
            image.into(),
        ],
        io::empty(),
        &mut report,
        describe,
        release,
    )
    .await;
    assert!(matches!(staging, Err(ConformanceError::Stage(_))));
    assert!(report.is_empty());
    Ok(())
}

#[test]
fn the_runtime_has_a_time_driver() -> TestResult {
    // The timer is created inside the runtime, which must drive it.
    runtime()?.block_on(async { tokio::time::sleep(std::time::Duration::ZERO).await });
    Ok(())
}

#[test]
fn endpoint_recovery_without_arguments_asks_the_production_recovery() {
    let outcome = SynchronousMode::RecoverEndpoints.run(&[], io::empty(), &mut Vec::new());
    assert!(matches!(outcome, Err(ConformanceError::RuntimeRecovery(_))));
}

#[test]
fn the_describe_mode_is_chosen_by_its_name_and_checks_its_arguments() {
    assert_eq!(
        Mode::select(&["describe".into()]),
        Some(Mode::Synchronous(SynchronousMode::Describe))
    );
    let outcome = SynchronousMode::Describe.run(&[], io::empty(), &mut Vec::new());
    assert!(matches!(outcome, Err(ConformanceError::DescribeUsage)));
}

#[test]
fn a_concurrent_count_is_a_canonical_two_to_eight() {
    for count in ["2", "3", "8"] {
        assert_eq!(concurrent_attempts(count), count.parse().ok(), "{count}");
    }
    for count in ["", "0", "1", "9", "+8", "08", "-1", "x", "256", " 2"] {
        assert_eq!(concurrent_attempts(count), None, "{count}");
    }
}

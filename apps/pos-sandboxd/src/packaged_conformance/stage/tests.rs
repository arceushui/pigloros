use std::error::Error;
use std::ffi::OsString;
use std::io;
use std::os::unix::ffi::OsStringExt as _;

use pos_reference::provider_admission::test_support::ProviderDefect;

use super::{
    attempts, export_attempts, export_files, guest_limits, run_stage, write_export, DefectOption,
    StageCase, GUEST_BOUNDS, GUEST_LIMITS, MAX_ATTEMPTS,
};
use crate::packaged_conformance::{
    describe, release, run_mode, ConformanceError, Mode, SynchronousMode,
};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

fn arguments(values: &[&str]) -> Vec<OsString> {
    values.iter().map(OsString::from).collect()
}

#[test]
fn the_stager_reads_its_files_and_adapter_arguments() -> TestResult {
    let directory = tempfile::tempdir()?;
    let mut paths = Vec::new();
    for (name, bytes) in [
        ("image", "image bytes"),
        ("certificate", "certificate bytes"),
        ("adapter", "adapter bytes"),
        ("spi1", "spi1 bytes"),
    ] {
        let path = directory.path().join(name);
        std::fs::write(&path, bytes)?;
        paths.push(path.into_os_string().into_string().map_err(|_| "path")?);
    }
    let [image, certificate, adapter, spi1] = &paths[..] else {
        return Err("four paths".into());
    };
    let provider = "/provider/binary";
    let full = |extra: &[&str]| {
        let mut values = vec![
            image.as_str(),
            certificate.as_str(),
            "CN: 01",
            adapter.as_str(),
            spi1.as_str(),
            "runtime.key",
            provider,
            "/export/directory",
            "67108864",
            "64",
            "30000",
            "1048576",
            "16777216",
        ];
        values.extend_from_slice(extra);
        arguments(&values)
    };

    let case = StageCase::from_arguments(&full(&[]))?;
    assert_eq!(case.image, b"image bytes");
    assert_eq!(case.certificate, b"certificate bytes");
    assert_eq!(case.key_description, "CN: 01");
    assert_eq!(case.adapter, b"adapter bytes");
    assert_eq!(case.spi1, b"spi1 bytes");
    assert_eq!(case.key_file_name, "runtime.key");
    assert_eq!(case.provider_binary, std::path::Path::new(provider));
    assert_eq!(case.export, std::path::Path::new("/export/directory"));
    assert_eq!(
        case.ceilings,
        [67_108_864, 64, 30_000, 1_048_576, 16_777_216]
    );
    assert!(case.adapter_arguments.is_empty());
    let case = StageCase::from_arguments(&full(&["honest", "7"]))?;
    assert_eq!(case.adapter_arguments, ["honest", "7"]);

    // Too few arguments, and each text argument that is not UTF-8.
    let mut wrong = vec![
        arguments(&[]),
        full(&[])[..7].to_vec(),
        full(&[])[..12].to_vec(),
    ];
    for index in [2, 5] {
        let mut bad = full(&[]);
        bad[index] = OsString::from_vec(vec![0xff]);
        wrong.push(bad);
    }
    wrong.push({
        let mut bad = full(&["honest"]);
        bad[13] = OsString::from_vec(vec![0xff]);
        bad
    });
    for wrong in wrong {
        assert!(matches!(
            StageCase::from_arguments(&wrong),
            Err(ConformanceError::StageUsage)
        ));
    }

    // Each file is read, so a missing one is an I/O error.
    for index in [0, 1, 3, 4] {
        let mut missing = full(&[]);
        missing[index] = directory.path().join("missing").into_os_string();
        assert!(matches!(
            StageCase::from_arguments(&missing),
            Err(ConformanceError::Io(_))
        ));
    }

    // A malformed text argument is a usage error before any file is read, even
    // beside a missing file.
    for index in [2, 5, 13] {
        let mut bad = full(&["honest"]);
        bad[index] = OsString::from_vec(vec![0xff]);
        bad[0] = directory.path().join("missing").into_os_string();
        bad[4] = directory.path().join("missing").into_os_string();
        assert!(matches!(
            StageCase::from_arguments(&bad),
            Err(ConformanceError::StageUsage)
        ));
    }
    Ok(())
}

#[test]
fn the_stager_refuses_unusable_arguments_before_staging_anything() {
    assert!(matches!(
        run_stage(&arguments(&["only"]), io::empty(), &mut Vec::new()),
        Err(ConformanceError::StageUsage)
    ));
}

#[tokio::test]
async fn the_stage_argument_selects_the_stager() {
    let outcome = run_mode(
        arguments(&["stage"]),
        io::empty(),
        &mut Vec::new(),
        describe,
        release,
    )
    .await;
    assert!(matches!(outcome, Err(ConformanceError::StageUsage)));
}

#[test]
fn the_stager_reports_nothing_when_staging_is_refused() -> TestResult {
    let directory = tempfile::tempdir()?;
    let mut paths = Vec::new();
    for (name, bytes) in [
        ("image", "not a disk image"),
        ("certificate", ""),
        ("adapter", "adapter"),
        ("spi1", "s"),
        ("provider", "provider"),
    ] {
        let path = directory.path().join(name);
        std::fs::write(&path, bytes)?;
        paths.push(path.into_os_string());
    }
    let [image, certificate, adapter, spi1, provider] = &paths[..] else {
        return Err("five paths".into());
    };
    let mut report = Vec::new();
    let refused = run_stage(
        &[
            image.clone(),
            certificate.clone(),
            "CN: 01".into(),
            adapter.clone(),
            spi1.clone(),
            "runtime.key".into(),
            provider.clone(),
            directory.path().into(),
            "134217728".into(),
            "256".into(),
            "57999".into(),
            "1048576".into(),
            "16777216".into(),
        ],
        io::empty(),
        &mut report,
    );
    assert!(
        matches!(&refused, Err(ConformanceError::Stage(reason)) if reason.contains("GPT")),
        "{refused:?}"
    );
    assert!(report.is_empty());
    Ok(())
}

#[test]
fn an_image_that_is_not_a_ddi_is_refused_before_anything_is_staged() -> TestResult {
    let directory = tempfile::tempdir()?;
    let binary = directory.path().join("provider");
    std::fs::write(&binary, b"provider bytes")?;
    let case = StageCase {
        image: b"not a disk image".to_vec(),
        certificate: Vec::new(),
        key_description: "CN: 01".to_owned(),
        adapter: b"adapter".to_vec(),
        adapter_arguments: vec!["honest".to_owned()],
        ceilings: GUEST_BOUNDS,
        spi1: vec![1],
        key_file_name: "runtime.key".to_owned(),
        provider_binary: binary,
        export: directory.path().to_owned(),
        cpu_quota: 1_000_000,
        attempts: 1,
        defect: DefectOption::None,
    };
    let refused = case.stage();
    assert!(
        matches!(&refused, Err(ConformanceError::Stage(reason)) if reason.contains("GPT")),
        "{refused:?}"
    );
    let defective = StageCase {
        defect: DefectOption::HostFeatureFailed,
        ..case
    };
    assert!(matches!(defective.stage(), Err(ConformanceError::Stage(_))));
    let unreadable = StageCase {
        defect: DefectOption::RevokedReviewer(directory.path().join("missing")),
        ..defective
    };
    assert!(matches!(unreadable.stage(), Err(ConformanceError::Io(_))));
    Ok(())
}

#[test]
fn a_case_selects_the_defect_of_its_installation_before_the_adapter_arguments() -> TestResult {
    let directory = tempfile::tempdir()?;
    let file = directory.path().join("file");
    std::fs::write(&file, "bytes")?;
    let arguments = |extra: &[&str]| {
        let mut arguments = vec![
            file.clone().into_os_string(),
            file.clone().into_os_string(),
            "CN: 01".into(),
            file.clone().into_os_string(),
            file.clone().into_os_string(),
            "runtime.key".into(),
            "/provider/binary".into(),
            "/export/directory".into(),
        ];
        arguments.extend(
            ["67108864", "64", "30000", "1048576", "16777216"]
                .iter()
                .chain(extra)
                .map(OsString::from),
        );
        arguments
    };
    let plain = StageCase::from_arguments(&arguments(&["honest"]))?;
    assert_eq!(plain.defect, DefectOption::None);
    let failed = StageCase::from_arguments(&arguments(&[
        "--cpu-quota=500000",
        "--host-feature-failed",
        "honest",
    ]))?;
    assert_eq!(failed.defect, DefectOption::HostFeatureFailed);
    assert_eq!(failed.cpu_quota, 500_000);
    assert_eq!(failed.adapter_arguments, ["honest"]);
    let revoked =
        StageCase::from_arguments(&arguments(&["--revoked-reviewer-key=/key", "honest"]))?;
    assert_eq!(revoked.defect, DefectOption::RevokedReviewer("/key".into()));
    assert_eq!(revoked.adapter_arguments, ["honest"]);
    let mut not_text = arguments(&["--host-feature-failed"]);
    not_text[13] = OsString::from_vec(vec![0xff]);
    assert!(matches!(
        StageCase::from_arguments(&not_text),
        Err(ConformanceError::StageUsage)
    ));
    Ok(())
}

#[test]
fn a_defect_resolves_with_the_reviewer_seed_from_its_key_file() -> TestResult {
    let directory = tempfile::tempdir()?;
    let key = directory.path().join("reviewer.key");
    std::fs::write(&key, format!("{}\n", "09".repeat(32)))?;
    assert_eq!(DefectOption::None.resolve()?, ProviderDefect::None);
    assert_eq!(
        DefectOption::HostFeatureFailed.resolve()?,
        ProviderDefect::HostFeatureFailed
    );
    assert_eq!(
        DefectOption::RevokedReviewer(key.clone()).resolve()?,
        ProviderDefect::RevokedReviewer([9; 32])
    );
    std::fs::write(&key, "not a seed")?;
    assert!(matches!(
        DefectOption::RevokedReviewer(key).resolve(),
        Err(ConformanceError::Stage(_))
    ));
    let missing = DefectOption::RevokedReviewer(directory.path().join("missing"));
    assert!(matches!(missing.resolve(), Err(ConformanceError::Io(_))));
    Ok(())
}

#[test]
fn the_export_writes_each_file_new_and_private() -> TestResult {
    use std::os::unix::fs::PermissionsExt as _;

    let directory = tempfile::tempdir()?;
    write_export(directory.path(), &[("one", b"first"), ("two", b"second")])?;
    for (name, bytes) in [("one", "first"), ("two", "second")] {
        let path = directory.path().join(name);
        assert_eq!(std::fs::read_to_string(&path)?, bytes);
        assert_eq!(
            std::fs::metadata(path)?.permissions().mode() & 0o7777,
            0o600
        );
    }
    // A file that exists is never overwritten, and a missing directory is refused.
    assert!(matches!(
        write_export(directory.path(), &[("one", b"other")]),
        Err(ConformanceError::Io(_))
    ));
    assert_eq!(
        std::fs::read_to_string(directory.path().join("one"))?,
        "first"
    );
    assert!(matches!(
        write_export(&directory.path().join("missing"), &[("one", b"x")]),
        Err(ConformanceError::Io(_))
    ));
    Ok(())
}

#[test]
fn the_first_argument_selects_the_mode() {
    for (first, mode) in [
        ("stage", Some(Mode::Synchronous(SynchronousMode::Stage))),
        ("execute", Some(Mode::Synchronous(SynchronousMode::Execute))),
        (
            "recover-endpoints",
            Some(Mode::Synchronous(SynchronousMode::RecoverEndpoints)),
        ),
        ("terminal-i13", Some(Mode::TerminalI13)),
        ("image.raw", None),
        ("Stage", None),
        ("", None),
    ] {
        assert_eq!(Mode::select(&arguments(&[first, "rest"])), mode);
    }
    assert_eq!(Mode::select(&[]), None);
    assert_eq!(Mode::select(&[OsString::from_vec(vec![0xff])]), None);
}

#[tokio::test]
async fn the_stdio_witness_refuses_incomplete_fixture_arguments() {
    let mut report = Vec::new();
    let outcome = run_mode(
        arguments(&["terminal-i13"]),
        io::empty(),
        &mut report,
        describe,
        release,
    )
    .await;
    assert!(matches!(outcome, Err(ConformanceError::Execute(_))));
    assert!(report.is_empty());
}

#[tokio::test]
async fn the_execute_argument_selects_the_execute_mode() {
    let outcome = run_mode(
        arguments(&["execute"]),
        io::empty(),
        &mut Vec::new(),
        describe,
        release,
    )
    .await;
    assert!(matches!(outcome, Err(ConformanceError::ExecuteUsage)));
}

#[tokio::test]
async fn endpoint_recovery_rejects_extra_arguments_before_opening_installation() {
    let outcome = run_mode(
        arguments(&["recover-endpoints", "unexpected"]),
        io::empty(),
        &mut Vec::new(),
        describe,
        release,
    )
    .await;
    assert!(matches!(
        outcome,
        Err(ConformanceError::RecoverEndpointsUsage)
    ));
}

#[test]
fn a_failed_export_removes_the_files_it_created_and_nothing_else() -> TestResult {
    let directory = tempfile::tempdir()?;
    // The second file exists already: the first, created by this call, is removed again, and
    // the file that was already there is untouched.
    std::fs::write(directory.path().join("two"), "old")?;
    let refused = write_export(
        directory.path(),
        &[("one", b"first"), ("two", b"second"), ("three", b"third")],
    );
    assert!(matches!(refused, Err(ConformanceError::Io(_))));
    assert!(!directory.path().join("one").exists());
    assert!(!directory.path().join("three").exists());
    assert_eq!(
        std::fs::read_to_string(directory.path().join("two"))?,
        "old"
    );
    // Once the obstacle is gone the same call succeeds, so a rerun works.
    std::fs::remove_file(directory.path().join("two"))?;
    write_export(
        directory.path(),
        &[("one", b"first"), ("two", b"second"), ("three", b"third")],
    )?;
    assert_eq!(
        std::fs::read_to_string(directory.path().join("three"))?,
        "third"
    );
    Ok(())
}

#[test]
fn a_failed_write_removes_the_created_files_and_a_stuck_one_is_reported() -> TestResult {
    use std::io::Write as _;

    let files: &[(&str, &[u8])] = &[("one", b"first"), ("two", b"second")];
    // The second write fails after its file was created: both created files are removed.
    let directory = tempfile::tempdir()?;
    let failing = |file: &mut std::fs::File, bytes: &[u8]| {
        if bytes == b"second" {
            Err(io::Error::other("disk full"))
        } else {
            file.write_all(bytes)
        }
    };
    let refused = export_files(directory.path(), files, failing);
    assert!(
        matches!(&refused, Err(ConformanceError::Io(error)) if error.to_string() == "disk full")
    );
    assert!(!directory.path().join("one").exists());
    assert!(!directory.path().join("two").exists());

    // A created file that is already gone is no cleanup failure: the write error stays.
    let directory = tempfile::tempdir()?;
    let path = directory.path().to_owned();
    let vanishing = |file: &mut std::fs::File, bytes: &[u8]| {
        if bytes == b"second" {
            std::fs::remove_file(path.join("one"))?;
            Err(io::Error::other("disk full"))
        } else {
            file.write_all(bytes)
        }
    };
    let refused = export_files(directory.path(), files, vanishing);
    assert!(
        matches!(&refused, Err(ConformanceError::Io(error)) if error.to_string() == "disk full")
    );

    // A created file that cannot be removed (a directory took its place) is reported with the write
    // error, and the files created after it are removed all the same.
    let directory = tempfile::tempdir()?;
    let path = directory.path().to_owned();
    let three: &[(&str, &[u8])] = &[("one", b"first"), ("two", b"second"), ("three", b"third")];
    let stuck = |file: &mut std::fs::File, bytes: &[u8]| {
        if bytes == b"third" {
            std::fs::remove_file(path.join("one"))?;
            std::fs::create_dir(path.join("one"))?;
            Err(io::Error::other("disk full"))
        } else {
            file.write_all(bytes)
        }
    };
    let refused = export_files(directory.path(), three, stuck);
    assert!(
        matches!(&refused, Err(ConformanceError::Stage(reason))
            if reason.contains("not removed") && reason.contains("disk full")),
        "{refused:?}"
    );
    assert!(!directory.path().join("two").exists());
    assert!(!directory.path().join("three").exists());
    assert!(directory.path().join("one").is_dir());
    Ok(())
}

#[test]
fn the_guest_case_has_the_limits_of_a_real_attempt() {
    // Each value is written out, so that a changed operator in the constant is a failure.
    for limits in [GUEST_LIMITS.broker, GUEST_LIMITS.launch] {
        assert_eq!(limits[0], 134_217_728, "memory: 128 MiB");
        assert_eq!(limits[2], 256, "tasks");
        assert_eq!(limits[3], 1_000_000, "one whole CPU");
        assert_eq!(limits[4], 57_999, "attempt watchdog, ms");
        assert_eq!(limits[6], 16_777_216, "files: 16 MiB");
        assert_eq!(limits[8], 1_048_576, "output: 1 MiB");
        assert_eq!(limits[9], 16_777_216, "work area: 16 MiB");
        assert_eq!(limits[16], 5_000, "transfer window, ms");
    }
    assert_eq!(GUEST_LIMITS.budget[0], 134_217_728);
    assert_eq!(GUEST_LIMITS.budget[4], 1_048_576);
    assert_eq!(GUEST_LIMITS.budget[5], 16_777_216);
    assert_eq!(
        GUEST_LIMITS.watchdog_ms, 300_000,
        "exchange deadline: 5 min"
    );
}

#[test]
fn each_ceiling_must_be_a_positive_integer_within_the_guest_bound() -> TestResult {
    let directory = tempfile::tempdir()?;
    let file = directory.path().join("file");
    std::fs::write(&file, "bytes")?;
    let ceilings = ["67108864", "64", "30000", "1048576", "16777216"];
    let with = |index: usize, value: &str| {
        let mut values: Vec<OsString> = vec![
            file.clone().into_os_string(),
            file.clone().into_os_string(),
            "CN: 01".into(),
            file.clone().into_os_string(),
            file.clone().into_os_string(),
            "runtime.key".into(),
            "/provider/binary".into(),
            "/export/directory".into(),
        ];
        values.extend(ceilings.iter().map(OsString::from));
        values[8 + index] = value.into();
        StageCase::from_arguments(&values)
    };
    for (index, bound) in GUEST_BOUNDS.iter().enumerate() {
        // The bound itself and 1 are accepted; each refusal is its own case.
        assert_eq!(with(index, &bound.to_string())?.ceilings[index], *bound);
        assert_eq!(with(index, "1")?.ceilings[index], 1);
        let over = (bound + 1).to_string();
        let refusals = [
            over.as_str(),
            "0",
            "",
            "-1",
            "1x",
            " 1",
            "0x10",
            "+",
            "+1",
            "01",
            "0001",
            "1 ",
            "1_0",
        ];
        for refused in refusals {
            assert!(
                matches!(with(index, refused), Err(ConformanceError::StageUsage)),
                "ceiling {index}: {refused:?}"
            );
        }
        assert!(matches!(
            with(index, "18446744073709551616"),
            Err(ConformanceError::StageUsage)
        ));
    }
    Ok(())
}

#[test]
fn a_case_can_set_cpu_quota_without_passing_it_to_the_adapter() -> TestResult {
    let directory = tempfile::tempdir()?;
    let file = directory.path().join("file");
    std::fs::write(&file, "bytes")?;
    let mut arguments = vec![
        file.clone().into_os_string(),
        file.clone().into_os_string(),
        "CN: 01".into(),
        file.clone().into_os_string(),
        file.into_os_string(),
        "runtime.key".into(),
        "/provider/binary".into(),
        "/export/directory".into(),
    ];
    arguments.extend(
        [
            "67108864",
            "64",
            "30000",
            "1048576",
            "16777216",
            "--cpu-quota=750000",
            "cpu-burn",
        ]
        .map(OsString::from),
    );
    let staged = StageCase::from_arguments(&arguments)?;
    assert_eq!(staged.adapter_arguments, ["cpu-burn"]);
    let limits = guest_limits(staged.ceilings, staged.cpu_quota, staged.attempts);
    assert_eq!(limits.broker[3], 750_000);
    assert_eq!(limits.launch[3], 750_000);
    for invalid in ["--cpu-quota=0", "--cpu-quota=1000001", "--cpu-quota="] {
        arguments[13] = invalid.into();
        assert!(matches!(
            StageCase::from_arguments(&arguments),
            Err(ConformanceError::StageUsage)
        ));
    }
    Ok(())
}

#[test]
fn a_ceiling_that_is_not_text_is_a_usage_error() {
    let mut values: Vec<OsString> = (0..13)
        .map(|index| OsString::from(if index < 8 { "x" } else { "1" }))
        .collect();
    values[10] = OsString::from_vec(vec![0xff]);
    assert!(matches!(
        StageCase::from_arguments(&values),
        Err(ConformanceError::StageUsage)
    ));
}

#[test]
fn the_staged_limits_are_the_ceilings_with_the_fixed_cpu_and_file_limits() {
    let limits = guest_limits(
        [67_108_864, 64, 30_000, 1_048_576, 16_777_216],
        1_000_000,
        1,
    );
    for each in [limits.broker, limits.launch] {
        assert_eq!(each[0], 67_108_864, "memory");
        assert_eq!(each[2], 64, "tasks");
        assert_eq!(each[3], 1_000_000, "one whole CPU");
        assert_eq!(each[4], 30_000, "attempt watchdog, ms");
        assert_eq!(each[6], 16_777_216, "files: 16 MiB");
        assert_eq!(each[8], 1_048_576, "output");
        assert_eq!(each[9], 16_777_216, "work area");
    }
    assert_eq!(limits.budget[0], 67_108_864);
    assert_eq!(limits.budget[4], 1_048_576);
    assert_eq!(limits.budget[5], 16_777_216);
    assert_eq!(limits.watchdog_ms, GUEST_LIMITS.watchdog_ms);
}

#[test]
fn the_guest_bounds_are_these_literal_numbers() -> TestResult {
    // Written out, so that a raised bound is a failure here and not only a changed constant.
    let literal = [134_217_728_u64, 256, 57_999, 1_048_576, 16_777_216];
    assert_eq!(GUEST_BOUNDS, literal);
    assert_eq!(
        GUEST_BOUNDS[2],
        pos_reference::sandbox_provider_protocol::MAX_WATCHDOG_MS
    );
    let directory = tempfile::tempdir()?;
    let file = directory.path().join("file");
    std::fs::write(&file, "bytes")?;
    let with = |index: usize, value: u64| {
        let mut values: Vec<OsString> = vec![
            file.clone().into_os_string(),
            file.clone().into_os_string(),
            "CN: 01".into(),
            file.clone().into_os_string(),
            file.clone().into_os_string(),
            "runtime.key".into(),
            "/provider/binary".into(),
            "/export/directory".into(),
        ];
        values.extend(
            literal
                .iter()
                .map(|bound| OsString::from(bound.to_string())),
        );
        values[8 + index] = value.to_string().into();
        StageCase::from_arguments(&values)
    };
    for (index, bound) in literal.iter().enumerate() {
        assert_eq!(with(index, *bound)?.ceilings, literal);
        assert!(
            matches!(with(index, bound + 1), Err(ConformanceError::StageUsage)),
            "ceiling {index}"
        );
    }
    Ok(())
}

#[test]
fn a_concurrent_run_has_a_longer_exchange_deadline_and_the_same_attempt_limits() {
    let ceilings = [67_108_864, 64, 30_000, 1_048_576, 16_777_216];
    let single = guest_limits(ceilings, 1_000_000, 1);
    let several = guest_limits(ceilings, 1_000_000, 8);
    assert_eq!(single.watchdog_ms, 300_000);
    assert_eq!(several.watchdog_ms, 600_000);
    assert_eq!(
        (several.broker, several.launch, several.budget),
        (single.broker, single.launch, single.budget)
    );
    assert_eq!(guest_limits(ceilings, 1_000_000, 2).watchdog_ms, 600_000);
}

#[test]
fn a_case_selects_its_attempt_count_after_the_cpu_quota() -> TestResult {
    let directory = tempfile::tempdir()?;
    let file = directory.path().join("file");
    std::fs::write(&file, "bytes")?;
    let case = |extra: &[&str]| {
        let mut arguments = vec![
            file.clone().into_os_string(),
            file.clone().into_os_string(),
            "CN: 01".into(),
            file.clone().into_os_string(),
            file.clone().into_os_string(),
            "runtime.key".into(),
            "/provider/binary".into(),
            "/export/directory".into(),
        ];
        arguments.extend(
            ["67108864", "64", "30000", "1048576", "16777216"]
                .iter()
                .chain(extra)
                .map(OsString::from),
        );
        StageCase::from_arguments(&arguments)
    };
    assert_eq!(case(&["honest"])?.attempts, 1);
    let several = case(&["--cpu-quota=500000", "--concurrent=8", "honest"])?;
    assert_eq!((several.attempts, several.cpu_quota), (8, 500_000));
    assert_eq!(several.adapter_arguments, ["honest"]);
    assert_eq!(case(&["--concurrent=1", "honest"])?.attempts, 1);
    assert_eq!(
        case(&["--concurrent=2", "--host-feature-failed", "honest"])?.defect,
        DefectOption::HostFeatureFailed
    );
    for invalid in [
        "--concurrent=0",
        "--concurrent=9",
        "--concurrent=",
        "--concurrent=02",
        "--concurrent=256",
        "--concurrent=x",
        "--concurrent=-1",
    ] {
        assert!(
            matches!(
                case(&[invalid, "honest"]),
                Err(ConformanceError::StageUsage)
            ),
            "{invalid}"
        );
    }
    Ok(())
}

#[test]
fn an_attempt_count_is_canonical_and_within_the_bound() {
    assert_eq!(MAX_ATTEMPTS, 8);
    for (count, expected) in [
        ("1", Some(1)),
        ("8", Some(8)),
        ("0", None),
        ("9", None),
        ("", None),
    ] {
        assert_eq!(attempts(count).ok(), expected, "{count:?}");
    }
}

#[test]
fn one_attempt_is_exported_flat_and_several_each_into_their_own_directory() -> TestResult {
    let first: [&[u8]; 3] = [b"request 1", b"evaluation 1", b"input 1"];
    let second: [&[u8]; 3] = [b"request 2", b"evaluation 2", b"input 2"];

    let flat = tempfile::tempdir()?;
    export_attempts(flat.path(), &[first])?;
    for (name, bytes) in [
        ("spx1", "request 1"),
        ("evaluation", "evaluation 1"),
        ("input", "input 1"),
    ] {
        assert_eq!(std::fs::read_to_string(flat.path().join(name))?, bytes);
    }
    assert!(!flat.path().join("attempt-1").exists());

    let nested = tempfile::tempdir()?;
    export_attempts(nested.path(), &[first, second])?;
    assert!(!nested.path().join("spx1").exists());
    for (number, bytes) in [(1, "request 1"), (2, "request 2")] {
        let path = nested.path().join(format!("attempt-{number}")).join("spx1");
        assert_eq!(std::fs::read_to_string(path)?, bytes);
    }
    assert_eq!(
        std::fs::read_to_string(nested.path().join("attempt-2").join("input"))?,
        "input 2"
    );

    // A directory that exists already, or a missing export directory, is refused.
    assert!(matches!(
        export_attempts(nested.path(), &[first, second]),
        Err(ConformanceError::Io(_))
    ));
    assert!(matches!(
        export_attempts(&nested.path().join("missing"), &[first, second]),
        Err(ConformanceError::Io(_))
    ));
    Ok(())
}

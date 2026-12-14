//! #444 evidence-guest driver through its public seams and binary.
//!
//! As root in the isolated container, the signed test installation is staged
//! at its fixed path and passed through production admission, the fixed
//! attempt registry and `activate_admitted_root`. The container's kernel
//! command line lacks `systemd.allow_userspace_verity=0`, so activation is
//! refused before mountfsd is called; the packaged positive cases run only in
//! the QEMU evidence guest (`.github/workflows/qemu-closure-evidence.yml`).
#![cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]

use std::{
    error::Error,
    ffi::OsString,
    fs,
    io::{self, Write},
    os::unix::fs::{MetadataExt, PermissionsExt},
    os::unix::net::UnixListener,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};

use pos_reference::provider_admission::test_support::StagedInstallation;
use pos_reference::sandbox_provider_protocol::SandboxExecuteRequest;
use pos_sandboxd::packaged_conformance::{
    activate, describe, release, run, run_mode, runtime, ConformanceError,
};
use pos_sandboxd::ImageActivationError;

type TestResult = Result<(), Box<dyn Error>>;

const PRIVILEGED_COMPOSITION_TEST: &str = "PIGLOROS_PRIVILEGED_COMPOSITION_TEST";
const RUNTIME: [&str; 4] = [
    "/run/pigloros",
    "/run/pigloros/sandbox",
    "/run/pigloros/sandbox/registry",
    "/run/pigloros/sandbox/attempts",
];
// The kernel's x509 description of the x86-64 sim1-ddi vector's signer.der.
const VECTOR_KEY_DESCRIPTION: &str =
    "PiglorOS SIM1 DDI fixture x86-64: e0b3c91db94dc506da3652b0ace1603e49009f3e";

fn run_isolated(test_name: &str) -> TestResult {
    let runner = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/run-isolated-test.sh");
    let output = Command::new(runner)
        .arg(std::env::current_exe()?)
        .arg(test_name)
        .output()?;
    if output.status.success() {
        return Ok(());
    }
    Err(format!(
        "isolated test {test_name} failed with {}:\nstdout:\n{}\nstderr:\n{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
    .into())
}

/// The empty private runtime directories provider startup leaves.
fn provision(components: &[&str]) -> TestResult {
    if Path::new(RUNTIME[0]).exists() {
        fs::remove_dir_all(RUNTIME[0])?;
    }
    for component in components {
        fs::create_dir(component)?;
        fs::set_permissions(component, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// A report that refuses every write.
struct Broken;

impl Write for Broken {
    fn write(&mut self, _: &[u8]) -> io::Result<usize> {
        Err(io::Error::other("broken report"))
    }

    fn flush(&mut self) -> io::Result<()> {
        Err(io::Error::other("broken report"))
    }
}

#[tokio::test]
async fn the_driver_reaches_production_activation_and_reports_its_refusal() -> TestResult {
    if std::env::var_os(PRIVILEGED_COMPOSITION_TEST).is_none() {
        return run_isolated("the_driver_reaches_production_activation_and_reports_its_refusal");
    }
    if fs::metadata("/proc/self")?.uid() != 0 {
        return Err("the isolated conformance child is not root".into());
    }
    let vectors = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../crates/pos-reference/tests/vectors/sim1-ddi/x86-64");
    // Private to this test and removed with it, unlike a fixed /tmp path.
    let scratch = tempfile::tempdir()?;
    let image = scratch.path().join("image.raw");
    let expanded = Command::new("gzip")
        .arg("-dc")
        .arg(vectors.join("image.raw.gz"))
        .stdout(fs::File::create(&image)?)
        .status()?;
    assert!(expanded.success());
    let adapter = scratch.path().join("adapter");
    fs::write(&adapter, b"adapter")?;
    let arguments = || -> Vec<OsString> {
        vec![
            image.clone().into(),
            vectors.join("signer.der").into(),
            VECTOR_KEY_DESCRIPTION.into(),
            adapter.clone().into(),
        ]
    };

    // Without the provider's runtime directories the registry refuses, and
    // the staged installation is removed again.
    let refused = run(arguments(), io::empty(), &mut Vec::new(), describe, release).await;
    assert!(matches!(refused, Err(ConformanceError::Registry(_))));
    assert!(!Path::new("/var/lib/pigloros").exists());

    // An installation changed after staging fails production admission.
    {
        let staged = StagedInstallation::stage()?;
        fs::remove_dir_all("/var/lib/pigloros/sandbox/images")?;
        assert!(matches!(
            activate(&staged).await,
            Err(ConformanceError::Admission(_))
        ));
    }

    // With them, the attempt is registered and its directory prepared, and
    // production activation refuses on this host's kernel command line.
    provision(&RUNTIME)?;
    {
        let staged = StagedInstallation::stage()?;
        let case = activate(&staged).await?;
        assert_eq!(
            case.outcome.as_ref().err(),
            Some(&ImageActivationError::HostFeatureUnavailable)
        );
        assert!(Path::new("/run/pigloros/sandbox/attempts")
            .read_dir()?
            .next()
            .is_some());
    }

    // A report that cannot be written fails the run after activation.
    provision(&RUNTIME)?;
    let broken = run(arguments(), io::empty(), &mut Broken, describe, release).await;
    assert!(matches!(broken, Err(ConformanceError::Io(_))));

    // The whole case: refused, nothing to release, directory removed.
    provision(&RUNTIME)?;
    let mut report = Vec::new();
    run(arguments(), io::empty(), &mut report, describe, release).await?;
    assert_eq!(
        String::from_utf8(report)?,
        "activation\trefused\tHostFeatureUnavailable\nrelease\tnone\nremoval\tremoved\n"
    );
    assert!(Path::new("/run/pigloros/sandbox/attempts")
        .read_dir()?
        .next()
        .is_none());
    assert!(!Path::new("/var/lib/pigloros").exists());

    // The binary wires the same run to its arguments and standard streams.
    provision(&RUNTIME)?;
    let output = Command::new(env!("CARGO_BIN_EXE_pos-sandboxd-conformance"))
        .args(arguments())
        // The child's coverage profile must not replace this process's.
        .env(
            "LLVM_PROFILE_FILE",
            // Cargo's own scratch directory, which outlives the test so that
            // the coverage run can merge the profile.
            Path::new(env!("CARGO_TARGET_TMPDIR")).join("conformance-binary-%p.profraw"),
        )
        .stdin(Stdio::null())
        .output()?;
    assert!(output.status.success(), "{output:?}");
    assert_eq!(
        String::from_utf8(output.stdout)?,
        "activation\trefused\tHostFeatureUnavailable\nrelease\tnone\nremoval\tremoved\n"
    );
    assert!(!Path::new("/var/lib/pigloros").exists());
    Ok(())
}

/// A control input whose every read fails.
struct BrokenControl;

impl io::Read for BrokenControl {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::other("broken control input"))
    }
}

/// A control input that observes the held installation at its first read and
/// then ends.
///
/// The stager holds the staged installation until its control input ends, so
/// exactly one provider executable must be installed while this is read.
struct ObservingControl {
    seen: Arc<Mutex<Option<PathBuf>>>,
    /// The execute mode's arguments (`execute EXPORT_DIRECTORY MAIN_PID`), run three times while
    /// the installation is held, and what each run reported or ended in.
    execute: Vec<OsString>,
    executed: Arc<Mutex<Vec<String>>>,
}

/// Where SIC1 names the provider's execute socket.
const EXECUTE_SOCKET: &str = "/run/pigloros/provider-execute.sock";

/// Run the conformance binary's mode for `arguments` on its own runtime and thread, and return its
/// report, or the error it ended in.
fn run_on_thread(arguments: Vec<OsString>) -> String {
    std::thread::spawn(move || {
        let mut report = Vec::new();
        let outcome = runtime().and_then(|runtime| {
            runtime.block_on(run_mode(
                arguments,
                io::empty(),
                &mut report,
                describe,
                release,
            ))
        });
        outcome.map_or_else(
            |error| format!("error: {error}"),
            |()| String::from_utf8_lossy(&report).into_owned(),
        )
    })
    .join()
    .unwrap_or_else(|_| "panicked".to_owned())
}

impl ObservingControl {
    /// Run the execute mode against this test process as the provider:
    /// 1. no execute socket exists: the selector's client cannot be built;
    /// 2. the exported evaluation names no sandbox requirement: no commitment exists;
    /// 3. a listener that accepts and closes every connection: the exchange runs through
    ///    admission, the commitment, the client and its report, and ends before an AGR1.
    fn execute(&self) -> io::Result<()> {
        let export = self
            .execute
            .get(1)
            .map(PathBuf::from)
            .ok_or_else(|| io::Error::other("no export directory"))?;
        let no_requirement = export.with_file_name("export-without-requirement");
        fs::create_dir(&no_requirement)?;
        for name in ["spx1", "input"] {
            fs::copy(export.join(name), no_requirement.join(name))?;
        }
        let corpus = pos_reference::selector_test_support::air_gapped_corpus()
            .map_err(|error| io::Error::other(error.to_string()))?;
        fs::write(no_requirement.join("evaluation"), corpus.request)?;
        let mut other = self.execute.clone();
        other[1] = no_requirement.into_os_string();

        let mut results = vec![run_on_thread(self.execute.clone()), run_on_thread(other)];

        fs::create_dir_all("/run/pigloros")?;
        fs::set_permissions("/run/pigloros", fs::Permissions::from_mode(0o755))?;
        let listener = UnixListener::bind(EXECUTE_SOCKET)?;
        fs::set_permissions(EXECUTE_SOCKET, fs::Permissions::from_mode(0o600))?;
        listener.set_nonblocking(true)?;
        let done = AtomicBool::new(false);
        let closed = std::thread::scope(|scope| {
            let acceptor = scope.spawn(|| {
                while !done.load(Ordering::Relaxed) {
                    drop(listener.accept());
                    std::thread::sleep(Duration::from_millis(10));
                }
            });
            let closed = run_on_thread(self.execute.clone());
            done.store(true, Ordering::Relaxed);
            drop(acceptor.join());
            closed
        });
        fs::remove_file(EXECUTE_SOCKET)?;
        results.push(closed);
        *self
            .executed
            .lock()
            .map_err(|_| io::Error::other("poisoned"))? = results;
        Ok(())
    }
}

impl io::Read for ObservingControl {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        let mut providers = fs::read_dir("/var/lib/pigloros/sandbox/providers")?;
        let installed = providers
            .next()
            .ok_or_else(|| io::Error::other("no provider executable is installed"))??;
        if providers.next().is_some() {
            return Err(io::Error::other("more than one provider executable"));
        }
        *self.seen.lock().map_err(|_| io::Error::other("poisoned"))? = Some(installed.path());
        self.execute()?;
        Ok(0)
    }
}

/// The stager's arguments over the DDI vector and small stand-in files in
/// `scratch`, exporting into `scratch/export`.
fn stager_arguments(scratch: &Path) -> Result<Vec<OsString>, Box<dyn Error>> {
    let vectors = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../crates/pos-reference/tests/vectors/sim1-ddi/x86-64");
    let image = scratch.join("image.raw");
    let expanded = Command::new("gzip")
        .arg("-dc")
        .arg(vectors.join("image.raw.gz"))
        .stdout(fs::File::create(&image)?)
        .status()?;
    assert!(expanded.success());
    let (adapter, spi1, provider) = (
        scratch.join("adapter"),
        scratch.join("spi1"),
        scratch.join("provider"),
    );
    fs::write(&adapter, b"adapter")?;
    fs::write(&spi1, b"spi1 bytes")?;
    fs::write(&provider, b"provider bytes")?;
    fs::create_dir(scratch.join("export"))?;
    Ok(vec![
        "stage".into(),
        image.into(),
        vectors.join("signer.der").into(),
        VECTOR_KEY_DESCRIPTION.into(),
        adapter.into(),
        spi1.into(),
        "runtime.key".into(),
        provider.into(),
        scratch.join("export").into(),
        "134217728".into(),
        "256".into(),
        "57999".into(),
        "1048576".into(),
        "16777216".into(),
        "honest".into(),
    ])
}

/// One staging and one gzip per container, as `staged_provider_public.rs`
/// does, since the isolated runner bounds each test at 30 s.
#[tokio::test]
async fn the_stager_holds_the_installation_until_its_control_ends() -> TestResult {
    if std::env::var_os(PRIVILEGED_COMPOSITION_TEST).is_none() {
        return run_isolated("the_stager_holds_the_installation_until_its_control_ends");
    }
    if fs::metadata("/proc/self")?.uid() != 0 {
        return Err("the isolated conformance child is not root".into());
    }
    let scratch = tempfile::tempdir()?;
    let seen = Arc::new(Mutex::new(None));
    let executed = Arc::new(Mutex::new(Vec::new()));
    let control = ObservingControl {
        seen: Arc::clone(&seen),
        execute: vec![
            "execute".into(),
            scratch.path().join("export").into(),
            std::process::id().to_string().into(),
        ],
        executed: Arc::clone(&executed),
    };
    let mut report = Vec::new();
    let arguments = stager_arguments(scratch.path())?;
    run_mode(arguments, control, &mut report, describe, release).await?;

    // The control input saw the one installed provider executable, which is
    // the one the report names, and the installation is gone after the run.
    let installed = seen
        .lock()
        .map_err(|_| "poisoned")?
        .clone()
        .ok_or("the control input was never read")?;
    assert!(installed.starts_with("/var/lib/pigloros/sandbox/providers"));
    assert_eq!(
        String::from_utf8(report)?,
        format!("staged\t{}\nunstaged\n", installed.display())
    );
    assert!(!Path::new("/var/lib/pigloros").exists());

    // The stager exported the selector's side of the staged execution, each
    // file private, and the execute mode read it and ran its whole exchange
    // against a provider socket that closes every connection.
    for name in ["spx1", "evaluation", "input"] {
        let metadata = fs::metadata(scratch.path().join("export").join(name))?;
        assert!(metadata.len() > 0, "{name}");
        assert_eq!(metadata.permissions().mode() & 0o7777, 0o600, "{name}");
    }
    let results = executed.lock().map_err(|_| "poisoned")?.clone();
    assert_eq!(results.len(), 3, "{results:?}");
    assert!(
        results[0].starts_with("error: the provider exchange could not be set up"),
        "{results:?}"
    );
    assert!(
        results[1].starts_with("error: the provider exchange could not be set up"),
        "{results:?}"
    );
    assert_eq!(
        results[2],
        "execute\tfailed\tprovider execution failed before admission\n"
    );
    Ok(())
}

#[tokio::test]
async fn a_failing_report_or_control_input_still_removes_the_installation() -> TestResult {
    if std::env::var_os(PRIVILEGED_COMPOSITION_TEST).is_none() {
        return run_isolated("a_failing_report_or_control_input_still_removes_the_installation");
    }
    if fs::metadata("/proc/self")?.uid() != 0 {
        return Err("the isolated conformance child is not root".into());
    }
    let scratch = tempfile::tempdir()?;
    let arguments = stager_arguments(scratch.path())?;
    let unreported = run_mode(
        arguments.clone(),
        io::empty(),
        &mut Broken,
        describe,
        release,
    )
    .await;
    assert!(matches!(unreported, Err(ConformanceError::Io(_))));
    assert!(!Path::new("/var/lib/pigloros").exists());
    let uncontrolled = run_mode(arguments, BrokenControl, &mut Vec::new(), describe, release).await;
    assert!(matches!(uncontrolled, Err(ConformanceError::Io(_))));
    assert!(!Path::new("/var/lib/pigloros").exists());
    Ok(())
}

#[tokio::test]
async fn the_stager_exports_one_directory_for_each_concurrent_attempt() -> TestResult {
    if std::env::var_os(PRIVILEGED_COMPOSITION_TEST).is_none() {
        return run_isolated("the_stager_exports_one_directory_for_each_concurrent_attempt");
    }
    if fs::metadata("/proc/self")?.uid() != 0 {
        return Err("the isolated conformance child is not root".into());
    }
    let scratch = tempfile::tempdir()?;
    let mut arguments = stager_arguments(scratch.path())?;
    arguments.insert(arguments.len() - 1, "--concurrent=3".into());
    run_mode(
        arguments.clone(),
        io::empty(),
        &mut Vec::new(),
        describe,
        release,
    )
    .await?;
    assert!(!Path::new("/var/lib/pigloros").exists());

    let export = scratch.path().join("export");
    assert!(!export.join("spx1").exists());
    let mut attempts = Vec::new();
    for number in 1..=3 {
        let directory = export.join(format!("attempt-{number}"));
        for name in ["spx1", "evaluation", "input"] {
            let metadata = fs::metadata(directory.join(name))?;
            assert!(metadata.len() > 0, "attempt {number} {name}");
            assert_eq!(metadata.permissions().mode() & 0o7777, 0o600);
        }
        let request =
            SandboxExecuteRequest::from_canonical_cbor(&fs::read(directory.join("spx1"))?)?;
        attempts.push(request.attempt_id);
    }
    attempts.sort_unstable();
    attempts.dedup();
    assert_eq!(attempts.len(), 3);

    // The attempt directories exist now, so a second export into them is refused.
    let again = run_mode(arguments, io::empty(), &mut Vec::new(), describe, release).await;
    assert!(matches!(again, Err(ConformanceError::Io(_))));
    assert!(!Path::new("/var/lib/pigloros").exists());
    Ok(())
}

/// Unprivileged and outside the container, so the coverage run records the
/// binary's own profile beside this test's.
#[test]
fn the_binary_fails_a_usage_error_with_a_diagnostic_and_no_report() -> TestResult {
    let output = Command::new(env!("CARGO_BIN_EXE_pos-sandboxd-conformance"))
        .stdin(Stdio::null())
        .output()?;
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert_eq!(
        String::from_utf8(output.stderr)?,
        "pos-sandboxd-conformance: usage: pos-sandboxd-conformance IMAGE CERTIFICATE_DER \
         KEY_DESCRIPTION ADAPTER [ADAPTER_ARGUMENT...]\n"
    );
    Ok(())
}

#[tokio::test]
async fn plugin_stage_holds_the_installation_and_exports_inputs() -> TestResult {
    if std::env::var_os(PRIVILEGED_COMPOSITION_TEST).is_none() {
        return run_isolated("plugin_stage_holds_the_installation_and_exports_inputs");
    }
    if fs::metadata("/proc/self")?.uid() != 0 {
        return Err("the isolated conformance child is not root".into());
    }
    let scratch = tempfile::tempdir()?;
    let vectors = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../crates/pos-reference/tests/vectors/sim1-ddi/x86-64");
    let image = scratch.path().join("image.raw");
    let expanded = Command::new("gzip")
        .arg("-dc")
        .arg(vectors.join("image.raw.gz"))
        .stdout(fs::File::create(&image)?)
        .status()?;
    assert!(expanded.success());
    let (adapter, spi1, provider) = (
        scratch.path().join("adapter"),
        scratch.path().join("spi1"),
        scratch.path().join("provider"),
    );
    fs::write(&adapter, b"adapter")?;
    fs::write(&spi1, b"spi1 bytes")?;
    fs::write(&provider, b"provider bytes")?;
    let export = scratch.path().join("export");
    fs::create_dir(&export)?;
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/conformance");
    let arguments: Vec<OsString> = vec![
        "plugin-stage".into(),
        image.into(),
        vectors.join("signer.der").into(),
        VECTOR_KEY_DESCRIPTION.into(),
        adapter.into(),
        spi1.into(),
        "runtime.key".into(),
        provider.into(),
        std::env::current_exe()?.into(),
        fixtures.into(),
        "0".into(),
        export.clone().into(),
    ];
    let mut report = Vec::new();
    run_mode(arguments, io::empty(), &mut report, describe, release).await?;
    let text = String::from_utf8(report)?;
    assert!(text.starts_with("staged\t/var/lib/pigloros/sandbox/providers"));
    assert!(export.join("request.cbor").is_file());
    assert!(export.join("executors.cbor").is_file());
    assert!(export.join("provenance.json").is_file());
    assert!(!Path::new("/var/lib/pigloros").exists());
    Ok(())
}

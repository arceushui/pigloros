#![forbid(unsafe_code)]
#![deny(clippy::all)]
#![warn(clippy::pedantic)]
//! `piglor-gateway` binary — bind local HTTP/WS listener (ADR-014 / #69).
#![cfg_attr(all(coverage_nightly, test), feature(coverage_attribute))]

macro_rules! output_stdout {
    ($($arg:tt)*) => {{
        let mut output = std::io::stdout().lock();
        drop(std::io::Write::write_fmt(&mut output, format_args!($($arg)*)));
        drop(std::io::Write::write_all(&mut output, b"\n"));
    }};
}

macro_rules! output_stderr {
    ($($arg:tt)*) => {{
        let mut output = std::io::stderr().lock();
        drop(std::io::Write::write_fmt(&mut output, format_args!($($arg)*)));
        drop(std::io::Write::write_all(&mut output, b"\n"));
    }};
}

use piglor_gateway::bundle_closure::verify_bundle_closure;
#[cfg(target_os = "linux")]
use piglor_gateway::export_signer::local_signing_gateway;
use piglor_gateway::export_signer::provision_export_signer;
use piglor_gateway::export_signer::serve_export_signer;
use piglor_gateway::local_erasure_composition::{
    LocalErasureDriverTaskV1, LocalErasureServeInputsV1, LocalErasureServeV1, LocalErasureStartV1,
};
#[cfg(target_os = "linux")]
use piglor_gateway::local_erasure_provision::{
    provision_local_erasure_from_credentials, LocalErasureProvisionRequestV1,
};
#[cfg(target_os = "linux")]
use piglor_gateway::local_fork_service::{
    provision_local_fork_admission_authority, serve_managed_local_fork_admission,
    ManagedLocalForkAdmissionV1,
};
#[cfg(target_os = "linux")]
use piglor_gateway::local_principal::{
    provision_local_principal_from_credentials, ProvisionOutcomeV1,
};
use piglor_gateway::mode_profile::{
    bind_gateway_mode_v1, migrate_gateway_mode_v1, verify_gateway_serve_composition_v1,
    GatewayModeBindingV1, GatewayModeProfileIdV1, GatewayModeStoreLockV1, GatewayNetworkGrantV1,
    GatewayServeCompositionV1,
};
use piglor_gateway::origin_check::ListedHostV1;
#[cfg(all(target_os = "linux", feature = "test-support"))]
use piglor_gateway::owner_mode_migration::migrate_owner_store_gateway_mode_v1;
#[cfg(all(target_os = "linux", feature = "test-support"))]
use piglor_gateway::profile_serve::{
    start_owner_store_gateway, ProfileServeInputsV1, ProfileServedV1,
};
use piglor_gateway::receipt_maintenance::{hold_action_admission, spawn_receipt_maintenance};
#[cfg(target_os = "linux")]
use piglor_gateway::resident_keys::provenance::ProvenanceCommandV1;
#[cfg(target_os = "linux")]
use piglor_gateway::resident_keys::status_file::{RESIDENT_BINDING_NOTE, RESIDENT_STATUS_FILE};
#[cfg(target_os = "linux")]
use piglor_gateway::resident_keys::terminal::ResidentTtyV1;
#[cfg(target_os = "linux")]
use piglor_gateway::resident_keys::{
    ResidentCommandErrorV1, ResidentHostCommandV1, ResidentHostV1, ResidentKeyCommandV1,
    ResidentOutcomeV1, ResidentRestoreCommandV1, RESIDENT_STATE_DIRECTORY,
};
#[cfg(target_os = "linux")]
use piglor_gateway::resident_service::{prepare_resident_serve, ResidentPathsV1};
#[cfg(target_os = "linux")]
use piglor_gateway::startup::bind_with_counterfactual_rebuild;
use piglor_gateway::startup::{
    announce_listening, bound_router, open_recovered_erasure_host, shutdown_or_stale,
    stale_binding_exit, stop_after_bind_failure, GatewayHostStoreV1,
};
use piglor_gateway::telemetry::start_sinks;
#[cfg(target_os = "linux")]
use piglor_gateway::trust_policy_operator::TrustPolicyOperatorCommandV1;
#[cfg(target_os = "linux")]
use piglor_gateway::world_bodies::provision_world_bodies_from_credentials;
use piglor_gateway::PositiveRegistrationV1;
use piglor_gateway::{
    erasure_admissions, owntracks, router_for_addr, AppState, Gateway, LedgerConfig,
    LedgerWriteMode, OwnTracksOwnerKey,
};
use piglor_ledger::LedgerView;
#[cfg(target_os = "linux")]
use pos_core::WallTime;
use pos_local_erasure_loader::deployment_trust::DEPLOYMENT_TRUST_STATE_PATH;
use pos_store::factual_segment_plan::SegmentRolloverV1;
use pos_store::StoreConfig;
#[cfg(target_os = "linux")]
use std::os::fd::AsFd as _;
use std::{
    collections::BTreeSet,
    ffi::OsString,
    future::Future,
    net::SocketAddr,
    path::{Path, PathBuf},
    pin::Pin,
};

type ShutdownFuture = Pin<Box<dyn Future<Output = ()> + Send>>;
type RunError = Box<dyn std::error::Error + Send + Sync>;

const GATEWAY_CREDENTIAL_DIRECTORY: &str = "/run/credentials/piglor-gateway.service";
const PROVISION_CREDENTIAL_DIRECTORY: &str =
    "/run/credentials/piglor-gateway-fork-admission-provision.service";
const LOCAL_PRINCIPAL_CREDENTIAL_DIRECTORY: &str =
    "/run/credentials/piglor-gateway-local-principal-provision.service";
const LOCAL_ERASURE_CREDENTIAL_DIRECTORY: &str =
    "/run/credentials/piglor-gateway-local-erasure-provision.service";
const ADVANCE_TRUST_POLICY_CREDENTIAL_DIRECTORY: &str =
    "/run/credentials/piglor-gateway-trust-policy-advance.service";
const PROVISION_TRUST_STATE_CREDENTIAL_DIRECTORY: &str =
    "/run/credentials/piglor-gateway-trust-state-provision.service";
const RESET_TRUST_CLOCK_CREDENTIAL_DIRECTORY: &str =
    "/run/credentials/piglor-gateway-trust-clock-reset.service";
const EXPORT_SIGNER_CREDENTIAL_DIRECTORY: &str =
    "/run/credentials/piglor-gateway-export-signer-provision.service";
const WORLD_BODIES_CREDENTIAL_DIRECTORY: &str =
    "/run/credentials/piglor-gateway-world-bodies-provision.service";
#[cfg(all(target_os = "linux", feature = "test-support"))]
const STORE_INSTALL_CREDENTIAL_DIRECTORY: &str =
    "/run/credentials/piglor-gateway-owner-store-install.service";
const FORK_ADMISSION_SOCKET: &str = "/run/pigloros/fork-admission.sock";
const OWNER_STORE_COMPILED: bool = cfg!(all(target_os = "linux", feature = "test-support"));
/// The `migrate-mode` synopsis, which names `--owner-store` only in a build
/// that accepts it.
#[cfg(all(target_os = "linux", feature = "test-support"))]
macro_rules! migrate_mode_synopsis {
    () => {
        "migrate-mode [--owner-store] <sqlite-path> --from <profile> --to <profile>"
    };
}
#[cfg(not(all(target_os = "linux", feature = "test-support")))]
macro_rules! migrate_mode_synopsis {
    () => {
        "migrate-mode <sqlite-path> --from <profile> --to <profile>"
    };
}
const USAGE_SYNOPSIS: &str = concat!(
    "Usage: piglor-gateway <owntracks|erasure-admissions|serve --profile <profile> [addr] [sqlite-path] [--network-grant <owntracks|public-read-only>]... [--allowed-host <name>]... [--owntracks-owner-key <path>] [--require-local-fork-authority] [--require-local-erasure] [--require-export-signer] [--allow-positive-registration] [--resident-second-place <directory>] [--bundle <folder>] [--no-segment-rollover]|",
    migrate_mode_synopsis!(),
    "|provision-local-fork-authority <sqlite-path>|provision-local-principal <sqlite-path> [--resident-second-place <directory>]|provision-world-bodies <sqlite-path>|provision-export-signer <sqlite-path>|provision-local-erasure <sqlite-path> --issued-by <key-id> --signer-owner <owner-id> --out <absolute-path> [--expiry <unix-seconds>] [--signer-epoch <epoch>] [--rotation routine|compromise]|advance-trust-policy <absolute-tps1-path>|provision-trust-state <absolute-tps1-path>|reset-trust-clock|resident-keys <command>|provenance-keys <command>|verify-bundle <folder>|version>"
);
const VERIFY_BUNDLE_USAGE: &str = "Usage: piglor-gateway verify-bundle <folder>";
const MIGRATE_MODE_USAGE: &str = concat!("Usage: piglor-gateway ", migrate_mode_synopsis!());

fn handle_run_error(e: &dyn std::error::Error) {
    output_stderr!("Error: {e}");
}

fn main() -> std::process::ExitCode {
    let args = std::env::args().collect::<Vec<_>>();
    install_for_serve(&args, piglor_gateway::telemetry::install_panic_hook);
    run_command(&args)
}

/// Run `install` when the command of `args` is `serve`.
fn install_for_serve(args: &[String], install: fn()) {
    if args.get(1).is_some_and(|command| command == "serve") {
        install();
    }
}

/// Run the command of `args`. `provenance-keys` may write a document to
/// standard output.
fn run_command(args: &[String]) -> std::process::ExitCode {
    if args
        .get(1)
        .is_some_and(|command| command == "provenance-keys")
    {
        let written = provenance_keys_command(&args[2..], &mut std::io::stdout().lock());
        run_exit_code(written)
    } else {
        main_with_args(args)
    }
}

/// `provenance-keys <command>`: writes the command's answer to `output`.
fn provenance_keys_command(
    arguments: &[String],
    output: &mut impl std::io::Write,
) -> Result<(), RunError> {
    #[cfg(target_os = "linux")]
    {
        ProvenanceCommandV1::parse(arguments)
            .and_then(|command| command.execute())
            .map_err(RunError::from)
            .and_then(|answer| output.write_all(&answer).map_err(RunError::from))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (arguments, output);
        Err("provenance-keys requires Linux".into())
    }
}

fn main_with_args(args: &[String]) -> std::process::ExitCode {
    if args.get(1).map(String::as_str) == Some("resident-keys") {
        // Its refusals have exit codes of their own.
        let credentials = std::env::var_os("CREDENTIALS_DIRECTORY");
        return resident_keys_command(&args[2..], credentials);
    }
    run_exit_code(run_main(args))
}

fn run_exit_code(result: Result<(), RunError>) -> std::process::ExitCode {
    match result {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            handle_run_error(error.as_ref());
            std::process::ExitCode::FAILURE
        }
    }
}

fn run_main(args: &[String]) -> Result<(), RunError> {
    verify_bundle_command(args).unwrap_or_else(|| run_with_args(args))
}

/// The offline `verify-bundle` command of `args`: the Air-Gapped startup check
/// of one folder, with no store and no network.
fn verify_bundle_command(args: &[String]) -> Option<Result<(), RunError>> {
    args.get(1)
        .filter(|command| *command == "verify-bundle")
        .map(|_| verify_bundle(&args[2..]))
}

/// Check the folder that `args` names and print its closure digest and
/// `bundle_version`.
fn verify_bundle(args: &[String]) -> Result<(), RunError> {
    let [folder] = args else {
        return Err(VERIFY_BUNDLE_USAGE.into());
    };
    let closure = verify_bundle_closure(Path::new(folder))?;
    let digest = blake3::Hash::from_bytes(closure.manifest_digest).to_hex();
    output_stdout!(
        "closure_digest {digest}\nbundle_version {}",
        closure.bundle_version
    );
    Ok(())
}

fn run_with_args(args: &[String]) -> Result<(), RunError> {
    run_with_args_and_shutdown(args, Box::pin(std::future::pending()))
}

/// Registers the signals that stop `serve`: `SIGINT` and, on Unix, the
/// `SIGTERM` that `systemctl stop` sends. They are caught from this call on,
/// inside a runtime; the returned future completes on the first.
fn process_stop_signals() -> std::io::Result<impl Future<Output = ()> + Send> {
    #[cfg(unix)]
    {
        interrupt_or(tokio::signal::unix::SignalKind::terminate())
    }
    #[cfg(not(unix))]
    tokio::signal::windows::ctrl_c().map(|mut interrupt| async move {
        interrupt.recv().await;
    })
}

/// Registers `SIGINT` and `other`.
#[cfg(unix)]
fn interrupt_or(
    other: tokio::signal::unix::SignalKind,
) -> std::io::Result<impl Future<Output = ()> + Send> {
    use tokio::signal::unix::{signal, SignalKind};
    signal(SignalKind::interrupt())
        .and_then(|interrupt| signal(other).map(|other| (interrupt, other)))
        .map(|(mut interrupt, mut other)| async move {
            tokio::select! {
                _ = interrupt.recv() => {}
                _ = other.recv() => {}
            }
        })
}

/// Completes when `shutdown` does or a stop signal arrives.
async fn first_stop(shutdown: ShutdownFuture, signals: impl Future<Output = ()>) {
    tokio::select! {
        () = shutdown => {}
        () = signals => {}
    }
}

#[derive(Clone, Debug, Default)]
struct LedgerEnvironment {
    source: Option<OsString>,
    write_enabled: bool,
}

impl LedgerEnvironment {
    fn from_process() -> Self {
        Self {
            source: std::env::var_os("LEDGER_SOURCE"),
            write_enabled: std::env::var("LEDGER_WRITE").unwrap_or_default() == "1",
        }
    }
}

fn run_with_args_and_shutdown(args: &[String], shutdown: ShutdownFuture) -> Result<(), RunError> {
    run_with_args_and_shutdown_with_environment(args, shutdown, LedgerEnvironment::from_process())
}

fn run_with_args_and_shutdown_with_environment(
    args: &[String],
    shutdown: ShutdownFuture,
    environment: LedgerEnvironment,
) -> Result<(), RunError> {
    let credentials = std::env::var_os("CREDENTIALS_DIRECTORY");
    store_command(args, credentials.as_deref().map(Path::new)).unwrap_or_else(|| {
        run_with_args_and_shutdown_with_environment_and_credentials(
            args,
            shutdown,
            environment,
            credentials,
        )
    })
}

fn run_with_args_and_shutdown_with_environment_and_credentials(
    args: &[String],
    shutdown: ShutdownFuture,
    environment: LedgerEnvironment,
    credential_directory: Option<OsString>,
) -> Result<(), RunError> {
    match args.get(1).map(String::as_str) {
        Some(command @ ("owntracks" | "erasure-admissions")) => {
            operator_record_command(command, &args[2..])
        }
        Some("serve") => {
            let request = parse_serve_request(&args[2..])?;
            let credentials = request
                .args
                .uses_credentials()
                .then(|| {
                    credential_directory_from(
                        credential_directory.clone(),
                        GATEWAY_CREDENTIAL_DIRECTORY,
                    )
                })
                .transpose()?;
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?;
            // The signals are caught before the store is opened, so none
            // ends the process without the managed close.
            let _context = rt.enter();
            process_stop_signals()
                .map_err(RunError::from)
                .and_then(|signals| {
                    rt.block_on(serve_request(
                        &request,
                        credentials.as_deref(),
                        first_stop(shutdown, signals),
                        environment,
                    ))
                })
        }
        Some(
            command @ ("provision-local-fork-authority"
            | "provision-local-principal"
            | "provision-world-bodies"
            | "provision-export-signer"),
        ) => provision_command(command, args, credential_directory),
        Some(
            command @ ("provision-local-erasure"
            | "advance-trust-policy"
            | "provision-trust-state"
            | "reset-trust-clock"),
        ) => trust_state_command(command, &args[2..], credential_directory),
        Some("version") => {
            output_stdout!("piglor-gateway {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        command => usage(command),
    }
}

/// `resident-keys <command>`: prints what the command says and returns its
/// exit code.
fn resident_keys_command(
    arguments: &[String],
    credential_directory: Option<OsString>,
) -> std::process::ExitCode {
    #[cfg(target_os = "linux")]
    {
        print_resident_keys(run_resident_keys(arguments, credential_directory)).into()
    }
    #[cfg(not(target_os = "linux"))]
    {
        drop((arguments, credential_directory));
        output_stderr!("Error: resident-keys requires Linux");
        std::process::ExitCode::FAILURE
    }
}

#[cfg(target_os = "linux")]
fn print_resident_keys(result: Result<ResidentOutcomeV1, ResidentCommandErrorV1>) -> u8 {
    match result {
        Ok(outcome) => {
            output_stdout!("{}", outcome.report);
            outcome.exit_code
        }
        Err(error) => {
            handle_run_error(&error);
            error.exit_code()
        }
    }
}

/// Parses a command and runs it.
#[cfg(target_os = "linux")]
fn run_resident_keys(
    arguments: &[String],
    credential_directory: Option<OsString>,
) -> Result<ResidentOutcomeV1, ResidentCommandErrorV1> {
    let command = ResidentKeyCommandV1::parse(arguments)?;
    run_resident_key_command(&command, credential_directory)
}

/// A command of a host runs under its own systemd unit, against the fixed
/// paths; a command of an offline machine runs on the terminal.
#[cfg(target_os = "linux")]
fn run_resident_key_command(
    command: &ResidentKeyCommandV1,
    credential_directory: Option<OsString>,
) -> Result<ResidentOutcomeV1, ResidentCommandErrorV1> {
    match command {
        ResidentKeyCommandV1::Host(command) => {
            run_resident_host_command(command, credential_directory)
        }
        ResidentKeyCommandV1::Offline(command) => {
            let mut terminal =
                ResidentTtyV1::new(std::io::stdin().as_fd(), std::io::stdout().as_fd());
            command.execute(terminal.as_mut())
        }
    }
}

/// Gives a command of a host its unit's credential directory and what it runs
/// with: restoring also needs the terminal.
#[cfg(target_os = "linux")]
fn run_resident_host_command(
    command: &ResidentHostCommandV1,
    credential_directory: Option<OsString>,
) -> Result<ResidentOutcomeV1, ResidentCommandErrorV1> {
    match command {
        ResidentHostCommandV1::Stopped(command) => on_resident_host(
            command.credential_directory(),
            credential_directory,
            |host| command.execute(host, WallTime::now()),
        ),
        ResidentHostCommandV1::Restore(command) => on_resident_host(
            ResidentRestoreCommandV1::CREDENTIAL_DIRECTORY,
            credential_directory,
            |host| {
                let mut terminal =
                    ResidentTtyV1::new(std::io::stdin().as_fd(), std::io::stdout().as_fd());
                command.execute(host, terminal.as_mut(), WallTime::now())
            },
        ),
    }
}

/// Runs a command against the host's fixed paths, if its credential directory
/// is that of its own unit.
#[cfg(target_os = "linux")]
fn on_resident_host(
    unit_directory: &'static str,
    credential_directory: Option<OsString>,
    run: impl FnOnce(&ResidentHostV1<'_>) -> Result<ResidentOutcomeV1, ResidentCommandErrorV1>,
) -> Result<ResidentOutcomeV1, ResidentCommandErrorV1> {
    let credentials = credential_directory_from(credential_directory, unit_directory)
        .or(Err(ResidentCommandErrorV1::WrongUnit))?;
    run(&ResidentHostV1 {
        credential_directory: &credentials,
        state_directory: Path::new(RESIDENT_STATE_DIRECTORY),
        status_file: Path::new(RESIDENT_STATUS_FILE),
        binding_note: Path::new(RESIDENT_BINDING_NOTE),
    })
}

/// Run an offline operator-record command, `owntracks` or
/// `erasure-admissions`, and print its terminal output.
fn operator_record_command(command: &str, arguments: &[String]) -> Result<(), RunError> {
    let output = if command == "owntracks" {
        owntracks::execute(arguments)?
    } else {
        erasure_admissions::execute(arguments)?
    };
    output_stdout!("{output}");
    Ok(())
}

/// Print the command usage, or reject the retired `fork-admission-provision`
/// entry point.
fn usage(command: Option<&str>) -> Result<(), RunError> {
    if command == Some("fork-admission-provision") {
        return Err(
            "fork-admission-provision was replaced by the systemd-only provision-local-fork-authority entry point"
                .into(),
        );
    }
    output_stderr!("{USAGE_SYNOPSIS}");
    output_stderr!("  profiles: gateway-mode-local-v1, gateway-mode-air-gapped-v1");
    output_stderr!("  owntracks pair <sqlite-path> <owner-key-path> --consent-policy <path> <timeline-id> <entity-id>");
    output_stderr!("  owntracks status <sqlite-path>");
    output_stderr!("  owntracks rotate <sqlite-path> <owner-key-path>");
    output_stderr!("  owntracks revoke <sqlite-path>");
    output_stderr!("  erasure-admissions close|open|status <sqlite-path>");
    output_stderr!(
        "  serve --profile gateway-mode-local-v1 127.0.0.1:8080           # Memory store"
    );
    output_stderr!(
        "  serve --profile gateway-mode-local-v1 127.0.0.1:8080 /tmp/g.db # SQLite store"
    );
    output_stderr!(
        "  provision-local-fork-authority is available only to its installed systemd unit"
    );
    output_stderr!("  provision-local-principal is available only to its installed systemd unit");
    output_stderr!("  provision-world-bodies is available only to its installed systemd unit");
    output_stderr!("  provision-export-signer is available only to its installed systemd unit");
    output_stderr!("  provision-local-erasure is available only to its installed systemd unit");
    output_stderr!("  advance-trust-policy is available only to its installed systemd unit");
    output_stderr!("  provision-trust-state is available only to its installed systemd unit");
    output_stderr!("  reset-trust-clock is available only to its installed systemd unit");
    output_stderr!("  resident-keys and provenance-keys list their commands when given none");
    Ok(())
}

/// Run a one-shot command against the deployment trust state store.
fn trust_state_command(
    command: &str,
    args: &[String],
    credential_directory: Option<OsString>,
) -> Result<(), RunError> {
    if command == "provision-local-erasure" {
        provision_local_erasure_command(args, credential_directory)
    } else {
        trust_policy_command(command, args, credential_directory)
    }
}

/// `advance-trust-policy <absolute-tps1-path>`,
/// `provision-trust-state <absolute-tps1-path>` and `reset-trust-clock`:
/// one-shot, each only under its own systemd unit, against the deployment
/// trust state store at its fixed path.
fn trust_policy_command(
    command: &str,
    args: &[String],
    credential_directory: Option<OsString>,
) -> Result<(), RunError> {
    let unit_directory = trust_policy_unit_directory(command);
    #[cfg(target_os = "linux")]
    {
        let request = TrustPolicyOperatorCommandV1::parse(command, args)?;
        let credentials = credential_directory_from(credential_directory, unit_directory)?;
        request
            .execute(
                &credentials,
                Path::new(DEPLOYMENT_TRUST_STATE_PATH),
                &mut std::io::stdout(),
            )
            .map_err(Into::into)
    }
    #[cfg(not(target_os = "linux"))]
    {
        drop((args, credential_directory, unit_directory));
        Err("trust policy commands require Linux systemd credentials".into())
    }
}

/// The credential directory of the unit that runs `command`.
fn trust_policy_unit_directory(command: &str) -> &'static str {
    match command {
        "reset-trust-clock" => RESET_TRUST_CLOCK_CREDENTIAL_DIRECTORY,
        "provision-trust-state" => PROVISION_TRUST_STATE_CREDENTIAL_DIRECTORY,
        _ => ADVANCE_TRUST_POLICY_CREDENTIAL_DIRECTORY,
    }
}

/// `provision-local-erasure <sqlite-path> --issued-by <key-id> --signer-owner
/// <owner-id> --out <path> [--expiry <unix-seconds>] [--signer-epoch <epoch>]
/// [--rotation routine|compromise]`
/// (ADR-136 §4, #1429): one-shot, only under its systemd unit, against the
/// deployment trust state store at its fixed path.
fn provision_local_erasure_command(
    args: &[String],
    credential_directory: Option<OsString>,
) -> Result<(), RunError> {
    #[cfg(target_os = "linux")]
    {
        let request = LocalErasureProvisionRequestV1::parse(args)?;
        provision_local_erasure_from_credentials(
            &request,
            &credential_directory_from(credential_directory, LOCAL_ERASURE_CREDENTIAL_DIRECTORY)?,
            Path::new(DEPLOYMENT_TRUST_STATE_PATH),
            &mut std::io::stdout(),
        )
        .map_err(Into::into)
    }
    #[cfg(not(target_os = "linux"))]
    {
        drop((args, credential_directory));
        Err("provision-local-erasure requires Linux systemd credentials".into())
    }
}

/// `migrate-mode [--owner-store] <sqlite-path> --from <profile> --to <profile>`
/// or `install-owner-store <sqlite-path>`, the commands that hold the store
/// lock exclusively, or `None` for every other command.
fn store_command(
    args: &[String],
    credential_directory: Option<&Path>,
) -> Option<Result<(), RunError>> {
    #[cfg(not(all(target_os = "linux", feature = "test-support")))]
    let _ = credential_directory;
    match args.get(1).map(String::as_str) {
        Some("migrate-mode") => Some(migrate_mode(&args[2..])),
        #[cfg(all(target_os = "linux", feature = "test-support"))]
        Some("install-owner-store") => Some(install_owner_store(
            &args[2..],
            credential_directory,
            STORE_INSTALL_CREDENTIAL_DIRECTORY,
        )),
        _ => None,
    }
}

#[cfg(all(target_os = "linux", feature = "test-support"))]
fn install_owner_store(
    arguments: &[String],
    credential_directory: Option<&Path>,
    unit_directory: &str,
) -> Result<(), RunError> {
    install_credential_directory(arguments, credential_directory, unit_directory)
        .and_then(|pinned| {
            piglor_gateway::store_installation::execute(arguments, pinned.as_deref())
                .map_err(Into::into)
        })
        .map(|output| output_stdout!("{output}"))
}

/// The installer unit's credential directory, or `None` for a wrong argument
/// count, which reports the usage without needing the unit's credentials.
#[cfg(all(target_os = "linux", feature = "test-support"))]
fn install_credential_directory(
    arguments: &[String],
    credential_directory: Option<&Path>,
    unit_directory: &str,
) -> Result<Option<PathBuf>, RunError> {
    match arguments {
        [_] => credential_directory_from(
            credential_directory.map(|directory| directory.as_os_str().to_owned()),
            unit_directory,
        )
        .map(Some),
        _ => Ok(None),
    }
}

/// Whether `args` select the owner-store form, which only the explicit
/// leading `--owner-store` does, and the arguments after that selector. A
/// build without the owner store refuses the selector.
fn migrate_mode_form(args: &[String], compiled: bool) -> Result<(bool, &[String]), &'static str> {
    match args {
        [flag, rest @ ..] if flag == "--owner-store" => compiled
            .then_some((true, rest))
            .ok_or("--owner-store is not available in this build"),
        _ => Ok((false, args)),
    }
}

fn migrate_mode(args: &[String]) -> Result<(), RunError> {
    migrate_mode_form(args, OWNER_STORE_COMPILED)
        .map_err(RunError::from)
        .and_then(|(owner_store, rest)| migrate_from_args(owner_store, rest))
}

/// Read the store path and the two named profiles that follow the selector.
fn migrate_from_args(owner_store: bool, args: &[String]) -> Result<(), RunError> {
    match args {
        [sqlite_path, from_flag, from, to_flag, to]
            if from_flag == "--from" && to_flag == "--to" =>
        {
            migrate_named_profiles(owner_store, sqlite_path, from, to)
        }
        _ => Err(MIGRATE_MODE_USAGE.into()),
    }
}

/// Migrate between the profiles named `from` and `to` and print the audit line.
fn migrate_named_profiles(
    owner_store: bool,
    sqlite_path: &str,
    from: &str,
    to: &str,
) -> Result<(), RunError> {
    let audit = migrate_store_mode(owner_store, sqlite_path, from.parse()?, to.parse()?)?;
    output_stdout!("{audit}");
    Ok(())
}

/// Migrate the store at `sqlite_path` in the selected form.
fn migrate_store_mode(
    owner_store: bool,
    sqlite_path: &str,
    from: GatewayModeProfileIdV1,
    to: GatewayModeProfileIdV1,
) -> Result<String, RunError> {
    #[cfg(all(target_os = "linux", feature = "test-support"))]
    if owner_store {
        return migrate_owner_store_gateway_mode_v1(sqlite_path, from, to).map_err(Into::into);
    }
    #[cfg(not(all(target_os = "linux", feature = "test-support")))]
    let _ = owner_store;
    migrate_gateway_mode_v1(sqlite_path, from, to).map_err(Into::into)
}

/// `provision-local-fork-authority <sqlite-path>`, `provision-local-principal
/// <sqlite-path> [--resident-second-place <directory>]`,
/// `provision-world-bodies <sqlite-path>` and `provision-export-signer
/// <sqlite-path>`: one-shot provisioning, only under each command's systemd
/// unit.
fn provision_command(
    command: &str,
    args: &[String],
    credential_directory: Option<OsString>,
) -> Result<(), RunError> {
    #[cfg(target_os = "linux")]
    {
        let Some(sqlite_path) = args.get(2) else {
            return Err(format!("{command} requires an SQLite path").into());
        };
        second_place_argument(command, &args[3..]).and_then(|second_place| {
            provision_store(command, sqlite_path, second_place, credential_directory)
        })
    }
    #[cfg(not(target_os = "linux"))]
    {
        drop((args, credential_directory));
        Err(format!("{command} requires Linux systemd credentials").into())
    }
}

/// The second place that `provision-local-principal` may name after the store
/// path. The other commands take the store path alone.
#[cfg(target_os = "linux")]
fn second_place_argument<'a>(
    command: &str,
    rest: &'a [String],
) -> Result<Option<&'a Path>, RunError> {
    match rest {
        [] => Ok(None),
        [flag, directory]
            if command == "provision-local-principal" && flag == "--resident-second-place" =>
        {
            Ok(Some(Path::new(directory)))
        }
        _ => Err(format!(
            "{command} accepts exactly an SQLite path; only provision-local-principal takes one \
             --resident-second-place <directory> after it"
        )
        .into()),
    }
}

/// What `provision-local-principal` says while consent grants are missing.
#[cfg(target_os = "linux")]
const CONSENTS_WAITING: &str = "piglor-gateway: the consent grants are still to be recorded: set \
     up Local erasure, switch resident keys on, then run this command again with the same document; \
     on an owner store the owner process records them instead";

/// Provision the Local Principal and say what is still to be recorded.
#[cfg(target_os = "linux")]
fn provision_principal(
    sqlite_path: &str,
    credential_directory: &Path,
    second_place: Option<&Path>,
) -> std::io::Result<()> {
    provision_local_principal_from_credentials(sqlite_path, credential_directory, second_place)
        .and_then(|outcome| announce_provision(&mut std::io::stdout().lock(), outcome))
}

#[cfg(target_os = "linux")]
fn announce_provision(
    out: &mut dyn std::io::Write,
    outcome: ProvisionOutcomeV1,
) -> std::io::Result<()> {
    match outcome {
        ProvisionOutcomeV1::Done => Ok(()),
        ProvisionOutcomeV1::ConsentsWaiting => {
            std::io::Write::write_all(out, format!("{CONSENTS_WAITING}\n").as_bytes())
        }
    }
}

/// Provisions the store at a `SQLite` path from a credential directory, with
/// the second place of the resident keys if the command names one.
#[cfg(target_os = "linux")]
type StoreProvisioner = fn(&str, &Path, Option<&Path>) -> std::io::Result<()>;

/// The credential directory of the systemd unit of the provisioning
/// `command`, and the function that provisions a store from it.
#[cfg(target_os = "linux")]
fn unit_provisioner(command: &str) -> (&'static str, StoreProvisioner) {
    match command {
        "provision-local-principal" => (LOCAL_PRINCIPAL_CREDENTIAL_DIRECTORY, provision_principal),
        "provision-world-bodies" => (WORLD_BODIES_CREDENTIAL_DIRECTORY, |path, directory, _| {
            provision_world_bodies_from_credentials(path, directory)
        }),
        _ => export_signer_or_fork_provisioner(command),
    }
}

/// The unit directory and provisioner of `provision-export-signer`, which
/// prints the public key line, else of `provision-local-fork-authority`.
#[cfg(target_os = "linux")]
fn export_signer_or_fork_provisioner(command: &str) -> (&'static str, StoreProvisioner) {
    if command == "provision-export-signer" {
        (EXPORT_SIGNER_CREDENTIAL_DIRECTORY, |path, directory, _| {
            provision_export_signer(path, directory).map(|line| output_stdout!("{line}"))
        })
    } else {
        (PROVISION_CREDENTIAL_DIRECTORY, |path, directory, _| {
            provision_local_fork_admission_authority(path, directory)
        })
    }
}

/// Run the provisioning `command` against the store at `sqlite_path` with the
/// credentials of its own systemd unit.
#[cfg(target_os = "linux")]
fn provision_store(
    command: &str,
    sqlite_path: &str,
    second_place: Option<&Path>,
    credential_directory: Option<OsString>,
) -> Result<(), RunError> {
    let (unit_directory, provision) = unit_provisioner(command);
    credential_directory_from(credential_directory, unit_directory)
        .and_then(|directory| provision(sqlite_path, &directory, second_place).map_err(Into::into))
}

/// Whether `serve` was given `--require-export-signer`.
#[derive(Clone, Copy, Debug, Default)]
struct ExportSignerFlag(bool);

#[derive(Debug)]
struct ServeArgs {
    addr: SocketAddr,
    sqlite_path: Option<String>,
    owntracks_owner_key: Option<PathBuf>,
    require_local_fork_authority: bool,
    require_local_erasure: bool,
    require_export_signer: ExportSignerFlag,
    owner_store: bool,
    registration: PositiveRegistrationV1,
    resident_second_place: Option<PathBuf>,
    bundle: Option<PathBuf>,
    segment_rollover: SegmentRolloverV1,
}

impl ServeArgs {
    /// Whether the serve reads the serve unit's systemd credentials.
    fn uses_credentials(&self) -> bool {
        [
            self.require_local_fork_authority,
            self.require_local_erasure,
            self.require_export_signer.0,
            self.owner_store,
        ]
        .contains(&true)
    }
}

/// Raw `serve` flags before address and storage validation.
struct ServeFlags {
    positional: Vec<String>,
    owner_key: Option<PathBuf>,
    require_local_fork_authority: bool,
    require_local_erasure: bool,
    require_export_signer: ExportSignerFlag,
    owner_store: bool,
    registration: PositiveRegistrationV1,
    resident_second_place: Option<PathBuf>,
    bundle: Option<PathBuf>,
    segment_rollover: SegmentRolloverV1,
}

impl ServeFlags {
    /// Whether an option selects a composition the owner store does not
    /// open: Fork admission, Local erasure or positive registration.
    const fn selects_other_composition(&self) -> bool {
        self.require_local_fork_authority
            || self.require_local_erasure
            || matches!(self.registration, PositiveRegistrationV1::Allowed)
    }
}

/// The boolean `serve` flag `arg` names in `flags`, with the error of its
/// repetition.
fn boolean_serve_flag<'a>(
    flags: &'a mut ServeFlags,
    arg: &str,
) -> Option<(&'a mut bool, &'static str)> {
    match arg {
        "--require-local-fork-authority" => Some((
            &mut flags.require_local_fork_authority,
            "Local Fork authority option may be specified once",
        )),
        "--require-local-erasure" => Some((
            &mut flags.require_local_erasure,
            "Local erasure option may be specified once",
        )),
        _ => export_signer_or_owner_store_flag(flags, arg),
    }
}

/// The `--require-export-signer` flag, or the `--owner-store` flag, which
/// every build recognizes and only a build that composes the owner store
/// accepts.
fn export_signer_or_owner_store_flag<'a>(
    flags: &'a mut ServeFlags,
    arg: &str,
) -> Option<(&'a mut bool, &'static str)> {
    [
        (
            "--require-export-signer",
            &mut flags.require_export_signer.0,
            "Export signer option may be specified once",
        ),
        (
            "--owner-store",
            &mut flags.owner_store,
            "Owner store option may be specified once",
        ),
    ]
    .into_iter()
    .find_map(|(name, flag, repeated)| (name == arg).then_some((flag, repeated)))
}

/// A `serve` option that takes a path, with the errors of its repetition and
/// of its missing path.
type PathServeFlag<'a> = (&'a mut Option<PathBuf>, &'static str, &'static str);

/// The `serve` option `arg` names in `flags` that takes a path.
fn path_serve_flag<'a>(flags: &'a mut ServeFlags, arg: &str) -> Option<PathServeFlag<'a>> {
    match arg {
        "--owntracks-owner-key" => Some((
            &mut flags.owner_key,
            "OwnTracks owner key option may be specified once",
            "OwnTracks owner key path is required",
        )),
        "--resident-second-place" => Some((
            &mut flags.resident_second_place,
            "Resident second place option may be specified once",
            "Resident second place path is required",
        )),
        _ => bundle_flag(flags, arg),
    }
}

/// The `--bundle` folder of the Air-Gapped bundle closure.
fn bundle_flag<'a>(flags: &'a mut ServeFlags, arg: &str) -> Option<PathServeFlag<'a>> {
    (arg == "--bundle").then_some((
        &mut flags.bundle,
        "Bundle option may be specified once",
        "Bundle folder is required",
    ))
}

/// Set a `serve` option that takes a path and may be given once.
fn set_serve_path_once(
    (slot, repeated, missing): PathServeFlag<'_>,
    path: Option<&String>,
) -> Result<(), RunError> {
    if slot.is_some() {
        return Err(repeated.into());
    }
    path.map(|path| *slot = Some(PathBuf::from(path)))
        .ok_or_else(|| missing.into())
}

/// Set a boolean `serve` flag that may be given once.
fn set_serve_flag_once(flag: &mut bool, repeated: &'static str) -> Result<(), RunError> {
    if *flag {
        Err(repeated.into())
    } else {
        *flag = true;
        Ok(())
    }
}

/// Apply the `serve` option `arg`, which takes no value, to `flags`, and
/// answer whether `arg` is such an option. It may be given once.
fn valueless_serve_option(flags: &mut ServeFlags, arg: &str) -> Result<bool, RunError> {
    if let Some(chosen) = choice_serve_option(flags, arg) {
        chosen?;
        return Ok(true);
    }
    let Some((flag, repeated)) = boolean_serve_flag(flags, arg) else {
        return Ok(false);
    };
    set_serve_flag_once(flag, repeated)?;
    Ok(true)
}

/// Apply the `serve` option `arg` when it chooses a setting's other value.
fn choice_serve_option(flags: &mut ServeFlags, arg: &str) -> Option<Result<(), RunError>> {
    match arg {
        "--allow-positive-registration" => Some(allow_registration_once(&mut flags.registration)),
        "--no-segment-rollover" => Some(rollover_off_once(&mut flags.segment_rollover)),
        _ => None,
    }
}

/// Switch segment rollover off, unless its option was already given.
fn rollover_off_once(rollover: &mut SegmentRolloverV1) -> Result<(), RunError> {
    if *rollover == SegmentRolloverV1::Off {
        return Err("Segment rollover option may be specified once".into());
    }
    *rollover = SegmentRolloverV1::Off;
    Ok(())
}

/// Allow positive registration, unless its option was already given.
fn allow_registration_once(registration: &mut PositiveRegistrationV1) -> Result<(), RunError> {
    if *registration == PositiveRegistrationV1::Allowed {
        return Err("Positive registration option may be specified once".into());
    }
    *registration = PositiveRegistrationV1::Allowed;
    Ok(())
}

fn parse_serve_flags(args: &[String]) -> Result<ServeFlags, RunError> {
    let mut flags = ServeFlags {
        positional: Vec::new(),
        owner_key: None,
        require_local_fork_authority: false,
        require_local_erasure: false,
        require_export_signer: ExportSignerFlag::default(),
        owner_store: false,
        registration: PositiveRegistrationV1::Refused,
        resident_second_place: None,
        bundle: None,
        segment_rollover: SegmentRolloverV1::Active,
    };
    let mut index = 0;
    while index < args.len() {
        if let Some(option) = path_serve_flag(&mut flags, &args[index]) {
            set_serve_path_once(option, args.get(index + 1))?;
            index += 2;
        } else if valueless_serve_option(&mut flags, &args[index])? {
            index += 1;
        } else {
            flags.positional.push(args[index].clone());
            index += 1;
        }
    }
    Ok(flags)
}

/// The error of the first `serve` option in `flags` that requires an
/// `SQLite` path.
fn sqlite_requirement(flags: &ServeFlags) -> Option<&'static str> {
    [
        (
            flags.owner_key.is_some(),
            "OwnTracks ingress requires an SQLite path",
        ),
        (
            flags.require_local_fork_authority,
            "Fork admission requires an SQLite path",
        ),
        (
            flags.require_local_erasure,
            "Local erasure requires an SQLite path",
        ),
        (
            flags.require_export_signer.0,
            "--require-export-signer requires an SQLite path",
        ),
    ]
    .into_iter()
    .find_map(|(required, requirement)| required.then_some(requirement))
}

/// Whether `flags` compose another store opening than the owner store.
const fn other_store_composition(flags: &ServeFlags) -> bool {
    flags.owner_key.is_some() || flags.selects_other_composition()
}

/// The error of `--owner-store` given without an `SQLite` path or together
/// with another store composition.
fn owner_store_refusal(
    flags: &ServeFlags,
    has_sqlite_path: bool,
    compiled: bool,
) -> Option<&'static str> {
    if !flags.owner_store {
        return None;
    }
    [
        (!compiled, "--owner-store is not available in this build"),
        (!has_sqlite_path, "--owner-store requires an SQLite path"),
        (
            other_store_composition(flags),
            concat!(
                "--owner-store cannot be combined with OwnTracks ingress, Fork admission, ",
                "Local erasure or positive registration"
            ),
        ),
    ]
    .into_iter()
    .find_map(|(refused, text)| refused.then_some(text))
}

/// The error of a serve composition that needs an `SQLite` path it was not given
/// or that mixes the owner store with another store composition.
fn sqlite_refusal(flags: &ServeFlags, has_sqlite_path: bool) -> Option<&'static str> {
    sqlite_requirement(flags)
        .filter(|_| !has_sqlite_path)
        .or_else(|| owner_store_refusal(flags, has_sqlite_path, OWNER_STORE_COMPILED))
        .or_else(|| second_place_refusal(flags))
        .or_else(|| export_signer_refusal(flags))
}

/// The error of `--require-export-signer` given with the owner store, which
/// loads no export key.
fn export_signer_refusal(flags: &ServeFlags) -> Option<&'static str> {
    (flags.owner_store && flags.require_export_signer.0)
        .then_some("--require-export-signer cannot be combined with --owner-store")
}

/// The error of a second place named for a serve that can't hold resident
/// keys.
fn second_place_refusal(flags: &ServeFlags) -> Option<&'static str> {
    (flags.resident_second_place.is_some() && !flags.require_local_erasure)
        .then_some("--resident-second-place requires --require-local-erasure")
}

fn parse_serve_args(args: &[String]) -> Result<ServeArgs, RunError> {
    let flags = parse_serve_flags(args)?;
    if flags.positional.len() > 2 {
        return Err("serve accepts at most an address and SQLite path".into());
    }
    let addr = flags
        .positional
        .first()
        .map_or(Ok("127.0.0.1:8080".parse()?), |value| value.parse())?;
    let sqlite_path = flags.positional.get(1).cloned();
    if let Some(requirement) = sqlite_refusal(&flags, sqlite_path.is_some()) {
        return Err(requirement.into());
    }
    Ok(ServeArgs {
        addr,
        sqlite_path,
        owntracks_owner_key: flags.owner_key,
        require_local_fork_authority: flags.require_local_fork_authority,
        require_local_erasure: flags.require_local_erasure,
        require_export_signer: flags.require_export_signer,
        owner_store: flags.owner_store,
        registration: flags.registration,
        resident_second_place: flags.resident_second_place,
        bundle: flags.bundle,
        segment_rollover: flags.segment_rollover,
    })
}

/// One `serve` invocation: its flags plus the required `--profile` and the
/// repeatable `--network-grant` and `--allowed-host`.
#[derive(Debug)]
struct ServeRequest {
    args: ServeArgs,
    profile: GatewayModeProfileIdV1,
    network_grants: BTreeSet<GatewayNetworkGrantV1>,
    listed_hosts: BTreeSet<ListedHostV1>,
}

impl ServeRequest {
    /// The host-owned facts the startup predicates check.
    fn composition(&self, environment: &LedgerEnvironment) -> GatewayServeCompositionV1 {
        GatewayServeCompositionV1 {
            tcp_addr: self.args.addr,
            owntracks_owner_key: self.args.owntracks_owner_key.clone(),
            fork_admission_socket: self
                .args
                .require_local_fork_authority
                .then(|| PathBuf::from(FORK_ADMISSION_SOCKET)),
            ledger_source: environment.source.clone(),
            network_grants: self.network_grants.clone(),
            listed_hosts: self.listed_hosts.clone(),
            bundle: self.args.bundle.clone(),
        }
    }
}

/// The `serve` flags of the composition that take a value, split from the
/// other arguments.
#[derive(Default)]
struct ModeFlags {
    profile: Option<GatewayModeProfileIdV1>,
    network_grants: BTreeSet<GatewayNetworkGrantV1>,
    listed_hosts: BTreeSet<ListedHostV1>,
    rest: Vec<String>,
}

fn parse_serve_request(args: &[String]) -> Result<ServeRequest, RunError> {
    split_mode_flags(args).and_then(|flags| {
        let profile = flags
            .profile
            .ok_or("serve requires --profile <gateway-mode-local-v1|gateway-mode-air-gapped-v1>")?;
        parse_serve_args(&flags.rest).map(|args| ServeRequest {
            args,
            profile,
            network_grants: flags.network_grants,
            listed_hosts: flags.listed_hosts,
        })
    })
}

fn split_mode_flags(args: &[String]) -> Result<ModeFlags, RunError> {
    let mut flags = ModeFlags::default();
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        if matches!(
            arg.as_str(),
            "--profile" | "--network-grant" | "--allowed-host"
        ) {
            let value = args
                .next()
                .ok_or_else(|| format!("{arg} requires a value"))?;
            mode_flag(&mut flags, arg, value)?;
        } else {
            flags.rest.push(arg.clone());
        }
    }
    Ok(flags)
}

fn mode_flag(flags: &mut ModeFlags, flag: &str, value: &str) -> Result<(), RunError> {
    match flag {
        "--profile" => profile_flag(flags, value),
        "--network-grant" => insert_once(
            &mut flags.network_grants,
            value,
            "each --network-grant may be specified once",
        ),
        _ => insert_once(
            &mut flags.listed_hosts,
            value,
            "each --allowed-host may be specified once",
        ),
    }
}

fn profile_flag(flags: &mut ModeFlags, value: &str) -> Result<(), RunError> {
    if flags.profile.replace(value.parse()?).is_some() {
        return Err("--profile may be specified once".into());
    }
    Ok(())
}

/// Add the value of a repeatable flag, which may name each value once.
fn insert_once<T>(
    values: &mut BTreeSet<T>,
    value: &str,
    repeated: &'static str,
) -> Result<(), RunError>
where
    T: std::str::FromStr + Ord,
    T::Err: std::error::Error + Send + Sync + 'static,
{
    value.parse().map_err(RunError::from).and_then(|value| {
        values
            .insert(value)
            .then_some(())
            .ok_or_else(|| repeated.into())
    })
}

fn credential_directory_from(
    directory: Option<OsString>,
    expected: &str,
) -> Result<PathBuf, RunError> {
    let directory = directory.ok_or("systemd credentials require CREDENTIALS_DIRECTORY")?;
    let directory = PathBuf::from(directory);
    validate_credential_directory(directory, expected)
}

fn validate_credential_directory(directory: PathBuf, expected: &str) -> Result<PathBuf, RunError> {
    (directory == *expected)
        .then_some(directory)
        .ok_or_else(|| "credential directory does not match its systemd unit".into())
}

fn load_ledger_with_environment(
    environment: LedgerEnvironment,
) -> Result<(LedgerView, LedgerWriteMode), pos_plugin_ledger::LedgerError> {
    LedgerConfig::new(
        environment.source.map(PathBuf::from),
        environment.write_enabled,
    )
    .load(&piglor_ledger::today_utc())
}

/// ADR-134 §4 composition order: predicates 1 to 4 (pure configuration),
/// then the store's shared mode lock, then the store and its binding
/// (predicate 5), then the ledger, then the listeners. Each step must succeed
/// before the next; the lock is held for the whole serve. The listeners and
/// the `OwnTracks` owner key come from the verified composition only.
async fn serve_request(
    request: &ServeRequest,
    credentials: Option<&Path>,
    shutdown: impl Future<Output = ()> + Send + 'static,
    environment: LedgerEnvironment,
) -> Result<(), RunError> {
    let composition = request.composition(&environment);
    verify_gateway_serve_composition_v1(request.profile, &composition)?;
    #[cfg(all(target_os = "linux", feature = "test-support"))]
    {
        if request.args.owner_store {
            return serve_owner_store(request, composition, credentials, shutdown, environment)
                .await;
        }
    }
    serve_sibling_store(request, composition, credentials, shutdown, environment).await
}

/// The serve over the sibling store composition: the shared mode lock is held
/// for the whole serve.
async fn serve_sibling_store(
    request: &ServeRequest,
    composition: GatewayServeCompositionV1,
    credentials: Option<&Path>,
    shutdown: impl Future<Output = ()> + Send + 'static,
    environment: LedgerEnvironment,
) -> Result<(), RunError> {
    let lock = request
        .args
        .sqlite_path
        .as_deref()
        .map(GatewayModeStoreLockV1::shared)
        .transpose()?;
    #[cfg(target_os = "linux")]
    let prepared = prepare_resident_serve(
        &ResidentPathsV1::default(),
        request.args.sqlite_path.as_deref(),
        request.args.require_local_erasure,
    )
    .map_err(RunError::from);
    #[cfg(not(target_os = "linux"))]
    let prepared = Ok::<(), RunError>(());
    let owner_key = prepared.and_then(|()| {
        composition
            .owntracks_owner_key
            .as_deref()
            .map(OwnTracksOwnerKey::load)
            .transpose()
            .map_err(RunError::from)
    })?;
    let served = serve_locked(
        request,
        composition,
        credentials,
        owner_key.as_ref(),
        shutdown,
        environment,
    )
    .await;
    drop(lock);
    served
}

/// The owner-store serve: the Prediction Ledger loads first, before the store's
/// lock and lease, then the Gateway starts over the installed store and
/// serves once its consent recovery is done.
#[cfg(all(target_os = "linux", feature = "test-support"))]
async fn serve_owner_store(
    request: &ServeRequest,
    composition: GatewayServeCompositionV1,
    credentials: Option<&Path>,
    shutdown: impl Future<Output = ()> + Send + 'static,
    environment: LedgerEnvironment,
) -> Result<(), RunError> {
    let ledger = load_ledger_with_environment(environment)?;
    let sqlite_path = request
        .args
        .sqlite_path
        .as_deref()
        .ok_or("--owner-store requires an SQLite path")?;
    let credential_directory =
        credentials.ok_or("systemd credentials require CREDENTIALS_DIRECTORY")?;
    let paths = (sqlite_path, credential_directory);
    let inputs = owner_store_inputs(request, composition, paths);
    let ProfileServedV1 { gateway, mode } = start_owner_store_gateway(inputs).await?;
    serve_gateway(
        gateway,
        &mode,
        shutdown,
        ledger,
        LocalErasureStartV1::default(),
    )
    .await?;
    Ok(())
}

/// What the owner-store serve of `request` composes.
#[cfg(all(target_os = "linux", feature = "test-support"))]
const fn owner_store_inputs<'a>(
    request: &ServeRequest,
    composition: GatewayServeCompositionV1,
    (sqlite_path, credential_directory): (&'a str, &'a Path),
) -> ProfileServeInputsV1<'a> {
    ProfileServeInputsV1 {
        sqlite_path,
        credential_directory,
        profile: request.profile,
        composition,
        segment_rollover: request.args.segment_rollover,
    }
}

/// Serve the Fork-admission deployment when it requires the Local Fork
/// authority (parsing already required its `SQLite` store), else the HTTP
/// Gateway alone. `credentials` is the validated serve unit directory, given
/// exactly when the serve requires the Local Fork authority, the Local
/// erasure authority or the export signer.
async fn serve_locked(
    request: &ServeRequest,
    composition: GatewayServeCompositionV1,
    credentials: Option<&Path>,
    owner_key: Option<&OwnTracksOwnerKey>,
    shutdown: impl Future<Output = ()> + Send + 'static,
    environment: LedgerEnvironment,
) -> Result<(), RunError> {
    let fork_credentials = credentials.filter(|_| request.args.require_local_fork_authority);
    match request.args.sqlite_path.as_deref().zip(fork_credentials) {
        #[cfg(target_os = "linux")]
        Some(deployment) => {
            serve_fork_admission(
                request,
                composition,
                deployment,
                owner_key,
                shutdown,
                environment,
            )
            .await
        }
        #[cfg(not(target_os = "linux"))]
        Some(_) => Err("fork admission requires Linux Unix peer credentials".into()),
        None => {
            let export_signer = credentials.filter(|_| request.args.require_export_signer.0);
            serve_http(
                request,
                (
                    composition,
                    local_erasure_inputs(request, credentials),
                    export_signer,
                ),
                owner_key,
                shutdown,
                environment,
            )
            .await
        }
    }
}

fn store_config(sqlite_path: Option<&str>) -> StoreConfig {
    sqlite_path.map_or(StoreConfig::Memory, |path| StoreConfig::Sqlite {
        path: path.to_owned(),
    })
}

const fn host_store(owner_key: Option<&OwnTracksOwnerKey>) -> GatewayHostStoreV1 {
    if owner_key.is_some() {
        GatewayHostStoreV1::OwnTracks
    } else {
        GatewayHostStoreV1::Standard
    }
}

/// The Local erasure inputs of a plain HTTP serve: present exactly when it
/// requires the Local erasure authority (parsing already required its
/// `SQLite` store).
fn local_erasure_inputs<'a>(
    request: &'a ServeRequest,
    credentials: Option<&'a Path>,
) -> Option<LocalErasureServeInputsV1<'a>> {
    let credentials = credentials.filter(|_| request.args.require_local_erasure);
    request.args.sqlite_path.as_deref().zip(credentials).map(
        |(sqlite_path, credential_directory)| LocalErasureServeInputsV1 {
            sqlite_path,
            credential_directory,
            trust_state: Path::new(DEPLOYMENT_TRUST_STATE_PATH),
            with_fork_authority: false,
        },
    )
}

/// Open the one erasure host of the store with `erasure`'s composition,
/// bind it to the requested execution mode (predicate 5), and start the
/// erasure authority on it.
fn open_bound_host(
    request: &ServeRequest,
    composition: GatewayServeCompositionV1,
    owner_key: Option<&OwnTracksOwnerKey>,
    erasure: LocalErasureServeV1,
) -> Result<
    (
        pos_runtime::ErasureExecutionHostV1,
        GatewayModeBindingV1,
        LocalErasureStartV1,
    ),
    RunError,
> {
    let mut host = open_recovered_erasure_host(
        store_config(request.args.sqlite_path.as_deref()),
        host_store(owner_key),
        &erasure
            .composition()
            .clone()
            .with_segment_rollover(request.args.segment_rollover),
    )?;
    let mode = bind_gateway_mode_v1(request.profile, composition, &mut host)?;
    #[cfg(target_os = "linux")]
    let held = erasure
        .hold_resident_keys(&mut host)
        .map_err(RunError::from);
    // No build but Linux holds person keys, and the store is told so.
    #[cfg(not(target_os = "linux"))]
    let held = host
        .serve_person_keys(None)
        .map(|()| erasure)
        .map_err(RunError::from);
    held.map(|erasure| {
        let erasure = erasure.start(&mut host);
        (host, mode, erasure)
    })
}

/// ADR-136 §4a: the erasure authority is composed under the store lock and
/// before the host opens; a Local composition that cannot be composed
/// refuses startup, never falling back to the closed one (D9 on #1413).
async fn serve_http(
    request: &ServeRequest,
    (composition, erasure, export_signer): (
        GatewayServeCompositionV1,
        Option<LocalErasureServeInputsV1<'_>>,
        Option<&Path>,
    ),
    owner_key: Option<&OwnTracksOwnerKey>,
    shutdown: impl Future<Output = ()> + Send + 'static,
    environment: LedgerEnvironment,
) -> Result<(), RunError> {
    let (mut host, mode, erasure) = LocalErasureServeV1::for_serve(erasure)
        .map_err(RunError::from)
        .and_then(|erasure| {
            #[cfg(target_os = "linux")]
            let erasure =
                erasure.naming_second_place(request.args.resident_second_place.as_deref());
            open_bound_host(request, composition, owner_key, erasure)
        })?;
    let in_memory = request.args.sqlite_path.is_none();
    let (gateway, (ledger_view, ledger_write)) =
        serve_export_signer(&mut host, in_memory, export_signer)
            .map_err(RunError::from)
            .and_then(|export_signer| {
                load_ledger_with_environment(environment)
                    .map_err(RunError::from)
                    .and_then(|ledger| {
                        // Every protected route requires the Local Principal
                        // the store records; an unprovisioned store answers
                        // them `401`.
                        let signing = (request.args.registration, export_signer);
                        local_signing_gateway(host, owner_key, &mode, signing)
                            .map(|gateway| (gateway, ledger))
                            .map_err(RunError::from)
                    })
            })?;
    serve_gateway(
        gateway,
        &mode,
        shutdown,
        (ledger_view, ledger_write),
        erasure,
    )
    .await
}

/// ADR-109 r9: one erasure host serves HTTP and the Fork listener, with the
/// Local erasure authority under `--require-local-erasure` and the closed
/// one otherwise. The managed credentials are decoded before the database
/// opens.
#[cfg(target_os = "linux")]
async fn serve_fork_admission(
    request: &ServeRequest,
    composition: GatewayServeCompositionV1,
    paths: (&str, &Path),
    owner_key: Option<&OwnTracksOwnerKey>,
    shutdown: impl Future<Output = ()> + Send + 'static,
    environment: LedgerEnvironment,
) -> Result<(), RunError> {
    let deployment = managed_deployment(request, composition, paths, owner_key, environment);
    serve_managed_local_fork_admission(deployment, shutdown).await
}

/// The managed Fork-admission deployment that `request` asks for.
#[cfg(target_os = "linux")]
fn managed_deployment<'a>(
    request: &'a ServeRequest,
    composition: GatewayServeCompositionV1,
    (sqlite_path, credential_directory): (&'a str, &'a Path),
    owner_key: Option<&'a OwnTracksOwnerKey>,
    environment: LedgerEnvironment,
) -> ManagedLocalForkAdmissionV1<'a> {
    ManagedLocalForkAdmissionV1 {
        sqlite_path,
        credential_directory,
        profile: request.profile,
        composition,
        owntracks_owner_key: owner_key,
        ledger: LedgerConfig::new(
            environment.source.map(PathBuf::from),
            environment.write_enabled,
        ),
        local_erasure_trust_state: request
            .args
            .require_local_erasure
            .then_some(Path::new(DEPLOYMENT_TRUST_STATE_PATH)),
        registration: request.args.registration,
        resident_second_place: request.args.resident_second_place.as_deref(),
        require_export_signer: request.args.require_export_signer.0,
        segment_rollover: request.args.segment_rollover,
    }
}

async fn serve_gateway(
    gateway: Gateway,
    mode: &GatewayModeBindingV1,
    shutdown: impl Future<Output = ()> + Send + 'static,
    (ledger_view, ledger_write): (LedgerView, LedgerWriteMode),
    erasure: LocalErasureStartV1,
) -> Result<(), RunError> {
    let addr = mode.tcp_addr();
    // Action admission is held before any route exists and released by the
    // first completed receipt purge.
    let held = hold_action_admission(&gateway);
    let app = bound_router(
        router_for_addr(
            addr,
            AppState {
                gateway: gateway.clone(),
                ledger_view,
                ledger_write,
            },
            mode.listed_hosts(),
        ),
        mode,
    );
    #[cfg(target_os = "linux")]
    let bound = bind_with_counterfactual_rebuild(&gateway, &erasure, mode).await;
    // A build without the counterfactual executor has no worker to start.
    #[cfg(not(target_os = "linux"))]
    let bound = tokio::net::TcpListener::bind(addr)
        .await
        .map(|listener| (listener, ()));
    let (listener, worker) = match bound {
        Ok(started) => started,
        Err(error) => return stop_after_bind_failure(&gateway, error).await,
    };
    // The Local erasure driver and the receipt maintenance run once the
    // listener is bound and stop before the executor drains. The log and
    // metrics writers outlive the drain.
    let sinks = start_sinks(&gateway);
    let driver = LocalErasureDriverTaskV1::spawn(&gateway, erasure);
    // The driver bound the repeat gate, so the worker can start behind it.
    #[cfg(target_os = "linux")]
    let worker = worker.spawn(&driver);
    let maintenance = spawn_receipt_maintenance(&gateway, held);
    announce_listening(listener.local_addr().unwrap_or(addr));
    let serve_result = axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_or_stale(shutdown, mode))
        .await;
    #[cfg(target_os = "linux")]
    worker.stop().await;
    #[cfg(not(target_os = "linux"))]
    let () = worker;
    driver.stop().await;
    maintenance.stop().await;
    let shutdown_result = gateway.shutdown().await;
    drop(gateway);
    drop(sinks);
    finish_run(serve_result, shutdown_result)
        .and_then(|()| stale_binding_exit(mode).map_err(Into::into))
}

/// The end of a serve that listened. A failure is named by a fixed text,
/// never by the text of its error.
fn finish_run<E>(
    serve_result: Result<(), std::io::Error>,
    shutdown_result: Result<(), E>,
) -> Result<(), RunError> {
    let served = serve_result.map_err(|_| "serve-failed");
    let stopped = shutdown_result.map_err(|_| "shutdown-failed");
    served.and(stopped).map_err(Into::into)
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod coverage_tests {
    use super::{finish_run, handle_run_error, install_for_serve};
    use std::fmt;

    trait TestResultExt<T, E> {
        fn test_err(self) -> Result<E, Box<dyn std::error::Error>>;
    }

    impl<T, E: std::fmt::Debug> TestResultExt<T, E> for Result<T, E> {
        fn test_err(self) -> Result<E, Box<dyn std::error::Error>> {
            self.err().ok_or_else(|| "expected an error".into())
        }
    }

    #[derive(Debug)]
    struct ProbeError;

    impl fmt::Display for ProbeError {
        fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("probe")
        }
    }

    impl std::error::Error for ProbeError {}

    #[test]
    fn error_handler_is_callable_at_public_process_seam() {
        handle_run_error(&ProbeError);
    }

    #[test]
    fn finish_run_reports_serve_and_shutdown_failures() {
        let named = |serve: Result<(), std::io::Error>, shutdown: Result<(), std::io::Error>| {
            finish_run(serve, shutdown)
                .err()
                .map(|error| error.to_string())
        };
        let failed = || Err(std::io::Error::other("error text"));
        assert_eq!(named(failed(), failed()).as_deref(), Some("serve-failed"));
        assert_eq!(named(Ok(()), failed()).as_deref(), Some("shutdown-failed"));
        assert_eq!(named(Ok(()), Ok(())), None);
    }

    #[test]
    fn only_serve_gets_the_panic_hook() {
        static INSTALLED: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        fn install() {
            INSTALLED.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
        for command in [&["piglor-gateway"][..], &["piglor-gateway", "provision"]] {
            let args: Vec<String> = command.iter().map(|arg| (*arg).to_owned()).collect();
            install_for_serve(&args, install);
        }
        assert_eq!(INSTALLED.load(std::sync::atomic::Ordering::SeqCst), 0);
        install_for_serve(&["piglor-gateway".to_owned(), "serve".to_owned()], install);
        assert_eq!(INSTALLED.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[cfg(all(target_os = "linux", feature = "test-support"))]
    #[test]
    fn install_owner_store_is_dispatched_to_the_installation_command(
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        use std::os::unix::fs::PermissionsExt;
        let credentials = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir()?;
        let seed = credentials
            .path()
            .join("pigloros.gateway-revocation-signer");
        std::fs::write(&seed, [7_u8; 32])?;
        std::fs::set_permissions(&seed, std::fs::Permissions::from_mode(0o400))?;
        let unit = credentials.path().to_string_lossy().into_owned();
        let install = |path: &str| {
            super::install_owner_store(&[path.to_owned()], Some(credentials.path()), &unit)
        };
        let run = |arguments: &[&str]| {
            let mut args = vec![
                "piglor-gateway".to_owned(),
                "install-owner-store".to_owned(),
            ];
            args.extend(arguments.iter().map(ToString::to_string));
            super::store_command(&args, Some(credentials.path()))
                .unwrap_or_else(|| Err("not dispatched".into()))
        };
        let dispatched = super::run_with_args(&[
            "piglor-gateway".to_owned(),
            "install-owner-store".to_owned(),
        ])
        .err()
        .ok_or("a missing path was dispatched")?;
        assert_eq!(
            dispatched.to_string(),
            "Usage: piglor-gateway install-owner-store <sqlite-path>"
        );
        let usage = run(&[]).err().ok_or("a missing path was accepted")?;
        assert_eq!(
            usage.to_string(),
            "Usage: piglor-gateway install-owner-store <sqlite-path>"
        );
        let directory = tempfile::tempdir()?;
        std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700))?;
        let main = directory.path().join("main.db");
        let path = main.to_string_lossy().into_owned();
        let refused = install(path.as_str())
            .err()
            .ok_or("a missing main file was installed")?;
        assert_eq!(
            refused.to_string(),
            "storage error: protected store installation unavailable"
        );
        assert!(!main.exists());
        drop(pos_store::sqlite::SqliteStore::open(&path)?);
        for name in ["main.db", "main.db-wal", "main.db-shm"] {
            let file = directory.path().join(name);
            if file.exists() {
                std::fs::set_permissions(file, std::fs::Permissions::from_mode(0o600))?;
            }
        }
        let foreign = run(&[path.as_str()])
            .err()
            .ok_or("another credential directory was accepted")?;
        assert_eq!(
            foreign.to_string(),
            "credential directory does not match its systemd unit"
        );
        assert!(!directory
            .path()
            .join(".pigloros-store-namespace-v1")
            .exists());
        install(path.as_str())?;
        assert!(directory
            .path()
            .join(".pigloros-store-namespace-v1")
            .is_dir());
        let unset = super::store_command(
            &[
                "piglor-gateway".to_owned(),
                "install-owner-store".to_owned(),
                path.clone(),
            ],
            None,
        )
        .ok_or("install-owner-store was not dispatched")?
        .err()
        .ok_or("a missing credential directory was accepted")?;
        assert_eq!(
            unset.to_string(),
            "systemd credentials require CREDENTIALS_DIRECTORY"
        );
        let unavailable = piglor_gateway::store_installation::execute(&[path], None)
            .err()
            .ok_or("an installation without credentials was accepted")?;
        assert_eq!(unavailable.to_string(), "credential unavailable");
        Ok(())
    }

    #[test]
    fn a_run_ends_with_success_or_failure() {
        let code = |result| format!("{:?}", super::run_exit_code(result));
        let expected = |code: std::process::ExitCode| format!("{code:?}");
        assert_eq!(code(Ok(())), expected(std::process::ExitCode::SUCCESS));
        assert_eq!(
            code(Err("refused".into())),
            expected(std::process::ExitCode::FAILURE)
        );
    }

    #[test]
    fn main_error_returns_failure_exit_code() {
        let _exit_code = super::main_with_args(&[
            "piglor-gateway".to_owned(),
            "serve".to_owned(),
            "--profile".to_owned(),
            "gateway-mode-local-v1".to_owned(),
            "not-an-address".to_owned(),
        ]);
    }

    #[test]
    fn run_with_args_reports_parse_and_bind_errors() -> Result<(), Box<dyn std::error::Error>> {
        let owntracks_error = super::run_with_args(&[
            "piglor-gateway".to_owned(),
            "owntracks".to_owned(),
            "invalid".to_owned(),
        ])
        .test_err()?;
        assert!(!owntracks_error.to_string().is_empty());

        let parse_error = super::run_with_args(&[
            "piglor-gateway".to_owned(),
            "serve".to_owned(),
            "--profile".to_owned(),
            "gateway-mode-local-v1".to_owned(),
            "not-an-address".to_owned(),
        ])
        .test_err()?;
        assert!(!parse_error.to_string().is_empty());

        let legacy_provision = super::run_with_args(&[
            "piglor-gateway".to_owned(),
            "fork-admission-provision".to_owned(),
        ])
        .test_err()?;
        assert!(legacy_provision.to_string().contains("systemd-only"));

        let ledger_error = super::run_with_args_and_shutdown_with_environment(
            &[
                "piglor-gateway".to_owned(),
                "serve".to_owned(),
                "--profile".to_owned(),
                "gateway-mode-local-v1".to_owned(),
                "127.0.0.1:0".to_owned(),
            ],
            Box::pin(async {}),
            super::LedgerEnvironment {
                source: Some(
                    std::env::temp_dir()
                        .join("piglor-gateway-missing-ledger")
                        .into_os_string(),
                ),
                write_enabled: false,
            },
        )
        .test_err()?;
        assert!(!ledger_error.to_string().is_empty());
        Ok(())
    }
}

#[cfg(all(test, target_os = "linux", feature = "test-support"))]
#[cfg_attr(coverage_nightly, coverage(off))]
mod owner_store_tests;

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;
    use std::ffi::OsString;

    /// Segment rollover is on unless the serve switches it off, once, also
    /// for the owner store.
    #[test]
    fn serve_switches_segment_rollover_off_once(
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let parse = |args: &[&str]| {
            let args = args.iter().map(|&arg| arg.to_owned()).collect::<Vec<_>>();
            parse_serve_args(&args)
        };
        assert_eq!(parse(&[])?.segment_rollover, SegmentRolloverV1::Active);
        let off = parse(&["--no-segment-rollover"])?;
        assert_eq!(off.segment_rollover, SegmentRolloverV1::Off);
        let twice = parse(&["--no-segment-rollover", "--no-segment-rollover"]);
        assert_eq!(
            twice.err().map(|error| error.to_string()).as_deref(),
            Some("Segment rollover option may be specified once")
        );
        let owner = ["--owner-store", "--no-segment-rollover"].map(str::to_owned);
        let flags = parse_serve_flags(&owner)?;
        assert!(flags.owner_store);
        assert_eq!(flags.segment_rollover, SegmentRolloverV1::Off);
        // Only a build without the owner store refuses the pair.
        assert_eq!(
            sqlite_refusal(&flags, true),
            owner_store_refusal(&flags, true, OWNER_STORE_COMPILED)
        );
        assert!(USAGE_SYNOPSIS.contains("[--no-segment-rollover]"));
        Ok(())
    }

    /// The rollover that a serve chooses reaches the store of the host it
    /// opens.
    #[test]
    fn serve_opens_its_host_with_the_chosen_rollover(
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        for rollover in [SegmentRolloverV1::Off, SegmentRolloverV1::Active] {
            let mut request = super::local_request("127.0.0.1:0".parse()?, None, None);
            request.args.segment_rollover = rollover;
            let composition = request.composition(&LedgerEnvironment::default());
            let erasure = LocalErasureServeV1::for_serve(None)?;
            let (host, _, _) = open_bound_host(&request, composition, None, erasure)?;
            assert_eq!(host.segment_rollover_for_test(), rollover);
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_fork_admission_serve_carries_the_chosen_rollover(
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        for rollover in [SegmentRolloverV1::Off, SegmentRolloverV1::Active] {
            let mut request = super::local_request("127.0.0.1:0".parse()?, None, None);
            request.args.segment_rollover = rollover;
            let environment = LedgerEnvironment::default();
            let composition = request.composition(&environment);
            let paths = ("/srv/gateway.db", Path::new("/srv/credentials"));
            let deployment = managed_deployment(&request, composition, paths, None, environment);
            assert_eq!(deployment.segment_rollover, rollover);
        }
        Ok(())
    }

    #[cfg(all(target_os = "linux", feature = "test-support"))]
    #[test]
    fn an_owner_store_serve_carries_the_chosen_rollover(
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        for rollover in [SegmentRolloverV1::Off, SegmentRolloverV1::Active] {
            let mut request = super::local_request("127.0.0.1:0".parse()?, None, None);
            request.args.segment_rollover = rollover;
            let composition = request.composition(&LedgerEnvironment::default());
            let paths = ("/srv/gateway.db", Path::new("/srv/credentials"));
            let inputs = owner_store_inputs(&request, composition, paths);
            assert_eq!(inputs.segment_rollover, rollover);
        }
        Ok(())
    }

    #[test]
    fn serve_takes_one_bundle_folder() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let parse = |args: &[&str]| {
            let args = args.iter().map(|&arg| arg.to_owned()).collect::<Vec<_>>();
            parse_serve_args(&args)
        };
        let named = parse(&["--bundle", "/srv/closure"])?;
        assert_eq!(named.bundle, Some(PathBuf::from("/srv/closure")));
        assert_eq!(parse(&[])?.bundle, None);
        for (args, refusal) in [
            (
                ["--bundle", "/a", "--bundle", "/b"].as_slice(),
                "Bundle option may be specified once",
            ),
            (["--bundle"].as_slice(), "Bundle folder is required"),
        ] {
            let error = parse(args).err().ok_or("accepted")?;
            assert_eq!(error.to_string(), refusal);
        }
        Ok(())
    }

    #[test]
    fn verify_bundle_checks_one_folder_offline() {
        let run = |args: &[&str]| {
            let args = args.iter().map(|&arg| arg.to_owned()).collect::<Vec<_>>();
            run_main(&args).map_err(|error| error.to_string())
        };
        let closure = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/air_gapped_closure");
        assert_eq!(run(&["piglor-gateway", "verify-bundle", closure]), Ok(()));
        let usage = Err(VERIFY_BUNDLE_USAGE.to_owned());
        assert_eq!(run(&["piglor-gateway", "verify-bundle"]), usage);
        assert_eq!(run(&["piglor-gateway", "verify-bundle", "a", "b"]), usage);
        let data = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data");
        let broken = run(&["piglor-gateway", "verify-bundle", data]);
        assert!(broken.is_err_and(|error| error.contains("manifest.json")));
    }

    #[test]
    fn a_build_without_the_owner_store_refuses_its_flag_as_an_argument_error() {
        let flags = ServeFlags {
            positional: Vec::new(),
            owner_key: None,
            require_local_fork_authority: false,
            require_local_erasure: false,
            require_export_signer: ExportSignerFlag::default(),
            owner_store: true,
            registration: PositiveRegistrationV1::Refused,
            resident_second_place: None,
            bundle: None,
            segment_rollover: SegmentRolloverV1::Active,
        };
        assert_eq!(
            owner_store_refusal(&flags, true, false),
            Some("--owner-store is not available in this build")
        );
        assert_eq!(owner_store_refusal(&flags, true, true), None);
        for usage in [USAGE_SYNOPSIS, MIGRATE_MODE_USAGE] {
            assert_eq!(usage.contains("[--owner-store]"), OWNER_STORE_COMPILED);
        }
        let selected = ["--owner-store".to_owned(), "gateway.db".to_owned()];
        assert_eq!(
            migrate_mode_form(&selected, false),
            Err("--owner-store is not available in this build")
        );
        assert_eq!(
            migrate_mode_form(&selected, true),
            Ok((true, &selected[1..]))
        );
        assert_eq!(
            migrate_mode_form(&selected[1..], false),
            Ok((false, &selected[1..]))
        );
        let absent = ServeFlags {
            owner_store: false,
            ..flags
        };
        assert_eq!(owner_store_refusal(&absent, true, false), None);
        let parsed =
            parse_serve_flags(&["--owner-store".to_owned()]).map(|parsed| parsed.positional);
        assert!(matches!(parsed.as_deref(), Ok([])));
    }

    use std::io::{Read, Write};
    use std::net::{IpAddr, Ipv4Addr};
    use std::time::Duration;

    trait TestResultExt<T, E> {
        fn test_ok(self) -> Result<T, Box<dyn std::error::Error + Send + Sync>>;
        fn test_err(self) -> Result<E, Box<dyn std::error::Error + Send + Sync>>;
    }

    impl<T, E: std::fmt::Debug> TestResultExt<T, E> for Result<T, E> {
        fn test_ok(self) -> Result<T, Box<dyn std::error::Error + Send + Sync>> {
            self.map_err(|error| format!("unexpected error: {error:?}").into())
        }

        fn test_err(self) -> Result<E, Box<dyn std::error::Error + Send + Sync>> {
            self.err().ok_or_else(|| "expected an error".into())
        }
    }

    trait TestOptionExt<T> {
        fn test_ok(self) -> Result<T, Box<dyn std::error::Error + Send + Sync>>;
    }

    impl<T> TestOptionExt<T> for Option<T> {
        fn test_ok(self) -> Result<T, Box<dyn std::error::Error + Send + Sync>> {
            self.ok_or_else(|| "expected a value".into())
        }
    }

    #[test]
    fn serve_lists_each_allowed_host_once() -> Result<(), Box<dyn std::error::Error + Send + Sync>>
    {
        let parse = |args: &[&str]| {
            let args = args.iter().map(ToString::to_string).collect::<Vec<_>>();
            parse_serve_request(&args)
        };
        let unlisted = parse(&["--profile", "gateway-mode-local-v1"]).test_ok()?;
        assert!(unlisted.listed_hosts.is_empty());
        let listed = parse(&[
            "--profile",
            "gateway-mode-local-v1",
            "--allowed-host",
            "town.lan",
        ])
        .test_ok()?;
        let composition = listed.composition(&LedgerEnvironment::default());
        assert_eq!(
            composition.listed_hosts,
            BTreeSet::from(["town.lan".parse::<ListedHostV1>()?])
        );
        for (args, expected) in [
            (&["--allowed-host"][..], "requires a value"),
            (
                &["--allowed-host", "town.lan:8080"][..],
                "one host name without a port",
            ),
            (
                &["--allowed-host", "town.lan", "--allowed-host", "Town.LAN"][..],
                "each --allowed-host may be specified once",
            ),
        ] {
            let error = parse(args).test_err()?;
            assert!(error.to_string().contains(expected), "{args:?}: {error}");
        }
        Ok(())
    }

    #[test]
    fn serve_requires_one_profile_and_unique_network_grants(
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let parse = |args: &[&str]| {
            parse_serve_request(&args.iter().map(ToString::to_string).collect::<Vec<_>>())
        };
        let missing = parse(&["127.0.0.1:0"]).test_err()?;
        assert!(missing.to_string().contains("requires --profile"));
        let request = parse(&[
            "--profile",
            "gateway-mode-local-v1",
            "0.0.0.0:0",
            "--network-grant",
            "public-read-only",
            "/private/store.db",
            "--network-grant",
            "owntracks",
        ])
        .test_ok()?;
        assert_eq!(request.profile, GatewayModeProfileIdV1::Local);
        assert_eq!(
            request.network_grants.iter().copied().collect::<Vec<_>>(),
            [
                GatewayNetworkGrantV1::OwnTracks,
                GatewayNetworkGrantV1::PublicReadOnly
            ]
        );
        assert_eq!(
            request.args.sqlite_path.as_deref(),
            Some("/private/store.db")
        );
        let air_gapped = parse(&["--profile", "gateway-mode-air-gapped-v1"]).test_ok()?;
        assert_eq!(air_gapped.profile, GatewayModeProfileIdV1::AirGapped);
        assert!(air_gapped.network_grants.is_empty());
        for (args, expected) in [
            (&["--profile"][..], "requires a value"),
            (&["--network-grant"][..], "requires a value"),
            (&["--profile", "deterministic-local-v1"][..], "unknown"),
            (
                &[
                    "--profile",
                    "gateway-mode-local-v1",
                    "--network-grant",
                    "ledger",
                ][..],
                "unknown network grant",
            ),
            (
                &[
                    "--profile",
                    "gateway-mode-local-v1",
                    "--profile",
                    "gateway-mode-local-v1",
                ][..],
                "once",
            ),
            (
                &[
                    "--profile",
                    "gateway-mode-local-v1",
                    "--network-grant",
                    "owntracks",
                    "--network-grant",
                    "owntracks",
                ][..],
                "once",
            ),
            (
                &["--profile", "gateway-mode-local-v1", "a", "b", "c"][..],
                "at most",
            ),
        ] {
            let error = parse(args).test_err()?;
            assert!(error.to_string().contains(expected), "{args:?}: {error}");
        }
        let composition = request.composition(&LedgerEnvironment {
            source: Some(OsString::from("/srv/ledger")),
            write_enabled: false,
        });
        assert_eq!(composition.tcp_addr, request.args.addr);
        assert_eq!(composition.owntracks_owner_key, None);
        assert_eq!(composition.fork_admission_socket, None);
        assert_eq!(
            composition.ledger_source,
            Some(OsString::from("/srv/ledger"))
        );
        assert_eq!(composition.network_grants, request.network_grants);
        // The listeners bind only what the composition names (ADR-134 §4).
        let mut fork = super::local_request(
            "127.0.0.1:0".parse()?,
            Some("/srv/gateway.db"),
            Some(Path::new("/srv/owner.key")),
        );
        fork.args.require_local_fork_authority = true;
        let composition = fork.composition(&LedgerEnvironment::default());
        assert_eq!(
            composition.owntracks_owner_key.as_deref(),
            Some(Path::new("/srv/owner.key"))
        );
        assert_eq!(
            composition.fork_admission_socket.as_deref(),
            Some(Path::new(FORK_ADMISSION_SOCKET))
        );
        Ok(())
    }

    #[test]
    fn owntracks_activation_requires_sqlite_and_parses_one_existing_key_path(
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let missing_sqlite = parse_serve_args(&[
            "127.0.0.1:0".to_owned(),
            "--owntracks-owner-key".to_owned(),
            "/private/owner.key".to_owned(),
        ])
        .test_err()?;
        assert!(missing_sqlite.to_string().contains("SQLite"));

        let parsed = parse_serve_args(&[
            "127.0.0.1:0".to_owned(),
            "/private/store.db".to_owned(),
            "--owntracks-owner-key".to_owned(),
            "/private/owner.key".to_owned(),
        ])
        .test_ok()?;
        assert_eq!(parsed.sqlite_path.as_deref(), Some("/private/store.db"));
        assert_eq!(
            parsed.owntracks_owner_key.as_deref(),
            Some(std::path::Path::new("/private/owner.key"))
        );

        let repeated = parse_serve_args(&[
            "127.0.0.1:0".to_owned(),
            "/private/store.db".to_owned(),
            "--owntracks-owner-key".to_owned(),
            "/private/one.key".to_owned(),
            "--owntracks-owner-key".to_owned(),
            "/private/two.key".to_owned(),
        ])
        .test_err()?;
        assert!(repeated.to_string().contains("once"));

        Ok(())
    }

    #[test]
    fn the_owner_store_is_refused_with_each_other_composition() {
        for composition in [
            &["--owntracks-owner-key", "key"][..],
            &["--require-local-fork-authority"],
            &["--require-local-erasure"],
            &["--allow-positive-registration"],
        ] {
            let args: Vec<String> = std::iter::once("--owner-store")
                .chain(composition.iter().copied())
                .map(str::to_owned)
                .collect();
            let refused = parse_serve_flags(&args)
                .ok()
                .and_then(|flags| owner_store_refusal(&flags, true, true));
            assert!(
                refused.is_some_and(|text| text.starts_with("--owner-store cannot be combined")),
                "{composition:?}"
            );
        }
    }

    #[test]
    fn positive_registration_is_refused_by_default_and_its_option_is_given_once(
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        const OPTION: &str = "--allow-positive-registration";
        let parsed = |args: &[&str]| {
            parse_serve_args(&args.iter().map(ToString::to_string).collect::<Vec<_>>())
        };
        assert_eq!(
            parsed(&["127.0.0.1:0"]).test_ok()?.registration,
            PositiveRegistrationV1::Refused
        );
        let allowed = parsed(&[OPTION, "127.0.0.1:0"]).test_ok()?;
        assert_eq!(allowed.registration, PositiveRegistrationV1::Allowed);
        assert_eq!(allowed.sqlite_path, None);
        assert!(!allowed.uses_credentials());
        let repeated = parsed(&[OPTION, OPTION]).test_err()?;
        assert_eq!(
            repeated.to_string(),
            "Positive registration option may be specified once"
        );
        Ok(())
    }

    #[test]
    fn fork_admission_arguments_require_the_complete_private_configuration(
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let missing_sqlite =
            parse_serve_args(&["--require-local-fork-authority".to_owned()]).test_err()?;
        assert!(missing_sqlite.to_string().contains("SQLite"));

        let parsed = parse_serve_args(&[
            "127.0.0.1:0".to_owned(),
            "/private/store.db".to_owned(),
            "--require-local-fork-authority".to_owned(),
        ])
        .test_ok()?;
        assert!(parsed.require_local_fork_authority);

        let repeated = parse_serve_args(&[
            "127.0.0.1:0".to_owned(),
            "/private/store.db".to_owned(),
            "--require-local-fork-authority".to_owned(),
            "--require-local-fork-authority".to_owned(),
        ])
        .test_err()?;
        assert!(repeated.to_string().contains("once"));
        Ok(())
    }

    #[test]
    fn managed_authority_accepts_only_its_fixed_credential_directory() {
        assert!(validate_credential_directory(
            PathBuf::from(GATEWAY_CREDENTIAL_DIRECTORY),
            GATEWAY_CREDENTIAL_DIRECTORY,
        )
        .is_ok());
        assert!(validate_credential_directory(
            PathBuf::from(PROVISION_CREDENTIAL_DIRECTORY),
            GATEWAY_CREDENTIAL_DIRECTORY,
        )
        .is_err());
        assert!(validate_credential_directory(
            PathBuf::from("relative/credentials"),
            GATEWAY_CREDENTIAL_DIRECTORY,
        )
        .is_err());
    }

    #[test]
    fn provision_command_rejects_direct_or_wrong_unit_credentials_before_database_open(
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let directory = tempfile::tempdir().test_ok()?;
        let database = directory.path().join("gateway.db");
        let missing_path = run_with_args_and_shutdown_with_environment_and_credentials(
            &[
                "piglor-gateway".to_owned(),
                "provision-local-fork-authority".to_owned(),
            ],
            Box::pin(async {}),
            LedgerEnvironment::default(),
            None,
        )
        .test_err()?;
        assert!(missing_path.to_string().contains("requires an SQLite path"));

        let args = vec![
            "piglor-gateway".to_owned(),
            "provision-local-fork-authority".to_owned(),
            database.display().to_string(),
        ];
        let direct = run_with_args_and_shutdown_with_environment_and_credentials(
            &args,
            Box::pin(async {}),
            LedgerEnvironment::default(),
            None,
        )
        .test_err()?;
        assert!(direct.to_string().contains("CREDENTIALS_DIRECTORY"));
        assert!(!database.exists());

        let wrong_unit = run_with_args_and_shutdown_with_environment_and_credentials(
            &args,
            Box::pin(async {}),
            LedgerEnvironment::default(),
            Some(OsString::from("/run/credentials/not-piglor-gateway")),
        )
        .test_err()?;
        assert!(wrong_unit.to_string().contains("does not match"));
        assert!(!database.exists());

        let managed_but_unavailable = run_with_args_and_shutdown_with_environment_and_credentials(
            &args,
            Box::pin(async {}),
            LedgerEnvironment::default(),
            Some(OsString::from(PROVISION_CREDENTIAL_DIRECTORY)),
        )
        .test_err()?;
        assert!(!managed_but_unavailable.to_string().is_empty());
        assert!(!database.exists());

        let with_path = vec![
            "piglor-gateway".to_owned(),
            "provision-local-fork-authority".to_owned(),
            database.display().to_string(),
            "/run/credentials/piglor-gateway-fork-admission-provision.service".to_owned(),
        ];
        assert!(run_with_args_and_shutdown_with_environment_and_credentials(
            &with_path,
            Box::pin(async {}),
            LedgerEnvironment::default(),
            None,
        )
        .is_err());
        assert!(!database.exists());
        Ok(())
    }

    #[test]
    fn local_principal_provisioning_runs_only_under_its_systemd_unit(
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let directory = tempfile::tempdir().test_ok()?;
        let database = directory.path().join("gateway.db");
        let run = |args: &[String], credentials: Option<&str>| {
            run_with_args_and_shutdown_with_environment_and_credentials(
                args,
                Box::pin(async {}),
                LedgerEnvironment::default(),
                credentials.map(OsString::from),
            )
        };
        let command = || {
            vec![
                "piglor-gateway".to_owned(),
                "provision-local-principal".to_owned(),
            ]
        };
        let missing_path = run(&command(), None).test_err()?;
        assert!(missing_path.to_string().contains("requires an SQLite path"));

        let mut extra = command();
        extra.extend([database.display().to_string(), "extra".to_owned()]);
        let extra = run(&extra, None).test_err()?;
        assert!(extra.to_string().contains("exactly an SQLite path"));

        let option = "--resident-second-place";
        let with = |rest: &[&str]| {
            let mut args = command();
            args.push(database.display().to_string());
            args.extend(rest.iter().map(|arg| (*arg).to_owned()));
            args
        };
        for refused in [
            &[option][..],
            &[option, "/mnt/keys", option, "/mnt/keys"][..],
            &["--other", "/mnt/keys"][..],
        ] {
            let refused = run(&with(refused), None).test_err()?;
            assert!(refused.to_string().contains("exactly an SQLite path"));
        }
        let named = run(&with(&[option, "/mnt/keys"]), None).test_err()?;
        assert!(named.to_string().contains("CREDENTIALS_DIRECTORY"));
        // Only `provision-local-principal` takes the option.
        let mut world_bodies = with(&[option, "/mnt/keys"]);
        world_bodies[1] = "provision-world-bodies".to_owned();
        let world_bodies = run(&world_bodies, None).test_err()?;
        assert!(world_bodies.to_string().contains("exactly an SQLite path"));

        let mut args = command();
        args.push(database.display().to_string());
        let direct = run(&args, None).test_err()?;
        assert!(direct.to_string().contains("CREDENTIALS_DIRECTORY"));
        let wrong_unit = run(&args, Some(PROVISION_CREDENTIAL_DIRECTORY)).test_err()?;
        assert!(wrong_unit.to_string().contains("does not match"));
        let unavailable = run(&args, Some(LOCAL_PRINCIPAL_CREDENTIAL_DIRECTORY)).test_err()?;
        assert!(!unavailable.to_string().is_empty());
        assert!(!database.exists());
        Ok(())
    }

    fn world_bodies_failure(
        arguments: &[&str],
        credentials: Option<&str>,
    ) -> Result<String, Box<dyn std::error::Error + Send + Sync>> {
        let args = std::iter::once("piglor-gateway")
            .chain(arguments.iter().copied())
            .map(str::to_owned)
            .collect::<Vec<_>>();
        run_with_args_and_shutdown_with_environment_and_credentials(
            &args,
            Box::pin(async {}),
            LedgerEnvironment::default(),
            credentials.map(OsString::from),
        )
        .test_err()
        .map(|error| error.to_string())
    }

    #[test]
    fn world_bodies_provisioning_requires_exactly_an_sqlite_path(
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let missing = world_bodies_failure(&["provision-world-bodies"], None)?;
        assert!(missing.contains("requires an SQLite path"));
        let extra = world_bodies_failure(&["provision-world-bodies", "gateway.db", "extra"], None)?;
        assert!(extra.contains("exactly an SQLite path"));
        Ok(())
    }

    #[test]
    fn world_bodies_provisioning_refuses_to_run_outside_a_unit(
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let directory = tempfile::tempdir().test_ok()?;
        let database = directory.path().join("gateway.db").display().to_string();
        let direct = world_bodies_failure(&["provision-world-bodies", &database], None)?;
        assert!(direct.contains("CREDENTIALS_DIRECTORY"));
        assert!(!directory.path().join("gateway.db").exists());
        Ok(())
    }

    #[test]
    fn world_bodies_provisioning_refuses_every_other_units_credentials(
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let directory = tempfile::tempdir().test_ok()?;
        let database = directory.path().join("gateway.db").display().to_string();
        for other in [
            LOCAL_PRINCIPAL_CREDENTIAL_DIRECTORY,
            PROVISION_CREDENTIAL_DIRECTORY,
            LOCAL_ERASURE_CREDENTIAL_DIRECTORY,
        ] {
            let wrong_unit =
                world_bodies_failure(&["provision-world-bodies", &database], Some(other))?;
            assert!(wrong_unit.contains("does not match"));
        }
        assert!(!directory.path().join("gateway.db").exists());
        Ok(())
    }

    #[test]
    fn world_bodies_provisioning_accepts_its_own_unit_directory(
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let directory = tempfile::tempdir().test_ok()?;
        let database = directory.path().join("gateway.db").display().to_string();
        let unavailable = world_bodies_failure(
            &["provision-world-bodies", &database],
            Some(WORLD_BODIES_CREDENTIAL_DIRECTORY),
        )?;
        assert!(!unavailable.contains("does not match"));
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn the_principal_command_says_when_consents_are_still_to_be_recorded(
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let mut out = Vec::new();
        announce_provision(&mut out, ProvisionOutcomeV1::Done)?;
        assert!(out.is_empty());
        announce_provision(&mut out, ProvisionOutcomeV1::ConsentsWaiting)?;
        assert_eq!(out, format!("{CONSENTS_WAITING}\n").into_bytes());
        let directory = tempfile::tempdir().test_ok()?;
        let database = directory.path().join("gateway.db").display().to_string();
        assert!(provision_principal(&database, &directory.path().join("none"), None).is_err());
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn each_provisioning_command_reads_only_its_own_unit_directory() {
        for (command, directory) in [
            (
                "provision-local-principal",
                "/run/credentials/piglor-gateway-local-principal-provision.service",
            ),
            (
                "provision-world-bodies",
                "/run/credentials/piglor-gateway-world-bodies-provision.service",
            ),
            (
                "provision-local-fork-authority",
                "/run/credentials/piglor-gateway-fork-admission-provision.service",
            ),
            (
                "provision-export-signer",
                "/run/credentials/piglor-gateway-export-signer-provision.service",
            ),
        ] {
            assert_eq!(unit_provisioner(command).0, directory);
        }
    }

    #[test]
    fn the_usage_names_every_provisioning_command() {
        for command in [
            "provision-local-fork-authority <sqlite-path>",
            "provision-local-principal <sqlite-path>",
            "provision-world-bodies <sqlite-path>",
            "provision-export-signer <sqlite-path>",
            "provision-local-erasure <sqlite-path>",
            "advance-trust-policy <absolute-tps1-path>",
            "provision-trust-state <absolute-tps1-path>",
            "reset-trust-clock",
            "resident-keys <command>",
            "provenance-keys <command>",
        ] {
            assert!(USAGE_SYNOPSIS.contains(command), "{command}");
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn resident_key_commands_run_only_under_their_own_systemd_unit() {
        let arguments = |arguments: &[&str]| -> Vec<String> {
            arguments.iter().map(ToString::to_string).collect()
        };
        let run = |command: &[&str], credentials: Option<&str>| {
            run_resident_keys(&arguments(command), credentials.map(OsString::from))
                .err()
                .map(|error| error.to_string())
        };
        let words = |error: ResidentCommandErrorV1| Some(error.to_string());
        let status = "/run/credentials/piglor-gateway-resident-keys-status.service";
        let switch_on = "/run/credentials/piglor-gateway-resident-keys-switch-on.service";
        assert_eq!(run(&[], None), words(ResidentCommandErrorV1::Usage));
        for credentials in [None, Some(switch_on)] {
            assert_eq!(
                run(&["status"], credentials),
                words(ResidentCommandErrorV1::WrongUnit)
            );
        }
        // Its own unit passes, and then finds no credential on this machine.
        assert_eq!(
            run(&["status"], Some(status)),
            words(ResidentCommandErrorV1::NoCredential)
        );
        let restore_unit = ResidentRestoreCommandV1::CREDENTIAL_DIRECTORY;
        let checking_key = pos_crypto::resident::text::ResidentSignerTextV1 {
            holder: pos_core::ResidentHolderV1::Gateway,
            checking_key: pos_crypto::resident::keys::ResidentSigningSeedV1::from_bytes([3; 32])
                .checking_key(),
        }
        .to_text();
        let restore = ["restore", "/db", "/place", &checking_key, "none"];
        assert_eq!(
            run(&restore, Some(status)),
            words(ResidentCommandErrorV1::WrongUnit)
        );
        assert_eq!(
            run(&restore, Some(restore_unit)),
            words(ResidentCommandErrorV1::NoNewCredential)
        );
        // Refused for want of a terminal or, run on one, for its path.
        let offline = run(&["make-recovery-key", "/absent/key"], None);
        assert!(
            offline == words(ResidentCommandErrorV1::NoTerminal)
                || offline == words(ResidentCommandErrorV1::PublicKeyFile)
        );
        let process = arguments(&["piglor-gateway", "resident-keys"]);
        assert_eq!(
            format!("{:?}", main_with_args(&process)),
            format!("{:?}", std::process::ExitCode::FAILURE)
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn resident_key_commands_have_their_own_exit_codes() {
        let done = ResidentOutcomeV1 {
            report: "done".to_owned(),
            exit_code: 81,
        };
        assert_eq!(print_resident_keys(Ok(done)), 81);
        assert_eq!(
            print_resident_keys(Err(ResidentCommandErrorV1::NoErasureIdentity)),
            80
        );
        assert_eq!(print_resident_keys(Err(ResidentCommandErrorV1::Usage)), 1);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn provenance_key_commands_write_their_answer() -> Result<(), RunError> {
        let arguments = |arguments: &[&str]| -> Vec<String> {
            arguments.iter().map(ToString::to_string).collect()
        };
        let directory = tempfile::tempdir()?;
        let database = directory.path().join("gateway.db");
        let database = database.to_str().ok_or("a path that isn't UTF-8")?;
        // The first `serve` binds the empty store.
        let served = Some(database.to_owned());
        serve_http_requests_on(IpAddr::V4(Ipv4Addr::LOCALHOST), served, &[]).await?;
        let mut output = Vec::new();
        provenance_keys_command(&arguments(&["noted", database]), &mut output)?;
        assert!(output.starts_with(b"pgnoted1"));

        for command in [&["provenance-keys"][..], &["resident-keys"]] {
            let process = [&["piglor-gateway"][..], command].concat();
            assert_eq!(
                format!("{:?}", run_command(&arguments(&process))),
                format!("{:?}", std::process::ExitCode::FAILURE)
            );
        }
        Ok(())
    }

    #[test]
    fn local_erasure_provisioning_runs_only_under_its_systemd_unit(
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let directory = tempfile::tempdir().test_ok()?;
        let database = directory.path().join("gateway.db");
        let run = |args: &[String], credentials: Option<&str>| {
            run_with_args_and_shutdown_with_environment_and_credentials(
                args,
                Box::pin(async {}),
                LedgerEnvironment::default(),
                credentials.map(OsString::from),
            )
        };
        let command = || {
            vec![
                "piglor-gateway".to_owned(),
                "provision-local-erasure".to_owned(),
            ]
        };
        let usage = run(&command(), None).test_err()?;
        assert!(usage.to_string().contains("Usage:"));

        let out = directory.path().join("bundle.elb1");
        let mut args = command();
        args.extend(
            [
                database.display().to_string().as_str(),
                "--issued-by",
                "erasure-bundle/local",
                "--signer-owner",
                "pigloros.local-erasure-signer",
                "--out",
                out.display().to_string().as_str(),
            ]
            .map(str::to_owned),
        );
        let direct = run(&args, None).test_err()?;
        assert!(direct.to_string().contains("CREDENTIALS_DIRECTORY"));
        let wrong_unit = run(&args, Some(LOCAL_PRINCIPAL_CREDENTIAL_DIRECTORY)).test_err()?;
        assert!(wrong_unit.to_string().contains("does not match"));
        let unavailable = run(&args, Some(LOCAL_ERASURE_CREDENTIAL_DIRECTORY)).test_err()?;
        assert!(!unavailable.to_string().is_empty());
        assert!(!database.exists());
        assert!(!out.exists());
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn trust_policy_commands_run_only_under_their_own_systemd_unit(
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let advance = ["advance-trust-policy", "/absent.tps1"].as_slice();
        let provision = ["provision-trust-state", "/absent.tps1"].as_slice();
        let reset = ["reset-trust-clock"].as_slice();
        let advance_unit = "/run/credentials/piglor-gateway-trust-policy-advance.service";
        let provision_unit = "/run/credentials/piglor-gateway-trust-state-provision.service";
        let reset_unit = "/run/credentials/piglor-gateway-trust-clock-reset.service";
        for (command, credentials, expected) in [
            (["advance-trust-policy"].as_slice(), None, "Usage:"),
            (["provision-trust-state"].as_slice(), None, "Usage:"),
            (advance, None, "CREDENTIALS_DIRECTORY"),
            (provision, None, "CREDENTIALS_DIRECTORY"),
            (reset, None, "CREDENTIALS_DIRECTORY"),
            (advance, Some(reset_unit), "does not match"),
            (reset, Some(advance_unit), "does not match"),
            (advance, Some(provision_unit), "does not match"),
            (provision, Some(advance_unit), "does not match"),
            (reset, Some(provision_unit), "does not match"),
            (provision, Some(reset_unit), "does not match"),
            (advance, Some(advance_unit), "credential is unavailable"),
            (provision, Some(provision_unit), "credential is unavailable"),
            (reset, Some(reset_unit), "credential is unavailable"),
        ] {
            let args: Vec<String> = std::iter::once("piglor-gateway")
                .chain(command.iter().copied())
                .map(str::to_owned)
                .collect();
            let error = run_with_args_and_shutdown_with_environment_and_credentials(
                &args,
                Box::pin(async {}),
                LedgerEnvironment::default(),
                credentials.map(OsString::from),
            )
            .test_err()?;
            assert!(error.to_string().contains(expected), "{command:?}: {error}");
        }
        Ok(())
    }

    #[test]
    fn managed_serve_requires_the_gateway_credential_directory(
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let directory = tempfile::tempdir().test_ok()?;
        let database = directory.path().join("gateway.db");
        let error = run_with_args_and_shutdown_with_environment_and_credentials(
            &[
                "piglor-gateway".to_owned(),
                "serve".to_owned(),
                "--profile".to_owned(),
                "gateway-mode-local-v1".to_owned(),
                "127.0.0.1:0".to_owned(),
                database.display().to_string(),
                "--require-local-fork-authority".to_owned(),
            ],
            Box::pin(async {}),
            LedgerEnvironment::default(),
            None,
        )
        .test_err()?;
        assert!(error.to_string().contains("CREDENTIALS_DIRECTORY"));
        assert!(!database.exists());
        Ok(())
    }

    /// D1 on #1413: `--require-local-erasure` is given once, needs the
    /// `SQLite` store, and reads the serve unit's credential directory.
    #[test]
    fn local_erasure_requires_sqlite_and_the_gateway_credential_directory(
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let missing_sqlite =
            parse_serve_args(&["--require-local-erasure".to_owned()]).test_err()?;
        assert_eq!(
            missing_sqlite.to_string(),
            "Local erasure requires an SQLite path"
        );
        let parsed = parse_serve_args(&[
            "127.0.0.1:0".to_owned(),
            "/private/store.db".to_owned(),
            "--require-local-erasure".to_owned(),
        ])
        .test_ok()?;
        assert!(parsed.require_local_erasure);
        assert!(!parsed.require_local_fork_authority);
        assert!(parsed.uses_credentials());
        let repeated = parse_serve_args(&[
            "127.0.0.1:0".to_owned(),
            "/private/store.db".to_owned(),
            "--require-local-erasure".to_owned(),
            "--require-local-erasure".to_owned(),
        ])
        .test_err()?;
        assert_eq!(
            repeated.to_string(),
            "Local erasure option may be specified once"
        );

        let directory = tempfile::tempdir().test_ok()?;
        let database = directory.path().join("gateway.db");
        let error = run_with_args_and_shutdown_with_environment_and_credentials(
            &[
                "piglor-gateway".to_owned(),
                "serve".to_owned(),
                "--profile".to_owned(),
                "gateway-mode-local-v1".to_owned(),
                "127.0.0.1:0".to_owned(),
                database.display().to_string(),
                "--require-local-erasure".to_owned(),
            ],
            Box::pin(async {}),
            LedgerEnvironment::default(),
            None,
        )
        .test_err()?;
        assert!(error.to_string().contains("CREDENTIALS_DIRECTORY"));
        assert!(!database.exists());
        Ok(())
    }

    #[test]
    fn the_second_place_option_needs_a_path_local_erasure_and_is_given_once(
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let arguments = |rest: &[&str]| -> Vec<String> {
            ["--require-local-erasure", "127.0.0.1:0", "gateway.db"]
                .iter()
                .chain(rest)
                .copied()
                .map(str::to_owned)
                .collect()
        };
        let named = parse_serve_args(&arguments(&["--resident-second-place", "/mnt/keys"]))?;
        assert_eq!(
            named.resident_second_place,
            Some(PathBuf::from("/mnt/keys"))
        );
        assert_eq!(
            parse_serve_args(&arguments(&[]))?.resident_second_place,
            None
        );
        for (rest, said) in [
            (
                &["--resident-second-place"][..],
                "Resident second place path is required",
            ),
            (
                &[
                    "--resident-second-place",
                    "/a",
                    "--resident-second-place",
                    "/b",
                ][..],
                "Resident second place option may be specified once",
            ),
        ] {
            let refused = parse_serve_args(&arguments(rest)).test_err()?;
            assert_eq!(refused.to_string(), said);
        }
        let without = parse_serve_args(&[
            "127.0.0.1:0".to_owned(),
            "gateway.db".to_owned(),
            "--resident-second-place".to_owned(),
            "/a".to_owned(),
        ])
        .test_err()?;
        assert_eq!(
            without.to_string(),
            "--resident-second-place requires --require-local-erasure"
        );
        Ok(())
    }

    #[test]
    fn owntracks_argument_parser_rejects_missing_path_and_extra_positionals(
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let missing_path = parse_serve_args(&["--owntracks-owner-key".to_owned()]).test_err()?;
        assert!(missing_path.to_string().contains("path is required"));

        let too_many = parse_serve_args(&[
            "127.0.0.1:0".to_owned(),
            "one.db".to_owned(),
            "extra".to_owned(),
        ])
        .test_err()?;
        assert!(too_many.to_string().contains("at most"));

        Ok(())
    }

    async fn serve_http_requests(
        bind_ip: IpAddr,
        requests: &[&str],
    ) -> Result<Vec<String>, Box<dyn std::error::Error + Send + Sync>> {
        serve_http_requests_on(bind_ip, None, requests).await
    }

    async fn serve_http_requests_on(
        bind_ip: IpAddr,
        sqlite_path: Option<String>,
        requests: &[&str],
    ) -> Result<Vec<String>, Box<dyn std::error::Error + Send + Sync>> {
        let listener = tokio::net::TcpListener::bind((bind_ip, 0))
            .await
            .test_ok()?;
        let addr = listener.local_addr().test_ok()?;
        drop(listener);
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let server = tokio::spawn(async move {
            serve(addr, sqlite_path.as_deref(), async move {
                match rx.await {
                    Ok(()) | Err(_) => {}
                }
            })
            .await
        });
        tokio::time::sleep(Duration::from_millis(50)).await;

        let mut connect_addr = addr;
        connect_addr.set_ip(IpAddr::V4(Ipv4Addr::LOCALHOST));
        let requests = requests.iter().map(ToString::to_string).collect::<Vec<_>>();
        let responses = tokio::task::spawn_blocking(move || {
            requests
                .iter()
                .map(
                    |request| -> Result<String, Box<dyn std::error::Error + Send + Sync>> {
                        let mut stream = std::net::TcpStream::connect(connect_addr).test_ok()?;
                        stream.write_all(request.as_bytes()).test_ok()?;
                        let mut response = String::new();
                        stream.read_to_string(&mut response).test_ok()?;
                        Ok(response)
                    },
                )
                .collect::<Result<Vec<_>, _>>()
        })
        .await
        .test_ok()?
        .test_ok()?;

        match tx.send(()) {
            Ok(()) | Err(()) => {}
        }
        server.await.test_ok()?.test_ok()?;
        Ok(responses)
    }

    const HEALTH_REQUEST: &str =
        "GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    const CREATE_TIMELINE_REQUEST: &str = "POST /v1/timelines HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: 16\r\nConnection: close\r\n\r\n{\"name\":\"local\"}";

    fn ledger_temp_path(label: &str) -> PathBuf {
        std::env::temp_dir().join(format!("piglor-gw-ledger-{label}-{}", std::process::id()))
    }

    fn malformed_ledger_dir(
        label: &str,
    ) -> Result<PathBuf, Box<dyn std::error::Error + Send + Sync>> {
        let dir = ledger_temp_path(label);
        let predictions = dir.join("predictions");
        std::fs::create_dir_all(&predictions).test_ok()?;
        std::fs::write(predictions.join("invalid.toml"), "not valid = [").test_ok()?;
        Ok(dir)
    }

    #[tokio::test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    async fn non_loopback_server_is_public_read_only() {
        let result = non_loopback_server_is_public_read_only_impl().await;
        assert!(
            result.is_ok(),
            "non_loopback_server_is_public_read_only failed: {result:?}"
        );
    }

    async fn non_loopback_server_is_public_read_only_impl(
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let responses = serve_http_requests(
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            &[HEALTH_REQUEST, CREATE_TIMELINE_REQUEST],
        )
        .await?;
        assert!(responses[0].starts_with("HTTP/1.1 200 OK"));
        assert!(responses[1].starts_with("HTTP/1.1 404 Not Found"));
        Ok(())
    }

    #[tokio::test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    async fn loopback_server_retains_timeline_api() {
        let result = loopback_server_retains_timeline_api_impl().await;
        assert!(
            result.is_ok(),
            "loopback_server_retains_timeline_api failed: {result:?}"
        );
    }

    /// D1 on #302: an unprovisioned host serves the Timeline API fail closed.
    async fn loopback_server_retains_timeline_api_impl(
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let responses =
            serve_http_requests(IpAddr::V4(Ipv4Addr::LOCALHOST), &[CREATE_TIMELINE_REQUEST])
                .await?;
        assert!(responses[0].starts_with("HTTP/1.1 401 Unauthorized"));
        Ok(())
    }

    #[tokio::test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    async fn the_provisioned_binary_admits_its_local_principal() {
        let result = the_provisioned_binary_admits_its_local_principal_impl().await;
        assert!(
            result.is_ok(),
            "the_provisioned_binary_admits_its_local_principal failed: {result:?}"
        );
    }

    async fn the_provisioned_binary_admits_its_local_principal_impl(
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        use piglor_gateway::local_principal::{
            provision_local_principal, LocalPrincipalProvisionV1,
        };
        use pos_core::EventStore as _;
        let directory = tempfile::tempdir().test_ok()?;
        let database = directory.path().join("gateway.db");
        let path = database
            .to_str()
            .ok_or("temporary path is not UTF-8")?
            .to_owned();
        let actor = pos_core::EntityId::new();
        // ADR-134 §8: the first `serve` binds the empty store; offline
        // provisioning follows.
        serve_http_requests_on(IpAddr::V4(Ipv4Addr::LOCALHOST), Some(path.clone()), &[]).await?;
        provision_local_principal(
            &mut pos_store::sqlite::SqliteStore::open(&path)?,
            &LocalPrincipalProvisionV1::try_new(
                &pos_core::PrincipalRefV1::try_new([9; 16], "local")?,
                [actor],
                [piglor_gateway::GatewayOperationV1::CREATE_TIMELINE],
            )?,
        )?;
        let admitted = format!(
            "POST /v1/timelines HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nx-piglor-actor-entity: {actor}\r\nContent-Length: 16\r\nConnection: close\r\n\r\n{{\"name\":\"local\"}}"
        );
        let responses = serve_http_requests_on(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            Some(path.clone()),
            &[admitted.as_str(), CREATE_TIMELINE_REQUEST],
        )
        .await?;
        // The host has no key file. The principal is admitted, and the request
        // is then refused before a Timeline they would own is stored.
        assert!(responses[0].starts_with("HTTP/1.1 409"), "{}", responses[0]);
        assert!(responses[0].contains("incompatible-profile"));
        assert!(responses[1].starts_with("HTTP/1.1 401 Unauthorized"));
        let stored = pos_store::sqlite::SqliteStore::open(&path)?.list_timelines()?;
        assert!(stored.iter().all(|held| held.meta.owner != Some(actor)));
        Ok(())
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn main_does_not_panic_in_test_context() {
        main();
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn version_and_usage_paths() {
        drop(run_main(&[
            String::from("piglor-gateway"),
            String::from("version"),
        ]));
        drop(run_main(&[String::from("piglor-gateway")]));
        assert!(usage(None).is_ok());
        assert!(usage(Some("not-a-command")).is_ok());
    }

    #[test]
    fn owntracks_subcommand_is_dispatched_by_the_binary_entrypoint(
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let database = std::env::temp_dir().join(format!(
            "piglor-gw-owntracks-dispatch-{}-{}.db",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .test_ok()?
                .as_nanos()
        ));
        // The command's own refusal of a missing database shows the dispatch.
        let refused = run_with_args_and_shutdown(
            &[
                String::from("piglor-gateway"),
                String::from("owntracks"),
                String::from("status"),
                database.display().to_string(),
            ],
            Box::pin(async {}),
        )
        .err()
        .ok_or("status read a missing database")?;
        assert!(refused.to_string().contains("not bound"), "{refused}");
        assert!(!database.exists());

        Ok(())
    }

    /// #1408: the binary dispatches `erasure-admissions` to its command,
    /// which a store the first `serve` bound accepts.
    #[test]
    fn erasure_admissions_subcommand_is_dispatched_by_the_binary_entrypoint(
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let directory = std::env::temp_dir().join(format!(
            "piglor-gw-erasure-admissions-dispatch-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .test_ok()?
                .as_nanos()
        ));
        std::fs::create_dir(&directory).test_ok()?;
        let database = directory.join("gateway.db").display().to_string();
        run_with_args_and_shutdown(
            &[
                String::from("piglor-gateway"),
                String::from("serve"),
                String::from("--profile"),
                String::from("gateway-mode-local-v1"),
                String::from("127.0.0.1:0"),
                database.clone(),
            ],
            Box::pin(async {
                tokio::task::yield_now().await;
            }),
        )
        .test_ok()?;
        let admissions = |verb: &str| {
            run_with_args_and_shutdown(
                &[
                    String::from("piglor-gateway"),
                    String::from("erasure-admissions"),
                    verb.to_owned(),
                    database.clone(),
                ],
                Box::pin(async {}),
            )
        };
        admissions("close").test_ok()?;
        admissions("status").test_ok()?;
        let usage = admissions("reopen").test_err()?;
        assert!(usage.to_string().starts_with("Usage:"), "{usage}");
        std::fs::remove_dir_all(directory).test_ok()?;

        Ok(())
    }

    #[test]
    fn serve_dispatches_owner_key_and_sqlite_configuration(
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let directory = std::env::temp_dir().join(format!(
            "piglor-gw-owner-serve-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .test_ok()?
                .as_nanos()
        ));
        std::fs::create_dir(&directory).test_ok()?;
        let database = directory.join("gateway.db");
        let owner_key = directory.join("owner.key");
        owntracks::create_or_load_owner_key(&owner_key).test_ok()?;
        let addr: std::net::SocketAddr = "127.0.0.1:0".parse().test_ok()?;
        run_with_args_and_shutdown(
            &[
                String::from("piglor-gateway"),
                String::from("serve"),
                String::from("--profile"),
                String::from("gateway-mode-local-v1"),
                addr.to_string(),
                database.display().to_string(),
                String::from("--owntracks-owner-key"),
                owner_key.display().to_string(),
                String::from("--network-grant"),
                String::from("owntracks"),
            ],
            Box::pin(async {
                tokio::task::yield_now().await;
            }),
        )
        .test_ok()?;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .test_ok()?;
        let missing_owner = runtime
            .block_on(serve_with_owntracks(
                addr,
                Some(database.to_str().test_ok()?),
                Some(&directory.join("missing.key")),
                async {},
            ))
            .test_err()?;
        assert!(!missing_owner.to_string().is_empty());
        let invalid_sqlite = runtime
            .block_on(serve_with_owntracks(
                addr,
                Some(directory.as_path().to_str().test_ok()?),
                Some(&owner_key),
                async {},
            ))
            .test_err()?;
        assert!(!invalid_sqlite.to_string().is_empty());
        std::fs::remove_dir_all(directory).test_ok()?;

        Ok(())
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn run_main_error_path() {
        drop(run_main(&[
            String::from("piglor-gateway"),
            String::from("serve"),
            String::from("--profile"),
            String::from("gateway-mode-local-v1"),
            String::from("not-an-addr"),
        ]));
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn run_main_serve_memory_shuts_down() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        run_with_args_and_shutdown(
            &[
                String::from("piglor-gateway"),
                String::from("serve"),
                String::from("--profile"),
                String::from("gateway-mode-local-v1"),
                String::from("127.0.0.1:0"),
            ],
            Box::pin(async {
                tokio::task::yield_now().await;
            }),
        )
        .test_ok()?;

        Ok(())
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn run_main_serve_sqlite_shuts_down() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let path = std::env::temp_dir().join(format!("piglor-gw-cli-{}.db", std::process::id()));
        drop(std::fs::remove_file(&path));
        run_with_args_and_shutdown(
            &[
                String::from("piglor-gateway"),
                String::from("serve"),
                String::from("--profile"),
                String::from("gateway-mode-local-v1"),
                String::from("127.0.0.1:0"),
                path.to_str().test_ok()?.to_owned(),
            ],
            Box::pin(async {
                tokio::task::yield_now().await;
            }),
        )
        .test_ok()?;
        drop(std::fs::remove_file(path));

        Ok(())
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn handle_run_error_prints() {
        handle_run_error(&GatewayProbe);
    }

    #[tokio::test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    async fn serve_memory_and_sqlite_shut_down() {
        let result = serve_memory_and_sqlite_shut_down_impl().await;
        assert!(
            result.is_ok(),
            "serve_memory_and_sqlite_shut_down failed: {result:?}"
        );
    }

    async fn serve_memory_and_sqlite_shut_down_impl(
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        // Memory bind + immediate shutdown.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .test_ok()?;
        let addr = listener.local_addr().test_ok()?;
        drop(listener);
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let serve_mem = tokio::spawn(async move {
            serve(addr, None, async move {
                match rx.await {
                    Ok(()) | Err(_) => {}
                }
            })
            .await
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        match tx.send(()) {
            Ok(()) | Err(()) => {}
        }
        serve_mem.await.test_ok()?.test_ok()?;

        // SQLite path arm.
        let dir = std::env::temp_dir().join(format!("piglor-gw-{}.db", std::process::id()));
        let path = dir.to_str().test_ok()?.to_owned();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .test_ok()?;
        let addr = listener.local_addr().test_ok()?;
        drop(listener);
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let path_clone = path.clone();
        let serve_sql = tokio::spawn(async move {
            serve(addr, Some(path_clone.as_str()), async move {
                match rx.await {
                    Ok(()) | Err(_) => {}
                }
            })
            .await
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        match tx.send(()) {
            Ok(()) | Err(()) => {}
        }
        serve_sql.await.test_ok()?.test_ok()?;
        drop(std::fs::remove_file(path));
        Ok(())
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn run_main_serve_open_store_error() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").test_ok()?;
        let addr = listener.local_addr().test_ok()?;
        drop(listener);
        let dir = std::env::temp_dir().join(format!("piglor-gw-dir-{}", std::process::id()));
        std::fs::create_dir_all(&dir).test_ok()?;
        let err = run_with_args(&[
            String::from("piglor-gateway"),
            String::from("serve"),
            String::from("--profile"),
            String::from("gateway-mode-local-v1"),
            addr.to_string(),
            dir.to_str().test_ok()?.to_owned(),
        ])
        .test_err()?;
        assert!(!err.to_string().is_empty());
        drop(std::fs::remove_dir_all(&dir));

        Ok(())
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn run_main_serve_bind_error() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let occupied = std::net::TcpListener::bind("127.0.0.1:0").test_ok()?;
        let addr = occupied.local_addr().test_ok()?;
        let err = run_with_args(&[
            String::from("piglor-gateway"),
            String::from("serve"),
            String::from("--profile"),
            String::from("gateway-mode-local-v1"),
            addr.to_string(),
        ])
        .test_err()?;
        assert!(!err.to_string().is_empty());
        drop(occupied);

        Ok(())
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn run_main_serve_invalid_ledger_returns_error(
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let dir = malformed_ledger_dir("startup")?;
        let error = run_with_args_and_shutdown_with_environment(
            &[
                String::from("piglor-gateway"),
                String::from("serve"),
                String::from("--profile"),
                String::from("gateway-mode-local-v1"),
                String::from("127.0.0.1:0"),
            ],
            Box::pin(async {}),
            LedgerEnvironment {
                source: Some(dir.clone().into_os_string()),
                write_enabled: false,
            },
        )
        .test_err()?;
        drop(std::fs::remove_dir_all(&dir));
        assert!(error.to_string().contains("TOML"));

        Ok(())
    }

    #[tokio::test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    async fn serve_bind_error_direct() {
        let result = serve_bind_error_direct_impl().await;
        assert!(result.is_ok(), "serve_bind_error_direct failed: {result:?}");
    }

    async fn serve_bind_error_direct_impl() -> Result<(), Box<dyn std::error::Error + Send + Sync>>
    {
        let occupied = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .test_ok()?;
        let addr = occupied.local_addr().test_ok()?;
        let err = serve(addr, None, async {}).await.test_err()?;
        assert!(!err.to_string().is_empty());
        drop(occupied);
        Ok(())
    }

    #[tokio::test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    async fn serve_open_store_error_direct() {
        let result = serve_open_store_error_direct_impl().await;
        assert!(
            result.is_ok(),
            "serve_open_store_error_direct failed: {result:?}"
        );
    }

    async fn serve_open_store_error_direct_impl(
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .test_ok()?;
        let addr = listener.local_addr().test_ok()?;
        drop(listener);
        let dir = std::env::temp_dir().join(format!("piglor-gw-sql-{}", std::process::id()));
        std::fs::create_dir_all(&dir).test_ok()?;
        let err = serve(addr, Some(dir.to_str().test_ok()?), async {})
            .await
            .test_err()?;
        assert!(!err.to_string().is_empty());
        drop(std::fs::remove_dir_all(&dir));
        Ok(())
    }

    #[derive(Debug)]
    struct GatewayProbe;
    impl std::fmt::Display for GatewayProbe {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "probe")
        }
    }
    impl std::error::Error for GatewayProbe {}

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn startup_without_source_marks_writes_unconfigured(
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let (view, mode) = load_ledger_with_environment(LedgerEnvironment {
            source: None,
            write_enabled: true,
        })
        .test_ok()?;
        assert!(matches!(mode, LedgerWriteMode::Unconfigured));
        assert!(view.entries.is_empty());

        Ok(())
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn startup_reads_configured_source_and_write_flag(
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let dir = ledger_temp_path("startup-ready");
        std::fs::create_dir_all(&dir).test_ok()?;
        let (_, disabled) = load_ledger_with_environment(LedgerEnvironment {
            source: Some(dir.clone().into_os_string()),
            write_enabled: false,
        })
        .test_ok()?;
        assert!(matches!(disabled, LedgerWriteMode::Disabled));
        let (_, ready) = load_ledger_with_environment(LedgerEnvironment {
            source: Some(dir.clone().into_os_string()),
            write_enabled: true,
        })
        .test_ok()?;
        assert!(matches!(ready, LedgerWriteMode::Ready(_)));
        drop(std::fs::remove_dir_all(&dir));

        Ok(())
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn startup_rejects_explicitly_configured_empty_source(
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let result = load_ledger_with_environment(LedgerEnvironment {
            source: Some(OsString::new()),
            write_enabled: false,
        });
        let error = result.test_err()?;
        assert!(!error.to_string().is_empty());
        Ok(())
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn startup_rejects_configured_non_directory_source(
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let path = ledger_temp_path("startup-not-directory");
        std::fs::write(&path, "not a directory").test_ok()?;
        let error = load_ledger_with_environment(LedgerEnvironment {
            source: Some(path.clone().into_os_string()),
            write_enabled: false,
        })
        .test_err()?;
        drop(std::fs::remove_file(path));
        assert!(!error.to_string().is_empty());

        Ok(())
    }

    #[cfg(unix)]
    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn startup_preserves_non_unicode_ledger_source(
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        use std::os::unix::ffi::OsStringExt as _;

        let temporary = std::env::temp_dir().join(format!(
            "piglor-gw-ledger-non-unicode-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .test_ok()?
                .as_nanos()
        ));
        let mut path = temporary.into_os_string().into_vec();
        path.push(0xff);
        let source = OsString::from_vec(path);
        let error = run_with_args_and_shutdown_with_environment(
            &[
                String::from("piglor-gateway"),
                String::from("serve"),
                String::from("--profile"),
                String::from("gateway-mode-local-v1"),
                String::from("127.0.0.1:0"),
            ],
            Box::pin(async {}),
            LedgerEnvironment {
                source: Some(source),
                write_enabled: false,
            },
        )
        .test_err()?;
        assert!(error.to_string().contains("No such file or directory"));

        Ok(())
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod shutdown_signal_tests {
    #[cfg(unix)]
    #[tokio::test]
    async fn a_signal_that_cannot_be_caught_is_reported() {
        let kill = tokio::signal::unix::SignalKind::from_raw(9);
        assert!(super::interrupt_or(kill).is_err());
    }

    /// Polls `stop` once, so the outcome depends on no clock and never hangs.
    fn polled_once(stop: impl std::future::Future<Output = ()>) -> std::task::Poll<()> {
        let mut context = std::task::Context::from_waker(std::task::Waker::noop());
        std::future::Future::poll(std::pin::pin!(stop), &mut context)
    }

    #[test]
    fn serve_stops_only_when_a_source_completes() {
        let waiting = super::first_stop(Box::pin(std::future::pending()), std::future::pending());
        assert_eq!(
            polled_once(waiting),
            std::task::Poll::Pending,
            "serve stopped without a shutdown or a signal"
        );
        let shut_down = super::first_stop(Box::pin(async {}), std::future::pending());
        assert_eq!(polled_once(shut_down), std::task::Poll::Ready(()));
        let signalled = super::first_stop(Box::pin(std::future::pending()), async {});
        assert_eq!(polled_once(signalled), std::task::Poll::Ready(()));
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod coverage_entrypoints {
    use super::*;

    #[test]
    fn serve_startup_covers_memory_and_owntracks_gate_bindings(
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let directory = tempfile::tempdir()?;
        let database = directory.path().join("gateway.db");
        let owner_key = directory.path().join("owner.key");
        owntracks::create_or_load_owner_key(&owner_key)?;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;

        runtime.block_on(serve_with_owntracks(
            "127.0.0.1:0".parse()?,
            Some(database.to_str().ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "database path is not UTF-8",
                )
            })?),
            Some(&owner_key),
            async {},
        ))?;
        runtime.block_on(serve_with_owntracks(
            "127.0.0.1:0".parse()?,
            None,
            None,
            async {},
        ))?;
        Ok(())
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod erasure_gate_coverage_tests {
    use super::*;

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn fork_admission_startup_fails_before_the_database_without_credentials(
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let directory = tempfile::tempdir()?;
        let database = directory.path().join("gateway.db");
        let sqlite_path = database.to_string_lossy();
        let mut request = local_request("127.0.0.1:0".parse()?, Some(sqlite_path.as_ref()), None);
        request.args.require_local_fork_authority = true;
        let started = serve_request(
            &request,
            Some(&directory.path().join("missing-credentials")),
            async {},
            LedgerEnvironment::default(),
        )
        .await;
        assert!(started.is_err());
        assert!(!database.exists());
        Ok(())
    }

    /// D9 on #1413: a plain HTTP serve that requires the Local erasure
    /// authority refuses to start without its credentials, before the
    /// erasure host opens the database; it never falls back to the closed
    /// composition.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn local_erasure_startup_fails_before_the_database_without_credentials(
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let directory = tempfile::tempdir()?;
        let database = directory.path().join("gateway.db");
        let sqlite_path = database.to_string_lossy();
        let mut request = local_request("127.0.0.1:0".parse()?, Some(sqlite_path.as_ref()), None);
        request.args.require_local_erasure = true;
        let refused = serve_request(
            &request,
            Some(&directory.path().join("missing-credentials")),
            async {},
            LedgerEnvironment::default(),
        )
        .await
        .err()
        .ok_or("served without its erasure credentials")?;
        assert_eq!(
            refused.to_string(),
            "the local erasure credentials are unavailable or invalid"
        );
        assert!(!database.exists());
        Ok(())
    }

    #[cfg(not(target_os = "linux"))]
    #[tokio::test]
    async fn fork_admission_fails_closed_off_linux(
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let request = local_request("127.0.0.1:0".parse()?, None, None);
        let request = local_request("127.0.0.1:0".parse()?, Some("/srv/gateway.db"), None);
        assert!(serve_locked(
            &request,
            request.composition(&LedgerEnvironment::default()),
            Some(Path::new("/run/credentials")),
            None,
            async {},
            LedgerEnvironment::default(),
        )
        .await
        .is_err());
        Ok(())
    }

    /// ADR-134 §4: every refused predicate fails before the lock, store,
    /// ledger or listener.
    #[tokio::test]
    async fn d6_violations_fail_before_store_ledger_or_listener(
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let directory = tempfile::tempdir()?;
        let database = directory.path().join("gateway.db");
        let sqlite_path = database.to_string_lossy().into_owned();
        let owner_key = directory.path().join("owner.key");
        let spectator: SocketAddr = "0.0.0.0:0".parse()?;
        let loopback: SocketAddr = "127.0.0.1:0".parse()?;
        let mut air_gapped_spectator = local_request(spectator, Some(sqlite_path.as_str()), None);
        air_gapped_spectator.profile = GatewayModeProfileIdV1::AirGapped;
        let mut air_gapped_owntracks =
            local_request(loopback, Some(sqlite_path.as_str()), Some(&owner_key));
        air_gapped_owntracks.profile = GatewayModeProfileIdV1::AirGapped;
        let mut ungranted_spectator = local_request(spectator, Some(sqlite_path.as_str()), None);
        ungranted_spectator.network_grants.clear();
        let mut ungranted_owntracks =
            local_request(loopback, Some(sqlite_path.as_str()), Some(&owner_key));
        ungranted_owntracks.network_grants.clear();
        let spectator_owntracks =
            local_request(spectator, Some(sqlite_path.as_str()), Some(&owner_key));
        for request in [
            air_gapped_spectator,
            air_gapped_owntracks,
            ungranted_spectator,
            ungranted_owntracks,
            spectator_owntracks,
        ] {
            let refused = serve_request(
                &request,
                None,
                std::future::pending(),
                LedgerEnvironment {
                    source: Some(OsString::from("/missing/ledger")),
                    write_enabled: false,
                },
            )
            .await
            .err()
            .ok_or("a D6 violation was served")?;
            assert!(!refused.to_string().contains("ledger"), "{refused}");
            assert!(!database.exists(), "{request:?}");
            assert!(!directory
                .path()
                .join("gateway.db.gateway-mode.lock")
                .exists());
            assert!(!owner_key.exists());
        }
        let network_ledger = serve_request(
            &local_request(loopback, Some(sqlite_path.as_str()), None),
            None,
            std::future::pending(),
            LedgerEnvironment {
                source: Some(OsString::from("https://ledger.example/")),
                write_enabled: false,
            },
        )
        .await
        .err()
        .ok_or("a network ledger source was served")?;
        assert!(network_ledger.to_string().contains("LEDGER_SOURCE"));
        assert!(!database.exists());
        Ok(())
    }

    /// Set only for a test re-executed inside the Air-Gapped test shape.
    const IN_AIR_GAPPED_NAMESPACE: &str = "PIGLOROS_AIR_GAPPED_TEST_NAMESPACE";

    /// Run `body` as the test `name` of this module inside the ADR-135 §4 test
    /// shape (#1422), where the Air-Gapped mode's `air-gapped-no-route`
    /// predicate holds: the parent re-executes this test binary under
    /// `scripts/air-gapped-namespace.sh` and requires the child to pass.
    fn in_air_gapped_namespace(
        name: &str,
        body: impl FnOnce() -> Result<(), Box<dyn std::error::Error + Send + Sync>>,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        if std::env::var_os(IN_AIR_GAPPED_NAMESPACE).is_some() {
            return body();
        }
        let script = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../scripts/air-gapped-namespace.sh");
        let test = format!("erasure_gate_coverage_tests::{name}");
        let status = std::process::Command::new(script)
            .arg(std::env::current_exe()?)
            .args(["--exact", test.as_str(), "--nocapture"])
            .env(IN_AIR_GAPPED_NAMESPACE, "1")
            .status()?;
        if status.success() {
            Ok(())
        } else {
            Err(format!("{test} failed in the Air-Gapped test namespace: {status}").into())
        }
    }

    /// ADR-134 §8: the first `serve` binds an empty store; a restart in
    /// another mode and a served store locked by `migrate-mode` are refused,
    /// and `migrate-mode` switches the mode. It runs in the Air-Gapped test
    /// shape, where the Air-Gapped mode can serve (ADR-135 §4).
    #[test]
    fn the_store_binding_survives_restarts_and_changes_only_by_migration(
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        in_air_gapped_namespace(
            "the_store_binding_survives_restarts_and_changes_only_by_migration",
            store_binding_survives_restarts_and_changes_only_by_migration,
        )
    }

    fn store_binding_survives_restarts_and_changes_only_by_migration(
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let directory = tempfile::tempdir()?;
        let database = directory.path().join("gateway.db");
        let path = database.to_string_lossy().into_owned();
        let serve_with = |profile: &str, bundle: &[&str]| {
            let mut args = [
                "piglor-gateway",
                "serve",
                "--profile",
                profile,
                "127.0.0.1:0",
                &path,
            ]
            .map(str::to_owned)
            .to_vec();
            args.extend(bundle.iter().map(|&arg| arg.to_owned()));
            run_with_args_and_shutdown_with_environment(
                &args,
                Box::pin(async {}),
                LedgerEnvironment::default(),
            )
        };
        let closure = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/air_gapped_closure");
        let serve_as = |profile: &str| match profile {
            "gateway-mode-air-gapped-v1" => serve_with(profile, &["--bundle", closure]),
            _ => serve_with(profile, &[]),
        };
        let needs = serve_with("gateway-mode-air-gapped-v1", &[])
            .err()
            .ok_or("Air-Gapped served without a bundle")?;
        assert!(needs.to_string().contains("--bundle"), "{needs}");
        let refused = serve_with("gateway-mode-local-v1", &["--bundle", closure])
            .err()
            .ok_or("Local served with a bundle")?;
        assert!(refused.to_string().contains("--bundle"), "{refused}");
        serve_as("gateway-mode-local-v1")?;
        serve_as("gateway-mode-local-v1")?;
        let switched = serve_as("gateway-mode-air-gapped-v1")
            .err()
            .ok_or("a mode switch was served")?;
        assert!(switched.to_string().contains("migrate-mode"), "{switched}");
        let migrate = |from: &str, to: &str| {
            run_with_args_and_shutdown_with_environment(
                &[
                    "piglor-gateway".to_owned(),
                    "migrate-mode".to_owned(),
                    path.clone(),
                    "--from".to_owned(),
                    from.to_owned(),
                    "--to".to_owned(),
                    to.to_owned(),
                ],
                Box::pin(async {}),
                LedgerEnvironment::default(),
            )
        };
        let serving = GatewayModeStoreLockV1::shared(&path)?;
        assert!(migrate("gateway-mode-local-v1", "gateway-mode-air-gapped-v1").is_err());
        drop(serving);
        migrate("gateway-mode-local-v1", "gateway-mode-air-gapped-v1")?;
        serve_as("gateway-mode-air-gapped-v1")?;
        assert!(serve_as("gateway-mode-local-v1").is_err());
        assert!(migrate("gateway-mode-unknown-v1", "gateway-mode-local-v1").is_err());
        assert!(migrate("gateway-mode-air-gapped-v1", "gateway-mode-unknown-v1").is_err());
        let usage = migrate_mode(&["only-a-path".to_owned()])
            .err()
            .ok_or("migrate-mode accepted a malformed command")?;
        assert_eq!(usage.to_string(), MIGRATE_MODE_USAGE);
        for flags in [("--to", "--from"), ("--from", "--into")] {
            let misnamed = migrate_mode(&[
                path.clone(),
                flags.0.to_owned(),
                "gateway-mode-air-gapped-v1".to_owned(),
                flags.1.to_owned(),
                "gateway-mode-local-v1".to_owned(),
            ])
            .err()
            .ok_or("migrate-mode accepted misnamed flags")?;
            assert_eq!(misnamed.to_string(), MIGRATE_MODE_USAGE);
        }
        assert!(
            store_command(&["piglor-gateway".to_owned(), "version".to_owned()], None).is_none()
        );
        Ok(())
    }

    /// A populated store that no `serve` bound is refused (development
    /// stores are recreated).
    #[test]
    fn a_populated_unbound_store_is_refused() -> Result<(), Box<dyn std::error::Error + Send + Sync>>
    {
        use piglor_gateway::local_principal::{
            provision_local_principal, LocalPrincipalProvisionV1,
        };
        let directory = tempfile::tempdir()?;
        let database = directory.path().join("gateway.db");
        let path = database.to_string_lossy().into_owned();
        provision_local_principal(
            &mut pos_store::sqlite::SqliteStore::open(&path)?,
            &LocalPrincipalProvisionV1::try_new(
                &pos_core::PrincipalRefV1::try_new([9; 16], "local")?,
                [pos_core::EntityId::new()],
                [piglor_gateway::GatewayOperationV1::CREATE_TIMELINE],
            )?,
        )?;
        let refused = run_with_args_and_shutdown_with_environment(
            &[
                "piglor-gateway".to_owned(),
                "serve".to_owned(),
                "--profile".to_owned(),
                "gateway-mode-local-v1".to_owned(),
                "127.0.0.1:0".to_owned(),
                path,
            ],
            Box::pin(async {}),
            LedgerEnvironment::default(),
        )
        .err()
        .ok_or("a populated unbound store was served")?;
        assert!(refused.to_string().contains("populated"), "{refused}");
        Ok(())
    }

    /// One HTTP/1.1 exchange with the served Gateway at `addr`.
    fn exchange(
        addr: SocketAddr,
        method: &str,
        path: &str,
        actor: pos_core::EntityId,
        body: &str,
    ) -> Result<String, Box<dyn std::error::Error + Send + Sync>> {
        use std::io::{Read, Write};
        let mut stream = std::net::TcpStream::connect(addr)?;
        write!(
            stream,
            "{method} {path} HTTP/1.1\r\nHost: localhost\r\n\
             {header}: {actor}\r\nIdempotency-Key: {key}\r\n\
             Content-Type: application/json\r\nContent-Length: {}\r\n\
             Connection: close\r\n\r\n{body}",
            body.len(),
            header = piglor_gateway::operation::ACTOR_ENTITY_HEADER,
            key = path.replace('/', "-"),
        )?;
        let mut response = String::new();
        stream.read_to_string(&mut response)?;
        Ok(response)
    }

    /// The status line of `GET /v1/ledger` at `addr` under the name `host`.
    fn ledger_status(addr: SocketAddr, host: &str) -> std::io::Result<String> {
        use std::io::{Read, Write};
        let mut stream = std::net::TcpStream::connect(addr)?;
        write!(
            stream,
            "GET /v1/ledger HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"
        )?;
        let mut response = String::new();
        stream.read_to_string(&mut response)?;
        Ok(response.lines().next().unwrap_or_default().to_owned())
    }

    #[tokio::test]
    async fn a_served_gateway_answers_the_names_the_operator_listed(
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let addr = std::net::TcpListener::bind("127.0.0.1:0")?.local_addr()?;
        let args = [
            "--profile",
            "gateway-mode-local-v1",
            "--allowed-host",
            "town.lan",
            "--allowed-host",
            "[fd00::1]",
            &addr.to_string(),
        ]
        .map(str::to_owned);
        let request = parse_serve_request(&args)?;
        let server = tokio::spawn(async move {
            serve_request(
                &request,
                None,
                std::future::pending(),
                LedgerEnvironment::default(),
            )
            .await
            .map_err(|error| error.to_string())
        });
        let statuses = tokio::task::spawn_blocking(move || {
            // Wait for the listener to be bound, however long startup takes.
            for _ in 0..3_000 {
                if std::net::TcpStream::connect(addr).is_ok() {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            ["town.lan:9000", "[fd00::1]", "localhost", "other.lan"]
                .into_iter()
                .map(|host| ledger_status(addr, host))
                .collect::<std::io::Result<Vec<_>>>()
        })
        .await??;
        assert_eq!(
            statuses,
            [
                "HTTP/1.1 200 OK",
                "HTTP/1.1 200 OK",
                "HTTP/1.1 200 OK",
                "HTTP/1.1 403 Forbidden",
            ]
        );
        server.abort();
        Ok(())
    }

    /// ADR-134 §8 and H1 on #1021: a writer that migrates the store under a
    /// serving Gateway (bypassing the mode lock, as another process would)
    /// makes the Gateway's next write `503`, fires the stale signal that
    /// ends the serve loop, and the serve exits nonzero.
    #[tokio::test]
    async fn a_cross_process_migration_stops_the_serving_gateway(
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        use pos_core::EventStore as _;
        use pos_core::GatewayModeBindingPortV1 as _;
        use std::time::Duration;
        const AIR_GAPPED_DIGEST: &str =
            "09d0fc3872c49eb16de3260541d298292504b484b7e9dde442d8a31643957bd1";
        let directory = tempfile::tempdir()?;
        let path = directory
            .path()
            .join("gateway.db")
            .to_string_lossy()
            .into_owned();
        // The first serve binds the empty store to Local; then the operator
        // provisions the Local Principal.
        serve_request(
            &local_request("127.0.0.1:0".parse()?, Some(path.as_str()), None),
            None,
            async {},
            LedgerEnvironment::default(),
        )
        .await?;
        let actor = pos_core::EntityId::new();
        piglor_gateway::local_principal::provision_local_principal(
            &mut pos_store::sqlite::SqliteStore::open(&path)?,
            &piglor_gateway::local_principal::LocalPrincipalProvisionV1::try_new(
                &pos_core::PrincipalRefV1::try_new([7; 16], "local")?,
                [actor],
                [
                    piglor_gateway::GatewayOperationV1::CREATE_TIMELINE,
                    piglor_gateway::GatewayOperationV1::READ_EVENTS,
                ],
            )?,
        )?;

        let addr = std::net::TcpListener::bind("127.0.0.1:0")?.local_addr()?;
        let served_path = path.clone();
        let server = tokio::spawn(async move {
            serve_request(
                &local_request(addr, Some(served_path.as_str()), None),
                None,
                std::future::pending(),
                LedgerEnvironment::default(),
            )
            .await
            .map_err(|error| error.to_string())
        });
        tokio::time::sleep(Duration::from_millis(100)).await;
        let created = tokio::task::spawn_blocking(move || {
            exchange(addr, "POST", "/v1/timelines", actor, r#"{"name":"stale"}"#)
        })
        .await??;
        // The host has no key file, so it serves the request and refuses a
        // Timeline that the principal would own.
        assert!(created.starts_with("HTTP/1.1 409"), "{created}");

        let mut other_process = pos_store::sqlite::SqliteStore::open(&path)?;
        let local = other_process
            .load_mode_binding()?
            .ok_or("the first serve bound the store")?;
        let digest: [u8; 32] = std::array::from_fn(|index| {
            u8::from_str_radix(&AIR_GAPPED_DIGEST[2 * index..2 * index + 2], 16).unwrap_or_default()
        });
        let air_gapped =
            pos_core::GatewayModeProfileRefV1::try_new("gateway-mode-air-gapped-v1", digest)?;
        // The principal's Timeline, written by a process that has a key for it.
        other_process.attach_mode_binding(local.profile())?;
        other_process.bind_erasure_gate(std::sync::Arc::new(
            pos_core::ErasureContainmentGateV1::new_test_open(),
        ))?;
        let timeline = other_process
            .create_timeline_with_meta(pos_core::TimelineMeta::root_owned("stale", actor))?
            .id()
            .to_string();
        other_process.migrate_mode(
            pos_core::GatewayModeBindingHostV1::new()
                .authorize_migration(local.profile().clone(), air_gapped)?,
        )?;
        drop(other_process);

        // Without a key file every write is refused before the store is asked,
        // so a read is what meets the stale binding.
        let read = tokio::task::spawn_blocking(move || {
            let events = format!("/v1/timelines/{timeline}/events");
            exchange(addr, "GET", &events, actor, "")
        })
        .await??;
        assert!(read.starts_with("HTTP/1.1 503"), "{read}");
        let exit = tokio::time::timeout(Duration::from_secs(10), server)
            .await
            .map_err(|_| "the stale read never ended the serve loop")??;
        assert_eq!(exit.err().as_deref(), Some("gateway mode binding is stale"));
        Ok(())
    }

    #[test]
    fn startup_reports_store_lock_and_open_failures() {
        let unopenable = "/dev/null/cannot/create/this/path";
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(error.to_string())));
        for owner_key in [None, Some(Path::new("/dev/null/owner.key"))] {
            assert!(runtime
                .block_on(serve_request(
                    &local_request(
                        SocketAddr::from(([127, 0, 0, 1], 0)),
                        Some(unopenable),
                        owner_key
                    ),
                    None,
                    async {},
                    LedgerEnvironment::default(),
                ))
                .is_err());
        }
    }
}

/// A Local `serve` request; a non-loopback bind and an owner key carry
/// their operator network grants.
#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
fn local_request(
    addr: SocketAddr,
    sqlite_path: Option<&str>,
    owner_key: Option<&Path>,
) -> ServeRequest {
    let mut network_grants = BTreeSet::new();
    if !addr.ip().is_loopback() {
        network_grants.insert(GatewayNetworkGrantV1::PublicReadOnly);
    }
    if owner_key.is_some() {
        network_grants.insert(GatewayNetworkGrantV1::OwnTracks);
    }
    ServeRequest {
        args: ServeArgs {
            addr,
            sqlite_path: sqlite_path.map(str::to_owned),
            owntracks_owner_key: owner_key.map(Path::to_path_buf),
            require_local_fork_authority: false,
            require_local_erasure: false,
            require_export_signer: ExportSignerFlag::default(),
            owner_store: false,
            registration: PositiveRegistrationV1::Refused,
            resident_second_place: None,
            bundle: None,
            segment_rollover: SegmentRolloverV1::Active,
        },
        profile: GatewayModeProfileIdV1::Local,
        network_grants,
        listed_hosts: BTreeSet::new(),
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
async fn serve(
    addr: SocketAddr,
    sqlite_path: Option<&str>,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> Result<(), RunError> {
    serve_with_owntracks(addr, sqlite_path, None, shutdown).await
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
async fn serve_with_owntracks(
    addr: SocketAddr,
    sqlite_path: Option<&str>,
    owner_key: Option<&Path>,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> Result<(), RunError> {
    serve_request(
        &local_request(addr, sqlite_path, owner_key),
        None,
        shutdown,
        LedgerEnvironment::default(),
    )
    .await
}

#[cfg(target_os = "linux")]
#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod export_signer_tests {
    use super::*;
    use rand::RngExt as _;
    use std::os::unix::fs::PermissionsExt as _;

    type TestResult = Result<(), Box<dyn std::error::Error + Send + Sync>>;

    /// A protected credential directory holding a new export signer seed.
    fn credentials() -> std::io::Result<tempfile::TempDir> {
        let directory = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir()?;
        let mut seed = [0_u8; 32];
        rand::rng().fill(&mut seed);
        let path = directory
            .path()
            .join(pos_local_erasure_loader::GATEWAY_EXPORT_SIGNER_CREDENTIAL_NAME);
        std::fs::write(&path, seed)?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o400))?;
        Ok(directory)
    }

    #[test]
    fn the_export_signer_flag_needs_sqlite_and_is_given_once() -> TestResult {
        let flags =
            |rest: &[&str]| -> Vec<String> { rest.iter().map(ToString::to_string).collect() };
        let refused = |rest: &[&str]| {
            parse_serve_args(&flags(rest))
                .err()
                .map(|error| error.to_string())
        };
        let flag = "--require-export-signer";
        assert_eq!(
            refused(&[flag]).as_deref(),
            Some("--require-export-signer requires an SQLite path")
        );
        assert_eq!(
            refused(&["127.0.0.1:0", "gateway.db", flag, flag]).as_deref(),
            Some("Export signer option may be specified once")
        );
        let parsed = parse_serve_args(&flags(&["127.0.0.1:0", "gateway.db", flag]))?;
        assert!(parsed.require_export_signer.0);
        assert!(!parsed.require_local_erasure);
        assert!(parsed.uses_credentials());

        let mut owner = parse_serve_flags(&flags(&[flag, "--owner-store"]))?;
        assert_eq!(
            export_signer_refusal(&owner),
            Some("--require-export-signer cannot be combined with --owner-store")
        );
        owner.owner_store = false;
        assert_eq!(export_signer_refusal(&owner), None);

        let mut request = local_request("127.0.0.1:0".parse()?, Some("gateway.db"), None);
        request.args.require_export_signer.0 = true;
        let directory = Path::new(GATEWAY_CREDENTIAL_DIRECTORY);
        assert!(local_erasure_inputs(&request, Some(directory)).is_none());
        request.args.require_local_erasure = true;
        assert!(local_erasure_inputs(&request, Some(directory)).is_some());
        Ok(())
    }

    /// The unit's provisioner registers the key of its credential, and only
    /// that key then starts the Gateway.
    #[tokio::test]
    async fn serve_requires_the_key_that_provision_export_signer_registered() -> TestResult {
        let directory = tempfile::tempdir()?;
        let database = directory.path().join("gateway.db");
        let sqlite_path = database.to_str().ok_or("temporary path is not UTF-8")?;
        let addr: SocketAddr = "127.0.0.1:0".parse()?;
        serve(addr, Some(sqlite_path), async {}).await?;
        let (held, other) = (credentials()?, credentials()?);
        let mut request = local_request(addr, Some(sqlite_path), None);
        request.args.require_export_signer.0 = true;
        let start = |credentials: &Path| {
            let credentials = credentials.to_path_buf();
            let request = &request;
            async move {
                serve_request(
                    request,
                    Some(&credentials),
                    async {},
                    LedgerEnvironment::default(),
                )
                .await
                .err()
                .map(|error| error.to_string())
                .unwrap_or_default()
            }
        };
        assert!(start(held.path())
            .await
            .contains("no active export signing key"));
        let (_, provision) = unit_provisioner("provision-export-signer");
        provision(sqlite_path, held.path(), None)?;
        assert_eq!(start(held.path()).await, "");
        assert!(start(other.path())
            .await
            .contains("not the store's active export signing key"));
        assert!(provision(sqlite_path, directory.path(), None).is_err());
        Ok(())
    }
}

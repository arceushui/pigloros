//! Both Wave 9 clients against one kind of host, one with person keys, through the recording
//! proxy, in Local and in Air-Gapped mode. The offline checker judges each transcript, and the
//! two canonical outcomes must be equal.
//!
//! A host keeps its trust state and its key file under fixed paths. So each client's host runs
//! in a child of the test, with mounts of its own over `/var/lib` and `/run`. It needs
//! `sudo -n`.
//!
//! The path ends where this host's Gateway does: it has no installed execution profile, so it
//! refuses the Decision Preview, and nothing that needs one is served.

use std::{
    fs,
    io::{BufRead, BufReader, Read as _, Write as _},
    os::unix::fs::MetadataExt as _,
    path::Path,
    process::{Child, ChildStdout, Command, Stdio},
};

use piglor_gateway::{
    local_erasure_composition::{
        LocalErasureDriverTaskV1, LocalErasureServeInputsV1, LocalErasureServeV1,
    },
    local_erasure_provision::{
        provision_local_erasure, LocalErasureProvisionRequestV1,
        LOCAL_ERASURE_SIGNER_CREDENTIAL_NAME,
    },
    local_principal::{
        provision_local_principal_from_credentials, ProvisionOutcomeV1,
        LOCAL_PRINCIPAL_CREDENTIAL_NAME,
    },
    mode_profile::GatewayModeProfileIdV1,
    resident_keys::{
        status_file::{RESIDENT_BINDING_NOTE, RESIDENT_STATUS_FILE},
        ResidentHostV1, ResidentStoppedCommandV1, RESIDENT_STATE_DIRECTORY,
    },
    startup::{open_recovered_erasure_host, GatewayHostStoreV1},
};
use pos_core::WallTime;
use pos_local_erasure_loader::{
    deployment_trust::{DEPLOYMENT_TRUST_STATE_PATH, RELEASE_TRUST_CREDENTIAL_NAME},
    GATEWAY_REVOCATION_SIGNER_CREDENTIAL_NAME, LOCAL_ERASURE_BUNDLE_CREDENTIAL_NAME,
    LOCAL_ERASURE_BUNDLE_SIGNATURE_CREDENTIAL_NAME, RESIDENT_KEYS_CREDENTIAL_NAME,
};
use pos_reference::client_transcript::{
    check_client_transcript_v1, ClientFixtureRulesV1, GatewayContractV1,
};
use pos_runtime::LocalErasureSignerRotationV1;
use pos_store::StoreConfig;
use serde_json::{json, Value};

use super::{
    bind,
    cdp::Browser,
    clean_room::{export_consent, Cli, ServedHost},
    committed_client, listen, open_host,
    signing::{
        bundle_root, credential_directory, signed, signer, Deployment, BUNDLE_ROOT, SIGNER_OWNER,
        SIGNER_SEED,
    },
    transcript_proxy::{Peer, Proxy},
    Host, RunningGateway, SetupFiles, TestResult, Web, INSIDE,
};

/// Which client's host a child of the test runs.
const ROLE: &str = "PIGLOROS_LAUNCH_PATH_ROLE";
const COMMAND_LINE: &str = "command-line";
const WEB: &str = "web";
/// Starts the line on which a child says where its Gateway is.
const SERVING: &str = "launch path gateway: ";
/// Starts the line on which a child gives its transcript.
const TRANSCRIPT: &str = "launch path transcript: ";
/// The seed of the key that signs the consent grants.
const GRANT_SIGNER_SEED: [u8; 32] = [0x66; 32];
/// The key under which the resident key file is written.
const FILE_KEY: [u8; 32] = [0x77; 32];
/// The provisioning clock: before the fixture trust snapshot expires.
const PROVISIONED_AT: u64 = 1_800_000_000;
/// Gives the program after the user and group ids its own `/var/lib` and `/run`, with the
/// Gateway's two directories for that user.
const PRIVATE_STATE: &str = r#"set -e
mount -t tmpfs -o mode=755 tmpfs /var/lib
mount -t tmpfs -o mode=755 tmpfs /run
install -d -m 0700 -o "$1" -g "$2" /var/lib/pigloros /run/pigloros
user=$1 group=$2
shift 2
exec /usr/bin/setpriv --reuid="$user" --regid="$group" --init-groups "$@""#;
const CONTRACT: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../contracts/gateway/v1/openapi.json"
);
/// How the two clients' transcripts are judged and what their outcomes keep of the requests.
const RULES: &str = r#"{
  "format": "pigloros.client-fixture-rules.v1",
  "peer": "real-gateway",
  "request_fields": {
    "createPreference": ["/weights"],
    "createOptionSpec": ["/options"],
    "createDecisionPreview": ["/profile_id"],
    "createExport": ["/include"]
  },
  "drop": [],
  "label": [],
  "refused_reads": []
}"#;

#[test]
fn both_clients_reach_one_outcome_in_local_mode() -> TestResult {
    launch_path(
        GatewayModeProfileIdV1::Local,
        "launch_path::both_clients_reach_one_outcome_in_local_mode",
    )
}

#[test]
fn both_clients_reach_one_outcome_in_air_gapped_mode() -> TestResult {
    launch_path(
        GatewayModeProfileIdV1::AirGapped,
        "launch_path::both_clients_reach_one_outcome_in_air_gapped_mode",
    )
}

/// The test itself, or in a child of it the host of one client.
fn launch_path(mode: GatewayModeProfileIdV1, test: &str) -> TestResult {
    match std::env::var(ROLE).ok().as_deref() {
        Some(COMMAND_LINE) => serve_the_command_line(mode),
        Some(WEB) => run_the_web_client(mode),
        _ => compare(mode, test),
    }
}

fn compare(mode: GatewayModeProfileIdV1, test: &str) -> TestResult {
    let command_line = command_line_transcript(mode, test)?;
    let web = web_transcript(mode, test)?;
    // The state-changing requests of the path, the two refused ones included.
    let changes_of_the_path = json!([
        ["POST", "/v1/scenario-rooms", 201],
        ["POST", "/v1/preferences", 201],
        ["POST", "/v1/option-specs", 201],
        ["POST", "/v1/decision-previews", 409],
        ["POST", "/v1/me/exports", 202],
        ["POST", "/v1/me/consent-revocations", 201],
        ["POST", "/v1/me/exports", 403],
    ]);
    assert_eq!(changes(&command_line), changes_of_the_path);
    assert_eq!(changes(&web), changes_of_the_path);
    assert_eq!(judge(&command_line)?, judge(&web)?);
    Ok(())
}

/// The canonical outcome of a transcript that passes the offline checker.
fn judge(transcript: &Value) -> TestResult<Vec<u8>> {
    let contract = GatewayContractV1::parse(&fs::read(CONTRACT)?)
        .map_err(|error| error.code().to_owned())?;
    let rules = ClientFixtureRulesV1::parse(RULES.as_bytes())
        .map_err(|error| error.code().to_owned())?;
    let bytes = serde_json::to_vec(transcript)?;
    check_client_transcript_v1(&contract, &rules, &bytes).map_err(|rejection| {
        let seen = exchanges(transcript, |_| true);
        format!("{}: {rejection:?} in {seen}", rejection.code()).into()
    })
}

/// The method, target and status of each exchange of `transcript` that `keep` keeps.
fn exchanges(transcript: &Value, keep: impl Fn(&Value) -> bool) -> Value {
    transcript["exchanges"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|exchange| keep(exchange))
        .map(|exchange| {
            json!([
                exchange["method"],
                exchange["target"],
                exchange["answer"]["status"],
            ])
        })
        .collect()
}

fn changes(transcript: &Value) -> Value {
    exchanges(transcript, |exchange| exchange["method"] != "GET")
}

/// This test binary, to run `test` alone as the host of `role`, with its own Gateway
/// directories, and in the Air-Gapped test shape when `isolated`.
fn in_private_state(test: &str, role: &str, isolated: bool) -> TestResult<Command> {
    let owner = fs::metadata(tempfile::tempdir()?.path())?;
    let mut command = Command::new("/usr/bin/sudo");
    command
        .args(["-n", "-E", "/usr/bin/unshare", "--mount"])
        .args(["/bin/sh", "-c", PRIVATE_STATE, "sh"])
        .args([owner.uid().to_string(), owner.gid().to_string()]);
    if isolated {
        command.arg(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/air-gapped-namespace.sh"),
        );
    }
    command
        .arg(std::env::current_exe()?)
        .args(["--exact", test, "--nocapture"])
        .env(ROLE, role)
        .env(INSIDE, "1");
    Ok(command)
}

/// The value on the next line of `output` that `marker` starts.
fn announced(output: &mut impl BufRead, marker: &str) -> TestResult<Value> {
    // What a child that fails says on its standard output ends up in the error.
    let mut read = String::new();
    loop {
        let start = read.len();
        if output.read_line(&mut read)? == 0 {
            return Err(format!("the child ended without its {marker:?} line:\n{read}").into());
        }
        if let Some((_, value)) = read[start..].split_once(marker) {
            return Ok(serde_json::from_str(value)?);
        }
    }
}

fn announce(marker: &str, value: &Value) -> TestResult {
    let mut output = std::io::stdout();
    writeln!(output, "\n{marker}{value}")?;
    output.flush()?;
    Ok(())
}

/// A child of the test that runs the host of one client, and what it says.
struct Running {
    child: Child,
    output: BufReader<ChildStdout>,
}

impl Running {
    fn start(command: &mut Command) -> TestResult<Self> {
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;
        let output = BufReader::new(child.stdout.take().ok_or("a piped output")?);
        Ok(Self { child, output })
    }

    /// Close the child's standard input, then give the transcript it ends with.
    fn transcript(mut self) -> TestResult<Value> {
        drop(self.child.stdin.take());
        let transcript = announced(&mut self.output, TRANSCRIPT)?;
        self.output.read_to_end(&mut Vec::new())?;
        let status = self.child.wait()?;
        assert!(status.success(), "the child of the test: {status}");
        Ok(transcript)
    }
}

/// Drive the command-line client against a host that a child of `test` serves. The child's
/// network namespace holds the Gateway and the proxy, and each client command joins it.
fn command_line_transcript(mode: GatewayModeProfileIdV1, test: &str) -> TestResult<Value> {
    let mut running = Running::start(&mut in_private_state(test, COMMAND_LINE, true)?)?;
    let serving = announced(&mut running.output, SERVING)?;
    let text = |name: &str| -> TestResult<String> {
        Ok(serving[name].as_str().ok_or("a string")?.to_owned())
    };
    drive_the_command_line(
        mode,
        &ServedHost {
            process: serving["process"].as_u64().ok_or("a process id")?,
            address: text("address")?,
            person: text("person")?,
            governance: text("governance")?,
        },
    )?;
    running.transcript()
}

/// Serve a new host behind the proxy until the parent closes the standard input.
fn serve_the_command_line(mode: GatewayModeProfileIdV1) -> TestResult {
    let host = keyed_host(mode)?;
    let proxy = Proxy::start(host.gateway.address, Peer::RealGateway)?;
    announce(
        SERVING,
        &json!({
            "process": std::process::id(),
            "address": proxy.address.to_string(),
            "person": host.person,
            "governance": host.governance,
        }),
    )?;
    std::io::stdin().read_to_end(&mut Vec::new())?;
    announce(TRANSCRIPT, &proxy.transcript())
}

/// The walkthrough as far as this host serves it, then the client's own commands for the
/// export, the consent and the refused export.
fn drive_the_command_line(mode: GatewayModeProfileIdV1, host: &ServedHost) -> TestResult {
    let cli = Cli::new(host)?;
    let ran = cli.expect(
        3,
        &[
            "golden-path",
            "--run-id",
            "launch-path",
            "--acknowledge-erasure",
            "--acknowledge-external-copies",
        ],
    )?;
    let summary = ran.documents.last().ok_or("a summary")?;
    let steps: Value = summary["data"]["steps"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|step| json!([step["step"], step["status"]]))
        .collect();
    assert_eq!(
        steps,
        json!([
            ["session", "done"],
            ["authoring-context", "done"],
            ["room", "done"],
            ["preference", "done"],
            ["option-spec", "done"],
            ["preview", "refused"],
        ]),
        "{}",
        ran.report
    );
    let consent = export_consent(&cli, mode)?;
    let create = ["export", "create", "--acknowledge-external-copies"];
    let receipt = cli.data(&create)?;
    let id = receipt["request_id"].as_str().ok_or("an export id")?;
    cli.data(&["export", "get", id])?;
    cli.data(&["consent", "revoke", &consent])?;
    cli.refused(3, "revoked", &create)
}

/// Run the web client's child and give what it recorded.
fn web_transcript(mode: GatewayModeProfileIdV1, test: &str) -> TestResult<Value> {
    let isolated = mode == GatewayModeProfileIdV1::AirGapped;
    Running::start(&mut in_private_state(test, WEB, isolated)?)?.transcript()
}

/// The same path in the committed web client, served by `pos web` in front of the proxy.
fn run_the_web_client(mode: GatewayModeProfileIdV1) -> TestResult {
    let host = keyed_host(mode)?;
    let proxy = Proxy::start(host.gateway.address, Peer::RealGateway)?;
    let web = Web::start(&committed_client(), proxy.address)?;
    let url = format!("http://localhost:{}/", web.port);
    let directory = tempfile::tempdir()?;
    let mut browser = Browser::start(directory.path())?;
    browser.open(&url)?;

    let badge = match mode {
        GatewayModeProfileIdV1::Local => "Local mode",
        GatewayModeProfileIdV1::AirGapped => "Air-Gapped mode",
    };
    browser.run(&[
        &format!("t.fill('Your id', '{}')", host.person),
        "t.click('Sign in')",
        &format!("t.sees('{badge}')"),
        "t.sees('Your things')",
    ])?;
    author(&mut browser)?;
    ask_for_a_preview(&mut browser)?;
    export_and_take_back_consent(&mut browser)?;
    browser.run(&["t.until(() => t.idle(), 'the last answer')"])?;
    browser.assert_clean(&url);
    browser.close()?;
    announce(TRANSCRIPT, &proxy.transcript())
}

/// One Scenario Room, and the command-line walkthrough's `Preference` and `OptionSpec`.
fn author(browser: &mut Browser) -> TestResult {
    browser.run(&[
        "t.click('Save Scenario Room', 'Scenario Room')",
        "t.sees('Saved as revision 1', 'Scenario Room')",
        "t.row('Preference', 'weight', 0, 'dimension', 'nature')",
        "t.row('Preference', 'weight', 0, 'weight', '0.8')",
        "t.row('Preference', 'weight', 1, 'dimension', 'cost')",
        "t.row('Preference', 'weight', 1, 'weight', '-0.4')",
        "t.click('Save Preference', 'Preference')",
        "t.sees('Saved as revision 1', 'Preference')",
        "t.row('OptionSpec', 'option', 0, 'key', 'coast')",
        "t.row('OptionSpec', 'option', 0, 'label', 'Move to the coast')",
        "t.row('OptionSpec', 'option', 0, 'tags', 'nature, quiet')",
        "t.row('OptionSpec', 'option', 1, 'key', 'city')",
        "t.row('OptionSpec', 'option', 1, 'label', 'Stay in the city')",
        "t.row('OptionSpec', 'option', 1, 'tags', 'cost, culture')",
        "t.click('Save OptionSpec', 'OptionSpec')",
        "t.sees('Saved as revision 1', 'OptionSpec')",
    ])
}

fn ask_for_a_preview(browser: &mut Browser) -> TestResult {
    browser.run(&[
        "t.click('Stage')",
        "t.pick('Scenario Room', 'revision 1', 'Ask for a Decision Preview')",
        "t.pick('Preference', 'revision 1', 'Ask for a Decision Preview')",
        "t.pick('OptionSpec', 'revision 1', 'Ask for a Decision Preview')",
        "t.click('Ask for a preview', 'Ask for a Decision Preview')",
        "t.sees('(code: incompatible-profile)', 'Ask for a Decision Preview')",
    ])
}

fn export_and_take_back_consent(browser: &mut Browser) -> TestResult {
    browser.run(&[
        "t.click('Finish')",
        "document.querySelectorAll('form[aria-label=\"Export your data\"] input')[3].click()",
        "t.click('Make the export', 'Export your data')",
        "t.sees('was accepted.', 'Export your data')",
        "t.sees('Replay claim:')",
        "[...document.querySelectorAll('.consents li')]\
         .find((each) => each.textContent.includes(', allows export'))\
         .querySelector('button').click()",
        "document.querySelector('form[aria-label=\"Take back this consent\"] input').click()",
        "t.click('Take it back', 'Take back this consent')",
        "t.sees('was taken back.')",
        "t.click('Make the export', 'Export your data')",
        "t.sees('(code: revoked)', 'Export your data')",
    ])
}

/// A new host with person keys, set up in the operator's order: the Principal, then Local
/// erasure, then resident keys, then the Principal again, which records its consents.
fn keyed_host(mode: GatewayModeProfileIdV1) -> TestResult<Host> {
    let files = SetupFiles::write(&committed_client())?;
    bind(&mut open_host(&files.store)?, mode)?;
    let keys = provision_with_person_keys(&files)?;
    Ok(Host {
        gateway: serve_with_person_keys(&files, mode, &keys)?,
        directory: files.directory,
        person: files.person,
        governance: files.governance,
    })
}

/// What a serving host loads for Local erasure.
struct ErasureKeys {
    deployment: Deployment,
    bundle: Vec<u8>,
    signature: Vec<u8>,
}

fn provision_with_person_keys(files: &SetupFiles) -> TestResult<ErasureKeys> {
    let out = files.directory.path();
    let principal = (LOCAL_PRINCIPAL_CREDENTIAL_NAME, files.document.as_bytes());
    let first = credential_directory(&out.join("principal"), &[principal])?;
    let outcome = provision_local_principal_from_credentials(&files.store, &first, None)?;
    assert_eq!(outcome, ProvisionOutcomeV1::ConsentsWaiting);
    files.provision_world_bodies()?;

    let keys = provision_erasure(files)?;
    let file_key = (RESIDENT_KEYS_CREDENTIAL_NAME, FILE_KEY.as_slice());
    switch_on(
        &files.store,
        &credential_directory(&out.join("switch-on"), &[file_key])?,
    )?;
    let second = credential_directory(
        &out.join("consents"),
        &[
            principal,
            (LOCAL_ERASURE_BUNDLE_CREDENTIAL_NAME, &keys.bundle),
            (
                LOCAL_ERASURE_BUNDLE_SIGNATURE_CREDENTIAL_NAME,
                &keys.signature,
            ),
            (
                RELEASE_TRUST_CREDENTIAL_NAME,
                keys.deployment.release.as_bytes(),
            ),
            (
                GATEWAY_REVOCATION_SIGNER_CREDENTIAL_NAME,
                &GRANT_SIGNER_SEED,
            ),
            file_key,
        ],
    )?;
    let outcome = provision_local_principal_from_credentials(&files.store, &second, None)?;
    assert_eq!(outcome, ProvisionOutcomeV1::Done);
    Ok(keys)
}

/// Install the trust state where the Gateway keeps it, and give the store its erasure bundle.
fn provision_erasure(files: &SetupFiles) -> TestResult<ErasureKeys> {
    let deployment = Deployment::new(&[])?;
    for entry in fs::read_dir(deployment.state.parent().ok_or("a folder")?)? {
        let entry = entry?;
        fs::copy(
            entry.path(),
            Path::new(RESIDENT_STATE_DIRECTORY).join(entry.file_name()),
        )?;
    }
    let bundle = provision_local_erasure(
        &LocalErasureProvisionRequestV1 {
            sqlite_path: files.store.clone(),
            out: files.directory.path().join("bundle.elb1"),
            issued_by: BUNDLE_ROOT.to_owned(),
            expiry: 0,
            signer_owner: SIGNER_OWNER.to_owned(),
            signer_epoch: 1,
            rotation: LocalErasureSignerRotationV1::Routine,
        },
        &signer(SIGNER_SEED),
        &deployment.trust()?,
        PROVISIONED_AT,
    )?;
    let signature = signed(&bundle, &bundle_root())?;
    Ok(ErasureKeys {
        deployment,
        bundle,
        signature,
    })
}

/// `resident-keys switch-on` under the file key of `credentials`.
fn switch_on(store: &str, credentials: &Path) -> TestResult {
    let arguments = ["switch-on".to_owned(), store.to_owned()];
    let outcome = ResidentStoppedCommandV1::parse(&arguments)?.execute(
        &ResidentHostV1 {
            credential_directory: credentials,
            state_directory: Path::new(RESIDENT_STATE_DIRECTORY),
            status_file: Path::new(RESIDENT_STATUS_FILE),
            binding_note: Path::new(RESIDENT_BINDING_NOTE),
        },
        WallTime::now(),
    )?;
    assert_eq!(outcome.exit_code, 0, "{}", outcome.report);
    Ok(())
}

/// The Gateway as `serve --require-local-erasure` composes it on a host with resident keys.
fn serve_with_person_keys(
    files: &SetupFiles,
    mode: GatewayModeProfileIdV1,
    keys: &ErasureKeys,
) -> TestResult<RunningGateway> {
    let credentials = credential_directory(
        &files.directory.path().join("serve"),
        &[
            (LOCAL_ERASURE_BUNDLE_CREDENTIAL_NAME, &keys.bundle),
            (
                LOCAL_ERASURE_BUNDLE_SIGNATURE_CREDENTIAL_NAME,
                &keys.signature,
            ),
            (LOCAL_ERASURE_SIGNER_CREDENTIAL_NAME, &SIGNER_SEED),
            (
                RELEASE_TRUST_CREDENTIAL_NAME,
                keys.deployment.release.as_bytes(),
            ),
            (RESIDENT_KEYS_CREDENTIAL_NAME, &FILE_KEY),
        ],
    )?;
    let serve = LocalErasureServeV1::for_serve(Some(LocalErasureServeInputsV1 {
        sqlite_path: &files.store,
        credential_directory: &credentials,
        trust_state: Path::new(DEPLOYMENT_TRUST_STATE_PATH),
        with_fork_authority: false,
    }))?;
    let mut host = open_recovered_erasure_host(
        StoreConfig::Sqlite {
            path: files.store.clone(),
        },
        GatewayHostStoreV1::Standard,
        serve.composition(),
    )?;
    let binding = bind(&mut host, mode)?;
    let started = serve.hold_resident_keys(&mut host)?.start(&mut host);
    // The driver gives the Gateway its resident keys, and runs as long as its runtime.
    listen(host, &binding, |gateway| {
        drop(LocalErasureDriverTaskV1::spawn(gateway, started));
    })
}

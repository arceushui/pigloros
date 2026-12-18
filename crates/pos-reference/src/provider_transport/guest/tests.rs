use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::thread::JoinHandle;

use ciborium::value::Value;

use super::super::{read_frame, write_frame, Deadline};
use super::*;
use crate::provider_admission::test_support::{
    admitted_execution, bootstrap_with_defect, ProviderDefect,
};
use crate::selector::InstallationError;
use crate::selector_transport_test_fixture::{
    authenticated_transport_fixture, derived_nonce, TransportAdmissionFixture,
};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

struct Served {
    client: GuestProviderClient,
    thread: JoinHandle<Result<(), String>>,
    _directory: tempfile::TempDir,
}

/// A socket path in a fresh directory, bound and private to its owner.
fn bind_socket() -> TestResult<(tempfile::TempDir, std::path::PathBuf, UnixListener)> {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("provider.sock");
    let listener = UnixListener::bind(&path)?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
    Ok((directory, path, listener))
}

/// A guest client for the socket at `path`, bound to this process.
fn client_for(path: &Path) -> TestResult<GuestProviderClient> {
    let owner = std::fs::metadata(path)?.uid();
    let pid = NonZeroU64::new(u64::from(std::process::id())).ok_or("pid zero")?;
    Ok(GuestProviderClient::bound_to_process(path, owner, Ok, pid)?)
}

/// A guest client bound to this process, and a provider thread running `script`.
fn serve(
    script: impl FnOnce(UnixListener) -> Result<(), String> + Send + 'static,
) -> TestResult<Served> {
    let (directory, path, listener) = bind_socket()?;
    Ok(Served {
        client: client_for(&path)?,
        thread: std::thread::spawn(move || script(listener)),
        _directory: directory,
    })
}

fn join(served: Served) -> TestResult {
    served.thread.join().map_err(|_| "provider panicked")??;
    Ok(())
}

fn deadline() -> Result<Deadline, String> {
    Deadline::new(Duration::from_secs(5)).map_err(|error| error.to_string())
}

fn accept(listener: &UnixListener) -> Result<UnixStream, String> {
    listener
        .accept()
        .map(|(stream, _)| stream)
        .map_err(|error| error.to_string())
}

/// The EVR1 and SPX1 frames of one execute connection.
fn read_attempt(stream: &mut UnixStream, deadline: &Deadline) -> Result<(), String> {
    for _ in 0..2 {
        read_frame(stream, deadline)
            .map_err(|error| format!("{error:?}"))?
            .ok_or("attempt frame missing")?;
    }
    Ok(())
}

/// Every frame up to the client's write EOF.
fn drain(stream: &mut UnixStream, deadline: &Deadline) -> Result<(), String> {
    while read_frame(stream, deadline)
        .map_err(|error| format!("{error:?}"))?
        .is_some()
    {}
    Ok(())
}

fn send(stream: &mut UnixStream, frame: &[u8], deadline: &Deadline) -> Result<(), String> {
    write_frame(stream, frame, deadline).map_err(|error| format!("{error:?}"))
}

fn finish(stream: &UnixStream) -> Result<(), String> {
    stream
        .shutdown(std::net::Shutdown::Write)
        .map_err(|error| error.to_string())
}

#[test]
fn execute_returns_the_authenticated_execution_and_its_verified_output() -> TestResult {
    let fixture = authenticated_transport_fixture()?;
    let grant = fixture.agr1.clone();
    let rest = fixture
        .sau1
        .iter()
        .cloned()
        .chain([
            fixture.spr1.clone(),
            fixture.output_chunk.clone(),
            fixture.spy1.clone(),
        ])
        .collect::<Vec<_>>();
    let served = serve(move |listener| {
        let mut stream = accept(&listener)?;
        let deadline = deadline()?;
        read_attempt(&mut stream, &deadline)?;
        send(&mut stream, &grant, &deadline)?;
        drain(&mut stream, &deadline)?;
        for frame in rest {
            send(&mut stream, &frame, &deadline)?;
        }
        finish(&stream)
    })?;
    let mut input = std::io::Cursor::new(b"input".to_vec());
    let terminal = served.client.execute(
        &fixture.provider,
        &fixture.commitment,
        &fixture.evaluation,
        &fixture.spx1,
        &mut input,
        Duration::from_secs(5),
    )?;
    let GuestTerminal::Execution(mut execution) = terminal else {
        return Err("expected an execution".into());
    };
    assert_eq!(execution.agr1_bytes(), fixture.agr1);
    assert_eq!(execution.spr1_bytes(), fixture.spr1);
    assert_eq!(execution.spy1_bytes(), fixture.spy1);
    assert_eq!(execution.sau1_frames(), fixture.sau1.as_slice());
    let grant = fixture.provider.authenticate_selector_grant(
        &fixture.agr1,
        &fixture.request,
        &fixture.commitment,
    )?;
    assert_eq!(execution.agr1_digest(), grant.grant_digest());
    let accepted = execution.accepted_evidence([7; 16]);
    assert_eq!(accepted.agr1_digest, grant.grant_digest());
    assert_eq!(accepted.attempt_id, [7; 16]);
    assert_eq!(
        accepted.terminal_spy1_digest,
        crate::sandbox_provider_protocol::SandboxProviderResult::from_canonical_cbor(
            &fixture.spy1
        )?
        .result_digest()
    );
    let last_sau1 = fixture.sau1.last().ok_or("no SAU1")?;
    let wrapper: ciborium::value::Value = ciborium::from_reader(last_sau1.as_slice())?;
    let ciborium::value::Value::Array(wrapper) = wrapper else {
        return Err("SAU1 wrapper is not an array".into());
    };
    let Some(ciborium::value::Value::Bytes(digest)) = wrapper.get(1) else {
        return Err("SAU1 digest missing".into());
    };
    assert_eq!(accepted.final_sau1_digest.as_slice(), digest.as_slice());
    assert_ne!(accepted.final_sau1_digest, [0; 32]);
    let output = execution
        .with_verified_output(|_, reader| {
            let mut bytes = Vec::new();
            reader
                .read_to_end(&mut bytes)
                .map_err(|_| SelectorBoundaryError::Io)?;
            Ok(bytes)
        })?
        .ok_or("output missing")?;
    assert_eq!(output, b"output");
    join(served)
}

#[test]
fn execute_returns_an_authenticated_pre_admission_error() -> TestResult {
    let fixture = authenticated_transport_fixture()?;
    let error = fixture.spe1.clone();
    let served = serve(move |listener| {
        let mut stream = accept(&listener)?;
        let deadline = deadline()?;
        read_attempt(&mut stream, &deadline)?;
        send(&mut stream, &error, &deadline)?;
        finish(&stream)
    })?;
    let mut input = std::io::Cursor::new(b"input".to_vec());
    let terminal = served.client.execute(
        &fixture.provider,
        &fixture.commitment,
        &fixture.evaluation,
        &fixture.spx1,
        &mut input,
        Duration::from_secs(5),
    )?;
    let GuestTerminal::Error(bytes) = terminal else {
        return Err("expected an authenticated error".into());
    };
    assert_eq!(bytes, fixture.spe1);
    join(served)
}

#[test]
fn a_provider_that_ends_after_agr1_twice_leaves_the_terminal_unavailable() -> TestResult {
    let fixture = authenticated_transport_fixture()?;
    let grant = fixture.agr1.clone();
    let served = serve(move |listener| {
        let deadline = deadline()?;
        for _ in 0..2 {
            let mut stream = accept(&listener)?;
            read_attempt(&mut stream, &deadline)?;
            send(&mut stream, &grant, &deadline)?;
            drain(&mut stream, &deadline)?;
            finish(&stream)?;
        }
        Ok(())
    })?;
    let grant = fixture.provider.authenticate_selector_grant(
        &fixture.agr1,
        &fixture.request,
        &fixture.commitment,
    )?;
    let mut input = std::io::Cursor::new(b"input".to_vec());
    let result = served.client.execute(
        &fixture.provider,
        &fixture.commitment,
        &fixture.evaluation,
        &fixture.spx1,
        &mut input,
        Duration::from_secs(5),
    );
    assert_eq!(
        result.err(),
        Some(GuestExecuteError::TerminalUnavailable {
            agr1_digest: grant.grant_digest()
        })
    );
    join(served)
}

#[test]
fn a_request_that_is_not_an_spx1_never_reaches_the_provider() -> TestResult {
    let fixture = authenticated_transport_fixture()?;
    let served = serve(|_listener| Ok(()))?;
    let mut input = std::io::Cursor::new(b"input".to_vec());
    let result = served.client.execute(
        &fixture.provider,
        &fixture.commitment,
        &fixture.evaluation,
        b"not an spx1",
        &mut input,
        Duration::from_secs(5),
    );
    assert_eq!(result.err(), Some(GuestExecuteError::BeforeAdmission));
    join(served)
}

/// A runtime-signed SCA1 or SCY1 for the cancellation of attempt `[7; 16]` by request `[5; 16]`.
fn signed_answer(
    fixture: &TransportAdmissionFixture,
    magic: &str,
    fields: Vec<Value>,
) -> TestResult<Vec<u8>> {
    let key = Value::Text(
        fixture
            .provider
            .manifest()
            .runtime_attestation_key_id
            .clone(),
    );
    let record = [Value::Text(magic.to_owned()), Value::Integer(1_u64.into())]
        .into_iter()
        .chain([
            Value::Bytes([5; 16].to_vec()),
            Value::Bytes([7; 16].to_vec()),
        ])
        .chain(fields)
        .chain([key])
        .collect();
    fixture.sign_runtime_record(magic, Value::Array(record))
}

#[test]
fn a_cancel_reports_its_request_written_and_its_acknowledgement_recorded() -> TestResult {
    let fixture = authenticated_transport_fixture()?;
    let (request, bytes) =
        fixture
            .provider
            .cancel_request([5; 16], derived_nonce("guest tests"), [7; 16], [8; 32])?;
    let recorded_ack = signed_answer(&fixture, "SCA1", vec![Value::Bytes([8; 32].to_vec())])?;
    let cancel_answer = signed_answer(
        &fixture,
        "SCY1",
        vec![Value::Integer(0_u64.into()), Value::Bytes([9; 32].to_vec())],
    )?;
    let served = serve(move |listener| {
        let deadline = deadline()?;
        let mut stream = accept(&listener)?;
        read_frame(&mut stream, &deadline)
            .map_err(|error| format!("{error:?}"))?
            .ok_or("request frame missing")?;
        drain(&mut stream, &deadline)?;
        send(&mut stream, &recorded_ack, &deadline)?;
        send(&mut stream, &cancel_answer, &deadline)?;
        finish(&stream)
    })?;
    let (mut sent, mut recorded) = (0_u32, 0_u32);
    served.client.cancel(
        &fixture.provider,
        &request,
        &bytes,
        Some([9; 32]),
        Duration::from_secs(5),
        (|| sent += 1, || recorded += 1),
    )?;
    assert_eq!((sent, recorded), (1, 1));
    join(served)
}

#[test]
fn an_unreachable_provider_fails_cancel_and_reconcile_through_the_one_transport() -> TestResult {
    let fixture = authenticated_transport_fixture()?;
    let served = serve(|listener| {
        let deadline = deadline()?;
        for _ in 0..2 {
            let mut stream = accept(&listener)?;
            read_frame(&mut stream, &deadline)
                .map_err(|error| format!("{error:?}"))?
                .ok_or("request frame missing")?;
            drain(&mut stream, &deadline)?;
            finish(&stream)?;
        }
        Ok(())
    })?;
    let unreachable = Some(GuestControlError::Unreachable(
        SelectorBoundaryError::SelectorUnavailable,
    ));
    let (cancel, cancel_bytes) =
        fixture
            .provider
            .cancel_request([5; 16], derived_nonce("guest tests"), [7; 16], [8; 32])?;
    let (mut sent, mut recorded) = (0_u32, 0_u32);
    let cancelled = served.client.cancel(
        &fixture.provider,
        &cancel,
        &cancel_bytes,
        None,
        Duration::from_secs(2),
        (|| sent += 1, || recorded += 1),
    );
    assert_eq!(cancelled.err(), unreachable);
    assert_eq!(sent, 1);
    assert_eq!(recorded, 0);
    let (reconcile, reconcile_bytes) = fixture.provider.reconcile_request(
        [5; 16],
        derived_nonce("guest tests"),
        [7; 16],
        [8; 32],
    )?;
    let reconciled = served.client.reconcile(
        &fixture.provider,
        &reconcile,
        &reconcile_bytes,
        None,
        Duration::from_secs(2),
    );
    assert_eq!(reconciled.err(), unreachable);
    join(served)
}

#[test]
fn a_client_needs_a_present_socket_and_a_running_provider_process() -> TestResult {
    let pid = NonZeroU64::new(u64::from(std::process::id())).ok_or("pid zero")?;
    assert!(GuestProviderClient::for_provider_process(
        Path::new("/nonexistent/provider.sock"),
        pid
    )
    .is_err());
    let gone = NonZeroU64::new(u64::from(u32::MAX)).ok_or("pid zero")?;
    assert!(GuestProviderClient::bound_to_process(Path::new("/"), 0, Ok, gone).is_err());
    Ok(())
}

#[test]
fn every_transport_failure_has_its_guest_class() {
    let digest = [9; 32];
    assert_eq!(
        GuestExecuteError::from(ProviderTransportError::BeforeAdmission),
        GuestExecuteError::BeforeAdmission
    );
    assert_eq!(
        GuestExecuteError::from(ProviderTransportError::AfterAdmission {
            agr1_digest: digest,
            failure: PostAdmissionProviderFailure::TerminalUnavailable,
        }),
        GuestExecuteError::TerminalUnavailable {
            agr1_digest: digest
        }
    );
    assert_eq!(
        GuestExecuteError::from(ProviderTransportError::AfterAdmission {
            agr1_digest: digest,
            failure: PostAdmissionProviderFailure::EvidenceInvalid,
        }),
        GuestExecuteError::EvidenceInvalid {
            agr1_digest: digest
        }
    );
}

#[test]
fn every_control_failure_has_its_guest_class() {
    let refusals = [
        (ProviderControlRefusal::Pending11, GuestRefusal::Pending),
        (ProviderControlRefusal::Busy12, GuestRefusal::Busy),
        (
            ProviderControlRefusal::CleanupFailed14,
            GuestRefusal::CleanupFailed,
        ),
        (
            ProviderControlRefusal::UnknownAttempt15,
            GuestRefusal::UnknownAttempt,
        ),
        (
            ProviderControlRefusal::RequestIdReuse16,
            GuestRefusal::RequestIdReuse,
        ),
        (ProviderControlRefusal::Other, GuestRefusal::Other),
    ];
    for (refusal, expected) in refusals {
        assert_eq!(
            GuestControlError::from(ProviderControlError::Refused(refusal)),
            GuestControlError::Refused(expected)
        );
    }
    assert_eq!(
        GuestControlError::from(ProviderControlError::Boundary(SelectorBoundaryError::Io)),
        GuestControlError::Unreachable(SelectorBoundaryError::Io)
    );
    assert_eq!(
        GuestControlError::from(ProviderControlError::Evidence(
            SandboxAdmissionError::Revoked
        )),
        GuestControlError::Rejected(SandboxAdmissionError::Revoked)
    );
}

// --- The commitment, the wait and the evidence report of the guest execute (#444 3b). ---

const FIXTURE_ADMISSION_TIME: u64 = 1_800_000_000;

fn lower_hex_of(bytes: &[u8; 32]) -> String {
    blake3::Hash::from(*bytes).to_hex().to_string()
}

fn digest_hex(bytes: &[u8]) -> String {
    blake3::hash(bytes).to_hex().to_string()
}

#[test]
fn the_commitment_is_the_selectors_own_and_carries_the_attempts_watchdog() -> TestResult {
    let (evaluation, admitted, resolved) =
        crate::selector::installation::tests::root_selector_fixture()?;
    let requirement = evaluation
        .sandbox_requirement
        .as_ref()
        .ok_or("the fixture names no sandbox requirement")?;
    let (image, launch) =
        selected_image_and_launch(&admitted, requirement, FIXTURE_ADMISSION_TIME)?;
    let expected = admitted.provider().derive_selector_grant_commitment(
        &image.image,
        &launch,
        &evaluation,
        resolved.attempt(),
        &[],
    )?;

    let derived =
        GuestProviderClient::commitment(&admitted, &evaluation, 0, FIXTURE_ADMISSION_TIME)?;
    assert_eq!(derived.commitment, expected);
    assert_eq!(
        derived.watchdog,
        Duration::from_millis(resolved.attempt().watchdog_ms)
    );
    assert_ne!(derived.watchdog, Duration::ZERO);
    Ok(())
}

/// A copy of `evaluation` whose requirement `change` edits, bound again to its digests.
fn rebound_requirement(
    evaluation: &EvaluationRequest,
    change: impl FnOnce(&mut crate::evaluator_protocol::SandboxRequirement),
) -> TestResult<EvaluationRequest> {
    let mut changed = evaluation.clone();
    changed
        .sandbox_requirement
        .as_mut()
        .map(change)
        .ok_or("the fixture names no sandbox requirement")?;
    changed.output_capability.capability_digest = changed.expected_output_capability_digest()?;
    changed.request_digest = changed.digest()?;
    Ok(changed)
}

#[test]
fn each_step_of_the_commitment_refuses_on_its_own() -> TestResult {
    let (evaluation, admitted, _) = crate::selector::installation::tests::root_selector_fixture()?;
    let refused = |evaluation: &EvaluationRequest, ordinal: u16| {
        GuestProviderClient::commitment(&admitted, evaluation, ordinal, FIXTURE_ADMISSION_TIME)
            .err()
    };

    let mut bare = evaluation.clone();
    bare.sandbox_requirement = None;
    assert_eq!(refused(&bare, 0), Some(GuestCommitmentError));

    // The case is not installed: the selector's own step fails, whatever the image.
    assert!(admitted
        .bootstrap()
        .resolve_installed_case(&evaluation, u16::MAX)
        .is_err());
    assert_eq!(refused(&evaluation, u16::MAX), Some(GuestCommitmentError));

    // The image or the launch policy is not held: the case still resolves.
    let no_image =
        rebound_requirement(&evaluation, |requirement| requirement.sim1_digest = [0; 32])?;
    let no_policy =
        rebound_requirement(&evaluation, |requirement| requirement.lps1_digest = [0; 32])?;
    for changed in [&no_image, &no_policy] {
        assert!(admitted
            .bootstrap()
            .resolve_installed_case(changed, 0)
            .is_ok());
        assert_eq!(refused(changed, 0), Some(GuestCommitmentError));
    }

    // Image and launch policy admit, but the requirement names another policy epoch: only the
    // derivation of the commitment refuses.
    let other_epoch =
        rebound_requirement(&evaluation, |requirement| requirement.policy_epoch += 1)?;
    let requirement = other_epoch
        .sandbox_requirement
        .as_ref()
        .ok_or("the requirement is missing")?;
    assert!(admitted
        .bootstrap()
        .resolve_installed_case(&other_epoch, 0)
        .is_ok());
    assert!(selected_image_and_launch(&admitted, requirement, FIXTURE_ADMISSION_TIME).is_ok());
    assert_eq!(refused(&other_epoch, 0), Some(GuestCommitmentError));
    Ok(())
}

#[derive(Default)]
struct FakeClock {
    now: std::cell::Cell<Duration>,
    pauses: std::cell::RefCell<Vec<Duration>>,
}

impl GuestClock for FakeClock {
    fn elapsed(&self) -> Duration {
        self.now.get()
    }

    fn pause(&self, interval: Duration) {
        self.now.set(self.now.get() + interval);
        self.pauses.borrow_mut().push(interval);
    }
}

fn starting() -> Exchange<u8> {
    Exchange::Refused(Some(SandboxProviderErrorCode::SandboxUnavailable))
}

#[test]
fn the_wait_asks_again_while_the_provider_is_starting() {
    let clock = FakeClock::default();
    let mut answers = vec![Exchange::Done(7), starting(), starting()];
    let outcome = until_open(
        || answers.pop().ok_or(GuestExecuteError::BeforeAdmission),
        &clock,
        Duration::from_mins(2),
    );
    assert_eq!(outcome, Ok(7));
    assert_eq!(*clock.pauses.borrow(), vec![OPEN_RETRY_INTERVAL; 2]);
}

#[test]
fn the_wait_ends_with_the_last_refusal_when_its_window_is_over() {
    let clock = FakeClock::default();
    let mut exchanges = 0_u32;
    let outcome: Result<u8, _> = until_open(
        || {
            exchanges += 1;
            Ok(starting())
        },
        &clock,
        3 * OPEN_RETRY_INTERVAL,
    );
    assert_eq!(
        outcome,
        Err(GuestWaitError::Refused(Some(
            SandboxProviderErrorCode::SandboxUnavailable
        )))
    );
    // Asks at 0 s, 1 s and 2 s inside the window, and once more at 3 s, which is outside it.
    assert_eq!((exchanges, clock.pauses.borrow().len()), (4, 3));
}

/// A clock that stands still: pausing does not advance it.
struct StuckClock {
    pauses: std::cell::Cell<u32>,
}

impl GuestClock for StuckClock {
    fn elapsed(&self) -> Duration {
        Duration::ZERO
    }

    fn pause(&self, _interval: Duration) {
        self.pauses.set(self.pauses.get() + 1);
    }
}

#[test]
fn a_clock_that_never_advances_still_ends_the_wait() {
    let clock = StuckClock {
        pauses: std::cell::Cell::new(0),
    };
    let mut exchanges = 0_u32;
    let outcome: Result<u8, _> = until_open(
        || {
            exchanges += 1;
            Ok(starting())
        },
        &clock,
        3 * OPEN_RETRY_INTERVAL,
    );
    assert_eq!(
        outcome,
        Err(GuestWaitError::Refused(Some(
            SandboxProviderErrorCode::SandboxUnavailable
        )))
    );
    // One pause per interval of the window, then the last exchange.
    assert_eq!((exchanges, clock.pauses.get()), (4, 3));
}

#[test]
fn the_last_exchange_after_the_pauses_may_still_succeed() {
    let clock = FakeClock::default();
    let mut answers = vec![Exchange::Done(9), starting(), starting(), starting()];
    let outcome = until_open(
        || answers.pop().ok_or(GuestExecuteError::BeforeAdmission),
        &clock,
        3 * OPEN_RETRY_INTERVAL,
    );
    assert_eq!(outcome, Ok(9));
    assert_eq!(clock.pauses.borrow().len(), 3);
}

#[test]
fn a_partial_interval_of_window_still_gets_its_pause() {
    // 2.5 intervals round up to 3 pauses, so the exchange at 3 s is the last one.
    let clock = FakeClock::default();
    let mut exchanges = 0_u32;
    let outcome: Result<u8, _> = until_open(
        || {
            exchanges += 1;
            Ok(starting())
        },
        &clock,
        OPEN_RETRY_INTERVAL * 5 / 2,
    );
    assert!(outcome.is_err());
    assert_eq!((exchanges, clock.pauses.borrow().len()), (4, 3));
}

#[test]
fn a_slow_exchange_that_spends_the_window_is_not_asked_again() {
    for spent in [3 * OPEN_RETRY_INTERVAL, 4 * OPEN_RETRY_INTERVAL] {
        let clock = FakeClock::default();
        let mut exchanges = 0_u32;
        let outcome: Result<u8, _> = until_open(
            || {
                exchanges += 1;
                // The exchange itself takes the whole window (exactly, or more).
                clock.now.set(spent);
                Ok(starting())
            },
            &clock,
            3 * OPEN_RETRY_INTERVAL,
        );
        assert_eq!(
            outcome,
            Err(GuestWaitError::Refused(Some(
                SandboxProviderErrorCode::SandboxUnavailable
            )))
        );
        assert_eq!(exchanges, 1);
        assert!(clock.pauses.borrow().is_empty());
    }
}

#[test]
fn any_other_answer_ends_the_wait_at_once() {
    let refusals = [
        Exchange::Refused(Some(SandboxProviderErrorCode::PayloadTransferTimeout)),
        Exchange::Refused(Some(SandboxProviderErrorCode::AdmissionBusy)),
        Exchange::Refused(None),
    ];
    for refusal in refusals {
        let clock = FakeClock::default();
        let expected = GuestWaitError::Refused(match &refusal {
            Exchange::Refused(code) => *code,
            Exchange::Done(_) => None,
        });
        let mut once = Some(refusal);
        let outcome: Result<u8, _> = until_open(
            || once.take().ok_or(GuestExecuteError::BeforeAdmission),
            &clock,
            Duration::from_mins(2),
        );
        assert_eq!(outcome, Err(expected));
        assert!(clock.pauses.borrow().is_empty());
    }
    let clock = FakeClock::default();
    let failed: Result<u8, _> = until_open(
        || Err(GuestExecuteError::BeforeAdmission),
        &clock,
        Duration::from_mins(2),
    );
    assert_eq!(
        failed,
        Err(GuestWaitError::Execute(GuestExecuteError::BeforeAdmission))
    );
    assert!(clock.pauses.borrow().is_empty());
}

#[test]
fn the_instant_clock_counts_up_and_pauses() {
    let clock = GuestInstantClock::start();
    clock.pause(Duration::from_millis(5));
    assert!(clock.elapsed() >= Duration::from_millis(5));
}

#[test]
fn a_refusal_has_its_code_and_an_execution_has_none() -> TestResult {
    let fixture = authenticated_transport_fixture()?;
    assert_eq!(
        GuestTerminal::Error(fixture.spe1.clone()).refusal_code(),
        Some(SandboxProviderErrorCode::PayloadTransferTimeout)
    );
    assert_eq!(GuestTerminal::Error(vec![0xff]).refusal_code(), None);
    let execution = test_execution(&fixture.spr1, &fixture.spy1);
    assert_eq!(GuestTerminal::Execution(execution).refusal_code(), None);
    assert!(matches!(
        classify(GuestTerminal::Error(fixture.spe1)),
        Exchange::Refused(Some(SandboxProviderErrorCode::PayloadTransferTimeout))
    ));
    Ok(())
}

/// A provider thread that runs one complete execution.
fn serve_execution(fixture: &TransportAdmissionFixture) -> TestResult<Served> {
    let grant = fixture.agr1.clone();
    let rest = fixture
        .sau1
        .iter()
        .cloned()
        .chain([
            fixture.spr1.clone(),
            fixture.output_chunk.clone(),
            fixture.spy1.clone(),
        ])
        .collect::<Vec<_>>();
    serve(move |listener| {
        let mut stream = accept(&listener)?;
        let deadline = deadline()?;
        read_attempt(&mut stream, &deadline)?;
        send(&mut stream, &grant, &deadline)?;
        drain(&mut stream, &deadline)?;
        for frame in rest {
            send(&mut stream, &frame, &deadline)?;
        }
        finish(&stream)
    })
}

struct GrantObservedInput<'a> {
    observed: &'a std::cell::Cell<Option<[u8; 32]>>,
    bytes_after_grant: usize,
    input: std::io::Cursor<&'static [u8]>,
}

impl Read for GrantObservedInput<'_> {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        let read = self.input.read(out)?;
        if self.observed.get().is_some() {
            self.bytes_after_grant += read;
        }
        Ok(read)
    }
}

impl Seek for GrantObservedInput<'_> {
    fn seek(&mut self, at: std::io::SeekFrom) -> std::io::Result<u64> {
        self.input.seek(at)
    }
}

#[test]
fn the_authenticated_grant_observer_runs_before_the_input_transfer() -> TestResult {
    let fixture = authenticated_transport_fixture()?;
    let served = serve_execution(&fixture)?;
    let observed = std::cell::Cell::new(None);
    let mut input = GrantObservedInput {
        observed: &observed,
        bytes_after_grant: 0,
        input: std::io::Cursor::new(b"input"),
    };
    let grant = GuestCommitment {
        commitment: fixture.commitment.clone(),
        watchdog: Duration::from_secs(5),
    };
    let job = GuestExecuteJob {
        evaluation: &fixture.evaluation,
        spx1: &fixture.spx1,
    };
    let clock = FakeClock::default();
    let execution = served.client.execute_observing_grant(
        &fixture.provider,
        &grant,
        &job,
        &mut input,
        (&clock, Duration::from_secs(5)),
        |digest| assert!(observed.replace(Some(digest)).is_none()),
    )?;
    assert_eq!(observed.get(), Some(execution.agr1_digest()));
    assert_eq!(input.bytes_after_grant, b"input".len());
    join(served)
}

#[test]
fn an_execution_is_reported_as_the_selector_observed_it() -> TestResult {
    let fixture = authenticated_transport_fixture()?;
    let served = serve_execution(&fixture)?;
    let mut input = std::io::Cursor::new(b"input".to_vec());
    let grant = GuestCommitment {
        commitment: fixture.commitment.clone(),
        watchdog: Duration::from_secs(5),
    };
    let job = GuestExecuteJob {
        evaluation: &fixture.evaluation,
        spx1: &fixture.spx1,
    };
    let clock = FakeClock::default();
    let mut execution = served.client.execute_when_open(
        &fixture.provider,
        &grant,
        &job,
        &mut input,
        &clock,
        Duration::from_mins(2),
    )?;
    assert_eq!(execution.agr1_bytes(), fixture.agr1);
    assert!(clock.pauses.borrow().is_empty());

    let result = SandboxProviderResult::from_canonical_cbor(&fixture.spy1)?;
    let receipt = SandboxProviderReceipt::from_canonical_cbor(&fixture.spr1)?;
    let presence = |digest: Option<[u8; 32]>| {
        if digest.is_some() {
            "present"
        } else {
            "absent"
        }
    };
    let mut expected = vec![
        "execute\texecuted".to_owned(),
        format!("outcome\t{:?}", result.outcome),
        format!(
            "events\t{}",
            result
                .operational_events
                .iter()
                .map(u8::to_string)
                .collect::<Vec<_>>()
                .join(",")
        ),
        format!("ready1\t{}", presence(receipt.ready1_digest)),
        format!("release1\t{}", presence(receipt.release1_digest)),
        format!(
            "rqe1\t{}",
            lower_hex_of(&receipt.requested_configuration_evidence)
        ),
        format!(
            "koe1\t{}",
            lower_hex_of(&receipt.kernel_observation_evidence)
        ),
        format!("tme2\t{}", lower_hex_of(&receipt.termination_evidence)),
        format!("agr1\t{}", lower_hex_of(&execution.agr1_digest())),
        format!("raw\tagr1\t{}", digest_hex(&fixture.agr1)),
        format!("raw\tspr1\t{}", digest_hex(&fixture.spr1)),
        format!("raw\tspy1\t{}", digest_hex(&fixture.spy1)),
    ];
    for (index, frame) in fixture.sau1.iter().enumerate() {
        expected.push(format!("raw\tsau1\t{index}\t{}", digest_hex(frame)));
    }
    expected.push(format!(
        "output\t{}\t{}",
        b"output".len(),
        digest_hex(b"output")
    ));
    assert_eq!(execution.report()?, expected);
    let mut qualified = expected;
    qualified.insert(
        2,
        format!("attempt\t{:032x}", u128::from_be_bytes(result.attempt_id)),
    );
    for line in &mut qualified {
        if let Some(digest) = line.strip_prefix("tme2\t") {
            *line = format!("termination\t{digest}");
        }
    }
    assert_eq!(execution.qualified_report()?, qualified);
    join(served)
}

#[test]
fn a_refused_execute_ends_the_wait_with_its_code() -> TestResult {
    let fixture = authenticated_transport_fixture()?;
    let error = fixture.spe1.clone();
    let served = serve(move |listener| {
        let mut stream = accept(&listener)?;
        let deadline = deadline()?;
        read_attempt(&mut stream, &deadline)?;
        send(&mut stream, &error, &deadline)?;
        finish(&stream)
    })?;
    let mut input = std::io::Cursor::new(b"input".to_vec());
    let grant = GuestCommitment {
        commitment: fixture.commitment.clone(),
        watchdog: Duration::from_secs(5),
    };
    let job = GuestExecuteJob {
        evaluation: &fixture.evaluation,
        spx1: &fixture.spx1,
    };
    let clock = FakeClock::default();
    let outcome = served.client.execute_when_open(
        &fixture.provider,
        &grant,
        &job,
        &mut input,
        &clock,
        Duration::from_mins(2),
    );
    assert_eq!(
        outcome.err(),
        Some(GuestWaitError::Refused(Some(
            SandboxProviderErrorCode::PayloadTransferTimeout
        )))
    );
    assert!(clock.pauses.borrow().is_empty());
    join(served)
}

fn test_execution(receipt: &[u8], result: &[u8]) -> GuestExecution {
    GuestExecution(AuthenticatedProviderExecution::from_test_frames(
        vec![1],
        receipt.to_vec(),
        result.to_vec(),
        vec![vec![2]],
        None,
    ))
}

#[test]
fn a_report_needs_both_signed_records_to_decode() -> TestResult {
    let fixture = authenticated_transport_fixture()?;
    assert_eq!(
        test_execution(&fixture.spr1, &[0xff]).report().err(),
        Some(GuestReportError)
    );
    assert_eq!(
        test_execution(&[0xff], &fixture.spy1).report().err(),
        Some(GuestReportError)
    );
    Ok(())
}

#[test]
fn a_report_has_no_output_line_without_a_staged_output() -> TestResult {
    let fixture = authenticated_transport_fixture()?;
    let lines = test_execution(&fixture.spr1, &fixture.spy1).report()?;
    assert!(lines.iter().all(|line| !line.starts_with("output\t")));
    assert!(lines.contains(&format!("raw\tsau1\t0\t{}", digest_hex(&[2]))));
    Ok(())
}

#[test]
fn a_client_for_the_admitted_provider_needs_the_socket_sic1_names() -> TestResult {
    let (_, admitted, _) = crate::selector::installation::tests::root_selector_fixture()?;
    let own = NonZeroU64::new(u64::from(std::process::id())).ok_or("no process id")?;
    assert!(GuestProviderClient::for_admitted_provider(&admitted, own).is_err());
    assert!(GuestProviderClient::for_admitted_provider_with_control(&admitted, own).is_err());
    Ok(())
}

#[test]
fn a_provider_that_is_still_starting_is_asked_again_until_it_executes() -> TestResult {
    let fixture = authenticated_transport_fixture()?;
    let starting = fixture.spe1_starting.clone();
    let grant = fixture.agr1.clone();
    let rest = fixture
        .sau1
        .iter()
        .cloned()
        .chain([
            fixture.spr1.clone(),
            fixture.output_chunk.clone(),
            fixture.spy1.clone(),
        ])
        .collect::<Vec<_>>();
    // Two refusals with code 11, then one complete execution, on three connections.
    let served = serve(move |listener| {
        for _ in 0..2 {
            let mut stream = accept(&listener)?;
            let deadline = deadline()?;
            read_attempt(&mut stream, &deadline)?;
            send(&mut stream, &starting, &deadline)?;
            finish(&stream)?;
        }
        let mut stream = accept(&listener)?;
        let deadline = deadline()?;
        read_attempt(&mut stream, &deadline)?;
        send(&mut stream, &grant, &deadline)?;
        drain(&mut stream, &deadline)?;
        for frame in rest {
            send(&mut stream, &frame, &deadline)?;
        }
        finish(&stream)
    })?;
    let mut input = std::io::Cursor::new(b"input".to_vec());
    let commitment = GuestCommitment {
        commitment: fixture.commitment.clone(),
        watchdog: Duration::from_secs(5),
    };
    let job = GuestExecuteJob {
        evaluation: &fixture.evaluation,
        spx1: &fixture.spx1,
    };
    let clock = FakeClock::default();
    let lines = served.client.execute_report(
        &fixture.provider,
        &commitment,
        &job,
        &mut input,
        &clock,
        Duration::from_mins(2),
    );
    assert_eq!(lines.first().map(String::as_str), Some("execute\texecuted"));
    assert!(lines.contains(&format!("raw\tagr1\t{}", digest_hex(&fixture.agr1))));
    assert_eq!(*clock.pauses.borrow(), vec![OPEN_RETRY_INTERVAL; 2]);
    join(served)
}

#[test]
fn a_refused_exchange_is_reported_as_one_outcome_line() -> TestResult {
    let fixture = authenticated_transport_fixture()?;
    let error = fixture.spe1.clone();
    let served = serve(move |listener| {
        let mut stream = accept(&listener)?;
        let deadline = deadline()?;
        read_attempt(&mut stream, &deadline)?;
        send(&mut stream, &error, &deadline)?;
        finish(&stream)
    })?;
    let mut input = std::io::Cursor::new(b"input".to_vec());
    let grant = GuestCommitment {
        commitment: fixture.commitment.clone(),
        watchdog: Duration::from_secs(5),
    };
    let job = GuestExecuteJob {
        evaluation: &fixture.evaluation,
        spx1: &fixture.spx1,
    };
    let lines = served.client.execute_report(
        &fixture.provider,
        &grant,
        &job,
        &mut input,
        &FakeClock::default(),
        Duration::from_mins(2),
    );
    assert_eq!(lines, ["execute\trefused\tPayloadTransferTimeout"]);
    join(served)
}

#[test]
fn a_failed_exchange_has_one_line_per_class() {
    let lines = [
        (
            GuestWaitError::Refused(Some(SandboxProviderErrorCode::SandboxUnavailable)),
            "execute\trefused\tSandboxUnavailable",
        ),
        (
            GuestWaitError::Refused(None),
            "execute\trefused\tundecodable",
        ),
        (
            GuestWaitError::Execute(GuestExecuteError::BeforeAdmission),
            "execute\tfailed\tprovider execution failed before admission",
        ),
    ];
    for (error, line) in lines {
        assert_eq!(failure_line(error), line);
    }
}

#[test]
fn describe_proves_the_active_policy_through_the_one_transport() -> TestResult {
    let fixture = authenticated_transport_fixture()?;
    let answer = fixture.sdy1.clone();
    let served = serve(move |listener| {
        let mut stream = accept(&listener)?;
        let deadline = deadline()?;
        read_frame(&mut stream, &deadline)
            .map_err(|error| format!("{error:?}"))?
            .ok_or("request frame missing")?;
        drain(&mut stream, &deadline)?;
        send(&mut stream, &answer, &deadline)?;
        finish(&stream)
    })?;
    let described = served.client.describe(
        &fixture.provider,
        fixture.describe_request_id,
        fixture.describe_nonce,
        Duration::from_secs(30),
    )?;
    assert_eq!(described, fixture.sdy1);
    join(served)
}

#[test]
fn an_unreachable_provider_fails_describe() -> TestResult {
    let fixture = authenticated_transport_fixture()?;
    let served = serve(|listener| {
        let mut stream = accept(&listener)?;
        let deadline = deadline()?;
        read_frame(&mut stream, &deadline)
            .map_err(|error| format!("{error:?}"))?
            .ok_or("request frame missing")?;
        drain(&mut stream, &deadline)?;
        finish(&stream)
    })?;
    let described = served.client.describe(
        &fixture.provider,
        fixture.describe_request_id,
        fixture.describe_nonce,
        Duration::from_secs(30),
    );
    assert_eq!(described, Err(SelectorBoundaryError::SelectorUnavailable));
    join(served)
}

/// An execution whose staged output is `file`, as the transport would hold it.
fn execution_with_output(file: std::fs::File, length: u64) -> TestResult<GuestExecution> {
    let fixture = authenticated_transport_fixture()?;
    let path = tempfile::NamedTempFile::new()?.into_temp_path();
    let descriptor = crate::sandbox_provider_protocol::PayloadDescriptor {
        byte_length: length,
        digest: [0; 32],
    };
    Ok(GuestExecution(
        AuthenticatedProviderExecution::from_test_frames(
            vec![1],
            fixture.spr1.clone(),
            fixture.spy1,
            vec![vec![2]],
            Some((tempfile::NamedTempFile::from_parts(file, path), descriptor)),
        ),
    ))
}

#[test]
fn a_report_of_an_unreadable_output_fails_instead_of_hiding_it() -> TestResult {
    // The output cannot be rewound (a pipe) ...
    let (read_end, write_end) = std::io::pipe()?;
    drop(write_end);
    let mut unseekable =
        execution_with_output(std::fs::File::from(std::os::fd::OwnedFd::from(read_end)), 1)?;
    assert_eq!(unseekable.report().err(), Some(GuestReportError));
    // ... or cannot be read (opened for writing only).
    let directory = tempfile::tempdir()?;
    let write_only = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(directory.path().join("output"))?;
    let mut unreadable = execution_with_output(write_only, 1)?;
    assert_eq!(unreadable.report().err(), Some(GuestReportError));
    // An execution that cannot be reported is one line, never a silent success.
    assert_eq!(
        executed_lines(unreadable),
        ["execute\tunreportable".to_owned()]
    );
    Ok(())
}

#[test]
fn a_readable_output_is_reported_with_its_length_and_digest() -> TestResult {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("output");
    std::fs::write(&path, b"output")?;
    let mut execution = execution_with_output(std::fs::File::open(&path)?, 6)?;
    let lines = execution.report()?;
    assert_eq!(
        lines.last().map(String::as_str),
        Some(format!("output\t6\t{}", digest_hex(b"output")).as_str())
    );
    Ok(())
}

fn revocation_served(
    revocation: &ProviderRevocation,
    answer: Option<Vec<u8>>,
) -> TestResult<Served> {
    let (context, update) = (
        revocation.context_bytes().to_vec(),
        revocation.update_bytes().to_vec(),
    );
    serve(move |listener| {
        let deadline = deadline()?;
        let mut stream = accept(&listener)?;
        for expected in [&context, &update] {
            let frame = read_frame(&mut stream, &deadline)
                .map_err(|error| format!("{error:?}"))?
                .ok_or("frame missing")?;
            if &frame != expected {
                return Err("unexpected revocation frame".to_owned());
            }
        }
        drain(&mut stream, &deadline)?;
        if let Some(answer) = answer {
            send(&mut stream, &answer, &deadline)?;
        }
        finish(&stream)
    })
}

#[test]
fn a_revocation_is_acknowledged_for_exactly_the_attempts_it_names() -> TestResult {
    let (_, admitted) = admitted_execution().map_err(|error| error.to_string())?;
    let attempt = [7; 16];
    let revocation = ProviderRevocation::of_provider(&admitted, &[attempt])?;
    assert_eq!(revocation.required_attempts(), [attempt]);
    for (reported, expected) in [
        (
            vec![attempt],
            Ok(GuestAcknowledgement {
                attempts: vec![attempt],
                digest: *blake3::hash(&revocation.acknowledgement(&[attempt])?).as_bytes(),
            }),
        ),
        (Vec::new(), Err(GuestRevocationError::Rejected)),
    ] {
        let answer = revocation.acknowledgement(&reported)?;
        let served = revocation_served(&revocation, Some(answer))?;
        let result = served
            .client
            .revoke(admitted.provider(), &revocation, Duration::from_secs(2));
        assert_eq!(result, expected);
        join(served)?;
    }
    Ok(())
}

#[test]
fn a_provider_that_gives_no_acknowledgement_leaves_the_revocation_unreachable() -> TestResult {
    let (_, admitted) = admitted_execution().map_err(|error| error.to_string())?;
    let revocation = ProviderRevocation::of_provider(&admitted, &[[7; 16]])?;
    let served = revocation_served(&revocation, None)?;
    let result = served
        .client
        .revoke(admitted.provider(), &revocation, Duration::from_secs(2));
    assert_eq!(
        result,
        Err(GuestRevocationError::Unreachable(
            SelectorBoundaryError::SelectorUnavailable
        ))
    );
    join(served)
}

#[test]
fn a_revocation_refuses_a_malformed_attempt_set_and_a_garbled_answer() -> TestResult {
    let (_, admitted) = admitted_execution().map_err(|error| error.to_string())?;
    let revocation = ProviderRevocation::of_provider(&admitted, &[[7; 16]])?;
    assert!(ProviderRevocation::of_provider(&admitted, &[[7; 16], [7; 16]]).is_err());
    let answer = revocation.acknowledgement(&[[7; 16]])?;
    let other = revocation.acknowledged_attempts(admitted.provider(), &answer[1..]);
    assert!(other.is_err());
    Ok(())
}

#[test]
fn a_refused_admission_has_the_code_of_its_cause() -> TestResult {
    assert_eq!(
        admission_refusal(bootstrap_with_defect(ProviderDefect::RevokedReviewer(
            [9; 32]
        ))?)?,
        SandboxProviderErrorCode::TrustRevoked
    );
    assert_eq!(
        admission_refusal(bootstrap_with_defect(ProviderDefect::HostFeatureFailed)?)?,
        SandboxProviderErrorCode::ProviderCapabilityMissing
    );
    assert!(matches!(
        admission_refusal(bootstrap_with_defect(ProviderDefect::None)?),
        Err(GuestAdmissionError::Admitted)
    ));
    Ok(())
}

#[test]
fn an_admission_that_fails_for_another_reason_has_no_code() {
    for failure in [
        ProviderAdmissionFailure::Installation(InstallationError::Io),
        ProviderAdmissionFailure::Admission(SandboxAdmissionError::PolicyMismatch),
    ] {
        let shown = failure.to_string();
        assert!(matches!(
            refusal_code(failure),
            Err(GuestAdmissionError::Unclassified(text)) if text == shown
        ));
    }
    for revoked in [
        SandboxAdmissionError::Revoked,
        SandboxAdmissionError::Trust(SandboxTrustError::Revoked),
    ] {
        assert_eq!(
            refusal_code(ProviderAdmissionFailure::Admission(revoked)).ok(),
            Some(SandboxProviderErrorCode::TrustRevoked)
        );
    }
}

#[test]
fn build_ordinal_guest_attempt_binds_ordinal_and_unique_nonce() -> TestResult {
    let (evaluation, admitted) = admitted_execution().map_err(|error| error.to_string())?;
    let first = build_ordinal_guest_attempt(&admitted, &evaluation, 0, 1_800_000_000)?;
    let second = build_ordinal_guest_attempt(&admitted, &evaluation, 1, 1_800_000_000)?;
    assert_ne!(first.spx1, second.spx1);
    assert!(!first.input.is_empty());
    // The request nonce is drawn fresh, so the same case built twice is two
    // distinct requests over the same input.
    let again = build_ordinal_guest_attempt(&admitted, &evaluation, 0, 1_800_000_000)?;
    assert_ne!(again.spx1, first.spx1);
    assert_eq!(again.input, first.input);

    assert!(build_ordinal_guest_attempt(&admitted, &evaluation, 999, 1_800_000_000).is_err());
    assert!(build_ordinal_guest_attempt(&admitted, &evaluation, 0, 0).is_err());

    assert!(is_completed_air_gapped(
        crate::sandbox_provider_protocol::SandboxTerminalOutcome::Completed,
        [1; 32],
        true,
    ));
    assert!(!is_completed_air_gapped(
        crate::sandbox_provider_protocol::SandboxTerminalOutcome::Cancelled,
        [1; 32],
        true,
    ));
    assert!(!is_completed_air_gapped(
        crate::sandbox_provider_protocol::SandboxTerminalOutcome::Completed,
        [0; 32],
        true,
    ));
    assert!(!is_completed_air_gapped(
        crate::sandbox_provider_protocol::SandboxTerminalOutcome::Completed,
        [1; 32],
        false,
    ));
    Ok(())
}

#[test]
fn completed_air_gapped_output_checks_records_and_reads_verified_stdout() -> TestResult {
    use ed25519_dalek::Signer as _;

    let fixture = authenticated_transport_fixture()?;
    let mut bad = test_execution(b"bad", b"bad");
    assert_eq!(bad.completed_air_gapped_output(), Err(GuestReportError));
    let mut bad_spr1 = test_execution(b"bad", &fixture.spy1);
    assert_eq!(
        bad_spr1.completed_air_gapped_output(),
        Err(GuestReportError)
    );

    let dir = tempfile::tempdir()?;
    let write_only = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(dir.path().join("out"))?;
    let mut unreadable = execution_with_output(write_only, 1)?;
    assert_eq!(
        unreadable.completed_air_gapped_output(),
        Err(GuestReportError)
    );

    let parsed_result = SandboxProviderResult::from_canonical_cbor(&fixture.spy1)?;
    let cancelled_fields = crate::sandbox_provider_protocol::SandboxProviderResultFields {
        request_id: parsed_result.request_id,
        attempt_id: parsed_result.attempt_id,
        outcome: crate::sandbox_provider_protocol::SandboxTerminalOutcome::Cancelled,
        agr1_digest: parsed_result.agr1_digest,
        spr1_digest: parsed_result.spr1_digest,
        output: None,
        operational_events: vec![1],
        runtime_attestation_key_id: parsed_result.runtime_attestation_key_id,
    };
    let signing_key = ed25519_dalek::SigningKey::from_bytes(&[7; 32]);
    let digested = SandboxProviderResult::self_digested(cancelled_fields)?;
    let signature = signing_key.sign(&digested.signature_message()).to_bytes();
    let verified = digested.verify(signature, &signing_key.verifying_key())?;
    let cancelled_result = SandboxProviderResult::new(verified, &signing_key.verifying_key())?;
    let cancelled_bytes = cancelled_result.to_canonical_cbor()?;
    let mut cancelled = test_execution(&fixture.spr1, &cancelled_bytes);
    assert_eq!(
        cancelled.completed_air_gapped_output(),
        Err(GuestReportError)
    );

    let mut no_output = test_execution(&fixture.spr1, &fixture.spy1);
    assert_eq!(
        no_output.completed_air_gapped_output(),
        Err(GuestReportError)
    );

    let served = serve_execution(&fixture)?;
    let terminal = served.client.execute(
        &fixture.provider,
        &fixture.commitment,
        &fixture.evaluation,
        &fixture.spx1,
        &mut std::io::Cursor::new(b"input".to_vec()),
        Duration::from_secs(5),
    )?;
    join(served)?;
    let GuestTerminal::Execution(mut execution) = terminal else {
        return Err("expected execution".into());
    };
    // The served output is raw bytes, not an EAO1 observation.
    assert_eq!(
        execution.completed_air_gapped_output(),
        Err(GuestReportError)
    );

    let observed = |result: crate::evaluator::SubjectResult| -> TestResult<GuestExecution> {
        let mut stream = Vec::new();
        crate::adapter_transport::write_observation(
            &mut stream,
            &crate::evaluator::SubjectObservation {
                result,
                usage: crate::evaluator::ResourceUsage::default(),
            },
        )?;
        let mut file = tempfile::tempfile()?;
        std::io::Write::write_all(&mut file, &stream)?;
        execution_with_output(file, stream.len() as u64)
    };
    let mut captured = observed(crate::evaluator::SubjectResult::Output(b"capture".to_vec()))?;
    let output = captured.completed_air_gapped_output()?;
    assert_eq!(output.stdout, b"capture");
    assert_ne!(output.receipt_digest, [0; 32]);
    assert_ne!(output.agr1_digest, [0; 32]);
    let mut unavailable = observed(crate::evaluator::SubjectResult::Unavailable)?;
    assert_eq!(
        unavailable.completed_air_gapped_output(),
        Err(GuestReportError)
    );
    Ok(())
}

#[test]
fn air_gapped_corpus_with_144_payloads_verifies_and_preserves_ordinals() -> TestResult {
    let payloads: Vec<Vec<u8>> = (0u8..144).map(|slot| vec![0x4e, 0x49, slot]).collect();
    let corpus = crate::selector_test_support::air_gapped_corpus_with_payloads(
        57_000,
        [100_000; 8],
        &payloads,
    )?;
    let request = EvaluationRequest::from_canonical_cbor(&corpus.request)?;
    let operator = crate::selector_test_support::trust_policy_operator()?;
    let mut reader = std::io::Cursor::new(&corpus.archive);
    let verified = crate::signed_bundle::verify_signed_bundle_reader(
        &mut reader,
        &corpus.trust_policy,
        &operator,
        &request,
    )?;
    let profile = crate::profile::Profile::from_bundle(&verified, &request)?;
    let selected = profile.selected_fixtures(&request);
    assert_eq!(selected.len(), 147);
    assert_eq!(selected[0].case_id, "case-0");
    assert_eq!(selected[6].case_id, "case-6");
    assert_eq!(selected[7].case_id, "case-01-0");
    assert_eq!(selected[143].case_id, "case-20-3");
    Ok(())
}

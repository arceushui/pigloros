use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener;
use std::thread::JoinHandle;

use ciborium::value::Value;

use super::*;
use crate::sandbox_provider_protocol::SandboxAdmissionError;
use crate::sandbox_provider_protocol::{ReconciliationEvidence, TerminalEvidenceCheck};
use crate::selector::SelectorBoundaryError;
use crate::selector_transport_test_fixture::{
    authenticated_transport_fixture, derived_nonce, TransportAdmissionFixture,
};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const REQUEST_ID: [u8; 16] = [5; 16];
const ATTEMPT: [u8; 16] = [7; 16];
const AGR1: [u8; 32] = [8; 32];
const SPY1: [u8; 32] = [9; 32];
const SAU1: [u8; 32] = [10; 32];
const TIMEOUT: Duration = Duration::from_secs(30);

fn nonce() -> [u8; 16] {
    derived_nonce("provider transport control tests")
}

fn accepted() -> ReconciliationEvidenceFields {
    ReconciliationEvidenceFields {
        attempt_id: ATTEMPT,
        agr1_digest: AGR1,
        terminal_spy1_digest: SPY1,
        final_sau1_digest: SAU1,
    }
}

fn uint(value: u64) -> Value {
    Value::Integer(value.into())
}

fn key(fixture: &TransportAdmissionFixture) -> Value {
    Value::Text(
        fixture
            .provider
            .manifest()
            .runtime_attestation_key_id
            .clone(),
    )
}

fn sry1(fixture: &TransportAdmissionFixture, digest: [u8; 32]) -> TestResult<Vec<u8>> {
    fixture.sign_runtime_record(
        "SRY1",
        Value::Array(vec![
            Value::Text("SRY1".to_owned()),
            uint(1),
            Value::Bytes(REQUEST_ID.to_vec()),
            Value::Bytes(ATTEMPT.to_vec()),
            Value::Bool(true),
            Value::Bytes(digest.to_vec()),
            key(fixture),
        ]),
    )
}

fn scy1(fixture: &TransportAdmissionFixture) -> TestResult<Vec<u8>> {
    fixture.sign_runtime_record(
        "SCY1",
        Value::Array(vec![
            Value::Text("SCY1".to_owned()),
            uint(1),
            Value::Bytes(REQUEST_ID.to_vec()),
            Value::Bytes(ATTEMPT.to_vec()),
            uint(0),
            Value::Bytes(SPY1.to_vec()),
            key(fixture),
        ]),
    )
}

fn sca1(
    fixture: &TransportAdmissionFixture,
    (attempt_id, agr1): ([u8; 16], [u8; 32]),
) -> TestResult<Vec<u8>> {
    fixture.sign_runtime_record(
        "SCA1",
        Value::Array(vec![
            Value::Text("SCA1".to_owned()),
            uint(1),
            Value::Bytes(REQUEST_ID.to_vec()),
            Value::Bytes(attempt_id.to_vec()),
            Value::Bytes(agr1.to_vec()),
            key(fixture),
        ]),
    )
}

/// An SPE1 for `operation` bound to the request, with `code`.
fn spe1(
    fixture: &TransportAdmissionFixture,
    operation: u64,
    request_id: [u8; 16],
    request_digest: [u8; 32],
    code: u64,
) -> TestResult<Vec<u8>> {
    spe1_for_attempt(
        fixture,
        operation,
        request_id,
        request_digest,
        ATTEMPT,
        code,
    )
}

fn spe1_for_attempt(
    fixture: &TransportAdmissionFixture,
    operation: u64,
    request_id: [u8; 16],
    request_digest: [u8; 32],
    attempt_id: [u8; 16],
    code: u64,
) -> TestResult<Vec<u8>> {
    fixture.sign_runtime_record(
        "SPE1",
        Value::Array(vec![
            Value::Text("SPE1".to_owned()),
            uint(1),
            uint(operation),
            Value::Bytes(request_id.to_vec()),
            Value::Bytes(request_digest.to_vec()),
            Value::Bytes(attempt_id.to_vec()),
            uint(code),
            Value::Null,
            key(fixture),
        ]),
    )
}

struct Provider {
    transport: ProviderTransport,
    thread: JoinHandle<std::io::Result<Vec<u8>>>,
    _directory: tempfile::TempDir,
}

/// A provider that reads one request frame, then answers `answer` (if any).
fn provider(answer: Option<Vec<u8>>) -> TestResult<Provider> {
    provider_frames(answer.into_iter().collect(), None)
}

/// A provider that reads one request frame, then writes each of `answers` as
/// one frame. With a `gate`, it writes the first frame, waits for the gate to
/// open (or its sender to drop), and writes the rest.
fn provider_frames(
    answers: Vec<Vec<u8>>,
    gate: Option<std::sync::mpsc::Receiver<()>>,
) -> TestResult<Provider> {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("execute.sock");
    let listener = UnixListener::bind(&path)?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
    let thread = std::thread::spawn(move || -> std::io::Result<Vec<u8>> {
        let (mut stream, _) = listener.accept()?;
        let mut prefix = [0; 4];
        stream.read_exact(&mut prefix)?;
        let length = usize::try_from(u32::from_be_bytes(prefix)).map_err(std::io::Error::other)?;
        let mut request = vec![0; length];
        stream.read_exact(&mut request)?;
        let mut trailing = Vec::new();
        stream.read_to_end(&mut trailing)?;
        for (index, answer) in answers.iter().enumerate() {
            if index == 1 {
                if let Some(gate) = &gate {
                    gate.recv_timeout(Duration::from_secs(10))
                        .map_err(std::io::Error::other)?;
                }
            }
            let length = u32::try_from(answer.len()).map_err(std::io::Error::other)?;
            stream.write_all(&length.to_be_bytes())?;
            stream.write_all(answer)?;
        }
        stream.shutdown(std::net::Shutdown::Write)?;
        Ok(request)
    });
    Ok(Provider {
        transport: ProviderTransport::from_path_for_test(&path)?,
        thread,
        _directory: directory,
    })
}

fn join(provider: Provider) -> TestResult<Vec<u8>> {
    Ok(provider.thread.join().map_err(|_| "provider panicked")??)
}

#[test]
fn reconcile_sends_the_exact_srq1_and_recomputes_the_tuple() -> TestResult {
    let fixture = authenticated_transport_fixture()?;
    let (request, bytes) =
        fixture
            .provider
            .reconcile_request(REQUEST_ID, nonce(), ATTEMPT, AGR1)?;
    let digest = ReconciliationEvidence::new(&accepted())?.digest();
    let server = provider(Some(sry1(&fixture, digest)?))?;
    let verified = server.transport.reconcile(
        &fixture.provider,
        &request,
        &bytes,
        Some(&accepted()),
        TIMEOUT,
    )?;
    assert_eq!(verified.check(), TerminalEvidenceCheck::Compared);
    assert_eq!(join(server)?, bytes);
    Ok(())
}

#[test]
fn reconcile_refuses_a_signed_digest_that_is_not_the_recomputed_one() -> TestResult {
    let fixture = authenticated_transport_fixture()?;
    let (request, bytes) =
        fixture
            .provider
            .reconcile_request(REQUEST_ID, nonce(), ATTEMPT, AGR1)?;
    let server = provider(Some(sry1(&fixture, [77; 32])?))?;
    let result = server.transport.reconcile(
        &fixture.provider,
        &request,
        &bytes,
        Some(&accepted()),
        TIMEOUT,
    );
    assert_eq!(
        result,
        Err(ProviderControlError::Evidence(
            SandboxAdmissionError::Protocol(
                crate::sandbox_provider_protocol::SandboxProviderProtocolError::InconsistentFields
            )
        ))
    );
    join(server)?;
    Ok(())
}

#[test]
fn cancel_sends_the_exact_scq1_and_authenticates_the_scy1() -> TestResult {
    let fixture = authenticated_transport_fixture()?;
    let (request, bytes) = fixture
        .provider
        .cancel_request(REQUEST_ID, nonce(), ATTEMPT, AGR1)?;
    let server = provider(Some(scy1(&fixture)?))?;
    let verified =
        server
            .transport
            .cancel(&fixture.provider, &request, &bytes, Some(SPY1), TIMEOUT)?;
    assert_eq!(verified.check(), TerminalEvidenceCheck::Compared);
    assert_eq!(join(server)?, bytes);
    Ok(())
}

#[test]
fn a_plain_cancel_accepts_an_acknowledgement_before_the_scy1() -> TestResult {
    let fixture = authenticated_transport_fixture()?;
    let (request, bytes) = fixture
        .provider
        .cancel_request(REQUEST_ID, nonce(), ATTEMPT, AGR1)?;
    let server = provider_frames(
        vec![sca1(&fixture, (ATTEMPT, AGR1))?, scy1(&fixture)?],
        None,
    )?;
    let verified =
        server
            .transport
            .cancel(&fixture.provider, &request, &bytes, Some(SPY1), TIMEOUT)?;
    assert_eq!(verified.check(), TerminalEvidenceCheck::Compared);
    join(server)?;
    Ok(())
}

#[test]
fn a_cancel_reports_its_request_sent_once_and_only_when_it_was_written() -> TestResult {
    let fixture = authenticated_transport_fixture()?;
    let (request, bytes) = fixture
        .provider
        .cancel_request(REQUEST_ID, nonce(), ATTEMPT, AGR1)?;
    let server = provider(Some(scy1(&fixture)?))?;
    let sent = std::cell::Cell::new(0_u32);
    server.transport.cancel_observing(
        &fixture.provider,
        &request,
        (&bytes, Some(SPY1)),
        TIMEOUT,
        (|| sent.set(sent.get() + 1), || {}),
    )?;
    assert_eq!(sent.get(), 1);
    join(server)?;
    let foreign = provider(None)?;
    let refused = foreign.transport.expecting(1, 1).cancel_observing(
        &fixture.provider,
        &request,
        (&bytes, None),
        TIMEOUT,
        (|| sent.set(sent.get() + 1), || {}),
    );
    assert!(refused.is_err());
    assert_eq!(sent.get(), 1);
    assert!(foreign
        .thread
        .join()
        .map_err(|_| "provider panicked")?
        .is_err());
    Ok(())
}

#[test]
fn each_authenticated_spe1_code_maps_to_its_refusal() -> TestResult {
    let fixture = authenticated_transport_fixture()?;
    let (request, bytes) =
        fixture
            .provider
            .reconcile_request(REQUEST_ID, nonce(), ATTEMPT, AGR1)?;
    let expected = [
        (11, ProviderControlRefusal::Pending11, true),
        (12, ProviderControlRefusal::Busy12, true),
        (13, ProviderControlRefusal::Other, false),
        (14, ProviderControlRefusal::CleanupFailed14, true),
        (15, ProviderControlRefusal::UnknownAttempt15, false),
        (16, ProviderControlRefusal::RequestIdReuse16, false),
    ];
    for (code, refusal, retryable) in expected {
        let answer = spe1(&fixture, 3, REQUEST_ID, request.request_digest, code)?;
        let server = provider(Some(answer))?;
        let result = server
            .transport
            .reconcile(&fixture.provider, &request, &bytes, None, TIMEOUT);
        assert_eq!(result, Err(ProviderControlError::Refused(refusal)));
        assert_eq!(refusal.is_retryable(), retryable);
        join(server)?;
    }
    Ok(())
}

#[test]
fn an_spe1_bound_to_another_request_or_operation_is_evidence_failure() -> TestResult {
    let fixture = authenticated_transport_fixture()?;
    let (request, bytes) =
        fixture
            .provider
            .reconcile_request(REQUEST_ID, nonce(), ATTEMPT, AGR1)?;
    let mismatched = [
        spe1(&fixture, 3, [99; 16], request.request_digest, 15)?,
        spe1(&fixture, 3, REQUEST_ID, [99; 32], 15)?,
        spe1(&fixture, 2, REQUEST_ID, request.request_digest, 15)?,
        spe1_for_attempt(
            &fixture,
            3,
            REQUEST_ID,
            request.request_digest,
            [98; 16],
            15,
        )?,
    ];
    for answer in mismatched {
        let server = provider(Some(answer))?;
        let result = server
            .transport
            .reconcile(&fixture.provider, &request, &bytes, None, TIMEOUT);
        assert_eq!(
            result,
            Err(ProviderControlError::Evidence(
                SandboxAdmissionError::Protocol(
                    crate::sandbox_provider_protocol::SandboxProviderProtocolError::InconsistentFields
                )
            ))
        );
        join(server)?;
    }
    Ok(())
}

#[test]
fn unauthenticated_and_missing_answers_are_distinguished() -> TestResult {
    let fixture = authenticated_transport_fixture()?;
    let (request, bytes) =
        fixture
            .provider
            .reconcile_request(REQUEST_ID, nonce(), ATTEMPT, AGR1)?;
    let server = provider(Some(b"not cbor".to_vec()))?;
    let garbage = server
        .transport
        .reconcile(&fixture.provider, &request, &bytes, None, TIMEOUT);
    assert!(matches!(garbage, Err(ProviderControlError::Evidence(_))));
    join(server)?;
    let silent = provider(None)?;
    let closed = silent
        .transport
        .reconcile(&fixture.provider, &request, &bytes, None, TIMEOUT);
    assert_eq!(
        closed,
        Err(ProviderControlError::Boundary(
            SelectorBoundaryError::SelectorUnavailable
        ))
    );
    join(silent)?;
    Ok(())
}

#[test]
fn a_foreign_provider_process_receives_no_request() -> TestResult {
    let fixture = authenticated_transport_fixture()?;
    let (request, bytes) = fixture
        .provider
        .cancel_request(REQUEST_ID, nonce(), ATTEMPT, AGR1)?;
    let server = provider(None)?;
    let transport = server.transport.expecting(1, 1);
    let result = transport.cancel(&fixture.provider, &request, &bytes, None, TIMEOUT);
    assert_eq!(
        result,
        Err(ProviderControlError::Boundary(
            SelectorBoundaryError::ArtifactInvalid
        ))
    );
    // The provider saw a connection with no request frame.
    assert!(server
        .thread
        .join()
        .map_err(|_| "provider panicked")?
        .is_err());
    Ok(())
}

#[test]
fn a_cancel_refusal_is_bound_to_operation_two() -> TestResult {
    let fixture = authenticated_transport_fixture()?;
    let (request, bytes) = fixture
        .provider
        .cancel_request(REQUEST_ID, nonce(), ATTEMPT, AGR1)?;
    let answer = spe1(&fixture, 2, REQUEST_ID, request.request_digest, 12)?;
    let server = provider(Some(answer))?;
    let result = server
        .transport
        .cancel(&fixture.provider, &request, &bytes, None, TIMEOUT);
    assert_eq!(
        result,
        Err(ProviderControlError::Refused(
            ProviderControlRefusal::Busy12
        ))
    );
    join(server)?;
    Ok(())
}

fn observed_cancel(
    fixture: &TransportAdmissionFixture,
    server: &Provider,
    recorded: impl FnOnce(),
) -> Result<crate::sandbox_provider_protocol::AuthenticatedCancellation, ProviderControlError> {
    let (request, bytes) = fixture
        .provider
        .cancel_request(REQUEST_ID, nonce(), ATTEMPT, AGR1)
        .map_err(|error| ProviderControlError::Evidence(SandboxAdmissionError::Protocol(error)))?;
    server.transport.cancel_observing(
        &fixture.provider,
        &request,
        (&bytes, None),
        TIMEOUT,
        (|| {}, recorded),
    )
}

fn inconsistent() -> ProviderControlError {
    ProviderControlError::Evidence(SandboxAdmissionError::Protocol(
        crate::sandbox_provider_protocol::SandboxProviderProtocolError::InconsistentFields,
    ))
}

#[test]
fn a_cancel_reports_the_recorded_cancellation_before_it_reads_the_scy1() -> TestResult {
    let fixture = authenticated_transport_fixture()?;
    let (opens, gate) = std::sync::mpsc::channel();
    let server = provider_frames(
        vec![sca1(&fixture, (ATTEMPT, AGR1))?, scy1(&fixture)?],
        Some(gate),
    )?;
    let calls = std::cell::Cell::new(0_u32);
    // The provider holds the SCY1 until the hook ran, so a hook that ran
    // after the SCY1 was read would never run.
    let verified = observed_cancel(&fixture, &server, || {
        calls.set(calls.get() + 1);
        opens.send(()).ok();
    })?;
    assert_eq!(calls.get(), 1);
    assert_eq!(verified.response().request_id, REQUEST_ID);
    join(server)?;
    Ok(())
}

#[test]
fn a_cancel_answered_without_an_acknowledgement_does_not_report_one() -> TestResult {
    let fixture = authenticated_transport_fixture()?;
    let server = provider(Some(scy1(&fixture)?))?;
    let calls = std::cell::Cell::new(0_u32);
    observed_cancel(&fixture, &server, || calls.set(calls.get() + 1))?;
    assert_eq!(calls.get(), 0);
    join(server)?;
    Ok(())
}

#[test]
fn an_acknowledgement_is_followed_by_a_refusal_when_the_provider_refuses_after_it() -> TestResult {
    let fixture = authenticated_transport_fixture()?;
    let (request, _) = fixture
        .provider
        .cancel_request(REQUEST_ID, nonce(), ATTEMPT, AGR1)?;
    let refusal = spe1(&fixture, 2, REQUEST_ID, request.request_digest, 14)?;
    let server = provider_frames(vec![sca1(&fixture, (ATTEMPT, AGR1))?, refusal], None)?;
    let calls = std::cell::Cell::new(0_u32);
    let result = observed_cancel(&fixture, &server, || calls.set(calls.get() + 1));
    assert_eq!(
        result.err(),
        Some(ProviderControlError::Refused(
            ProviderControlRefusal::CleanupFailed14
        ))
    );
    assert_eq!(calls.get(), 1);
    join(server)?;
    Ok(())
}

#[test]
fn a_second_acknowledgement_is_refused() -> TestResult {
    let fixture = authenticated_transport_fixture()?;
    let ack = sca1(&fixture, (ATTEMPT, AGR1))?;
    let server = provider_frames(vec![ack.clone(), ack, scy1(&fixture)?], None)?;
    let calls = std::cell::Cell::new(0_u32);
    let result = observed_cancel(&fixture, &server, || calls.set(calls.get() + 1));
    assert_eq!(result.err(), Some(inconsistent()));
    assert_eq!(calls.get(), 1);
    // The provider's write may fail once the client closed.
    server.thread.join().map_err(|_| "provider panicked")?.ok();
    Ok(())
}

#[test]
fn an_acknowledgement_of_another_attempt_or_grant_is_refused_without_a_report() -> TestResult {
    let fixture = authenticated_transport_fixture()?;
    for foreign in [([99; 16], AGR1), (ATTEMPT, [99; 32])] {
        let server = provider_frames(vec![sca1(&fixture, foreign)?, scy1(&fixture)?], None)?;
        let calls = std::cell::Cell::new(0_u32);
        let result = observed_cancel(&fixture, &server, || calls.set(calls.get() + 1));
        assert_eq!(result.err(), Some(inconsistent()));
        assert_eq!(calls.get(), 0);
        server.thread.join().map_err(|_| "provider panicked")?.ok();
    }
    Ok(())
}

#[test]
fn an_acknowledgement_after_the_answer_is_refused() -> TestResult {
    let fixture = authenticated_transport_fixture()?;
    let server = provider_frames(
        vec![scy1(&fixture)?, sca1(&fixture, (ATTEMPT, AGR1))?],
        None,
    )?;
    let calls = std::cell::Cell::new(0_u32);
    let result = observed_cancel(&fixture, &server, || calls.set(calls.get() + 1));
    assert_eq!(
        result.err(),
        Some(ProviderControlError::Boundary(
            SelectorBoundaryError::SelectorUnavailable
        ))
    );
    assert_eq!(calls.get(), 0);
    server.thread.join().map_err(|_| "provider panicked")?.ok();
    Ok(())
}

#[test]
fn a_reconcile_does_not_accept_an_acknowledgement_as_its_answer() -> TestResult {
    let fixture = authenticated_transport_fixture()?;
    let (request, bytes) =
        fixture
            .provider
            .reconcile_request(REQUEST_ID, nonce(), ATTEMPT, AGR1)?;
    let server = provider(Some(sca1(&fixture, (ATTEMPT, AGR1))?))?;
    let result = server
        .transport
        .reconcile(&fixture.provider, &request, &bytes, None, TIMEOUT);
    assert!(matches!(result, Err(ProviderControlError::Evidence(_))));
    join(server)?;
    Ok(())
}

#[test]
fn an_acknowledgement_only_answer_is_a_missing_answer() -> TestResult {
    let fixture = authenticated_transport_fixture()?;
    let server = provider(Some(sca1(&fixture, (ATTEMPT, AGR1))?))?;
    let calls = std::cell::Cell::new(0_u32);
    let result = observed_cancel(&fixture, &server, || calls.set(calls.get() + 1));
    assert_eq!(
        result.err(),
        Some(ProviderControlError::Boundary(
            SelectorBoundaryError::SelectorUnavailable
        ))
    );
    assert_eq!(calls.get(), 1);
    join(server)?;
    Ok(())
}

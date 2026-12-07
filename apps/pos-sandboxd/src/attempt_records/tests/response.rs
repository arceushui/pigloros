//! The signed terminal response, authenticated by the shared full-response
//! verifier (R9 §6 rules 5, 6, 8 and 10; Redmine #443 journal 22723, 8b).

use std::time::Duration;

use pos_reference::sandbox_provider_protocol::{
    AttemptEvidence, AttemptProgressCode, CancelSource, DbusProperty, DbusValue, LauncherReady,
    LauncherReadyFields, RequestedConfigurationEvidence, RequestedConfigurationEvidenceFields,
    RequestedConfigurationStatus, SandboxArchitecture, SandboxAuditRecord, SandboxExecutionMode,
    SandboxProviderProtocolError, SandboxProviderResult, SandboxTerminalOutcome, TerminalCode,
    TerminationEvidence, TransferRecord,
};

use super::{
    admission_of, cleanup, evidence, input, release_of, signed_grant, signer, signing_key, start,
    terminal, Released, SignedGrant, TestResult, ATTEMPT, CLEANED_AT, KEY_ID,
};
use crate::{
    AdmittedRuntimeKey, AttemptEnding, AttemptProgress, CleanupBudget, EndedAttempt, EvidenceFault,
    ExecuteError, IssuedGrant, KernelObservation, KeyFileRuntimeSigner, NetworkEvidence,
    ObservedUnit, ProviderNamespaces, ReleaseOutcome, RequestedConfiguration, ResponseFault,
    RetainedResponse, RuntimeSignerError, UnitState,
};

/// The negative-probe digest `IssuedGrant::fixture` admits (HCP1 ordinal 7).
const NEGATIVE_PROBE: [u8; 32] = [0x97; 32];

pub(super) fn test_namespaces() -> ProviderNamespaces {
    ProviderNamespaces::for_test(
        *KernelObservation::fixture(super::INVOCATION).provider_namespaces(),
    )
}

pub(super) fn sign(ended: EndedAttempt<String>) -> Result<RetainedResponse, ResponseFault> {
    let public = signing_key().verifying_key();
    ended.signed_response(
        &signer(),
        AdmittedRuntimeKey::new(KEY_ID, &public),
        Some(test_namespaces()),
    )
}

impl RetainedResponse {
    /// The signed response of a qualified attempt that ran to completion.
    #[cfg(feature = "test-support")]
    pub(crate) fn qualified_completed_for_test() -> TestResult<Self> {
        let (ended, namespaces) = completed_qualified()?;
        let public = signing_key().verifying_key();
        let admitted = AdmittedRuntimeKey::new(KEY_ID, &public);
        Ok(ended.signed_response(&signer(), admitted, Some(namespaces))?)
    }

    /// The signed response of an attempt that a revocation withdrew: SPY1 `Cancelled`.
    #[cfg(feature = "test-support")]
    pub(crate) fn withdrawn_for_test() -> TestResult<Self> {
        let grant: SignedGrant = signed_grant()?;
        let ended = EndedAttempt::<String>::for_test(
            ATTEMPT,
            admission_of(Some(&grant), SandboxExecutionMode::Local, Some(input(true)))?,
            Some(CancelSource::Revocation),
            AttemptProgress::Withdrawn,
            (Ok(None), Some(CLEANED_AT)),
        );
        Ok(sign(ended)?)
    }
}

/// Authenticate `retained` with the verifier every selector and auditor
/// runs, and return its SPY1 and the event codes of its SAU1 chain.
pub(super) fn verified(
    retained: &RetainedResponse,
) -> TestResult<(SandboxProviderResult, Vec<u8>)> {
    let records = retained.records();
    AttemptEvidence::fixture(
        records.requested().clone(),
        records.observed().clone(),
        records.termination().clone(),
    )
    .verify_response(
        &retained.response(),
        NEGATIVE_PROBE,
        &signing_key().verifying_key(),
    )?;
    let response = retained.response();
    let events = response
        .audit
        .iter()
        .map(|bytes| SandboxAuditRecord::from_canonical_cbor(bytes).map(|record| record.event_code))
        .collect::<Result<_, _>>()?;
    Ok((
        SandboxProviderResult::from_canonical_cbor(response.result)?,
        events,
    ))
}

#[test]
fn a_completed_response_carries_the_output_descriptor() -> TestResult {
    let grant = signed_grant()?;
    let (digest, bytes) = (grant.grant.grant_digest(), grant.bytes.clone());
    let retained = sign(
        Released {
            grant: Some(grant),
            ..Released::default()
        }
        .ended()?,
    )?;
    assert_eq!(retained.agr1_digest(), digest);
    assert_eq!(retained.response().grant, bytes.as_slice());
    assert!(retained.response().release.is_some());
    let (result, events) = verified(&retained)?;
    assert_eq!(result.outcome, SandboxTerminalOutcome::Completed);
    assert_eq!(events, [11, 12]);
    assert_eq!(result.operational_events, events);
    assert_eq!(result.output.map(|output| output.byte_length), Some(70));
    Ok(())
}

#[test]
fn a_released_failure_ends_the_chain_with_its_code() -> TestResult {
    let retained = sign(
        Released {
            grant: Some(signed_grant()?),
            output: Some(vec![0; 100]),
            ceiling: true,
            ..Released::default()
        }
        .ended()?,
    )?;
    let (result, events) = verified(&retained)?;
    assert_eq!(
        result.outcome,
        SandboxTerminalOutcome::UnavailableAfterAdmission
    );
    assert_eq!(events, [11, 12, 7]);
    assert!(result.output.is_none());
    Ok(())
}

#[test]
fn a_denied_release_is_event_13() -> TestResult {
    let grant = signed_grant()?;
    let run = Released::default();
    let progress = AttemptProgress::Failed {
        error: ExecuteError::ReleaseTimeout,
        unit: UnitState::Killed,
        started: Some(start()),
        evidence: Some(evidence(
            release_of(Some(&grant), None, false)?,
            super::quiet(),
            terminal(&run)?,
        )?),
    };
    let ended = EndedAttempt::for_test(
        ATTEMPT,
        admission_of(
            Some(&grant),
            pos_reference::sandbox_provider_protocol::SandboxExecutionMode::AirGapped,
            Some(input(true)),
        )?,
        None,
        progress,
        (cleanup(true)?, Some(CLEANED_AT)),
    );
    let retained = sign(ended)?;
    let (result, events) = verified(&retained)?;
    assert_eq!(events, [11, 13, 10]);
    assert_eq!(
        result.outcome,
        SandboxTerminalOutcome::UnavailableAfterAdmission
    );
    assert!(retained.response().release.is_none());
    Ok(())
}

#[test]
fn a_failed_observation_is_bound_by_events_11_and_13() -> TestResult {
    let grant = signed_grant()?;
    let run = Released::default();
    let observation = KernelObservation::fixture([0x11; 16]);
    let ready = LauncherReady::new(LauncherReadyFields {
        attempt_id: ATTEMPT,
        nonce: [0x61; 32],
        launch_instance_id: observation.invocation_id(),
        launcher_digest: [0xb1; 32],
        launcher_identity: observation.launcher(),
        sim1_digest: grant.grant.authority.sim1_digest,
        adapter_digest: [0x02; 32],
        adapter_identity: observation.adapter(),
        launch_parameter_digest: [0x05; 32],
        expected_fdl1_digest: observation.observed_fdl1_digest(),
        observed_fdl1_digest: observation.observed_fdl1_digest(),
    })?;
    let progress = AttemptProgress::Failed {
        error: ExecuteError::ReleaseTimeout,
        unit: UnitState::Killed,
        started: Some(start()),
        evidence: Some(evidence(
            crate::ReleaseOutcome::new(Some(ready.digest), None, None).with_ready(Some(ready)),
            super::quiet(),
            terminal(&run)?,
        )?),
    };
    let ended = EndedAttempt::for_test(
        ATTEMPT,
        admission_of(
            Some(&grant),
            pos_reference::sandbox_provider_protocol::SandboxExecutionMode::AirGapped,
            Some(input(true)),
        )?,
        None,
        progress,
        (cleanup(true)?, Some(CLEANED_AT)),
    );
    let retained = sign(ended)?;
    let koe1 = retained.records().observed();
    assert!(matches!(
        koe1.fields().status,
        pos_reference::sandbox_provider_protocol::KernelObservationStatus::ObservationFailed { .. }
    ));
    let (_, events) = verified(&retained)?;
    assert_eq!(events, [11, 13, 10]);
    for bytes in &retained.response().audit[..2] {
        let record = SandboxAuditRecord::from_canonical_cbor(bytes)?;
        assert_eq!(record.authority_digests.last(), Some(&koe1.digest()));
    }
    Ok(())
}

#[test]
fn a_withdrawn_attempt_is_one_cancelled_event() -> TestResult {
    let grant: SignedGrant = signed_grant()?;
    let ended = EndedAttempt::<String>::for_test(
        ATTEMPT,
        admission_of(
            Some(&grant),
            pos_reference::sandbox_provider_protocol::SandboxExecutionMode::Local,
            Some(input(true)),
        )?,
        Some(CancelSource::Revocation),
        AttemptProgress::Withdrawn,
        (Ok(None), Some(CLEANED_AT)),
    );
    let (result, events) = verified(&sign(ended)?)?;
    assert_eq!(events, [1]);
    assert_eq!(result.outcome, SandboxTerminalOutcome::Cancelled);
    Ok(())
}

/// Nothing is emitted for records that cannot be assembled, filler AGR1
/// bytes, another key ID, or a signature that does not verify.
#[test]
fn every_fault_emits_nothing() -> TestResult {
    let unrecorded = Released {
        grant: Some(signed_grant()?),
        cleaned_at: None,
        ..Released::default()
    }
    .ended()?;
    assert!(matches!(sign(unrecorded), Err(ResponseFault::Evidence(_))));
    let filler = Released::default().ended()?;
    assert!(matches!(
        sign(filler),
        Err(ResponseFault::Evidence(EvidenceFault::Unrepresentable))
    ));
    let ended = Released {
        grant: Some(signed_grant()?),
        ..Released::default()
    }
    .ended()?;
    let public = signing_key().verifying_key();
    let other_id = KeyFileRuntimeSigner::from_signing_key(signing_key(), "other".to_owned());
    assert!(matches!(
        ended.signed_response(
            &other_id,
            AdmittedRuntimeKey::new(KEY_ID, &public),
            Some(test_namespaces()),
        ),
        Err(ResponseFault::Sign(RuntimeSignerError::KeyIdMismatch))
    ));
    let ended = Released {
        grant: Some(signed_grant()?),
        ..Released::default()
    }
    .ended()?;
    let other_key = KeyFileRuntimeSigner::from_signing_key(
        ed25519_dalek::SigningKey::from_bytes(&[7; 32]),
        KEY_ID.to_owned(),
    );
    assert!(matches!(
        ended.signed_response(
            &other_key,
            AdmittedRuntimeKey::new(KEY_ID, &public),
            Some(test_namespaces()),
        ),
        Err(ResponseFault::Sign(RuntimeSignerError::Unverified))
    ));
    Ok(())
}

/// An output transfer that stopped after 10 of the 70 bytes.
pub(super) const fn timed_out_transfer() -> TransferRecord {
    TransferRecord {
        start: 3_000_000_000_000,
        deadline: 3_002_000_000_000,
        finish: 3_002_000_000_000,
        expected_bytes: 70,
        accepted_bytes: 10,
        complete: false,
    }
}

pub(super) struct QualifiedStart;

impl RequestedConfiguration for QualifiedStart {
    fn requested_configuration_evidence(
        &self,
        attempt_id: [u8; 16],
        agr1_digest: [u8; 32],
    ) -> Result<RequestedConfigurationEvidence, SandboxProviderProtocolError> {
        let property = |name: &str, value| DbusProperty {
            name: name.to_owned(),
            value,
        };
        let launcher = "/.pigloros/release-launcher";
        let mut requested = vec![
            property("Type", DbusValue::String("exec".to_owned())),
            property("KillSignal", DbusValue::I32(9)),
            property(
                "ExecStopPost",
                DbusValue::Commands(vec![(
                    launcher.to_owned(),
                    vec![launcher.to_owned(), "terminal-hold".to_owned()],
                    true,
                )]),
            ),
            property("TimeoutStopUSec", DbusValue::U64(60_000_000)),
            property("SystemCallErrorNumber", DbusValue::I32(1)),
        ];
        requested.sort_by(|left, right| {
            (left.name.len(), &left.name).cmp(&(right.name.len(), &right.name))
        });
        let mut readback = requested.clone();
        readback.push(property(
            "RootImagePolicy",
            DbusValue::String("root=verity".to_owned()),
        ));
        readback.sort_by(|left, right| {
            (left.name.len(), &left.name).cmp(&(right.name.len(), &right.name))
        });
        RequestedConfigurationEvidence::new(&RequestedConfigurationEvidenceFields {
            attempt_id,
            agr1_digest,
            status: RequestedConfigurationStatus::Verified,
            requested: Some(requested),
            readback: Some(readback),
        })
    }
}

fn qualified_release(
    observation: &KernelObservation,
    signed: &SignedGrant,
) -> TestResult<ReleaseOutcome> {
    let ready = LauncherReady::new(LauncherReadyFields {
        attempt_id: ATTEMPT,
        nonce: [0x61; 32],
        launch_instance_id: observation.invocation_id(),
        launcher_digest: [0xb1; 32],
        launcher_identity: observation.launcher(),
        sim1_digest: signed.grant.authority.sim1_digest,
        adapter_digest: [0x02; 32],
        adapter_identity: observation.adapter(),
        launch_parameter_digest: [0x05; 32],
        expected_fdl1_digest: observation.observed_fdl1_digest(),
        observed_fdl1_digest: observation.observed_fdl1_digest(),
    })?;
    let agr1 = signed.grant.grant_digest();
    let requested = QualifiedStart.requested_configuration_evidence(ATTEMPT, agr1)?;
    let koe1 =
        crate::observation_evidence(ATTEMPT, agr1, ready.digest, requested.digest(), observation)?;
    let release = super::signed_release(&signed.grant, ready.digest, koe1.digest())?;
    Ok(ReleaseOutcome::new(
        Some(ready.digest),
        Some((ObservedUnit::new(observation), koe1)),
        Some(release),
    )
    .with_ready(Some(ready)))
}

fn qualified_grant(bytes: Option<&[u8]>) -> TestResult<(SignedGrant, IssuedGrant)> {
    let limits = super::limits_with_work(1);
    let authority = super::qualified_authority(&limits);
    let mode = SandboxExecutionMode::AirGapped;
    let authority_fixture = IssuedGrant::fixture(super::AGR1, limits.clone(), mode)
        .with_evidence_authority(SandboxArchitecture::X86_64, authority)?;
    let signed = super::signed_grant_under(authority_fixture.effective_limits_digest())?;
    let grant = IssuedGrant::fixture(signed.grant.grant_digest(), limits.clone(), mode)
        .with_bytes(bytes.unwrap_or(&signed.bytes))
        .with_evidence_authority(SandboxArchitecture::X86_64, authority)?;
    Ok((signed, grant))
}

fn completed_qualified() -> TestResult<(EndedAttempt<QualifiedStart>, ProviderNamespaces)> {
    qualified_attempt(None, true)
}

fn qualified_attempt(
    grant_bytes: Option<&[u8]>,
    record_deadlines: bool,
) -> TestResult<(EndedAttempt<QualifiedStart>, ProviderNamespaces)> {
    let (signed, grant) = qualified_grant(grant_bytes)?;
    let admission = crate::AttemptAdmission::new(grant, Some(input(true)));
    let work = (302, 4_096);
    let run = Released {
        work_after: Some(work),
        ..Released::default()
    };
    let observation = super::observation(Some(work));
    let namespaces = ProviderNamespaces::for_test(*observation.provider_namespaces());
    let mut evidence = evidence(
        qualified_release(&observation, &signed)?,
        super::quiet(),
        terminal(&run)?,
    )?;
    let seconds = Duration::from_secs;
    let budget = CleanupBudget::new(seconds(1), seconds(2), seconds(3), seconds(4), seconds(5))?;
    if record_deadlines {
        evidence.record_terminal_deadlines(budget.deadlines(tokio::time::Instant::now()));
    }
    let progress = AttemptProgress::Executed {
        started: QualifiedStart,
        ending: AttemptEnding::CgroupEmpty,
        network: NetworkEvidence::None,
        evidence,
        adapter: super::adapter(&run)?,
    };
    let cleanup = crate::CompletedAttemptCleanup::for_test(
        crate::PlannedAttemptIntent::new(ATTEMPT, signed.grant.grant_digest())?,
        Some(crate::AttemptCgroupEmptyBasis::Events),
    );
    let ended = EndedAttempt::for_test(
        ATTEMPT,
        admission,
        None,
        progress,
        (Ok(Some(cleanup)), Some(CLEANED_AT)),
    );
    Ok((ended, namespaces))
}

#[test]
fn a_qualified_released_response_refuses_another_providers_namespaces() -> TestResult {
    let (ended, _) = completed_qualified()?;
    let observation = super::observation(None);
    let foreign = ProviderNamespaces::for_test(*observation.namespaces());
    let public = signing_key().verifying_key();
    let admitted = AdmittedRuntimeKey::new(KEY_ID, &public);
    assert!(matches!(
        ended.signed_response(&signer(), admitted, Some(foreign)),
        Err(ResponseFault::Evidence(EvidenceFault::Record(
            SandboxProviderProtocolError::InconsistentFields
        )))
    ));
    Ok(())
}

#[test]
fn a_qualified_completed_response_is_reissued_with_a_tme2_successor() -> TestResult {
    let (ended, namespaces) = completed_qualified()?;
    let public = signing_key().verifying_key();
    let admitted = AdmittedRuntimeKey::new(KEY_ID, &public);
    let first = ended.signed_response(&signer(), admitted, Some(namespaces))?;
    let (result, events) = verified(&first)?;
    assert_eq!(result.outcome, SandboxTerminalOutcome::Completed);
    assert_eq!(events, [11, 12]);
    assert_eq!(result.output.map(|output| output.byte_length), Some(70));
    assert!(!first.output().0.is_empty());
    let original =
        TerminationEvidence::from_canonical_cbor(first.records().termination().canonical_bytes())?;
    assert_eq!(original.fields().progress, AttemptProgressCode::Released);
    assert!(original.runtime_timeout().is_none());
    assert!(original.fields().previous_termination_digest.is_none());

    #[cfg(feature = "test-support")]
    {
        let root = tempfile::tempdir()?;
        first.export_qualification(root.path())?;
        let unit = crate::TransientServiceUnitName::from_attempt_id(ATTEMPT)?;
        let directory = root.path().join(unit.attempt_component());
        let ready = LauncherReady::from_canonical_cbor(&std::fs::read(directory.join("ready1"))?)?;
        let release =
            pos_reference::sandbox_provider_protocol::ExecutionRelease::from_canonical_cbor(
                &std::fs::read(directory.join("release1"))?,
            )?;
        assert_eq!(ready.digest, release.fields().ready1_digest);
        assert_eq!(
            first.response().release,
            Some(release.to_canonical_cbor()?.as_slice())
        );
    }

    let transfer = timed_out_transfer();
    let foreign_signer = KeyFileRuntimeSigner::from_signing_key(
        ed25519_dalek::SigningKey::from_bytes(&[7; 32]),
        KEY_ID.to_owned(),
    );
    assert!(matches!(
        first.successor(Some(transfer), &foreign_signer, admitted),
        Err(ResponseFault::Sign(RuntimeSignerError::Unverified))
    ));
    let successor = first.successor(Some(transfer), &signer(), admitted)?;
    let (result, events) = verified(&successor)?;
    assert_eq!(
        result.outcome,
        SandboxTerminalOutcome::UnavailableAfterAdmission
    );
    assert_eq!(events, [11, 12, 10]);
    assert!(result.output.is_none());
    assert!(successor.output().0.is_empty());
    let reissued = TerminationEvidence::from_canonical_cbor(
        successor.records().termination().canonical_bytes(),
    )?;
    let mut expected = original.fields().clone();
    expected.previous_termination_digest = Some(original.digest());
    expected.output_transfer = Some(transfer);
    expected.terminal_code = Some(TerminalCode::ProtocolFailure);
    assert_eq!(reissued.fields(), &expected);
    assert_eq!(reissued.runtime_timeout(), original.runtime_timeout());
    assert_eq!(successor.response().audit[..2], first.response().audit[..]);
    assert_eq!(successor.response().release, first.response().release);
    Ok(())
}

/// R9 §4.7: the successor copies the stored TME1 but for its output
/// transfer, predecessor and code, and SAU1 event 10, SPR1 and SPY1 follow.
#[test]
fn a_timed_out_output_transfer_is_reissued_once() -> TestResult {
    let first = sign(
        Released {
            grant: Some(signed_grant()?),
            ..Released::default()
        }
        .ended()?,
    )?;
    let public = signing_key().verifying_key();
    let admitted = AdmittedRuntimeKey::new(KEY_ID, &public);
    let successor = first.successor(Some(timed_out_transfer()), &signer(), admitted)?;
    let (result, events) = verified(&successor)?;
    assert_eq!(events, [11, 12, 10]);
    assert_eq!(
        result.outcome,
        SandboxTerminalOutcome::UnavailableAfterAdmission
    );
    let (stored, reissued) = (
        first.records().termination(),
        successor.records().termination(),
    );
    assert_eq!(
        reissued.fields().previous_termination_digest,
        Some(stored.digest())
    );
    assert_eq!(
        reissued.fields().output_transfer,
        Some(timed_out_transfer())
    );
    assert_eq!(
        reissued.fields().terminal_code,
        Some(TerminalCode::ProtocolFailure)
    );
    assert_eq!(reissued.fields().cleanup, stored.fields().cleanup);
    assert_eq!(successor.response().audit[..2], first.response().audit[..]);
    assert_eq!(successor.response().release, first.response().release);
    // At most one successor, only of a Completed response, only for an
    // incomplete transfer; an unordered transfer is refused by TME1.
    let complete = TransferRecord {
        accepted_bytes: 70,
        complete: true,
        ..timed_out_transfer()
    };
    let unordered = TransferRecord {
        finish: 1,
        ..timed_out_transfer()
    };
    let failed = sign(
        Released {
            grant: Some(signed_grant()?),
            service: None,
            ..Released::default()
        }
        .ended()?,
    )?;
    // A successor or a failed attempt is never re-issued, whether or not
    // the transfer's times could be read.
    for (response, transfer) in [
        (&successor, Some(timed_out_transfer())),
        (&first, Some(complete)),
        (&failed, Some(timed_out_transfer())),
        (&successor, None),
        (&failed, None),
    ] {
        assert!(matches!(
            response.successor(transfer, &signer(), admitted),
            Err(ResponseFault::Evidence(EvidenceFault::NotReissuable))
        ));
    }
    assert!(matches!(
        first.successor(Some(unordered), &signer(), admitted),
        Err(ResponseFault::Evidence(EvidenceFault::Record(_)))
    ));
    // An `output-transfer` time the clock could not report is a provider
    // fault, never a substitute time (R9 Amendment 1 change F).
    assert!(matches!(
        first.successor(None, &signer(), admitted),
        Err(ResponseFault::Evidence(EvidenceFault::Clock))
    ));
    // The transfer must carry the retained 70 bytes and start after the
    // cleanup finished.
    let shorter = TransferRecord {
        expected_bytes: 69,
        ..timed_out_transfer()
    };
    let early = TransferRecord {
        start: CLEANED_AT - 1,
        ..timed_out_transfer()
    };
    for transfer in [shorter, early] {
        assert!(matches!(
            first.successor(Some(transfer), &signer(), admitted),
            Err(ResponseFault::Evidence(EvidenceFault::UnboundTransfer))
        ));
    }
    // A transfer that starts exactly when the cleanup finished is bound.
    let at_cleanup = TransferRecord {
        start: CLEANED_AT,
        ..timed_out_transfer()
    };
    verified(&first.successor(Some(at_cleanup), &signer(), admitted)?)?;
    Ok(())
}

mod retention;

fn other_key() -> ed25519_dalek::VerifyingKey {
    ed25519_dalek::SigningKey::from_bytes(&[9; 32]).verifying_key()
}

#[test]
fn a_qualified_response_must_be_signed_under_the_admitted_key_with_the_provider_namespaces(
) -> TestResult {
    let (ended, _) = completed_qualified()?;
    let public = signing_key().verifying_key();
    let admitted = AdmittedRuntimeKey::new(KEY_ID, &public);
    assert!(matches!(
        ended.signed_response(&signer(), admitted, None),
        Err(ResponseFault::Evidence(EvidenceFault::Unrepresentable))
    ));
    let (ended, namespaces) = completed_qualified()?;
    let other = other_key();
    assert!(matches!(
        ended.signed_response(
            &signer(),
            AdmittedRuntimeKey::new(KEY_ID, &other),
            Some(namespaces)
        ),
        Err(ResponseFault::Sign(RuntimeSignerError::Unverified))
    ));
    Ok(())
}

#[test]
fn a_qualified_grant_must_carry_its_canonical_bytes_and_a_terminal_schedule() -> TestResult {
    let public = signing_key().verifying_key();
    let admitted = AdmittedRuntimeKey::new(KEY_ID, &public);
    let (ended, namespaces) = qualified_attempt(Some(b"not an admission grant"), true)?;
    assert!(matches!(
        ended.signed_response(&signer(), admitted, Some(namespaces)),
        Err(ResponseFault::Evidence(_))
    ));
    let (ended, namespaces) = qualified_attempt(None, false)?;
    assert!(matches!(
        ended.signed_response(&signer(), admitted, Some(namespaces)),
        Err(ResponseFault::Evidence(EvidenceFault::Unrepresentable))
    ));
    Ok(())
}

#[test]
fn a_successor_must_chain_to_its_predecessor() -> TestResult {
    let (ended, namespaces) = completed_qualified()?;
    let public = signing_key().verifying_key();
    let admitted = AdmittedRuntimeKey::new(KEY_ID, &public);
    let first = ended.signed_response(&signer(), admitted, Some(namespaces))?;
    let (_, grant) = qualified_grant(None)?;
    let records = first.records();
    assert!(matches!(
        records.verify_successor(records.clone(), &grant),
        Err(EvidenceFault::Record(
            SandboxProviderProtocolError::InconsistentFields
        ))
    ));
    let other = other_key();
    assert!(matches!(
        crate::attempt_records::response::authenticate_qualification(
            first,
            AdmittedRuntimeKey::new(KEY_ID, &other),
        ),
        Err(SandboxProviderProtocolError::SignatureInvalid)
    ));
    Ok(())
}

#[cfg(feature = "test-support")]
#[test]
fn a_failed_write_stops_the_export() -> TestResult {
    let (ended, namespaces) = completed_qualified()?;
    let public = signing_key().verifying_key();
    let first = ended.signed_response(
        &signer(),
        AdmittedRuntimeKey::new(KEY_ID, &public),
        Some(namespaces),
    )?;
    for failing in ["agr1", "tme2", "spy1", "sau1-0", "release1", "ready1"] {
        let root = tempfile::tempdir()?;
        let written = std::cell::RefCell::new(Vec::new());
        let result = first.export_with(root.path(), |_, name, _| {
            written.borrow_mut().push(name.to_owned());
            if name == failing {
                Err(std::io::Error::other("injected"))
            } else {
                Ok(())
            }
        });
        assert_eq!(
            result.map_err(|error| error.to_string()),
            Err("injected".to_owned())
        );
        assert_eq!(written.borrow().last().map(String::as_str), Some(failing));
    }
    Ok(())
}

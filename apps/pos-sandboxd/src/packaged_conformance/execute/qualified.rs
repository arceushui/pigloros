//! Verify the packaged provider's raw evidence against the real selector exchange.

use std::fs::File;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use sha2::{Digest as _, Sha256};

use pos_reference::provider_transport::guest::{GuestCommitment, GuestExecution};
use pos_reference::sandbox_provider_protocol::{
    AdmissionGrant, AdmittedSandboxProvider, AttemptEvidence, AttemptEvidenceContext,
    AttemptProgressCode, AttemptResponse, CancelSource, CleanupResult, EffectiveLimitRecord,
    EndingCode, KernelObservationEvidence, LauncherReady, MainExitCode, NamespaceIdentity,
    RequestedConfigurationEvidence, SandboxArchitecture, SandboxExecutionMode,
    SandboxProviderProtocolError, SandboxProviderResult, SandboxSyscallSet, ServiceResultCode,
    TerminalCode, TerminationEvidence,
};

use super::{refused, ConformanceError, SignedCase};
use crate::{KernelIdentity, ProviderNamespaces, TransientServiceUnitName};

const RECORD_LIMIT: u64 = 64 * 1024;

pub(super) fn check(
    admitted: &AdmittedSandboxProvider,
    commitment: &GuestCommitment,
    execution: &GuestExecution,
    provider_pid: u32,
    action: SignedCase,
) -> Result<Vec<String>, ConformanceError> {
    ProviderNamespaces::observe_process(provider_pid)
        .map_err(refused)
        .and_then(|namespaces| {
            check_exchange(
                Path::new(crate::TERMINAL_QUALIFICATION_DIRECTORY),
                &ReceivedResponse::of(execution),
                &ProviderBasis::of(admitted, commitment, execution, &namespaces),
                action,
            )
        })
}

struct ProviderBasis<'a> {
    agr1_digest: [u8; 32],
    elm1_digest: [u8; 32],
    limits: EffectiveLimitRecord<'a>,
    architecture: SandboxArchitecture,
    syscall_set: &'a SandboxSyscallSet,
    negative_probe_evidence: [u8; 32],
    public: &'a ed25519_dalek::VerifyingKey,
    namespaces: [NamespaceIdentity; 6],
}

impl<'a> ProviderBasis<'a> {
    fn of(
        admitted: &'a AdmittedSandboxProvider,
        commitment: &'a GuestCommitment,
        execution: &GuestExecution,
        namespaces: &ProviderNamespaces,
    ) -> Self {
        Self {
            agr1_digest: execution.agr1_digest(),
            elm1_digest: commitment.commitment.effective_limits_digest(),
            limits: commitment.commitment.effective_limit_record(admitted),
            architecture: admitted.host_profile().architecture,
            syscall_set: admitted.syscall_set(),
            negative_probe_evidence: admitted.host_profile().negative_probe_evidence,
            public: admitted.runtime_attestation_key(),
            namespaces: namespace_identities(namespaces),
        }
    }
}

fn namespace_identities(namespaces: &ProviderNamespaces) -> [NamespaceIdentity; 6] {
    namespaces
        .namespaces()
        .identities()
        .map(KernelIdentity::namespace)
}

fn check_exchange(
    root: &Path,
    received: &ReceivedResponse<'_>,
    basis: &ProviderBasis<'_>,
    action: SignedCase,
) -> Result<Vec<String>, ConformanceError> {
    let (grant, records) = read_exchange(root, received, action)?;
    let ready = records.launcher_ready()?;
    let context = AttemptEvidenceContext {
        attempt_id: grant.attempt_id,
        agr1_digest: basis.agr1_digest,
        elm1_digest: basis.elm1_digest,
        limits: basis.limits,
        mode: SandboxExecutionMode::AirGapped,
        architecture: basis.architecture,
        syscall_set: basis.syscall_set,
        ready: ready.as_ref(),
        provider_namespaces: &basis.namespaces,
        planned_endpoints: &[],
    };
    records.verify_response(
        &context,
        action,
        basis.negative_probe_evidence,
        basis.public,
    )?;
    Ok(records.hash_report())
}

fn read_exchange(
    root: &Path,
    received: &ReceivedResponse<'_>,
    action: SignedCase,
) -> Result<(AdmissionGrant, ExportedRecords), ConformanceError> {
    let grant = AdmissionGrant::from_canonical_cbor(received.grant).map_err(refused)?;
    let result = result_for_case(received.result, action)?;
    let records = evidence_directory(root, grant.attempt_id).and_then(|directory| {
        ExportedRecords::read(&directory, result.operational_events.len())
            .map_err(ConformanceError::Io)
    })?;
    records.check_wire(received)?;
    Ok((grant, records))
}

fn result_for_case(
    result: &[u8],
    action: SignedCase,
) -> Result<SandboxProviderResult, ConformanceError> {
    SandboxProviderResult::from_canonical_cbor(result)
        .map_err(refused)
        .and_then(|result| refuse_signed_output(result, action))
}

fn refuse_signed_output(
    result: SandboxProviderResult,
    action: SignedCase,
) -> Result<SandboxProviderResult, ConformanceError> {
    if action == SignedCase::SignalAdapter && result.output.is_some() {
        Err(refused("the signalled adapter returned signed output"))
    } else {
        Ok(result)
    }
}

fn evidence_directory(root: &Path, attempt_id: [u8; 16]) -> Result<PathBuf, ConformanceError> {
    let unit = TransientServiceUnitName::from_attempt_id(attempt_id).map_err(refused)?;
    Ok(root.join(unit.attempt_component()))
}

struct ReceivedResponse<'a> {
    grant: &'a [u8],
    receipt: &'a [u8],
    result: &'a [u8],
    audit: &'a [Vec<u8>],
}

impl<'a> ReceivedResponse<'a> {
    fn of(execution: &'a GuestExecution) -> Self {
        Self {
            grant: execution.agr1_bytes(),
            receipt: execution.spr1_bytes(),
            result: execution.spy1_bytes(),
            audit: execution.sau1_frames(),
        }
    }
}

struct ExportedRecords {
    agr1: Vec<u8>,
    rqe1: Vec<u8>,
    koe1: Vec<u8>,
    tme2: Vec<u8>,
    ready: Option<Vec<u8>>,
    release: Option<Vec<u8>>,
    spr1: Vec<u8>,
    spy1: Vec<u8>,
    audit: Vec<Vec<u8>>,
}

impl ExportedRecords {
    fn read(directory: &Path, audit_count: usize) -> io::Result<Self> {
        Ok(Self {
            agr1: record(directory, "agr1")?,
            rqe1: record(directory, "rqe1")?,
            koe1: record(directory, "koe1")?,
            tme2: record(directory, "tme2")?,
            ready: optional_record(directory, "ready1")?,
            release: optional_record(directory, "release1")?,
            spr1: record(directory, "spr1")?,
            spy1: record(directory, "spy1")?,
            audit: (0..audit_count)
                .map(|index| record(directory, &format!("sau1-{index}")))
                .collect::<io::Result<_>>()?,
        })
    }

    fn launcher_ready(&self) -> Result<Option<LauncherReady>, ConformanceError> {
        self.ready
            .as_deref()
            .map(LauncherReady::from_canonical_cbor)
            .transpose()
            .map_err(refused)
    }

    fn check_wire(&self, observed: &ReceivedResponse<'_>) -> Result<(), ConformanceError> {
        let received = (
            observed.grant,
            observed.receipt,
            observed.result,
            observed.audit,
        );
        let exported = (
            self.agr1.as_slice(),
            self.spr1.as_slice(),
            self.spy1.as_slice(),
            self.audit.as_slice(),
        );
        if received == exported {
            Ok(())
        } else {
            Err(refused(
                "the exported terminal bundle differs from the observed exchange",
            ))
        }
    }

    fn verify_evidence(
        &self,
        context: &AttemptEvidenceContext<'_>,
        action: SignedCase,
    ) -> Result<AttemptEvidence, ConformanceError> {
        let run = || -> Result<AttemptEvidence, SandboxProviderProtocolError> {
            let termination = TerminationEvidence::from_canonical_cbor(&self.tme2)?;
            require_case(&termination, action)?;
            AttemptEvidence::verify(
                RequestedConfigurationEvidence::from_canonical_cbor(&self.rqe1)?,
                KernelObservationEvidence::from_canonical_cbor(&self.koe1)?,
                termination,
                None,
                context,
            )
        };
        run().map_err(refused)
    }

    fn verify_response(
        &self,
        context: &AttemptEvidenceContext<'_>,
        action: SignedCase,
        negative_probe_evidence: [u8; 32],
        public: &ed25519_dalek::VerifyingKey,
    ) -> Result<(), ConformanceError> {
        self.verify_evidence(context, action)?
            .verify_response(&self.response(), negative_probe_evidence, public)
            .map_err(refused)
    }

    fn hash_report(&self) -> Vec<String> {
        let records = [
            ("agr1", Some(self.agr1.as_slice())),
            ("rqe1", Some(self.rqe1.as_slice())),
            ("koe1", Some(self.koe1.as_slice())),
            ("tme2", Some(self.tme2.as_slice())),
            ("spr1", Some(self.spr1.as_slice())),
            ("spy1", Some(self.spy1.as_slice())),
            ("ready1", self.ready.as_deref()),
            ("release1", self.release.as_deref()),
        ];
        records
            .into_iter()
            .filter_map(|(name, content)| Some(hash_line(name, content?)))
            .chain(
                self.audit
                    .iter()
                    .enumerate()
                    .map(|(index, bytes)| hash_line(&format!("sau1-{index}"), bytes)),
            )
            .collect()
    }

    fn response(&self) -> AttemptResponse<'_> {
        AttemptResponse {
            grant: &self.agr1,
            audit: &self.audit,
            receipt: &self.spr1,
            result: &self.spy1,
            release: self.release.as_deref(),
        }
    }
}

fn require_case(
    termination: &TerminationEvidence,
    action: SignedCase,
) -> Result<(), SandboxProviderProtocolError> {
    let consistent = match action {
        SignedCase::Run => true,
        SignedCase::FailInput => return verify_input_failure(termination),
        SignedCase::Cancel => released_cancellation(termination),
        SignedCase::SignalAdapter => released_signal(termination),
    };
    consistent
        .then_some(())
        .ok_or(SandboxProviderProtocolError::InconsistentFields)
}

fn released_cancellation(termination: &TerminationEvidence) -> bool {
    let fields = termination.fields();
    (
        fields.progress,
        fields.ending,
        fields.cancel_source,
        fields.cleanup.result,
        fields.terminal_code,
    ) == (
        AttemptProgressCode::Released,
        Some(EndingCode::Cancelled),
        Some(CancelSource::CancelRequest),
        CleanupResult::Proved,
        Some(TerminalCode::Cancelled),
    )
}

fn released_signal(termination: &TerminationEvidence) -> bool {
    let fields = termination.fields();
    let expected = (
        AttemptProgressCode::Released,
        Some(EndingCode::CgroupEmpty),
        None,
        CleanupResult::Proved,
        None,
        Some(TerminalCode::ProcessCrash),
    );
    let observed = (
        fields.progress,
        fields.ending,
        fields.cancel_source,
        fields.cleanup.result,
        fields.output_transfer,
        fields.terminal_code,
    );
    observed == expected
        && fields.service.is_some_and(|service| {
            (
                service.result,
                service.exec_main_code,
                i32::from(service.exec_main_status),
            ) == (
                ServiceResultCode::Signal,
                MainExitCode::Killed,
                rustix::process::Signal::KILL.as_raw(),
            )
        })
}

fn verify_input_failure(
    termination: &TerminationEvidence,
) -> Result<(), SandboxProviderProtocolError> {
    let fields = termination.fields();
    let observed = (
        fields.progress,
        fields.input.accepted_bytes,
        fields.input.complete,
        fields.cleanup.result,
        fields.terminal_code,
    );
    let expected = (
        AttemptProgressCode::NotStarted,
        0,
        false,
        CleanupResult::NothingCommitted,
        Some(TerminalCode::ProtocolFailure),
    );
    if observed == expected {
        Ok(())
    } else {
        Err(SandboxProviderProtocolError::InconsistentFields)
    }
}

fn hash_line(name: &str, bytes: &[u8]) -> String {
    let digest = crate::hex::lower_hex(&Sha256::digest(bytes));
    format!("bundle-record\t{name}\t{digest}")
}

fn record(directory: &Path, name: &str) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    File::open(directory.join(name))?
        .take(RECORD_LIMIT + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > RECORD_LIMIT {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(bytes)
}

fn optional_record(directory: &Path, name: &str) -> io::Result<Option<Vec<u8>>> {
    match record(directory, name) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;
    use crate::AttemptRecords;
    use pos_reference::sandbox_provider_protocol::PayloadDescriptor;

    type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

    struct Fixture {
        root: tempfile::TempDir,
        retained: crate::RetainedResponse,
        namespaces: crate::ProviderNamespaces,
        public: ed25519_dalek::VerifyingKey,
    }

    impl Fixture {
        fn new() -> TestResult<Self> {
            let (retained, namespaces, public) =
                crate::RetainedResponse::qualified_input_failure_for_test()?;
            let root = tempfile::tempdir()?;
            retained.export_qualification(root.path())?;
            Ok(Self {
                root,
                retained,
                namespaces,
                public,
            })
        }

        fn received(&self) -> ReceivedResponse<'_> {
            let wire = self.retained.response();
            ReceivedResponse {
                grant: wire.grant,
                receipt: wire.receipt,
                result: wire.result,
                audit: wire.audit,
            }
        }

        fn basis(&self) -> TestResult<ProviderBasis<'_>> {
            let grant = self.retained.grant();
            let authority = grant.evidence_authority().ok_or("missing authority")?;
            Ok(ProviderBasis {
                agr1_digest: grant.digest(),
                elm1_digest: grant.effective_limits_digest(),
                limits: authority.limits,
                architecture: authority.syscall_set.architecture,
                syscall_set: authority.syscall_set,
                negative_probe_evidence: grant.negative_probe_evidence(),
                public: &self.public,
                namespaces: namespace_identities(&self.namespaces),
            })
        }

        fn directory(&self) -> TestResult<PathBuf> {
            let attempt = self.retained.records().termination().fields().attempt_id;
            evidence_directory(self.root.path(), attempt).map_err(|error| error.to_string().into())
        }

        fn records(&self) -> TestResult<ExportedRecords> {
            let audit = self.retained.response().audit.len();
            Ok(ExportedRecords::read(&self.directory()?, audit)?)
        }

        fn check(&self, action: SignedCase) -> TestResult<Result<Vec<String>, ConformanceError>> {
            Ok(check_exchange(
                self.root.path(),
                &self.received(),
                &self.basis()?,
                action,
            ))
        }
    }

    fn context<'a>(
        basis: &'a ProviderBasis<'a>,
        ready: Option<&'a LauncherReady>,
        attempt_id: [u8; 16],
    ) -> AttemptEvidenceContext<'a> {
        AttemptEvidenceContext {
            attempt_id,
            agr1_digest: basis.agr1_digest,
            elm1_digest: basis.elm1_digest,
            limits: basis.limits,
            mode: SandboxExecutionMode::AirGapped,
            architecture: basis.architecture,
            syscall_set: basis.syscall_set,
            ready,
            provider_namespaces: &basis.namespaces,
            planned_endpoints: &[],
        }
    }

    #[test]
    fn the_signed_input_failure_bundle_is_bound_to_the_received_response() -> TestResult {
        let fixture = Fixture::new()?;
        let report = fixture
            .check(SignedCase::FailInput)?
            .map_err(|error| error.to_string())?;
        assert_eq!(report.len(), 6 + fixture.received().audit.len());
        assert!(report[0].starts_with("bundle-record\tagr1\t"));
        assert!(report[1].starts_with("bundle-record\trqe1\t"));

        let mut records = fixture.records()?;
        let attempt = fixture.retained.records().termination().fields().attempt_id;
        let basis = fixture.basis()?;
        let context = context(&basis, None, attempt);
        let probe = basis.negative_probe_evidence;
        records.verify_response(&context, SignedCase::FailInput, probe, basis.public)?;

        records.spy1.push(0);
        assert!(records.check_wire(&fixture.received()).is_err());
        records.spy1.pop();
        let tampers: [fn(&mut ExportedRecords); 3] = [
            |records| records.tme2.push(0),
            |records| records.rqe1.push(0),
            |records| records.koe1.push(0),
        ];
        for tamper in tampers {
            let mut tampered = fixture.records()?;
            tamper(&mut tampered);
            assert!(tampered
                .verify_response(&context, SignedCase::FailInput, probe, basis.public)
                .is_err());
        }
        assert!(records
            .verify_response(&context, SignedCase::FailInput, [0; 32], basis.public)
            .is_err());
        Ok(())
    }

    #[test]
    fn an_exchange_for_another_case_is_refused() -> TestResult {
        let fixture = Fixture::new()?;
        for action in [SignedCase::Cancel, SignedCase::SignalAdapter] {
            assert!(fixture.check(action)?.is_err());
        }
        let mut basis = fixture.basis()?;
        basis.negative_probe_evidence = [0; 32];
        assert!(check_exchange(
            fixture.root.path(),
            &fixture.received(),
            &basis,
            SignedCase::FailInput
        )
        .is_err());
        Ok(())
    }

    #[test]
    fn an_unreadable_exchange_is_refused_before_any_verification() -> TestResult {
        let fixture = Fixture::new()?;
        let basis = fixture.basis()?;
        let good = fixture.received();
        let rejected = |received: &ReceivedResponse<'_>, root: &Path| {
            check_exchange(root, received, &basis, SignedCase::FailInput).is_err()
        };
        let grant = ReceivedResponse {
            grant: b"not a grant",
            ..fixture.received()
        };
        assert!(rejected(&grant, fixture.root.path()));
        let result = ReceivedResponse {
            result: b"not a result",
            ..fixture.received()
        };
        assert!(rejected(&result, fixture.root.path()));
        let receipt = ReceivedResponse {
            receipt: b"another receipt",
            ..fixture.received()
        };
        assert!(rejected(&receipt, fixture.root.path()));
        let empty = tempfile::tempdir()?;
        assert!(rejected(&good, empty.path()));
        let garbage = fixture.directory()?.join("ready1");
        std::fs::write(garbage, b"not a ready record")?;
        assert!(rejected(&good, fixture.root.path()));
        Ok(())
    }

    #[test]
    fn every_mandatory_record_and_audit_frame_must_exist() -> TestResult {
        let fixture = Fixture::new()?;
        let directory = fixture.directory()?;
        let audit = fixture.retained.response().audit.len();
        assert!(audit > 0);
        let mut names: Vec<String> = ["agr1", "rqe1", "koe1", "tme2", "spr1", "spy1"]
            .map(str::to_owned)
            .into();
        names.extend((0..audit).map(|index| format!("sau1-{index}")));
        for name in names {
            let path = directory.join(&name);
            let bytes = std::fs::read(&path)?;
            std::fs::remove_file(&path)?;
            assert!(ExportedRecords::read(&directory, audit).is_err(), "{name}");
            std::fs::write(&path, bytes)?;
        }
        ExportedRecords::read(&directory, audit)?;
        for optional in ["ready1", "release1"] {
            let path = directory.join(optional);
            std::fs::create_dir(&path)?;
            assert!(
                ExportedRecords::read(&directory, audit).is_err(),
                "{optional}"
            );
            std::fs::remove_dir(&path)?;
        }
        Ok(())
    }

    #[test]
    fn optional_records_are_hashed_in_the_report() -> TestResult {
        let fixture = Fixture::new()?;
        let mut records = fixture.records()?;
        let without = records.hash_report();
        records.ready = Some(b"ready".to_vec());
        records.release = Some(b"release".to_vec());
        let with = records.hash_report();
        assert_eq!(with.len(), without.len() + 2);
        let digest = crate::hex::lower_hex(&Sha256::digest(b"release"));
        assert!(with.contains(&format!("bundle-record\trelease1\t{digest}")));
        assert_eq!(records.response().release, Some(b"release".as_slice()));
        assert!(records.launcher_ready().is_err());
        records.ready = None;
        assert!(records.launcher_ready()?.is_none());
        Ok(())
    }

    #[test]
    fn only_a_released_cancel_request_and_a_killed_adapter_qualify() -> TestResult {
        let cancelled = AttemptRecords::released_cancelled_for_qualification_test()?;
        let killed = AttemptRecords::released_signalled_for_qualification_test(9)?;
        let crashed = AttemptRecords::released_signalled_for_qualification_test(11)?;
        assert!(released_cancellation(cancelled.termination()));
        assert!(!released_cancellation(killed.termination()));
        assert!(released_signal(killed.termination()));
        assert!(!released_signal(cancelled.termination()));
        assert!(!released_signal(crashed.termination()));
        Ok(())
    }

    #[test]
    fn a_record_is_read_up_to_its_limit_and_no_further() -> TestResult {
        let directory = tempfile::tempdir()?;
        assert_eq!(RECORD_LIMIT, 65_536);
        let read_of = |length: u64| -> TestResult<io::Result<Vec<u8>>> {
            std::fs::write(
                directory.path().join("record"),
                vec![0xa5; usize::try_from(length)?],
            )?;
            Ok(record(directory.path(), "record"))
        };
        assert_eq!(
            read_of(RECORD_LIMIT - 1)?.ok().map(|bytes| bytes.len()),
            Some(65_535)
        );
        assert_eq!(
            read_of(RECORD_LIMIT)?.ok().map(|bytes| bytes.len()),
            Some(65_536)
        );
        assert_eq!(
            read_of(RECORD_LIMIT + 1)?.err().map(|error| error.kind()),
            Some(io::ErrorKind::InvalidData)
        );
        Ok(())
    }

    #[test]
    fn each_case_accepts_only_its_own_termination() -> TestResult {
        let fixture = Fixture::new()?;
        let input_failure = fixture.retained.records().termination();
        let cancelled = AttemptRecords::released_cancelled_for_qualification_test()?;
        let killed = AttemptRecords::released_signalled_for_qualification_test(9)?;
        let cases = [
            SignedCase::Run,
            SignedCase::FailInput,
            SignedCase::Cancel,
            SignedCase::SignalAdapter,
        ];
        let accepted = |termination: &TerminationEvidence| {
            cases.map(|action| require_case(termination, action).is_ok())
        };
        assert_eq!(accepted(input_failure), [true, true, false, false]);
        assert_eq!(
            accepted(cancelled.termination()),
            [true, false, true, false]
        );
        assert_eq!(accepted(killed.termination()), [true, false, false, true]);
        assert!(matches!(
            require_case(input_failure, SignedCase::Cancel),
            Err(SandboxProviderProtocolError::InconsistentFields)
        ));
        Ok(())
    }

    #[test]
    fn the_input_failure_case_refuses_another_termination() -> TestResult {
        let fixture = Fixture::new()?;
        let mut records = fixture.records()?;
        let completed = crate::RetainedResponse::qualified_completed_for_test()?;
        records.tme2 = completed.records().termination().canonical_bytes().to_vec();
        let basis = fixture.basis()?;
        let attempt = fixture.retained.records().termination().fields().attempt_id;
        let context = context(&basis, None, attempt);
        assert_eq!(
            records
                .verify_evidence(&context, SignedCase::FailInput)
                .err()
                .map(|error| error.to_string()),
            Some(refused(SandboxProviderProtocolError::InconsistentFields).to_string())
        );
        Ok(())
    }

    #[test]
    fn an_input_failure_is_only_an_unstarted_attempt_with_no_accepted_input() -> TestResult {
        let fixture = Fixture::new()?;
        verify_input_failure(fixture.retained.records().termination())?;
        let released = AttemptRecords::released_cancelled_for_qualification_test()?;
        assert!(verify_input_failure(released.termination()).is_err());
        Ok(())
    }

    #[test]
    fn a_signalled_adapter_may_not_return_signed_output() -> TestResult {
        let fixture = Fixture::new()?;
        let bytes = fixture.received().result;
        let decoded = result_for_case(bytes, SignedCase::SignalAdapter)?;
        assert!(decoded.output.is_none());
        assert!(result_for_case(b"not a result", SignedCase::SignalAdapter).is_err());
        let mut with_output = decoded;
        with_output.output = Some(PayloadDescriptor {
            byte_length: 1,
            digest: [1; 32],
        });
        assert!(refuse_signed_output(with_output.clone(), SignedCase::SignalAdapter).is_err());
        let kept = refuse_signed_output(with_output.clone(), SignedCase::Run)?;
        assert_eq!(kept, with_output);
        Ok(())
    }

    #[test]
    fn a_zero_attempt_has_no_evidence_directory() {
        assert!(evidence_directory(Path::new("/"), [0; 16]).is_err());
        let directory = evidence_directory(Path::new("/root"), [1; 16]);
        assert!(directory.is_ok_and(|path| path.starts_with("/root/")));
    }

    #[test]
    fn the_bundle_reader_rejects_missing_and_oversized_mandatory_records() -> io::Result<()> {
        let root = tempfile::tempdir()?;
        let path = root.path();
        assert!(ExportedRecords::read(path, 0).is_err());
        let ready = path.join("ready1");
        std::fs::write(&ready, b"READY1")?;
        assert_eq!(
            optional_record(path, "ready1")?.as_deref(),
            Some(b"READY1".as_slice())
        );
        File::options()
            .write(true)
            .open(&ready)?
            .set_len(RECORD_LIMIT + 1)?;
        assert!(optional_record(path, "ready1").is_err());
        Ok(())
    }

    fn host_execution() -> GuestExecution {
        GuestExecution::from_frames_for_test(
            b"grant".to_vec(),
            b"receipt".to_vec(),
            b"result".to_vec(),
            vec![b"first".to_vec(), b"second".to_vec()],
        )
    }

    #[test]
    fn the_received_response_is_the_execution_frames() {
        let execution = host_execution();
        let received = ReceivedResponse::of(&execution);
        assert_eq!(received.grant, b"grant");
        assert_eq!(received.receipt, b"receipt");
        assert_eq!(received.result, b"result");
        assert_eq!(received.audit, [b"first".to_vec(), b"second".to_vec()]);
    }

    #[test]
    fn the_basis_is_the_admitted_provider_and_the_commitment() -> TestResult {
        let (evaluation, selector) =
            pos_reference::provider_admission::test_support::admitted_execution()
                .map_err(|error| error.to_string())?;
        let provider = selector.provider();
        let commitment = pos_reference::provider_transport::guest::GuestProviderClient::commitment(
            &selector,
            &evaluation,
            0,
            1_800_000_000,
        )?;
        let execution = host_execution();
        let namespaces = ProviderNamespaces::observe_process(std::process::id())?;
        let basis = ProviderBasis::of(provider, &commitment, &execution, &namespaces);
        assert_eq!(basis.agr1_digest, execution.agr1_digest());
        assert_eq!(
            basis.elm1_digest,
            commitment.commitment.effective_limits_digest()
        );
        assert_eq!(basis.architecture, provider.host_profile().architecture);
        assert_eq!(
            basis.negative_probe_evidence,
            provider.host_profile().negative_probe_evidence
        );
        assert_eq!(basis.public, provider.runtime_attestation_key());
        assert_eq!(basis.namespaces.len(), 6);

        let error = check(
            provider,
            &commitment,
            &execution,
            std::process::id(),
            SignedCase::Run,
        )
        .err()
        .map(|error| error.to_string());
        assert!(
            error.is_some_and(|text| text.starts_with("the provider exchange could not be set up"))
        );
        Ok(())
    }
}

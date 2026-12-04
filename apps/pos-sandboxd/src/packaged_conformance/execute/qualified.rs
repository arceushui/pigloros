//! Verify the packaged provider's raw evidence against the real selector exchange.

use std::fs::File;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use sha2::{Digest as _, Sha256};

use pos_reference::provider_transport::guest::{GuestCommitment, GuestExecution};
use pos_reference::sandbox_provider_protocol::{
    AdmissionGrant, AdmittedSandboxProvider, AttemptEvidence, AttemptEvidenceContext,
    AttemptEvidenceProfile, AttemptProgressCode, AttemptResponse, CancelSource, CleanupResult,
    EndingCode, KernelObservationEvidence, LauncherReady, MainExitCode,
    RequestedConfigurationEvidence, SandboxProviderProtocolError, SandboxProviderResult,
    ServiceResultCode, TerminalCode, TerminationEvidence,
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
    let received = ReceivedResponse {
        grant: execution.agr1_bytes(),
        receipt: execution.spr1_bytes(),
        result: execution.spy1_bytes(),
        audit: execution.sau1_frames(),
    };
    let root = Path::new(crate::TERMINAL_QUALIFICATION_DIRECTORY);
    let (grant, records) = read_exchange(root, &received, action)?;
    let ready = records.launcher_ready()?;
    let namespaces = ProviderNamespaces::observe_process(provider_pid).map_err(refused)?;
    let namespaces = namespaces
        .namespaces()
        .identities()
        .map(KernelIdentity::namespace);
    let context = AttemptEvidenceContext {
        provider_profile: AttemptEvidenceProfile::SystemdTerminalHold,
        attempt_id: grant.attempt_id,
        agr1_digest: execution.agr1_digest(),
        elm1_digest: commitment.commitment.effective_limits_digest(),
        limits: commitment.commitment.effective_limit_record(admitted),
        mode: pos_reference::sandbox_provider_protocol::SandboxExecutionMode::AirGapped,
        architecture: admitted.host_profile().architecture,
        ready: ready.as_ref(),
        provider_namespaces: &namespaces,
        planned_endpoints: &[],
    };
    records.verify_response(
        &context,
        action,
        admitted.host_profile().negative_probe_evidence,
        admitted.runtime_attestation_key(),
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
    let directory = evidence_directory(root, grant.attempt_id)?;
    let records = ExportedRecords::read(&directory, result.operational_events.len())?;
    records.check_wire(received)?;
    Ok((grant, records))
}

fn result_for_case(
    result: &[u8],
    action: SignedCase,
) -> Result<SandboxProviderResult, ConformanceError> {
    let result = SandboxProviderResult::from_canonical_cbor(result).map_err(refused)?;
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
            let termination = TerminationEvidence::from_systemd_canonical_cbor(&self.tme2)?;
            if action == SignedCase::Cancel && !released_cancellation(&termination) {
                return Err(SandboxProviderProtocolError::InconsistentFields);
            }
            if action == SignedCase::FailInput {
                verify_input_failure(&termination)?;
            }
            if action == SignedCase::SignalAdapter && !released_signal(&termination) {
                return Err(SandboxProviderProtocolError::InconsistentFields);
            }
            AttemptEvidence::verify(
                RequestedConfigurationEvidence::from_systemd_canonical_cbor(&self.rqe1)?,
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
    use pos_reference::sandbox_provider_protocol::SandboxExecutionMode;

    #[test]
    fn the_signed_input_failure_bundle_is_bound_to_the_received_response(
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let (retained, namespaces, public) =
            crate::RetainedResponse::qualified_input_failure_for_test()?;
        let root = tempfile::tempdir()?;
        retained.export_qualification(root.path())?;
        let attempt = retained.records().termination().fields().attempt_id;
        let wire = retained.response();
        let received = ReceivedResponse {
            grant: wire.grant,
            receipt: wire.receipt,
            result: wire.result,
            audit: wire.audit,
        };
        let (observed_grant, mut records) =
            read_exchange(root.path(), &received, SignedCase::FailInput)?;
        assert_eq!(observed_grant.attempt_id, attempt);
        let namespaces = namespaces
            .namespaces()
            .identities()
            .map(KernelIdentity::namespace);
        let grant = retained.grant();
        let (architecture, limits) = grant.evidence_authority().ok_or("missing authority")?;
        let ready = records.launcher_ready()?;
        let context = AttemptEvidenceContext {
            provider_profile: AttemptEvidenceProfile::SystemdTerminalHold,
            attempt_id: attempt,
            agr1_digest: grant.digest(),
            elm1_digest: grant.effective_limits_digest(),
            limits,
            mode: SandboxExecutionMode::AirGapped,
            architecture,
            ready: ready.as_ref(),
            provider_namespaces: &namespaces,
            planned_endpoints: &[],
        };
        records.verify_response(
            &context,
            SignedCase::FailInput,
            grant.negative_probe_evidence(),
            &public,
        )?;
        assert_eq!(records.hash_report().len(), 6 + wire.audit.len());

        records.spy1.push(0);
        assert!(records.check_wire(&received).is_err());
        records.spy1.pop();
        records.tme2.push(0);
        assert!(records
            .verify_response(
                &context,
                SignedCase::FailInput,
                grant.negative_probe_evidence(),
                &public,
            )
            .is_err());
        Ok(())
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
}

//! Verify the packaged provider's raw evidence against the real selector exchange.

use std::fs::File;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use sha2::{Digest as _, Sha256};

use pos_reference::provider_transport::guest::{GuestCommitment, GuestExecution};
use pos_reference::sandbox_provider_protocol::{
    AdmissionGrant, AdmittedSandboxProvider, AttemptEvidence, AttemptEvidenceContext,
    AttemptEvidenceProfile, AttemptResponse, KernelObservationEvidence, LauncherReady,
    RequestedConfigurationEvidence, SandboxProviderProtocolError, SandboxProviderResult,
    TerminationEvidence,
};

use super::{refused, ConformanceError};
use crate::{KernelIdentity, ProviderNamespaces, TransientServiceUnitName};

const RECORD_LIMIT: u64 = 64 * 1024;

pub(super) fn check(
    admitted: &AdmittedSandboxProvider,
    commitment: &GuestCommitment,
    execution: &GuestExecution,
    provider_pid: u32,
) -> Result<Vec<String>, ConformanceError> {
    let grant = AdmissionGrant::from_canonical_cbor(execution.agr1_bytes()).map_err(refused)?;
    let result =
        SandboxProviderResult::from_canonical_cbor(execution.spy1_bytes()).map_err(refused)?;
    let directory = evidence_directory(grant.attempt_id)?;
    let records = ExportedRecords::read(&directory, result.operational_events.len())?;
    records.check_wire(execution)?;

    let ready = records
        .ready
        .as_deref()
        .map(LauncherReady::from_canonical_cbor)
        .transpose()
        .map_err(refused)?;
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
    let evidence = records.verify_evidence(&context)?;
    evidence
        .verify_response(
            &records.response(),
            admitted.host_profile().negative_probe_evidence,
            admitted.runtime_attestation_key(),
        )
        .map_err(refused)?;
    Ok(records.hash_report())
}

fn evidence_directory(attempt_id: [u8; 16]) -> Result<PathBuf, ConformanceError> {
    let unit = TransientServiceUnitName::from_attempt_id(attempt_id).map_err(refused)?;
    Ok(Path::new(crate::TERMINAL_QUALIFICATION_DIRECTORY).join(unit.attempt_component()))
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

    fn check_wire(&self, execution: &GuestExecution) -> Result<(), ConformanceError> {
        let observed = (
            execution.agr1_bytes(),
            execution.spr1_bytes(),
            execution.spy1_bytes(),
            execution.sau1_frames(),
        );
        let exported = (
            self.agr1.as_slice(),
            self.spr1.as_slice(),
            self.spy1.as_slice(),
            self.audit.as_slice(),
        );
        if observed == exported {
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
    ) -> Result<AttemptEvidence, ConformanceError> {
        let run = || -> Result<AttemptEvidence, SandboxProviderProtocolError> {
            AttemptEvidence::verify(
                RequestedConfigurationEvidence::from_systemd_canonical_cbor(&self.rqe1)?,
                KernelObservationEvidence::from_canonical_cbor(&self.koe1)?,
                TerminationEvidence::from_systemd_canonical_cbor(&self.tme2)?,
                None,
                context,
            )
        };
        run().map_err(refused)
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

fn hash_line(name: &str, bytes: &[u8]) -> String {
    let digest = crate::lower_hex(&Sha256::digest(bytes));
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

mod runtime_timeout;

use std::num::NonZeroU64;

use ciborium::value::Value;

use super::observed::{cgroup_identity, cgroup_identity_value, work_mount_parts};
use super::{
    code, code_value, consistent, counters, digest, digest_value, open, optional, optional_value,
    seal, uint_in, KernelObservationEvidence, RequestedConfigurationEvidence, Result,
};
use crate::sandbox_provider_protocol::codec::{
    array, bool_value, byte_string, bytes_value, id16, text_value, uint, uint_value,
};
use crate::sandbox_provider_protocol::{
    AttemptProgressCode, BarrierFailure, CancelSource, CgroupCounters, CgroupIdentity,
    CgroupSnapshot, CleanupResult, Contradiction, EndingCode, LaunchFailure,
    LocalNetworkTerminationCode, MainExitCode, OutputCaptureFacts, SandboxProviderProtocolError,
    ServiceFacts, ServiceResultCode, StartJobResult, TerminalCode, TerminationFacts, UnitIdentity,
    WorkMountFacts, WorkStatfsFacts,
};

pub use runtime_timeout::RuntimeTimeoutProof;

const MAGIC: &str = "TME2";
const MAX_RECORD_BYTES: usize = 64 * 1024;
const MAX_SOURCE_BYTES: usize = 4096;
const MAX_TRANSFER_BYTES: u64 = 128 * 1024 * 1024;
const MAX_LIVE_ATTEMPTS: u64 = 256;
const MAX_SIGNAL: u8 = 64;
const MIN_FRAMED_BYTES: u64 = 21;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum CgroupEmptyBasis {
    Events = 0,
    Deleted = 1,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CgroupSources {
    pub cgroup: CgroupIdentity,
    pub observed_at: u64,
    pub sources: [Vec<u8>; 4],
}

impl CgroupSources {
    fn value(&self) -> Value {
        Value::Array(vec![
            cgroup_identity_value(self.cgroup),
            uint_value(self.observed_at),
            Value::Array(
                self.sources
                    .iter()
                    .map(|source| bytes_value(source))
                    .collect(),
            ),
        ])
    }

    fn decode(value: &Value) -> Result<(Self, CgroupSnapshot)> {
        let [cgroup, observed_at, sources] = array::<3>(value)?;
        let [memory, swap, pids, cpu] = array::<4>(sources)?;
        let decoded = Self {
            cgroup: cgroup_identity(cgroup)?,
            observed_at: uint(observed_at)?,
            sources: [source(memory)?, source(swap)?, source(pids)?, source(cpu)?],
        };
        counters::parse(&decoded.sources)
            .ok_or(SandboxProviderProtocolError::InvalidEncoding)
            .map(|counters| {
                let snapshot = decoded.snapshot(counters);
                (decoded, snapshot)
            })
    }

    const fn snapshot(&self, counters: CgroupCounters) -> CgroupSnapshot {
        CgroupSnapshot {
            cgroup: self.cgroup,
            observed_at: self.observed_at,
            counters,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TransferRecord {
    pub start: u64,
    pub deadline: u64,
    pub finish: u64,
    pub expected_bytes: u64,
    pub accepted_bytes: u64,
    pub complete: bool,
}

impl TransferRecord {
    fn value(self) -> Value {
        Value::Array(vec![
            uint_value(self.start),
            uint_value(self.deadline),
            uint_value(self.finish),
            uint_value(self.expected_bytes),
            uint_value(self.accepted_bytes),
            Value::Bool(self.complete),
        ])
    }

    fn decode(value: &Value) -> Result<Self> {
        let [start, deadline, finish, expected, accepted, complete] = array::<6>(value)?;
        Ok(Self {
            start: uint(start)?,
            deadline: uint(deadline)?,
            finish: uint(finish)?,
            expected_bytes: uint_in(expected, 0..=MAX_TRANSFER_BYTES)?,
            accepted_bytes: uint_in(accepted, 0..=MAX_TRANSFER_BYTES)?,
            complete: bool_value(complete)?,
        })
    }

    const fn ordered(self) -> bool {
        self.start <= self.deadline
            && self.start <= self.finish
            && self.complete
                == (self.accepted_bytes == self.expected_bytes && self.finish <= self.deadline)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OutputCaptureRecord {
    pub accepted_bytes: u64,
    pub ceiling_reached: bool,
    pub complete_frame: bool,
}

impl OutputCaptureRecord {
    fn value(self) -> Value {
        Value::Array(vec![
            uint_value(self.accepted_bytes),
            Value::Bool(self.ceiling_reached),
            Value::Bool(self.complete_frame),
        ])
    }

    fn decode(value: &Value) -> Result<Self> {
        let [accepted, ceiling, frame] = array::<3>(value)?;
        Ok(Self {
            accepted_bytes: uint_in(accepted, 0..=MAX_TRANSFER_BYTES)?,
            ceiling_reached: bool_value(ceiling)?,
            complete_frame: bool_value(frame)?,
        })
    }

    const fn ordered(self) -> bool {
        !self.complete_frame || (!self.ceiling_reached && self.accepted_bytes >= MIN_FRAMED_BYTES)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LocalNetworkRecord {
    pub termination: Option<LocalNetworkTerminationCode>,
    pub watchdog_closed: bool,
}

impl LocalNetworkRecord {
    fn value(self) -> Value {
        Value::Array(vec![
            optional_value(self.termination, code_value),
            Value::Bool(self.watchdog_closed),
        ])
    }

    fn decode(value: &Value) -> Result<Self> {
        let [termination, closed] = array::<2>(value)?;
        Ok(Self {
            termination: optional(termination, code)?,
            watchdog_closed: bool_value(closed)?,
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AdmissionLedger {
    pub active_attempts: u64,
    pub incomplete_inputs: u64,
}

impl AdmissionLedger {
    fn value(self) -> Value {
        Value::Array(vec![
            uint_value(self.active_attempts),
            uint_value(self.incomplete_inputs),
        ])
    }

    fn decode(value: &Value) -> Result<Self> {
        let [active, incomplete] = array::<2>(value)?;
        Ok(Self {
            active_attempts: uint_in(active, 1..=MAX_LIVE_ATTEMPTS)?,
            incomplete_inputs: uint_in(incomplete, 0..=MAX_LIVE_ATTEMPTS)?,
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CleanupRecord {
    pub result: CleanupResult,
    pub empty_basis: Option<CgroupEmptyBasis>,
    pub finished_at: u64,
}

impl CleanupRecord {
    fn value(self) -> Value {
        Value::Array(vec![
            code_value(self.result),
            optional_value(self.empty_basis, code_value),
            uint_value(self.finished_at),
        ])
    }

    fn decode(value: &Value) -> Result<Self> {
        let [result, basis, finished] = array::<3>(value)?;
        Ok(Self {
            result: code(result)?,
            empty_basis: optional(basis, code)?,
            finished_at: uint(finished)?,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TerminationEvidenceFields {
    pub attempt_id: [u8; 16],
    pub agr1_digest: [u8; 32],
    pub elm1_digest: [u8; 32],
    pub koe1_digest: [u8; 32],
    pub progress: AttemptProgressCode,
    pub launch_failure: Option<LaunchFailure>,
    pub start_job: Option<StartJobResult>,
    pub unit: Option<UnitIdentity>,
    pub baseline: Option<CgroupSources>,
    pub terminal: Option<CgroupSources>,
    pub contradiction: Option<Contradiction>,
    pub service: Option<ServiceFacts>,
    pub ending: Option<EndingCode>,
    pub barrier_failure: Option<BarrierFailure>,
    pub input: TransferRecord,
    pub output_capture: Option<OutputCaptureRecord>,
    pub output_transfer: Option<TransferRecord>,
    pub local_network: Option<LocalNetworkRecord>,
    pub admission: AdmissionLedger,
    pub work_after: Option<WorkStatfsFacts>,
    pub watchdog_deadline: u64,
    pub cancel_source: Option<CancelSource>,
    pub cleanup: CleanupRecord,
    pub previous_termination_digest: Option<[u8; 32]>,
    pub terminal_code: Option<TerminalCode>,
    pub adapter_input: Option<TransferRecord>,
}

type Snapshots = (Option<CgroupSnapshot>, Option<CgroupSnapshot>);

impl TerminationEvidenceFields {
    fn unsigned(&self) -> Vec<Value> {
        vec![
            text_value(MAGIC),
            uint_value(1),
            bytes_value(&self.attempt_id),
            digest_value(&self.agr1_digest),
            digest_value(&self.elm1_digest),
            digest_value(&self.koe1_digest),
            code_value(self.progress),
            optional_value(self.launch_failure, code_value),
            optional_value(self.start_job, code_value),
            optional_value(self.unit, unit_value),
            optional_value(self.baseline.as_ref(), CgroupSources::value),
            optional_value(self.terminal.as_ref(), CgroupSources::value),
            optional_value(self.contradiction, code_value),
            optional_value(self.service, service_value),
            optional_value(self.ending, code_value),
            optional_value(self.barrier_failure, code_value),
            self.input.value(),
            optional_value(self.output_capture, OutputCaptureRecord::value),
            optional_value(self.output_transfer, TransferRecord::value),
            optional_value(self.local_network, LocalNetworkRecord::value),
            self.admission.value(),
            optional_value(self.work_after, work_statfs_value),
            uint_value(self.watchdog_deadline),
            optional_value(self.cancel_source, code_value),
            self.cleanup.value(),
            optional_value(self.previous_termination_digest.as_ref(), digest_value),
            optional_value(self.terminal_code, code_value),
            optional_value(self.adapter_input, TransferRecord::value),
        ]
    }

    fn decode(fields: &[Value; 28]) -> Result<(Self, Snapshots)> {
        let (attempt_id, agr1_digest, elm1_digest, koe1_digest) = bindings(fields)?;
        let (progress, launch_failure, start_job, unit) = launch(fields)?;
        let ((baseline, baseline_snapshot), (terminal, terminal_snapshot)) = snapshots(fields)?;
        let (contradiction, service, ending, barrier_failure) = outcome(fields)?;
        let (input, output_capture, output_transfer, local_network) = transfers(fields)?;
        let (admission, work_after, watchdog_deadline, cancel_source) = ledger(fields)?;
        let (cleanup, previous_termination_digest, terminal_code, adapter_input) =
            conclusion(fields)?;
        let decoded = Self {
            attempt_id,
            agr1_digest,
            elm1_digest,
            koe1_digest,
            progress,
            launch_failure,
            start_job,
            unit,
            baseline,
            terminal,
            contradiction,
            service,
            ending,
            barrier_failure,
            input,
            output_capture,
            output_transfer,
            local_network,
            admission,
            work_after,
            watchdog_deadline,
            cancel_source,
            cleanup,
            previous_termination_digest,
            terminal_code,
            adapter_input,
        };
        consistent(decoded.shaped() && decoded.ordered())
            .map(|()| (decoded, (baseline_snapshot, terminal_snapshot)))
    }

    fn shaped(&self) -> bool {
        let progressed = match self.progress {
            AttemptProgressCode::NotStarted => self.not_started_shape(),
            AttemptProgressCode::StartedNotReleased => self.started_shape(),
            AttemptProgressCode::Released => self.released_shape(),
        };
        progressed
            && self.service.is_none_or(exit_status_matches)
            && self.cleanup.empty_basis.is_some()
                == (self.cleanup.result == CleanupResult::Proved && self.unit.is_some())
    }

    const fn not_started_shape(&self) -> bool {
        !matches!(self.launch_failure, Some(LaunchFailure::UnitRefFailed))
            && self.start_job.is_none()
            && self.unit.is_none()
            && self.baseline.is_none()
            && self.terminal.is_none()
            && self.service.is_none()
            && self.ending.is_none()
            && self.barrier_failure.is_none()
            && self.nothing_after_release()
            && self.local_network.is_none()
            && self.work_after.is_none()
    }

    const fn started_shape(&self) -> bool {
        matches!(
            self.launch_failure,
            None | Some(LaunchFailure::UnitRefFailed)
        ) && (self.unit.is_some() || self.baseline.is_none())
            && self.baseline.is_some() == self.terminal.is_some()
            && self.ending.is_none()
            && self.nothing_after_release()
            && (self.unit.is_some() || self.work_after.is_none())
    }

    const fn nothing_after_release(&self) -> bool {
        self.output_capture.is_none()
            && self.output_transfer.is_none()
            && self.adapter_input.is_none()
    }

    const fn released_shape(&self) -> bool {
        self.launch_failure.is_none()
            && matches!(self.start_job, None | Some(StartJobResult::Done))
            && self.unit.is_some()
            && self.baseline.is_some()
            && self.terminal.is_some()
            && self.ending.is_some()
            && self.barrier_failure.is_none()
            && self.output_capture.is_some()
    }

    fn ordered(&self) -> bool {
        self.transfers_ordered()
            && self
                .terminal
                .as_ref()
                .is_none_or(|terminal| self.cleanup.finished_at >= terminal.observed_at)
    }

    fn transfers_ordered(&self) -> bool {
        self.input.ordered()
            && self.output_transfer.is_none_or(TransferRecord::ordered)
            && self.output_capture.is_none_or(OutputCaptureRecord::ordered)
            && self
                .adapter_input
                .is_none_or(|feed| self.feed_ordered(feed))
    }

    fn feed_ordered(&self, feed: TransferRecord) -> bool {
        feed.ordered()
            && feed.expected_bytes == self.input.expected_bytes
            && feed.start >= self.input.finish
            && self
                .baseline
                .as_ref()
                .is_some_and(|baseline| feed.start >= baseline.observed_at)
            && self
                .terminal
                .as_ref()
                .is_some_and(|terminal| feed.finish <= terminal.observed_at)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TerminationEvidence {
    fields: TerminationEvidenceFields,
    snapshots: Snapshots,
    runtime_timeout: Option<RuntimeTimeoutProof>,
    digest: [u8; 32],
    bytes: Vec<u8>,
}

impl TerminationEvidence {
    /// # Errors
    /// Rejects invalid fields, missing required proof, or an inconsistent proof.
    pub fn new(
        fields: &TerminationEvidenceFields,
        runtime_timeout: Option<RuntimeTimeoutProof>,
    ) -> Result<Self> {
        let mut unsigned = fields.unsigned();
        unsigned.push(optional_value(runtime_timeout, RuntimeTimeoutProof::value));
        seal(MAGIC, unsigned).and_then(|bytes| Self::from_canonical_cbor(&bytes))
    }

    /// # Errors
    /// Rejects other record formats, invalid fields, cgroup sources that fail
    /// the cgroup-source parser, and any inconsistent timeout proof.
    pub fn from_canonical_cbor(bytes: &[u8]) -> Result<Self> {
        open(bytes, MAGIC, MAX_RECORD_BYTES, decode_termination).map(
            |((fields, snapshots, runtime_timeout), digest)| Self {
                fields,
                snapshots,
                runtime_timeout,
                digest,
                bytes: bytes.to_vec(),
            },
        )
    }

    #[must_use]
    pub const fn runtime_timeout(&self) -> Option<RuntimeTimeoutProof> {
        self.runtime_timeout
    }

    #[must_use]
    pub const fn fields(&self) -> &TerminationEvidenceFields {
        &self.fields
    }

    #[must_use]
    pub const fn digest(&self) -> [u8; 32] {
        self.digest
    }

    #[must_use]
    pub fn canonical_bytes(&self) -> &[u8] {
        &self.bytes
    }

    #[must_use]
    pub fn facts(
        &self,
        requested: &RequestedConfigurationEvidence,
        observed: &KernelObservationEvidence,
    ) -> TerminationFacts {
        let fields = &self.fields;
        TerminationFacts {
            progress: fields.progress,
            launch_failure: fields.launch_failure,
            start_job: fields.start_job,
            unit: fields.unit,
            baseline: self.snapshots.0,
            terminal: self.snapshots.1,
            service: fields.service,
            ending: fields.ending,
            barrier_failure: fields.barrier_failure,
            input_complete: fields.input.complete,
            adapter_input_complete: fields.adapter_input.map(|feed| feed.complete),
            output_capture: fields.output_capture.map(|capture| OutputCaptureFacts {
                ceiling_reached: capture.ceiling_reached,
                complete_frame: capture.complete_frame,
            }),
            output_transfer_complete: fields.output_transfer.map(|transfer| transfer.complete),
            local_network_termination: fields.local_network.and_then(|network| network.termination),
            work_after: fields.work_after,
            watchdog_deadline: NonZeroU64::new(fields.watchdog_deadline),
            cancel_source: fields.cancel_source,
            cleanup: fields.cleanup.result,
            requested: requested.fields().status,
            observed: observed.fields().status.facts(),
        }
    }

    pub(super) fn succeeds(&self, previous: &Self) -> bool {
        let successor = &self.fields;
        let mut copied = previous.fields.clone();
        copied.output_transfer = successor.output_transfer;
        copied.previous_termination_digest = successor.previous_termination_digest;
        copied.terminal_code = successor.terminal_code;
        // A successor always has an output transfer, so requiring none of
        // `previous` also refuses a successor of a successor.
        previous.fields.output_transfer.is_none()
            && successor
                .output_transfer
                .is_some_and(|transfer| !transfer.complete)
            && (self.runtime_timeout, successor) == (previous.runtime_timeout, &copied)
    }
}

type DecodedTermination = (
    TerminationEvidenceFields,
    Snapshots,
    Option<RuntimeTimeoutProof>,
);

fn decode_termination(encoded: &[Value; 29]) -> Result<DecodedTermination> {
    let [shared @ .., proof] = encoded;
    let (fields, snapshots) = TerminationEvidenceFields::decode(shared)?;
    let proof = optional(proof, RuntimeTimeoutProof::decode)?;
    let needs_proof = fields.progress == AttemptProgressCode::Released
        && fields
            .service
            .is_some_and(|facts| facts.result == ServiceResultCode::Timeout);
    consistent(proof.is_some() == needs_proof && proof.is_none_or(|proof| proof.matches(&fields)))?;
    Ok((fields, snapshots, proof))
}

type Bindings = ([u8; 16], [u8; 32], [u8; 32], [u8; 32]);

fn bindings(fields: &[Value; 28]) -> Result<Bindings> {
    Ok((
        id16(&fields[2])?,
        digest(&fields[3])?,
        digest(&fields[4])?,
        digest(&fields[5])?,
    ))
}

type Launch = (
    AttemptProgressCode,
    Option<LaunchFailure>,
    Option<StartJobResult>,
    Option<UnitIdentity>,
);

fn launch(fields: &[Value; 28]) -> Result<Launch> {
    Ok((
        code(&fields[6])?,
        optional(&fields[7], code)?,
        optional(&fields[8], code)?,
        optional(&fields[9], unit_identity)?,
    ))
}

type Snapshot = (Option<CgroupSources>, Option<CgroupSnapshot>);

fn snapshots(fields: &[Value; 28]) -> Result<(Snapshot, Snapshot)> {
    let snapshot = |value: &Value| {
        optional(value, CgroupSources::decode).map(|decoded| match decoded {
            Some((sources, snapshot)) => (Some(sources), Some(snapshot)),
            None => (None, None),
        })
    };
    Ok((snapshot(&fields[10])?, snapshot(&fields[11])?))
}

type Outcome = (
    Option<Contradiction>,
    Option<ServiceFacts>,
    Option<EndingCode>,
    Option<BarrierFailure>,
);

fn outcome(fields: &[Value; 28]) -> Result<Outcome> {
    Ok((
        optional(&fields[12], code)?,
        optional(&fields[13], service)?,
        optional(&fields[14], code)?,
        optional(&fields[15], code)?,
    ))
}

type Transfers = (
    TransferRecord,
    Option<OutputCaptureRecord>,
    Option<TransferRecord>,
    Option<LocalNetworkRecord>,
);

fn transfers(fields: &[Value; 28]) -> Result<Transfers> {
    Ok((
        TransferRecord::decode(&fields[16])?,
        optional(&fields[17], OutputCaptureRecord::decode)?,
        optional(&fields[18], TransferRecord::decode)?,
        optional(&fields[19], LocalNetworkRecord::decode)?,
    ))
}

type Ledger = (
    AdmissionLedger,
    Option<WorkStatfsFacts>,
    u64,
    Option<CancelSource>,
);

fn ledger(fields: &[Value; 28]) -> Result<Ledger> {
    Ok((
        AdmissionLedger::decode(&fields[20])?,
        optional(&fields[21], work_statfs)?,
        uint(&fields[22])?,
        optional(&fields[23], code)?,
    ))
}

type Conclusion = (
    CleanupRecord,
    Option<[u8; 32]>,
    Option<TerminalCode>,
    Option<TransferRecord>,
);

fn conclusion(fields: &[Value; 28]) -> Result<Conclusion> {
    let (cleanup, previous, terminal) = (
        CleanupRecord::decode(&fields[24])?,
        optional(&fields[25], digest)?,
        optional(&fields[26], code)?,
    );
    optional(&fields[27], TransferRecord::decode)
        .map(|adapter_input| (cleanup, previous, terminal, adapter_input))
}

fn unit_identity(value: &Value) -> Result<UnitIdentity> {
    let [invocation, cgroup] = array::<2>(value)?;
    Ok(UnitIdentity {
        invocation_id: id16(invocation)?,
        cgroup: cgroup_identity(cgroup)?,
    })
}

fn unit_value(unit: UnitIdentity) -> Value {
    Value::Array(vec![
        bytes_value(&unit.invocation_id),
        cgroup_identity_value(unit.cgroup),
    ])
}

fn source(value: &Value) -> Result<Vec<u8>> {
    let source = byte_string(value)?;
    if (1..=MAX_SOURCE_BYTES).contains(&source.len()) {
        Ok(source.to_vec())
    } else {
        Err(SandboxProviderProtocolError::FieldOutOfBounds)
    }
}

fn service(value: &Value) -> Result<ServiceFacts> {
    let [result, exit_code, status] = array::<3>(value)?;
    Ok(ServiceFacts {
        result: code(result)?,
        exec_main_code: code(exit_code)?,
        exec_main_status: uint(status).and_then(|status| {
            u8::try_from(status).map_err(|_| SandboxProviderProtocolError::FieldOutOfBounds)
        })?,
    })
}

fn service_value(service: ServiceFacts) -> Value {
    Value::Array(vec![
        code_value(service.result),
        code_value(service.exec_main_code),
        uint_value(u64::from(service.exec_main_status)),
    ])
}

const fn exit_status_matches(service: ServiceFacts) -> bool {
    match service.exec_main_code {
        MainExitCode::NotExited => service.exec_main_status == 0,
        MainExitCode::Exited => true,
        MainExitCode::Killed | MainExitCode::Dumped => {
            service.exec_main_status != 0 && service.exec_main_status <= MAX_SIGNAL
        }
    }
}

fn work_statfs(value: &Value) -> Result<WorkStatfsFacts> {
    let [mount_id, capacity, available] = array::<3>(value)?;
    Ok(WorkStatfsFacts {
        mount: work_mount_parts(mount_id, capacity)?,
        available_bytes: uint(available)?,
    })
}

fn work_statfs_value(work: WorkStatfsFacts) -> Value {
    let WorkStatfsFacts {
        mount: WorkMountFacts {
            mount_id,
            capacity_bytes,
        },
        available_bytes,
    } = work;
    Value::Array(vec![
        uint_value(mount_id),
        uint_value(capacity_bytes),
        uint_value(available_bytes),
    ])
}

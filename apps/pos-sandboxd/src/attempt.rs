//! The admitted and the active attempt records of the execute path (#441).
//!
//! [`AdmittedAttempt`] copies the facts of one reserved, admitted entry and
//! the directory prepared for it. [`ActiveAttempt`] is the record of a unit
//! that was started for it and not yet released; the Local binding token is
//! minted only from it.

use std::{sync::Arc, time::Instant};

use pos_reference::{
    provider_admission::AdmittedAuthority,
    sandbox_provider_protocol::{
        AdmissionAuthority, ExecuteAuthority, NetworkCapability, PayloadDescriptor,
        SandboxExecuteRequest, SandboxExecutionMode, SandboxLimit, SandboxSyscallSet,
    },
};

use crate::{
    adapter_stdio::AttemptPayload, AdmittedEntry, ExecuteError, ExecutionOwnership, LauncherFacts,
    PreparedAttemptDirectory, TransientServiceUnitName,
};

/// The launch-policy view of an admitted attempt: everything a Local grant
/// must agree with (request, authority block, launch policy digest and the
/// network capabilities the policy allows).
#[derive(Clone, Debug, Eq, PartialEq)]
struct LaunchPolicyView {
    request_id: [u8; 16],
    authority: AdmissionAuthority,
    policy_digest: [u8; 32],
    network_capabilities: Vec<NetworkCapability>,
}

impl LaunchPolicyView {
    fn of(
        request: &SandboxExecuteRequest,
        policy_digest: [u8; 32],
        capabilities: &[NetworkCapability],
    ) -> Self {
        Self {
            request_id: request.request.request_id,
            authority: admission_authority(&request.authority),
            policy_digest,
            network_capabilities: capabilities.to_vec(),
        }
    }
}

/// The thirteen digests a grant carries, out of the fifteen of the request.
const fn admission_authority(authority: &ExecuteAuthority) -> AdmissionAuthority {
    AdmissionAuthority {
        evr1_digest: authority.evr1_digest,
        fixture_contract_digest: authority.fixture_contract_digest,
        fixture_digest: authority.fixture_digest,
        execution_profile_digest: authority.execution_profile_digest,
        lps1_digest: authority.lps1_digest,
        sim1_digest: authority.sim1_digest,
        apt1_digest: authority.apt1_digest,
        trs1_digest: authority.trs1_digest,
        rvs1_digest: authority.rvs1_digest,
        spm1_digest: authority.spm1_digest,
        pcf1_digest: authority.pcf1_digest,
        pcr1_digest: authority.pcr1_digest,
        hcp1_digest: authority.hcp1_digest,
    }
}

// A clone retains the exact live admission; a separately admitted exchange is
// never interchangeable merely because its public IDs happen to match.
#[derive(Clone, Debug)]
struct ExecutionLease(Arc<dyn AttemptPayload>);
impl PartialEq for ExecutionLease {
    fn eq(&self, other: &Self) -> bool {
        std::ptr::addr_eq(Arc::as_ptr(&self.0), Arc::as_ptr(&other.0))
    }
}
impl Eq for ExecutionLease {}

#[derive(Clone, Debug, Eq, PartialEq)]
struct ExecutionPolicyFacts {
    limits: Vec<SandboxLimit>,
    elm_digest: [u8; 32],
    readback_digest: [u8; 32],
    request_digest: [u8; 32],
    input: PayloadDescriptor,
    /// Whether the admission recorded its TME1 `input`: false when the clock
    /// could not report one of its times (R9 Amendment 1 change F).
    input_recorded: bool,
}

/// The facts of one reserved, admitted attempt that the execute path binds.
///
/// Only [`Self::from_entry`] creates one, from an entry whose reservation is
/// held and a directory prepared for that same attempt, so no caller can
/// present facts the admission did not produce.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AdmittedAttempt {
    attempt_id: [u8; 16],
    grant_digest: [u8; 32],
    unit_name: TransientServiceUnitName,
    sim1_digest: [u8; 32],
    authority: AdmittedAuthority,
    mode: SandboxExecutionMode,
    executable_path: String,
    arguments: Vec<String>,
    executable_digest: [u8; 32],
    launch: LaunchPolicyView,
    launcher: LauncherFacts,
    runtime_key_id: String,
    runtime_key: ed25519_dalek::VerifyingKey,
    syscall_set: Arc<SandboxSyscallSet>,
    policy: Arc<ExecutionPolicyFacts>,
    lease: ExecutionLease,
    execution: ExecutionOwnership,
}

impl AdmittedAttempt {
    /// Take the facts of `entry` and require `directory` to be its own.
    ///
    /// # Errors
    /// [`ExecuteError::DirectoryIdentity`] when the directory was prepared for
    /// another attempt or another SIM1.
    pub fn from_entry(
        entry: &AdmittedEntry<'_>,
        directory: &PreparedAttemptDirectory,
    ) -> Result<Self, ExecuteError> {
        let admission = entry.admission();
        let request = admission.snapshot().request();
        let intent = directory.intent();
        if intent.attempt_id() != request.attempt_id
            || intent.sim1_digest() != request.authority.sim1_digest
        {
            return Err(ExecuteError::DirectoryIdentity);
        }
        let manifest = admission.snapshot().image().manifest();
        let binary = admission.snapshot().provider_binary();
        Ok(Self {
            attempt_id: request.attempt_id,
            grant_digest: entry.grant_digest(),
            unit_name: intent.unit_name().clone(),
            sim1_digest: request.authority.sim1_digest,
            authority: admission.authority(),
            mode: admission.snapshot().launch_policy().execution_mode,
            executable_path: manifest.executable_path.clone(),
            arguments: manifest.arguments.clone(),
            executable_digest: manifest.executable_blake3_digest,
            launch: LaunchPolicyView::of(
                request,
                admission.snapshot().launch_policy().policy_digest,
                &admission.snapshot().launch_policy().network_capabilities,
            ),
            launcher: LauncherFacts {
                path: binary.path().to_owned(),
                digest: binary.digest(),
                length: binary.length(),
                identity: binary.identity(),
            },
            runtime_key_id: admission.snapshot().runtime_attestation_key_id().to_owned(),
            runtime_key: *admission.snapshot().runtime_attestation_key(),
            syscall_set: Arc::new(admission.snapshot().syscall_set().clone()),
            policy: Arc::new(ExecutionPolicyFacts {
                limits: entry.policy().effective_limits().to_vec(),
                elm_digest: entry.policy().effective_limits_digest(),
                readback_digest: entry.policy().expected_readback_digest(),
                request_digest: entry.policy().request_digest(),
                input: entry.policy().input_descriptor().clone(),
                input_recorded: entry.transfer().is_some(),
            }),
            lease: ExecutionLease(entry.retain()),
            execution: directory.execution_ownership(),
        })
    }

    /// The self-digest of the AGR1 the attempt was admitted under.
    #[must_use]
    pub(crate) const fn grant_digest(&self) -> [u8; 32] {
        self.grant_digest
    }

    pub(crate) fn claim_execution(&self) -> Result<(), ExecuteError> {
        self.execution.claim()
    }

    /// Record that the claimed execution is about to request its unit start;
    /// refused once terminal cleanup fenced the attempt.
    pub(crate) fn submit_execution(&self) -> Result<(), ExecuteError> {
        self.execution.submit()
    }

    /// Record the cgroup the submitted execution bound to its unit.
    pub(crate) fn bind_execution_cgroup(&self, identity: (u64, u64)) {
        self.execution.bind_cgroup(identity);
    }

    /// Exact ELM1 projection from this attempt's independently derived policy.
    ///
    /// # Errors
    /// Refuses values that systemd cannot enforce exactly.
    pub fn service_limits(
        &self,
    ) -> Result<crate::SystemdServiceLimits, crate::SystemdServiceLimitsError> {
        crate::SystemdServiceLimits::from_effective_limits(&self.policy.limits)
    }

    pub(crate) fn expected_readback_digest(&self) -> [u8; 32] {
        self.policy.readback_digest
    }

    /// Whether the admission recorded its TME1 `input`; without it no
    /// `ReleaseV1` is sent (R9 Amendment 1 change F).
    pub(crate) fn input_recorded(&self) -> bool {
        self.policy.input_recorded
    }

    /// The admitted input and the attempt's one output reservation.
    pub(crate) fn payload(&self) -> Arc<dyn AttemptPayload> {
        Arc::clone(&self.lease.0)
    }

    /// ELM1 limit `id` of the admitted policy; zero when it is absent, which
    /// [`Self::service_limits`] refuses before any launch.
    fn limit(&self, id: usize) -> u64 {
        self.policy.limits.get(id).map_or(0, |limit| limit.value)
    }

    /// ELM1\[8\]: the most output bytes the capture accepts.
    pub(crate) fn output_limit(&self) -> u64 {
        self.limit(8)
    }

    /// ELM1\[16\] in milliseconds: the stdin feed's window.
    pub(crate) fn input_window_ms(&self) -> u64 {
        self.limit(16)
    }

    /// The attempt identity.
    #[must_use]
    pub const fn attempt_id(&self) -> [u8; 16] {
        self.attempt_id
    }

    /// The deterministic transient unit name of the attempt.
    #[must_use]
    pub const fn unit_name(&self) -> &TransientServiceUnitName {
        &self.unit_name
    }

    /// The execution mode of the admitted launch policy.
    #[must_use]
    pub const fn mode(&self) -> SandboxExecutionMode {
        self.mode
    }

    /// The SIM1 identity the attempt was admitted for.
    #[must_use]
    pub const fn sim1_digest(&self) -> [u8; 32] {
        self.sim1_digest
    }

    /// The authority heads and epochs the attempt was admitted with.
    #[must_use]
    pub const fn authority(&self) -> AdmittedAuthority {
        self.authority
    }

    /// The SIM1 adapter executable path.
    #[must_use]
    pub fn executable_path(&self) -> &str {
        &self.executable_path
    }

    /// The SIM1 fixed adapter argument vector.
    #[must_use]
    pub fn arguments(&self) -> &[String] {
        &self.arguments
    }

    /// The admitted BLAKE3 digest of the adapter executable.
    #[must_use]
    pub const fn executable_digest(&self) -> [u8; 32] {
        self.executable_digest
    }

    /// The launcher source derived solely from this admitted SIC1 context.
    #[must_use]
    pub fn launcher_source(&self) -> crate::LauncherSource {
        crate::LauncherSource::admitted(self.launcher.path.clone())
    }

    pub(crate) const fn launcher(&self) -> &LauncherFacts {
        &self.launcher
    }

    pub(crate) fn runtime_key_id(&self) -> &str {
        &self.runtime_key_id
    }

    pub(crate) const fn runtime_key(&self) -> &ed25519_dalek::VerifyingKey {
        &self.runtime_key
    }

    /// The syscall filter derived exclusively from this admitted SCS1.
    #[must_use]
    pub fn system_call_filter(&self) -> crate::SystemCallFilter {
        crate::SystemCallFilter {
            record: self.syscall_set.as_ref().clone(),
        }
    }

    /// The request the admission was granted for.
    pub(crate) const fn request_id(&self) -> [u8; 16] {
        self.launch.request_id
    }

    /// The authority block a grant for this attempt must carry.
    pub(crate) const fn admission_authority(&self) -> &AdmissionAuthority {
        &self.launch.authority
    }

    /// The digest of the admitted launch policy (LPS1).
    pub(crate) const fn launch_policy_digest(&self) -> [u8; 32] {
        self.launch.policy_digest
    }

    /// The network capabilities the admitted launch policy allows.
    pub(crate) fn network_capabilities(&self) -> &[NetworkCapability] {
        &self.launch.network_capabilities
    }

    /// Facts for tests that have no privileged installation to admit from.
    #[cfg(all(test, unix))]
    pub(crate) fn for_test(
        attempt_id: [u8; 16],
        authority: AdmittedAuthority,
        mode: SandboxExecutionMode,
    ) -> crate::test_fixtures::TestResult<Self> {
        TransientServiceUnitName::from_attempt_id(attempt_id)
            .map_err(Into::into)
            .and_then(|unit_name| {
                crate::test_fixtures::launcher_facts().and_then(|launcher| {
                    crate::test_fixtures::syscall_set().map(|syscall_set| Self {
                        attempt_id,
                        grant_digest: crate::test_fixtures::GRANT_DIGEST,
                        unit_name,
                        sim1_digest: [0x51; 32],
                        authority,
                        mode,
                        executable_path: "/usr/bin/adapter".to_owned(),
                        arguments: vec!["--check".to_owned()],
                        executable_digest: [0x61; 32],
                        launch: LaunchPolicyView {
                            request_id: crate::test_fixtures::REQUEST_ID,
                            authority: crate::test_fixtures::grant_authority(),
                            policy_digest: crate::test_fixtures::grant_authority().lps1_digest,
                            network_capabilities: Vec::new(),
                        },
                        launcher,
                        runtime_key_id: crate::test_fixtures::RUNTIME_KEY_ID.to_owned(),
                        runtime_key: ed25519_dalek::SigningKey::from_bytes(
                            &crate::test_fixtures::RUNTIME_SEED,
                        )
                        .verifying_key(),
                        syscall_set: Arc::new(syscall_set),
                        policy: Arc::new(ExecutionPolicyFacts {
                            limits: crate::test_fixtures::execution_limits(5_000),
                            elm_digest: [6; 32],
                            readback_digest: [5; 32],
                            request_digest: [7; 32],
                            input: PayloadDescriptor {
                                byte_length: 1,
                                digest: [8; 32],
                            },
                            input_recorded: true,
                        }),
                        lease: ExecutionLease(crate::test_fixtures::shared_test_payload()),
                        execution: ExecutionOwnership::default(),
                    })
                })
            })
    }

    #[cfg(all(test, unix))]
    pub(crate) fn with_launcher(mut self, launcher: LauncherFacts) -> Self {
        self.launcher = launcher;
        self
    }

    /// The same facts with an input transfer the clock could not time.
    #[cfg(all(test, unix))]
    pub(crate) fn without_input_record(mut self) -> Self {
        let mut policy = (*self.policy).clone();
        policy.input_recorded = false;
        self.policy = Arc::new(policy);
        self
    }

    /// The shared execution ownership, for fencing and inspection in tests.
    #[cfg(all(test, unix))]
    pub(crate) fn execution_for_test(&self) -> ExecutionOwnership {
        self.execution.clone()
    }

    /// The same facts, sharing `execution` like an attempt built from its
    /// prepared directory.
    #[cfg(all(test, unix))]
    pub(crate) fn with_execution(mut self, execution: ExecutionOwnership) -> Self {
        self.execution = execution;
        self
    }

    #[cfg(all(test, unix))]
    pub(crate) fn with_limits(mut self, limits: Vec<SandboxLimit>) -> Self {
        Arc::make_mut(&mut self.policy).limits = limits;
        self
    }

    #[cfg(all(test, unix))]
    pub(crate) fn with_readback(mut self, digest: [u8; 32]) -> Self {
        Arc::make_mut(&mut self.policy).readback_digest = digest;
        self
    }

    /// Deliberately change only authority while retaining this test owner's identity.
    #[cfg(all(test, unix))]
    pub(crate) const fn with_authority(mut self, authority: AdmittedAuthority) -> Self {
        self.authority = authority;
        self
    }

    /// The same attempt, with a launch policy that allows `capabilities`.
    #[cfg(all(test, unix))]
    pub(crate) fn allowing(mut self, capabilities: Vec<NetworkCapability>) -> Self {
        self.launch.network_capabilities = capabilities;
        self
    }

    /// The same attempt over `payload`: its input and output reservation.
    #[cfg(all(test, unix))]
    pub(crate) fn with_payload(mut self, payload: Arc<dyn AttemptPayload>) -> Self {
        self.lease = ExecutionLease(payload);
        self
    }

    /// The same attempt running another adapter path.
    #[cfg(all(test, unix))]
    pub(crate) fn running(mut self, executable_path: String) -> Self {
        self.executable_path = executable_path;
        self
    }

    /// A deliberately inconsistent admitted digest for substitution tests.
    #[cfg(all(test, unix))]
    pub(crate) const fn with_launcher_digest(mut self, digest: [u8; 32]) -> Self {
        self.launcher.digest = digest;
        self
    }
}

/// The record of a started, not yet released attempt.
///
/// It exists once the transient unit was started and its requested state
/// verified. It records the admitted attempt, whose authority heads the
/// successful last-moment recheck confirmed, and the broker watchdog deadline;
/// everything that must belong to this attempt is bound to it. It has no
/// public constructor.
#[derive(Clone, Debug)]
pub struct ActiveAttempt {
    admitted: AdmittedAttempt,
    deadline: Instant,
    requested_configuration_evidence: [u8; 32],
}

impl ActiveAttempt {
    pub(crate) const fn admitted(&self) -> &AdmittedAttempt {
        &self.admitted
    }

    /// The attempt as active once its verified start was recorded as RQE1,
    /// whose self-digest is `requested_configuration_evidence`.
    pub(crate) const fn record(
        admitted: AdmittedAttempt,
        deadline: Instant,
        requested_configuration_evidence: [u8; 32],
    ) -> Self {
        Self {
            admitted,
            deadline,
            requested_configuration_evidence,
        }
    }

    /// The self-digest of the attempt's RQE1, which its KOE1 binds.
    #[must_use]
    pub const fn requested_configuration_evidence(&self) -> [u8; 32] {
        self.requested_configuration_evidence
    }

    /// The attempt identity.
    #[must_use]
    pub const fn attempt_id(&self) -> [u8; 16] {
        self.admitted.attempt_id
    }

    /// The deterministic transient unit name of the attempt.
    #[must_use]
    pub const fn unit_name(&self) -> &TransientServiceUnitName {
        &self.admitted.unit_name
    }

    /// The broker's monotonic watchdog deadline for the whole attempt.
    #[must_use]
    pub const fn deadline(&self) -> Instant {
        self.deadline
    }
}

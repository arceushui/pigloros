//! Authentication of SIC1's pinned bootstrap authority.

mod current;
mod recovery_identity;
mod resolve;
mod update;

pub use recovery_identity::{
    AdmittedProviderRuntime, InstallationRecoverySnapshot, ProviderRuntimeSlot,
};
pub use resolve::{AuthorityResolution, InstalledAuthorityObjects};
pub use update::{
    CommittedInstallationUpdate, InstallationChallenge, PendingRecoveryRuntimeKey,
    ValidatedInstallationUpdate,
};

use ed25519_dalek::VerifyingKey;
use rustix::rand::{getrandom, GetRandomFlags};
use std::fs::File;
use std::path::Path;
use std::sync::Arc;

use super::{InstallationObjectKind, InstalledSelectorState, MANIFEST_LIMIT};
use crate::provider_admission::AdmittedProviderBinary;
use crate::sandbox_provider_protocol::{
    AdmittedSandboxProvider, ProviderConformanceReport, SandboxAdministratorPolicy,
    SandboxAdmissionError, SandboxProviderAdmissionInputs, SandboxRevocationSnapshot,
    SandboxTrustKey, SandboxTrustRole, SandboxTrustSnapshot,
};
use crate::sandbox_provider_protocol::{RecoveryCancellationContext, RevocationUpdateRequest};
use crate::selector::{InstallationError, SelectorBoundaryError};

#[derive(Debug, thiserror::Error)]
pub(crate) enum InstallationUpdateCommitError {
    #[error(transparent)]
    BeforeRecovery(SelectorBoundaryError),
    #[error(transparent)]
    RecoveryPending(SelectorBoundaryError),
}

pub(crate) fn fresh_selector_id() -> Result<[u8; 16], SelectorBoundaryError> {
    fill_nonzero_id(|remaining| {
        getrandom(remaining, GetRandomFlags::empty())
            .map_err(|_| SelectorBoundaryError::SelectorUnavailable)
    })
}

fn fresh_distinct_selector_id(excluded: &[[u8; 16]]) -> Result<[u8; 16], SelectorBoundaryError> {
    fresh_distinct_selector_id_with(excluded, fresh_selector_id)
}

fn fresh_distinct_selector_id_with(
    excluded: &[[u8; 16]],
    mut generate: impl FnMut() -> Result<[u8; 16], SelectorBoundaryError>,
) -> Result<[u8; 16], SelectorBoundaryError> {
    loop {
        let candidate = generate()?;
        if !excluded.contains(&candidate) {
            return Ok(candidate);
        }
    }
}

fn fill_nonzero_id(
    mut fill: impl FnMut(&mut [u8]) -> Result<usize, SelectorBoundaryError>,
) -> Result<[u8; 16], SelectorBoundaryError> {
    let mut id = <[u8; 16]>::default();
    let mut remaining = id.as_mut_slice();
    while !remaining.is_empty() {
        let read = fill(&mut *remaining)?;
        if read == 0 || read > remaining.len() {
            return Err(SelectorBoundaryError::SelectorUnavailable);
        }
        remaining = &mut remaining[read..];
    }
    id.iter()
        .any(|byte| *byte != u8::default())
        .then_some(id)
        .ok_or(SelectorBoundaryError::SelectorUnavailable)
}

/// Root-authenticated installation state ready for provider admission.
///
/// This is deliberately not an execution permit. The caller must still perform
/// full provider, image, request, and terminal-evidence authentication before
/// binding the evaluator selector socket.
#[derive(Debug)]
pub struct AuthenticatedSelectorBootstrap {
    installed: InstalledSelectorState,
    trust: SandboxTrustSnapshot,
    revocation: SandboxRevocationSnapshot,
    policy: SandboxAdministratorPolicy,
}

/// One pending SIR1 that the selector rebuilt byte for byte from the
/// installed objects (loaded in `update::pending_recovery`).
///
/// It is crate-private: `selector::recovery` turns it into the sealed
/// `PendingRecoveryTarget`.
#[derive(Debug)]
pub(crate) struct VerifiedPendingRecovery {
    /// Exact SIR1 self-digest.
    pub(crate) sir1_digest: [u8; 32],
    /// Digest of the rebuilt previous-provider binding.
    pub(crate) previous_provider_binding_digest: [u8; 32],
    /// The previous runtime's instance ID.
    pub(crate) previous_runtime_instance_id: [u8; 16],
    /// The previous runtime's lifecycle-scope ID.
    pub(crate) previous_lifecycle_scope_id: [u8; 16],
    /// The complete fenced attempt set of the previous runtime.
    pub(crate) previous_live_attempt_ids: Vec<[u8; 16]>,
    /// Recovery runtime, lifecycle-scope and endpoint IDs, in that order.
    pub(crate) recovery_peer_slot: [[u8; 16]; 3],
    /// Digest of the previous SIC1, the mode-1 challenge's installation.
    pub(crate) previous_installation_digest: [u8; 32],
    /// The committed RCU1's selector nonce, the mode-1 challenge's nonce.
    pub(crate) selector_nonce: [u8; 16],
    /// The exact SIU1 that committed this SIR1.
    pub(crate) pending_update: Vec<u8>,
    /// The records and previous-state authority recovery completes with.
    pub(crate) records: PendingRecoveryRecords,
}

/// What one recovery operation completes with (ADR-069 R12 §4.1, §6): the
/// retained SIR1 and its installation root, the exact records, the RCC1,
/// and the previous state's admitted provider, whose runtime key verifies
/// RCA1 even when the next RVS1 revokes it.
#[derive(Debug)]
pub(crate) struct PendingRecoveryRecords {
    root: File,
    owner: u32,
    recovery_file: File,
    recovery_bytes: Vec<u8>,
    previous_manifest: Vec<u8>,
    next_manifest: Vec<u8>,
    rcu1: Vec<u8>,
    revocation_update: RevocationUpdateRequest,
    context: RecoveryCancellationContext,
    previous: AdmittedSelectorProvider,
    binary: AdmittedProviderBinary,
    main_pid: u64,
    main_start_time_ticks: u64,
}

/// Root-selected provider released after full provider admission.
#[derive(Debug)]
pub struct AdmittedSelectorProvider {
    bootstrap: AuthenticatedSelectorBootstrap,
    provider: AdmittedSandboxProvider,
    provider_manifest: Vec<u8>,
    current: current::Coalescer<Result<Arc<Self>, InstallationError>>,
}

impl InstalledSelectorState {
    /// Authenticates the pinned TRS1, RVS1, and APT1 bootstrap chain.
    ///
    /// # Errors
    /// Returns an error for forged or inconsistent authority, revoked authority
    /// signers, or any APT1-selected provider artifact absent from SIC1. A
    /// revoked selected provider remains authenticated installed state but
    /// cannot pass [`AuthenticatedSelectorBootstrap::admit_provider`].
    pub fn authenticate_bootstrap(
        self,
    ) -> Result<AuthenticatedSelectorBootstrap, InstallationError> {
        let (root_key_id, root_bytes) = self.manifest.offline_root();
        let [trust_digest, revocation_digest, policy_digest] = self.manifest.authority_digests();
        VerifyingKey::from_bytes(&root_bytes)
            .map_err(|_| InstallationError::ArtifactInvalid)
            .and_then(|root_key| {
                self.control_record(InstallationObjectKind(0), trust_digest)
                    .and_then(|trust_record| {
                        SandboxTrustSnapshot::authenticate(&trust_record, root_key_id, &root_key)
                            .map_err(|_| InstallationError::ArtifactInvalid)
                    })
            })
            .and_then(|trust| {
                self.control_record(InstallationObjectKind(1), revocation_digest)
                    .and_then(|revocation_record| {
                        SandboxRevocationSnapshot::authenticate(&revocation_record, &trust)
                            .map_err(|_| InstallationError::ArtifactInvalid)
                            .map(|revocation| (trust, revocation))
                    })
            })
            .and_then(|(trust, revocation)| {
                self.control_record(InstallationObjectKind(2), policy_digest)
                    .and_then(|policy_record| {
                        SandboxAdministratorPolicy::authenticate_installed(
                            &policy_record,
                            &trust,
                            &revocation,
                        )
                        .map_err(|_| InstallationError::ArtifactInvalid)
                        .map(|policy| (trust, revocation, policy))
                    })
            })
            .and_then(|(trust, revocation, policy)| {
                authenticate_selected_artifacts(
                    &self,
                    &trust,
                    &revocation,
                    &policy,
                    [trust_digest, revocation_digest, policy_digest],
                )
                .map(|()| AuthenticatedSelectorBootstrap {
                    installed: self,
                    trust,
                    revocation,
                    policy,
                })
            })
    }

    pub(super) fn control_record(
        &self,
        kind: InstallationObjectKind,
        identity: [u8; 32],
    ) -> Result<Vec<u8>, InstallationError> {
        self.artifact(kind, identity)
            .and_then(|artifact| artifact.read_control(MANIFEST_LIMIT))
    }
}

fn authenticate_selected_artifacts(
    installed: &InstalledSelectorState,
    trust: &SandboxTrustSnapshot,
    revocation: &SandboxRevocationSnapshot,
    policy: &SandboxAdministratorPolicy,
    expected_digests: [[u8; 32]; 3],
) -> Result<(), InstallationError> {
    if [
        trust.snapshot_digest(),
        revocation.snapshot_digest(),
        policy.policy_digest(),
    ] != expected_digests
    {
        return Err(InstallationError::ArtifactInvalid);
    }
    let selection = policy.selection();
    [
        (InstallationObjectKind(3), selection.provider_manifest),
        (InstallationObjectKind(11), selection.provider_binary),
        (InstallationObjectKind(10), selection.broker_hard_caps),
        (InstallationObjectKind(5), selection.conformance_profile),
        (InstallationObjectKind(4), selection.conformance_report),
        (InstallationObjectKind(7), selection.syscall_set),
    ]
    .into_iter()
    .try_for_each(|(kind, identity)| installed.artifact(kind, identity).map(|_| ()))
}

/// Why the admission of the selected provider failed.
#[derive(Debug, thiserror::Error)]
pub(crate) enum ProviderAdmissionFailure {
    /// A retained artifact could not be read or does not match its identity.
    #[error(transparent)]
    Installation(#[from] InstallationError),
    /// The retained artifacts were read and the admission checks refused them.
    #[error(transparent)]
    Admission(SandboxAdmissionError),
}

impl AuthenticatedSelectorBootstrap {
    /// Performs complete provider admission from retained SIC1 artifacts.
    ///
    /// # Errors
    /// Returns an error when the selected provider, conformance report, host
    /// profile, capability evidence, or immutable artifact bindings fail
    /// admission. This does not expose an evaluator socket.
    pub fn admit_provider(self) -> Result<AdmittedSelectorProvider, InstallationError> {
        self.admit_provider_classified()
            .map_err(|failure| match failure {
                ProviderAdmissionFailure::Installation(error) => error,
                ProviderAdmissionFailure::Admission(_) => InstallationError::ArtifactInvalid,
            })
    }

    /// [`Self::admit_provider`] that says which admission check refused the provider.
    pub(crate) fn admit_provider_classified(
        self,
    ) -> Result<AdmittedSelectorProvider, ProviderAdmissionFailure> {
        let selection = self.policy.selection().clone();
        let conformance_report = self
            .installed
            .control_record(InstallationObjectKind(4), selection.conformance_report)?;
        let host_profile_digest =
            ProviderConformanceReport::from_canonical_cbor(&conformance_report)
                .map_err(|_| InstallationError::ArtifactInvalid)?
                .tested_hcp1_digest;
        let provider_manifest = self
            .installed
            .control_record(InstallationObjectKind(3), selection.provider_manifest)?;
        let broker_hard_caps = self
            .installed
            .control_record(InstallationObjectKind(10), selection.broker_hard_caps)?;
        let host_profile = self
            .installed
            .control_record(InstallationObjectKind(6), host_profile_digest)?;
        let syscall_set = self
            .installed
            .control_record(InstallationObjectKind(7), selection.syscall_set)?;
        let provider_binary_digest = self
            .installed
            .artifact(InstallationObjectKind(11), selection.provider_binary)?
            .object()
            .content_digest();
        AdmittedSandboxProvider::admit(
            &self.policy,
            &self.trust,
            &self.revocation,
            SandboxProviderAdmissionInputs {
                provider_manifest: &provider_manifest,
                provider_binary_digest,
                broker_hard_caps: &broker_hard_caps,
                conformance_report: &conformance_report,
                host_profile: &host_profile,
                syscall_set: &syscall_set,
                required_features: self.installed.manifest.required_features(),
            },
        )
        .map_err(ProviderAdmissionFailure::Admission)
        .map(|provider| AdmittedSelectorProvider {
            bootstrap: self,
            provider,
            provider_manifest,
            current: current::Coalescer::new(),
        })
    }

    /// Returns the descriptor-retaining installed state.
    #[must_use]
    pub const fn installed(&self) -> &InstalledSelectorState {
        &self.installed
    }

    /// Returns the offline-root-authenticated TRS1 snapshot.
    #[must_use]
    pub const fn trust(&self) -> &SandboxTrustSnapshot {
        &self.trust
    }

    /// Returns the authenticated current RVS1 snapshot.
    #[must_use]
    pub const fn revocation(&self) -> &SandboxRevocationSnapshot {
        &self.revocation
    }

    /// Returns the authenticated selected APT1 policy.
    #[must_use]
    pub const fn policy(&self) -> &SandboxAdministratorPolicy {
        &self.policy
    }

    /// Resolves the TRS1 deployment-operator key: the only key that
    /// authenticates an installed TPS1 operator signature (ADR-069 R8). It is
    /// evaluated per case against the current TRS1/RVS1 pair and never comes
    /// from the TPS1's own trust roots, EVR1, CFB1, or APT1.
    ///
    /// # Errors
    /// Returns [`InstallationError::ArtifactInvalid`] unless TRS1 holds
    /// exactly one deployment-operator record that RVS1 does not revoke and
    /// whose bytes are an Ed25519 verifying key.
    pub fn trust_policy_operator_key(&self) -> Result<VerifyingKey, InstallationError> {
        self.revocation
            .deployment_operator_key(&self.trust)
            .map_err(|_| InstallationError::ArtifactInvalid)
    }
}

impl AdmittedSelectorProvider {
    /// Returns the retained bootstrap authority and descriptors.
    #[must_use]
    pub const fn bootstrap(&self) -> &AuthenticatedSelectorBootstrap {
        &self.bootstrap
    }

    /// Returns the fully admitted selected provider.
    #[must_use]
    pub const fn provider(&self) -> &AdmittedSandboxProvider {
        &self.provider
    }

    /// The exact installed SPM1 bytes the provider was admitted from.
    #[must_use]
    pub fn provider_manifest_bytes(&self) -> &[u8] {
        &self.provider_manifest
    }

    /// The current installation, re-admitted against this retained admission
    /// by a run that started after this call.
    ///
    /// The run opens SIC1 (refusing a pending SIR1), requires its
    /// `installation-digest` to be this admission's, authenticates its
    /// authority and admits its provider. Concurrent calls on one retained
    /// admission share one such run, but a run already in flight when a call
    /// arrives never serves it, so every result is read after its call began.
    /// A failed run fails every call it serves.
    ///
    /// # Errors
    /// Pending recovery, a substituted installation, and any authentication
    /// or admission failure of the current installation.
    pub(crate) fn current(&self) -> Result<Arc<Self>, InstallationError> {
        self.current
            .ask_with(|| self.current_with(InstalledSelectorState::open))
    }

    /// One re-admission run of [`Self::current`] against the installation
    /// `open` returns.
    pub(crate) fn current_with(
        &self,
        open: impl FnOnce() -> Result<InstalledSelectorState, InstallationError>,
    ) -> Result<Arc<Self>, InstallationError> {
        let retained = self.bootstrap.installed.manifest().digest();
        open()
            .and_then(|current| {
                if current.manifest().digest() == retained {
                    Ok(current)
                } else {
                    Err(InstallationError::ArtifactInvalid)
                }
            })
            .and_then(InstalledSelectorState::authenticate_bootstrap)
            .and_then(AuthenticatedSelectorBootstrap::admit_provider)
            .map(Arc::new)
    }

    /// Re-admission runs of this retained admission started so far.
    #[cfg(test)]
    pub(crate) fn re_admission_runs(&self) -> usize {
        self.current.runs()
    }

    pub(crate) fn selected_provider_sockets(&self) -> (&Path, &Path) {
        self.bootstrap.installed.manifest().provider_sockets()
    }

    pub(crate) fn runtime_attestation_key(&self) -> Result<&SandboxTrustKey, InstallationError> {
        let key_id = &self.provider.manifest().runtime_attestation_key_id;
        self.bootstrap
            .trust
            .keys()
            .iter()
            .find(|key| {
                key.key_id == *key_id && key.role == SandboxTrustRole::ProviderRuntimeAttestation
            })
            .ok_or(InstallationError::ArtifactInvalid)
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;
    use crate::selector::installation::tests::{admitted_state, corrupt_artifact, remove_artifact};

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn bootstrap() -> Result<AuthenticatedSelectorBootstrap, Box<dyn std::error::Error>> {
        Ok(admitted_state()?.authenticate_bootstrap()?)
    }

    #[test]
    fn a_re_admission_keeps_its_own_failure() -> TestResult {
        let admitted = bootstrap()?.admit_provider()?;
        assert_eq!(
            admitted
                .current_with(|| Err(InstallationError::Io))
                .map(drop),
            Err(InstallationError::Io)
        );
        assert_eq!(
            admitted
                .current_with(|| admitted_state()
                    .map(|state| state.with_installation_digest([2; 32]))
                    .map_err(|_| InstallationError::Io))
                .map(drop),
            Err(InstallationError::ArtifactInvalid)
        );
        admitted.current_with(|| admitted_state().map_err(|_| InstallationError::Io))?;
        Ok(())
    }

    #[test]
    fn an_ask_after_a_change_is_served_by_a_run_that_sees_it() -> TestResult {
        use crate::selector::installation::tests::updates::UpdateFixture;
        use std::sync::mpsc::channel;
        use std::time::Duration;

        let fixture = &UpdateFixture::new()?;
        let admitted = &fixture.admitted()?;
        let rejoin = move || {
            admitted
                .current
                .ask_with(|| admitted.current_with(|| fixture.installed()))
        };
        std::thread::scope(|scope| -> TestResult {
            let (started, starts) = channel();
            let (release, released) = channel::<()>();
            // A run that read the installation before the change is in flight.
            let first = scope.spawn(move || {
                admitted.current.ask_with(|| {
                    admitted.current_with(|| {
                        let state = fixture.installed();
                        let _started = started.send(());
                        let _released = released.recv();
                        state
                    })
                })
            });
            starts.recv_timeout(Duration::from_mins(1))?;
            // SIR1 is now pending, so any open made from here on refuses.
            fixture.commit_live_update()?;
            let second = scope.spawn(rejoin);
            // The second ask queues behind the run in flight, which never serves it.
            let deadline = std::time::Instant::now() + Duration::from_mins(1);
            while admitted.current.queued_waiters() != 1 {
                if std::time::Instant::now() > deadline {
                    return Err("the second ask did not queue".into());
                }
                std::thread::sleep(Duration::from_millis(1));
            }
            release.send(())?;
            assert!(first.join().map_err(|_| "the first ask unwound")?.is_ok());
            assert!(second
                .join()
                .map_err(|_| "the second ask unwound")?
                .is_err());
            Ok(())
        })?;
        assert_eq!(admitted.re_admission_runs(), 2);
        assert!(rejoin().is_err());
        Ok(())
    }

    #[test]
    fn the_admitted_provider_keeps_the_exact_installed_spm1() -> TestResult {
        let admitted = bootstrap()?.admit_provider()?;
        let decoded =
            crate::sandbox_provider_protocol::SandboxProviderManifest::from_canonical_cbor(
                admitted.provider_manifest_bytes(),
            )?;
        assert_eq!(&decoded, admitted.provider().manifest());
        Ok(())
    }

    #[test]
    fn selector_ids_reject_failed_short_and_zero_entropy() {
        assert_eq!(
            fill_nonzero_id(|_| Err(SelectorBoundaryError::Io)),
            Err(SelectorBoundaryError::Io)
        );
        assert_eq!(
            fill_nonzero_id(|_| Ok(0)),
            Err(SelectorBoundaryError::SelectorUnavailable)
        );
        assert_eq!(
            fill_nonzero_id(|remaining| Ok(remaining.len() + 1)),
            Err(SelectorBoundaryError::SelectorUnavailable)
        );
        assert_eq!(
            fill_nonzero_id(|remaining| {
                remaining.fill(0);
                Ok(remaining.len())
            }),
            Err(SelectorBoundaryError::SelectorUnavailable)
        );
    }

    #[test]
    fn selector_ids_accept_partial_nonzero_entropy() -> TestResult {
        let mut value = 0_u8;
        let id = fill_nonzero_id(|remaining| {
            value = value.saturating_add(1);
            let written = remaining.len().min(3);
            remaining[..written].fill(value);
            Ok(written)
        })?;
        assert_ne!(id, [0; 16]);
        assert_eq!(&id[..3], &[1; 3]);
        assert_eq!(&id[15..], &[6]);
        Ok(())
    }

    #[test]
    fn distinct_selector_ids_retry_collisions_and_propagate_entropy_failure() {
        assert_eq!(
            fresh_distinct_selector_id_with(&[], || Err(SelectorBoundaryError::Io)),
            Err(SelectorBoundaryError::Io)
        );
        let mut candidates = [[7; 16], [8; 16]].into_iter();
        assert_eq!(
            fresh_distinct_selector_id_with(&[[7; 16]], || {
                candidates
                    .next()
                    .ok_or(SelectorBoundaryError::SelectorUnavailable)
            }),
            Ok([8; 16])
        );
    }

    #[test]
    fn admission_rejects_lost_retained_provider_artifacts() -> TestResult {
        let mut missing_report = bootstrap()?;
        let report = missing_report.policy.selection().conformance_report;
        remove_artifact(
            &mut missing_report.installed,
            InstallationObjectKind(4),
            report,
        );
        assert!(missing_report.admit_provider().is_err());

        let mut missing_manifest = bootstrap()?;
        let manifest = missing_manifest.policy.selection().provider_manifest;
        remove_artifact(
            &mut missing_manifest.installed,
            InstallationObjectKind(3),
            manifest,
        );
        assert!(missing_manifest.admit_provider().is_err());

        let mut missing_caps = bootstrap()?;
        let caps = missing_caps.policy.selection().broker_hard_caps;
        remove_artifact(
            &mut missing_caps.installed,
            InstallationObjectKind(10),
            caps,
        );
        assert!(missing_caps.admit_provider().is_err());

        let mut missing_syscalls = bootstrap()?;
        let syscalls = missing_syscalls.policy.selection().syscall_set;
        remove_artifact(
            &mut missing_syscalls.installed,
            InstallationObjectKind(7),
            syscalls,
        );
        assert!(missing_syscalls.admit_provider().is_err());

        let mut missing_binary = bootstrap()?;
        let binary = missing_binary.policy.selection().provider_binary;
        remove_artifact(
            &mut missing_binary.installed,
            InstallationObjectKind(11),
            binary,
        );
        assert!(missing_binary.admit_provider().is_err());
        Ok(())
    }

    #[test]
    fn admission_rejects_corrupt_report_and_lost_selected_host_profile() -> TestResult {
        let mut corrupt_report = bootstrap()?;
        let report = corrupt_report.policy.selection().conformance_report;
        corrupt_artifact(
            &mut corrupt_report.installed,
            InstallationObjectKind(4),
            report,
        )?;
        assert!(corrupt_report.admit_provider().is_err());

        let mut missing_host = bootstrap()?;
        let report = missing_host.policy.selection().conformance_report;
        let report = missing_host
            .installed
            .control_record(InstallationObjectKind(4), report)?;
        let host = ProviderConformanceReport::from_canonical_cbor(&report)?.tested_hcp1_digest;
        remove_artifact(&mut missing_host.installed, InstallationObjectKind(6), host);
        assert!(missing_host.admit_provider().is_err());
        Ok(())
    }
}

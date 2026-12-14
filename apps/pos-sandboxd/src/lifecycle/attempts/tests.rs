//! The attempt lifecycle over the real registry, the real terminal cleanup
//! and a fake systemd manager per attempt.

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod cases {

    use std::fs::{self, File};
    use std::ops::ControlFlow;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicBool, Ordering};

    use pos_reference::sandbox_provider_protocol::{
        CancelSource, RequestAuthority, SandboxCancelRequest, SandboxCancellationResult,
        SandboxExecutionMode, SandboxReconcileRequest,
    };

    use super::super::*;
    use crate::test_fixtures::{
        authority, checked_root, fake_root_release, release_fake_root, TeardownFixture,
        TeardownReset, TeardownStop, TestResult,
    };
    use crate::{BoundAttemptCgroup, ReleasedAttemptRoot, UnitCgroup};

    const SIM1: [u8; 32] = [9; 32];

    /// The SPX1 digest the test grants claim their attempts under.
    const REQUEST: [u8; 32] = [0x5d; 32];

    /// How the fake admission activates its root.
    #[derive(Clone, Copy, Debug)]
    enum Activation {
        /// A fixture root whose devices are then observed absent.
        Released,
        /// The same, after the activation yielded to other tasks a few times.
        Slow,
        /// A fixture root whose devices are never observed absent.
        Retained,
        /// Activation fails before any request.
        Refused,
        /// A released fixture root whose PAI3 facts are committed first.
        Recorded,
    }

    /// Runs its check when the admission holding it is dropped.
    struct DropProbe(Box<dyn Fn() + Send + Sync>);

    impl Drop for DropProbe {
        fn drop(&mut self) {
            (self.0)();
        }
    }

    impl std::fmt::Debug for DropProbe {
        fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("DropProbe")
        }
    }

    /// A fake admission of the attempt `[id; 16]`.
    #[derive(Debug)]
    struct FakeInput {
        id: u8,
        attempt: [u8; 16],
        sim1: [u8; 32],
        activation: Activation,
        // Dropped before the reservation below.
        probe: Option<DropProbe>,
        // A staging reservation the admission holds until it is released.
        charge: Option<crate::StagingCharge>,
        // A run whose cancellation is requested while its directory is
        // prepared, after it started and before anything can be fenced.
        cancel_while_preparing: Option<Arc<std::sync::OnceLock<Arc<RunState>>>>,
        // The admitted facts belong to another directory.
        foreign: bool,
        // A real admission under a signed AGR1, and that AGR1's digest.
        signed: Option<(AttemptAdmission, [u8; 32])>,
    }

    impl FakeInput {
        const fn new(id: u8) -> Self {
            Self {
                id,
                attempt: [id; 16],
                sim1: SIM1,
                activation: Activation::Released,
                probe: None,
                charge: None,
                cancel_while_preparing: None,
                foreign: false,
                signed: None,
            }
        }

        /// The attempt numbered `number`, beyond the 255 single-byte ones.
        const fn numbered(number: u16) -> Self {
            let [high, low] = number.to_be_bytes();
            let mut input = Self::new(0);
            input.attempt = [1; 16];
            input.attempt[0] = high;
            input.attempt[1] = low;
            input
        }

        /// The same admission, of the attempt `attempt`.
        const fn with_attempt(mut self, attempt: [u8; 16]) -> Self {
            self.attempt = attempt;
            self
        }

        const fn activating(mut self, activation: Activation) -> Self {
            self.activation = activation;
            self
        }
    }

    /// The AGR1 digest of the fake attempt `[id; 16]`.
    const fn grant(id: u8) -> [u8; 32] {
        [id ^ 0xa5; 32]
    }

    /// A fake attempt `[id; 16]` whose input failed after its AGR1.
    struct FakeFailed(u8);

    impl FailedAdmission for FakeFailed {
        fn attempt_id(&self) -> [u8; 16] {
            [self.0; 16]
        }

        fn grant_digest(&self) -> [u8; 32] {
            grant(self.0)
        }

        fn admission(&self) -> AttemptAdmission {
            crate::test_fixtures::attempt_admission(grant(self.0))
        }
    }

    /// A fixture root, released through the controller's root port.
    struct FakeRoot(crate::test_fixtures::FakeRootRelease);

    impl RootRelease for FakeRoot {
        fn release(
            self,
            directory: &PreparedAttemptDirectory,
            deadline: Instant,
        ) -> impl Future<Output = Result<ReleasedAttemptRoot, ImageActivationError>> + Send + '_
        {
            release_fake_root(self.0, directory, deadline)
        }
    }

    impl AdmittedInput for FakeInput {
        type Root = FakeRoot;

        fn attempt_id(&self) -> [u8; 16] {
            self.attempt
        }

        fn sim1_digest(&self) -> [u8; 32] {
            self.sim1
        }

        fn grant_digest(&self) -> [u8; 32] {
            self.signed
                .as_ref()
                .map_or_else(|| grant(self.id), |(_, digest)| *digest)
        }

        fn admission(&self) -> AttemptAdmission {
            self.signed.as_ref().map_or_else(
                || crate::test_fixtures::attempt_admission(grant(self.id)),
                |(admission, _)| admission.clone(),
            )
        }

        fn prepare(
            &self,
            planned: CommittedPlannedAttempt,
        ) -> Result<PreparedAttemptDirectory, SystemdAttemptRegistryError> {
            if let Some(state) = self
                .cancel_while_preparing
                .as_ref()
                .and_then(|state| state.get())
            {
                state.cancel(CancelSource::CancelRequest);
            }
            planned.prepare_fixture_directory()
        }

        fn activate<'a>(
            &'a self,
            directory: &'a PreparedAttemptDirectory,
        ) -> impl Future<Output = Result<FakeRoot, ImageActivationError>> + Send + 'a {
            if matches!(self.activation, Activation::Recorded) {
                let recorded = crate::test_fixtures::recorded_identity(directory)
                    .map_err(|error| SystemdAttemptRegistryError::Io(std::io::Error::other(error)))
                    .and_then(|identity| directory.record_root(&identity, || Ok(())));
                assert!(recorded.is_ok(), "{recorded:?}");
            }
            let activated = match self.activation {
                Activation::Refused => Err(ImageActivationError::EvidenceMismatch),
                Activation::Released
                | Activation::Slow
                | Activation::Retained
                | Activation::Recorded => {
                    let absent = !matches!(self.activation, Activation::Retained);
                    fake_root_release(directory, absent)
                        .map(FakeRoot)
                        .map_err(|_| ImageActivationError::EvidenceMismatch)
                }
            };
            let slow = matches!(self.activation, Activation::Slow);
            async move {
                for _ in 0..usize::from(slow) * 4 {
                    tokio::task::yield_now().await;
                }
                activated
            }
        }

        fn attempt(
            &self,
            directory: &PreparedAttemptDirectory,
        ) -> Result<AdmittedAttempt, ExecuteError> {
            if self.foreign {
                return Err(ExecuteError::DirectoryIdentity);
            }
            AdmittedAttempt::for_test(
                self.attempt_id(),
                authority(),
                SandboxExecutionMode::AirGapped,
            )
            .map(|attempt| attempt.with_execution(directory.execution_ownership()))
            .map_err(|_| ExecuteError::DirectoryIdentity)
        }

        fn checker(
            &self,
        ) -> impl Fn(&FakeRoot, &PreparedAttemptDirectory) -> Result<CheckedRoot, ImageActivationError>
               + Send
               + Sync
               + '_ {
            move |_root: &FakeRoot, directory: &PreparedAttemptDirectory| {
                self.attempt(directory)
                    .map(|attempt| checked_root(&attempt))
                    .map_err(|_| ImageActivationError::EvidenceMismatch)
            }
        }
    }

    /// How the fake execution behaves once it bound its cgroup.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    enum Behaviour {
        /// The cgroup empties at once.
        Completes,
        /// The attempt runs until it is cancelled.
        RunsUntilCancelled,
        /// The attempt never returns, even when cancelled.
        Hangs,
        /// The execution fails after binding its cgroup.
        Fails,
        PreserveForReconciliation,
        PreserveIfCancelled,
        WaitThenPreserveIfCancelled,
        /// The execution binds another cgroup than the one it returns.
        Substitutes,
    }

    impl Behaviour {
        const fn failure_cleanup(self) -> ExecuteFailureCleanup {
            match self {
                Self::PreserveForReconciliation => ExecuteFailureCleanup::PreserveForReconciliation,
                Self::PreserveIfCancelled | Self::WaitThenPreserveIfCancelled => {
                    ExecuteFailureCleanup::PreserveForReconciliationIfCancelled
                }
                Self::Completes
                | Self::RunsUntilCancelled
                | Self::Hangs
                | Self::Fails
                | Self::Substitutes => ExecuteFailureCleanup::Finish,
            }
        }
    }

    /// The fake execution over one fake systemd manager, and the real terminal
    /// cleanup through that manager's transport.
    struct FixtureSteps<'f> {
        transport: &'f crate::SystemdTransientUnitTransport,
        cgroup: std::sync::Mutex<Option<BoundAttemptCgroup>>,
        behaviour: Behaviour,
        /// Whether the execution reports a Local network it could not remove.
        network_removal: bool,
        executing: AtomicBool,
        /// Runs once the terminal cleanup finished, before the run ends.
        after_cleanup: Option<Box<dyn Fn() + Send + Sync + 'f>>,
    }

    /// A fake manager for the attempt `[id; 16]` whose stop empties the cgroup.
    async fn manager(id: u8) -> TestResult<TeardownFixture> {
        TeardownFixture::new(id, TeardownStop::Empty, TeardownReset::Unload).await
    }

    impl<'f> FixtureSteps<'f> {
        /// Steps over a fixture's transport and its bound cgroup.
        const fn over(
            transport: &'f crate::SystemdTransientUnitTransport,
            cgroup: BoundAttemptCgroup,
        ) -> Self {
            Self {
                transport,
                cgroup: std::sync::Mutex::new(Some(cgroup)),
                behaviour: Behaviour::Completes,
                network_removal: false,
                executing: AtomicBool::new(false),
                after_cleanup: None,
            }
        }

        /// Report a Local network that could not be removed, whatever the
        /// execution's end.
        const fn removing_badly(mut self) -> Self {
            self.network_removal = true;
            self
        }

        const fn behaving(mut self, behaviour: Behaviour) -> Self {
            self.behaviour = behaviour;
            self
        }

        /// The removal failure this execution reports, if it reports one.
        fn removal(&self) -> Option<crate::NetworkRemovalFailure> {
            self.network_removal
                .then(|| crate::NetworkRemovalFailure::new("the kernel refused"))
        }

        /// Wait until the execution bound its cgroup.
        async fn executing(&self) {
            while !self.executing.load(Ordering::SeqCst) {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        }
    }

    impl AttemptSteps<FakeInput> for FixtureSteps<'_> {
        type Launch = ();
        type Started = ();
        type Cgroup = BoundAttemptCgroup;

        fn execute<'a>(
            &'a self,
            (): (),
            attempt: AdmittedAttempt,
            _recheck: RootRecheck<'a>,
            cancel: CancelSignal,
            _budget: CleanupBudget,
        ) -> impl Future<Output = Executed<(), BoundAttemptCgroup>> + Send + 'a {
            let ownership = attempt.execution_for_test();
            let attempt_id = attempt.attempt_id();
            async move {
                if let Err(error) = ownership.claim().and_then(|()| ownership.submit()) {
                    return Err(ExecuteFailure {
                        network_removal: None,
                        error,
                        unit: UnitState::NotStarted,
                        cgroup: None,
                        evidence: None,
                        started: None,
                        cleanup: ExecuteFailureCleanup::Finish,
                    });
                }
                let cgroup = lock(&self.cgroup).take().ok_or_else(|| ExecuteFailure {
                    network_removal: None,
                    error: ExecuteError::HostTimeout,
                    unit: UnitState::Unknown,
                    cgroup: None,
                    evidence: None,
                    started: None,
                    cleanup: ExecuteFailureCleanup::Finish,
                })?;
                let bound = if self.behaviour == Behaviour::Substitutes {
                    (cgroup.identity().0, cgroup.identity().1 + 1)
                } else {
                    cgroup.identity()
                };
                ownership.bind_cgroup(bound);
                self.executing.store(true, Ordering::SeqCst);
                let ending = match self.behaviour {
                    Behaviour::RunsUntilCancelled => {
                        cancel.requested().await;
                        AttemptEnding::Cancelled { watchdog: false }
                    }
                    Behaviour::Hangs => std::future::pending().await,
                    Behaviour::Fails
                    | Behaviour::PreserveForReconciliation
                    | Behaviour::PreserveIfCancelled
                    | Behaviour::WaitThenPreserveIfCancelled => {
                        if self.behaviour == Behaviour::WaitThenPreserveIfCancelled {
                            cancel.requested().await;
                        }
                        let cleanup = self.behaviour.failure_cleanup();
                        let preserve = cleanup != ExecuteFailureCleanup::Finish;
                        return Err(ExecuteFailure {
                            network_removal: self.removal(),
                            error: ExecuteError::HostTimeout,
                            unit: if preserve {
                                UnitState::KillFailed
                            } else {
                                UnitState::Killed
                            },
                            cgroup: Some(cgroup),
                            evidence: None,
                            started: None,
                            cleanup,
                        });
                    }
                    Behaviour::Completes | Behaviour::Substitutes => AttemptEnding::CgroupEmpty,
                };
                let adapter = crate::test_fixtures::adapter_io().ok_or_else(|| ExecuteFailure {
                    network_removal: None,
                    error: ExecuteError::HostTimeout,
                    unit: UnitState::Unknown,
                    cgroup: None,
                    evidence: None,
                    started: None,
                    cleanup: ExecuteFailureCleanup::Finish,
                })?;
                Ok(AttemptExecution {
                    network_removal: self.removal(),
                    attempt_id,
                    started: (),
                    cgroup,
                    ending,
                    network: NetworkEvidence::None,
                    evidence: crate::ResourceEvidence::new(
                        None,
                        crate::ReleaseOutcome::new(None, None, None),
                    ),
                    adapter,
                })
            }
        }

        async fn finish<'a>(
            &'a self,
            _progress: &'a mut AttemptProgress<()>,
            directory: PreparedAttemptDirectory,
            cgroup: Option<BoundAttemptCgroup>,
            root: Option<FakeRoot>,
            deadlines: AttemptCleanupDeadlines,
            preserve_if_cancelled: Option<CancelSignal>,
        ) -> Result<CompletedAttemptCleanup, AttemptCleanupError> {
            let cleaned = finish_with_cancel_option(
                self.transport,
                directory,
                cgroup,
                root,
                deadlines,
                preserve_if_cancelled,
            )
            .await;
            if let Some(after) = &self.after_cleanup {
                after();
            }
            cleaned
        }
    }

    /// A private runtime tree and the registry over it.
    fn registry_tree() -> TestResult<(tempfile::TempDir, SystemdAttemptRegistry)> {
        let directory = crate::test_fixtures::registry_tempdir()?;
        fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700))?;
        for child in ["registry", "attempts"] {
            fs::create_dir(directory.path().join(child))?;
            fs::set_permissions(
                directory.path().join(child),
                fs::Permissions::from_mode(0o700),
            )?;
        }
        let parent = File::open(directory.path())?;
        let registry =
            SystemdAttemptRegistry::from_runtime_directory(&parent, parent.metadata()?.uid())?;
        Ok((directory, registry))
    }

    /// A private runtime tree and its registry.
    struct Runtime {
        directory: tempfile::TempDir,
        ledger: crate::StagingLedger,
        lifecycle: AttemptLifecycle<FakeInput>,
    }

    impl Runtime {
        fn new() -> TestResult<Self> {
            let (directory, registry) = registry_tree()?;
            let ledger = crate::StagingLedger::new(crate::StagingLimits {
                aggregate_bytes: 1024,
            });
            let reconciled = crate::ReconciledRestart::for_test();
            Ok(Self {
                directory,
                lifecycle: AttemptLifecycle::new(
                    registry,
                    ledger.clone(),
                    &reconciled,
                    crate::test_fixtures::provider_namespaces(),
                ),
                ledger,
            })
        }

        fn record(&self, id: u8) -> TestResult<PathBuf> {
            let unit = crate::TransientServiceUnitName::from_attempt_id([id; 16])?;
            Ok(self
                .directory
                .path()
                .join("registry")
                .join(unit.attempt_component()))
        }

        fn attempt_directory(&self, id: u8) -> TestResult<PathBuf> {
            let unit = crate::TransientServiceUnitName::from_attempt_id([id; 16])?;
            Ok(self
                .directory
                .path()
                .join("attempts")
                .join(unit.attempt_component()))
        }

        /// The fake admission of `[id; 16]`, holding one reserved byte.
        fn charged(&self, id: u8) -> TestResult<FakeInput> {
            let mut input = FakeInput::new(id);
            input.charge = Some(self.ledger.reserve_storage(1)?);
            Ok(input)
        }

        /// The staging bytes admissions still hold.
        fn reserved(&self) -> u64 {
            self.ledger.usage().reserved_bytes
        }

        /// Whether a new grant can still be issued: the staging ledger's
        /// gate before AGR1.
        fn grants(&self) -> bool {
            self.ledger.reserve_storage(0).is_ok()
        }

        /// Whether a new intent can still be committed.
        fn commits(&self) -> TestResult<bool> {
            Ok(self
                .lifecycle
                .registry
                .commit_planned(&PlannedAttemptIntent::new([0xed; 16], SIM1)?)
                .is_ok())
        }

        /// Whether a new grant can still be issued and a new intent committed.
        fn admits(&self) -> TestResult<bool> {
            let commits = self
                .lifecycle
                .registry
                .commit_planned(&PlannedAttemptIntent::new([0xee; 16], SIM1)?)
                .is_ok();
            Ok(self.grants() && commits)
        }

        async fn run(
            &self,
            input: FakeInput,
            steps: &FixtureSteps<'_>,
        ) -> TestResult<EndedAttempt<()>> {
            let owned = self.lifecycle.admit_granted(input)?;
            let budget = budget()?;
            let ended = Box::pin(owned.run_with(steps, (), budget)).await;
            Ok(ended)
        }
    }

    /// Grace ends at 100 ms, the unit kill at 200 ms, shutdown at 300 ms, the
    /// unit is absent by 500 ms and the root released by 700 ms.
    fn budget() -> TestResult<CleanupBudget> {
        Ok(CleanupBudget::new(
            Duration::from_millis(100),
            Duration::from_millis(200),
            Duration::from_millis(300),
            Duration::from_millis(500),
            Duration::from_millis(700),
        )?)
    }

    /// A request of `[id; 16]` whose ID ends in `kind`, so it never reuses
    /// the attempt's SPX1 request ID (`[id; 16]`) in the ledger.
    const fn authority_of(id: u8, kind: u8) -> RequestAuthority {
        let mut request_id = [id; 16];
        request_id[15] = kind;
        RequestAuthority {
            request_id,
            apt1_digest: [1; 32],
            policy_epoch: 6,
            nonce: [id; 16],
        }
    }

    const fn cancel_request(id: u8, grant_digest: [u8; 32]) -> SandboxCancelRequest {
        SandboxCancelRequest {
            request: authority_of(id, 0xca),
            attempt_id: [id; 16],
            agr1_digest: grant_digest,
            request_digest: [3; 32],
        }
    }

    const fn reconcile_request(id: u8, grant_digest: [u8; 32]) -> SandboxReconcileRequest {
        SandboxReconcileRequest {
            request: authority_of(id, 0x5c),
            attempt_id: [id; 16],
            agr1_digest: grant_digest,
            request_digest: [4; 32],
        }
    }

    /// The reconciliation evidence of `[id; 16]` under `grant(id)` that binds
    /// `signed`'s SPY1 and final SAU1 (ADR-069 R15 §3.2).
    fn evidence_of(
        id: u8,
        signed: &crate::RetainedResponse,
    ) -> TestResult<pos_reference::sandbox_provider_protocol::ReconciliationEvidence> {
        let (terminal_spy1_digest, final_sau1_digest) = signed.terminal_digests();
        Ok(
            pos_reference::sandbox_provider_protocol::ReconciliationEvidence::new(
                &pos_reference::sandbox_provider_protocol::ReconciliationEvidenceFields {
                    attempt_id: [id; 16],
                    agr1_digest: grant(id),
                    terminal_spy1_digest,
                    final_sau1_digest,
                },
            )?,
        )
    }

    /// The completed cleanup of `ended`, or why there is none.
    fn cleaned<S>(ended: &EndedAttempt<S>) -> TestResult<&CompletedAttemptCleanup> {
        match ended.cleanup() {
            Ok(Some(cleaned)) => Ok(cleaned),
            Ok(None) => Err("the attempt was withdrawn".into()),
            Err(error) => Err(error.to_string().into()),
        }
    }

    fn exists(path: &Path) -> bool {
        path.symlink_metadata().is_ok()
    }

    #[tokio::test(start_paused = true)]
    async fn eight_attempts_run_to_proved_cleanup_and_are_reconciled_once() -> TestResult {
        let runtime = Runtime::new()?;
        for id in 1..=8 {
            let fixture = manager(id).await?;
            let steps = FixtureSteps::over(&fixture.transport, fixture.bound);
            let before = crate::launcher::clock::monotonic_ns()?;
            let ended = runtime.run(FakeInput::new(id), &steps).await?;
            assert_eq!(ended.attempt_id(), [id; 16]);
            // Stamped once the cleanup returned; the unit's cgroup was
            // proved empty.
            assert!(ended.cleanup_finished_at() >= Some(before));
            assert!(cleaned(&ended)?.empty_basis().is_some());
            assert_eq!(ended.cancel_source(), None);
            assert!(matches!(
                ended.progress(),
                AttemptProgress::Executed {
                    ending: AttemptEnding::CgroupEmpty,
                    ..
                }
            ));
            assert_eq!(cleaned(&ended)?.intent().attempt_id(), [id; 16]);
            // Unit first, then the directories, and the intent last.
            assert!(!exists(&runtime.attempt_directory(id)?));
            assert!(!exists(&runtime.record(id)?));
        }
        for id in 1..=8 {
            // Unsigned, it is not reconciled yet.
            assert!(matches!(
                runtime
                    .lifecycle
                    .reconcile(&reconcile_request(id, grant(id))),
                Err(AttemptLifecycleError::ResponsePending)
            ));
            let signed = runtime.lifecycle.sign_for_test([id; 16])?;
            let reconciled = runtime
                .lifecycle
                .reconcile(&reconcile_request(id, grant(id)))?;
            assert_eq!(reconciled.attempt_id(), [id; 16]);
            assert_eq!(reconciled.evidence(), &evidence_of(id, &signed)?);
            assert_eq!(
                reconciled.evidence_digest(),
                evidence_of(id, &signed)?.digest()
            );
            // Reconciling delivered the response: no re-issue replaces it.
            assert!(signed.delivered());
            // A repeated reconcile reports the same attempt, for its grant only.
            assert_eq!(
                runtime
                    .lifecycle
                    .reconcile(&reconcile_request(id, grant(id)))?,
                reconciled
            );
            assert!(matches!(
                runtime
                    .lifecycle
                    .reconcile(&reconcile_request(id, grant(id + 1))),
                Err(AttemptLifecycleError::GrantMismatch)
            ));
            // The reconciled attempt is unknown to cancel, and is never relaunched.
            assert!(matches!(
                runtime
                    .lifecycle
                    .cancel(&cancel_request(id, grant(id)))
                    .await,
                Err(AttemptLifecycleError::UnknownAttempt)
            ));
            // A reconciled attempt is tombstoned (R11 Amendment 1 §7.5).
            assert!(matches!(
                runtime.lifecycle.admit_granted(FakeInput::new(id)),
                Err(AttemptLifecycleError::UnknownAttempt)
            ));
        }
        assert!(runtime.admits()?);
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn an_input_failed_after_its_grant_ends_with_nothing_committed() -> TestResult {
        let runtime = Runtime::new()?;
        let before = crate::launcher::clock::monotonic_ns()?;
        runtime.lifecycle.granted_for_test([1; 16], grant(1))?;
        let ended: EndedAttempt<()> = runtime.lifecycle.record_failed(&FakeFailed(1))?;
        assert_eq!(ended.attempt_id(), [1; 16]);
        assert_eq!(ended.cancel_source(), None);
        assert!(matches!(ended.progress(), AttemptProgress::InputFailed));
        assert!(matches!(ended.cleanup(), Ok(None)));
        assert!(ended.cleanup_finished_at() >= Some(before));
        // The attempt is admitted: it is never recorded or launched again.
        assert!(matches!(
            runtime.lifecycle.record_failed::<(), _>(&FakeFailed(1)),
            Err(AttemptLifecycleError::AttemptKnown)
        ));
        assert!(matches!(
            runtime.lifecycle.admit_granted(FakeInput::new(1)),
            Err(AttemptLifecycleError::AttemptKnown)
        ));
        // A cancellation finds it terminal, for its grant only.
        assert!(matches!(
            runtime.lifecycle.cancel(&cancel_request(1, grant(2))).await,
            Err(AttemptLifecycleError::GrantMismatch)
        ));
        assert_eq!(
            runtime
                .lifecycle
                .cancel(&cancel_request(1, grant(1)))
                .await?,
            SandboxCancellationResult::AlreadyTerminal
        );
        // Nothing was committed, nothing quarantined.
        assert!(!exists(&runtime.record(1)?));
        assert!(runtime.admits()?);
        // Once its response is signed it is reconciled, then forgotten.
        let signed = runtime.lifecycle.sign_for_test([1; 16])?;
        let reconciled = runtime
            .lifecycle
            .reconcile(&reconcile_request(1, grant(1)))?;
        assert_eq!(reconciled.attempt_id(), [1; 16]);
        assert_eq!(reconciled.evidence(), &evidence_of(1, &signed)?);
        assert!(matches!(
            runtime.lifecycle.cancel(&cancel_request(1, grant(1))).await,
            Err(AttemptLifecycleError::UnknownAttempt)
        ));
        Ok(())
    }

    #[tokio::test]
    async fn the_production_lifecycle_records_a_failed_input_and_reconciles_it() -> TestResult {
        let (_directory, registry) = registry_tree()?;
        let ledger = crate::StagingLedger::new(crate::StagingLimits {
            aggregate_bytes: 1024,
        });
        let lifecycle: AttemptLifecycle = AttemptLifecycle::new(
            registry,
            ledger,
            &crate::ReconciledRestart::for_test(),
            crate::test_fixtures::provider_namespaces(),
        );
        let failed = FailedInput::fixture([7; 16], grant(7));
        let ended = lifecycle.failed_granted(&failed)?;
        assert_eq!(ended.attempt_id(), [7; 16]);
        assert!(matches!(ended.progress(), AttemptProgress::InputFailed));
        assert!(matches!(ended.cleanup(), Ok(None)));
        assert!(ended.cleanup_finished_at().is_some());
        assert!(matches!(
            lifecycle.failed_granted(&failed),
            Err(AttemptLifecycleError::AttemptKnown)
        ));
        assert_eq!(
            lifecycle.cancel(&cancel_request(7, grant(7))).await?,
            SandboxCancellationResult::AlreadyTerminal
        );
        let signed = lifecycle.sign_for_test([7; 16])?;
        let reconciled = lifecycle.reconcile(&reconcile_request(7, grant(7)))?;
        assert_eq!(reconciled.evidence(), &evidence_of(7, &signed)?);
        Ok(())
    }

    #[test]
    fn a_failed_input_counts_under_the_cap_and_after_the_fence_is_refused() -> TestResult {
        let runtime = Runtime::new()?;
        for number in 1..=255 {
            started_and_dropped(&runtime, FakeInput::numbered(number))?;
        }
        runtime
            .lifecycle
            .granted_for_test([0xfe; 16], grant(0xfe))?;
        runtime
            .lifecycle
            .record_failed::<(), _>(&FakeFailed(0xfe))?;
        assert!(matches!(
            runtime.lifecycle.granted_for_test([0xfd; 16], grant(0xfd)),
            Err(AttemptLifecycleError::TooManyLiveAttempts)
        ));
        assert!(matches!(
            runtime.lifecycle.admit_granted(FakeInput::numbered(300)),
            Err(AttemptLifecycleError::TooManyLiveAttempts)
        ));
        drop(runtime.lifecycle.fence());
        assert!(matches!(
            runtime.lifecycle.granted_for_test([0xfd; 16], grant(0xfd)),
            Err(AttemptLifecycleError::Fenced)
        ));
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn an_attempt_has_one_owner_while_it_runs_and_after_it_ended() -> TestResult {
        let runtime = Runtime::new()?;
        let owned = runtime.lifecycle.admit_granted(FakeInput::new(1))?;
        assert!(matches!(
            runtime.lifecycle.admit_granted(FakeInput::new(1)),
            Err(AttemptLifecycleError::AttemptKnown)
        ));
        // A running attempt is not clean yet.
        assert!(matches!(
            runtime.lifecycle.reconcile(&reconcile_request(1, grant(1))),
            Err(AttemptLifecycleError::AttemptActive)
        ));
        let fixture = manager(1).await?;
        let steps = FixtureSteps::over(&fixture.transport, fixture.bound);
        cleaned(&Box::pin(owned.run_with(&steps, (), budget()?)).await)?;
        assert!(matches!(
            runtime.lifecycle.admit_granted(FakeInput::new(1)),
            Err(AttemptLifecycleError::AttemptKnown)
        ));
        // Cancelling an ended attempt changes nothing.
        assert_eq!(
            runtime
                .lifecycle
                .cancel(&cancel_request(1, grant(1)))
                .await?,
            SandboxCancellationResult::AlreadyTerminal
        );
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn requests_for_another_attempt_or_grant_are_refused() -> TestResult {
        let runtime = Runtime::new()?;
        let _owned = runtime.lifecycle.admit_granted(FakeInput::new(1))?;
        assert!(matches!(
            runtime.lifecycle.cancel(&cancel_request(2, grant(2))).await,
            Err(AttemptLifecycleError::UnknownAttempt)
        ));
        assert!(matches!(
            runtime.lifecycle.reconcile(&reconcile_request(2, grant(2))),
            Err(AttemptLifecycleError::UnknownAttempt)
        ));
        assert!(matches!(
            runtime.lifecycle.cancel(&cancel_request(1, grant(2))).await,
            Err(AttemptLifecycleError::GrantMismatch)
        ));
        assert!(matches!(
            runtime.lifecycle.reconcile(&reconcile_request(1, grant(2))),
            Err(AttemptLifecycleError::GrantMismatch)
        ));
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn a_cancellation_before_activation_cleans_up_without_a_root_or_unit() -> TestResult {
        let runtime = Runtime::new()?;
        let fixture = manager(1).await?;
        let calls = fixture.calls();
        let steps = FixtureSteps::over(&fixture.transport, fixture.bound);
        let hook = Arc::new(std::sync::OnceLock::new());
        let mut input = FakeInput::new(1);
        input.cancel_while_preparing = Some(Arc::clone(&hook));
        let owned = runtime.lifecycle.admit_granted(input)?;
        let state = lock(&runtime.lifecycle.attempts)
            .get(&[1; 16])
            .and_then(|slot| match slot {
                Slot::Running { state, .. } => Some(Arc::clone(state)),
                _ => None,
            });
        hook.set(state.ok_or("no running slot")?)
            .map_err(|_| "hook already set")?;
        // The cancellation lands after the run started, before its directory
        // could be fenced: the run sees it before activating anything.
        let ended = Box::pin(owned.run_with(&steps, (), budget()?)).await;
        assert_eq!(ended.cancel_source(), Some(CancelSource::CancelRequest));
        assert!(matches!(
            ended.progress(),
            AttemptProgress::CancelledBeforeActivation
        ));
        // No unit start was requested, so no cgroup was proved empty.
        assert_eq!(cleaned(&ended)?.empty_basis(), None);
        assert_eq!(calls.count()?, 0);
        assert!(!exists(&runtime.record(1)?));
        assert!(runtime.admits()?);
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn a_cancelled_execution_is_stopped_through_its_cgroup_and_cleaned() -> TestResult {
        for stop in [TeardownStop::Empty, TeardownStop::LeavesPopulated] {
            let runtime = Runtime::new()?;
            let fixture = TeardownFixture::new(1, stop, TeardownReset::Unload).await?;
            let steps = FixtureSteps::over(&fixture.transport, fixture.bound)
                .behaving(Behaviour::RunsUntilCancelled);
            let owned = runtime.lifecycle.admit_granted(FakeInput::new(1))?;
            let cancel = async {
                steps.executing().await;
                runtime.lifecycle.cancel(&cancel_request(1, grant(1))).await
            };
            let (cancelled, ended) =
                tokio::join!(cancel, Box::pin(owned.run_with(&steps, (), budget()?)));
            assert_eq!(cancelled?, SandboxCancellationResult::CancelledAndCleaned);
            assert_eq!(ended.cancel_source(), Some(CancelSource::CancelRequest));
            assert!(matches!(
                ended.progress(),
                AttemptProgress::Executed {
                    ending: AttemptEnding::Cancelled { watchdog: false },
                    ..
                }
            ));
            cleaned(&ended)?;
            assert!(!exists(&runtime.record(1)?));
            runtime.lifecycle.sign_for_test([1; 16])?;
            runtime
                .lifecycle
                .reconcile(&reconcile_request(1, grant(1)))?;
        }
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn a_cancellation_whose_attempt_is_reconciled_while_it_waits_is_cleaned() -> TestResult {
        let runtime = Runtime::new()?;
        let fixture = TeardownFixture::new(1, TeardownStop::Empty, TeardownReset::Unload).await?;
        let steps = FixtureSteps::over(&fixture.transport, fixture.bound)
            .behaving(Behaviour::RunsUntilCancelled);
        let owned = runtime.lifecycle.admit_granted(FakeInput::new(1))?;
        let cancel = async {
            steps.executing().await;
            runtime.lifecycle.cancel(&cancel_request(1, grant(1))).await
        };
        // The run ends and is reconciled in one poll, so the waiting
        // cancellation next finds the attempt reconciled, not ended.
        let run_and_reconcile = async {
            let ended = Box::pin(owned.run_with(&steps, (), budget()?)).await;
            runtime.lifecycle.sign_for_test([1; 16])?;
            runtime
                .lifecycle
                .reconcile(&reconcile_request(1, grant(1)))?;
            Ok::<_, Box<dyn std::error::Error>>(ended)
        };
        let (cancelled, ended) = tokio::join!(cancel, run_and_reconcile);
        assert_eq!(cancelled?, SandboxCancellationResult::CancelledAndCleaned);
        cleaned(&ended?)?;
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn a_cancellation_during_activation_fences_the_unit_start() -> TestResult {
        let runtime = Runtime::new()?;
        let fixture = manager(1).await?;
        let steps = FixtureSteps::over(&fixture.transport, fixture.bound);
        let owned = runtime
            .lifecycle
            .admit_granted(FakeInput::new(1).activating(Activation::Slow))?;
        // Cancel once the directory exists, while the root is being activated:
        // the execution's claim of the directory is then fenced.
        let run = Box::pin(owned.run_with(&steps, (), budget()?));
        let fenced = async {
            loop {
                let running = lock(&runtime.lifecycle.attempts)
                    .get(&[1; 16])
                    .and_then(|slot| match slot {
                        Slot::Running { state, .. } => Some(Arc::clone(state)),
                        _ => None,
                    });
                let held = running.filter(|state| lock(&state.fence).is_some());
                if let Some(state) = held {
                    state.cancel(CancelSource::Revocation);
                    return;
                }
                tokio::task::yield_now().await;
            }
        };
        let ((), ended) = tokio::join!(fenced, run);
        assert_eq!(ended.cancel_source(), Some(CancelSource::Revocation));
        assert!(matches!(
            ended.progress(),
            AttemptProgress::Failed {
                error: ExecuteError::AttemptAlreadyClaimed,
                unit: UnitState::NotStarted,
                ..
            }
        ));
        cleaned(&ended)?;
        assert!(!exists(&runtime.record(1)?));
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn a_dropped_run_quarantines_and_never_reports_cleanup() -> TestResult {
        let runtime = Runtime::new()?;
        let fixture = manager(1).await?;
        let steps =
            FixtureSteps::over(&fixture.transport, fixture.bound).behaving(Behaviour::Hangs);
        let mut input = runtime.charged(1)?;
        // When the abandoned run releases the admission, admission must
        // already be closed, so no grant can use the freed reservation.
        let ledger = runtime.ledger.clone();
        let closed_first = Arc::new(AtomicBool::new(false));
        let observed = Arc::clone(&closed_first);
        input.probe = Some(DropProbe(Box::new(move || {
            observed.store(ledger.reserve_storage(0).is_err(), Ordering::SeqCst);
        })));
        let owned = runtime.lifecycle.admit_granted(input)?;
        assert_eq!(runtime.reserved(), 1);
        let cancel = async {
            steps.executing().await;
            runtime.lifecycle.cancel(&cancel_request(1, grant(1))).await
        };
        // An exact repeat joins the running attempt.
        let joined = async {
            steps.executing().await;
            runtime.lifecycle.join([1; 16], REQUEST).await
        };
        // The broker dies after the cancellation was requested.
        let died = async {
            let run = Box::pin(owned.run_with(&steps, (), budget()?));
            let abandoned = tokio::time::timeout(Duration::from_secs(1), run).await;
            assert!(abandoned.is_err());
            TestResult::Ok(())
        };
        let (cancelled, joined, died) = tokio::join!(cancel, joined, died);
        died?;
        assert!(matches!(
            cancelled,
            Err(AttemptLifecycleError::CleanupFailed)
        ));
        // No response is ever signed for the abandoned run.
        assert!(matches!(
            joined,
            Err(AttemptLifecycleError::ResponseUnavailable)
        ));
        assert!(matches!(
            runtime.lifecycle.terminal_response([1; 16], grant(1)),
            Err(AttemptLifecycleError::ResponseUnavailable)
        ));
        // Its intent and directory are left for restart reconciliation; its
        // input, and its staging reservation, went with the dropped run.
        assert!(exists(&runtime.record(1)?));
        assert!(exists(&runtime.attempt_directory(1)?));
        assert_eq!(runtime.reserved(), 0);
        assert!(closed_first.load(Ordering::SeqCst));
        assert!(!runtime.grants());
        // The abandoned run closed the registry itself, not only the ledger.
        assert!(!runtime.commits()?);
        assert!(!runtime.admits()?);
        assert!(matches!(
            runtime.lifecycle.reconcile(&reconcile_request(1, grant(1))),
            Err(AttemptLifecycleError::CleanupFailed)
        ));
        Ok(())
    }

    async fn repeat_observes_reconciliation(lifecycle: &AttemptLifecycle<FakeInput>) -> TestResult {
        let joined =
            tokio::time::timeout(Duration::from_secs(5), lifecycle.join([1; 16], REQUEST)).await?;
        assert!(matches!(joined, Err(AttemptLifecycleError::UnknownAttempt)));
        Ok(())
    }

    /// An exact repeat waits while the attempt runs and while its response
    /// is pending, and learns of its reconciliation; other bytes conflict,
    /// and an attempt never known is no repeat (ADR-069 §4).
    #[tokio::test(start_paused = true)]
    async fn an_exact_repeat_waits_for_the_attempt_it_joins() -> TestResult {
        let runtime = Runtime::new()?;
        assert!(runtime.lifecycle.join([1; 16], REQUEST).await?.is_none());
        let fixture = manager(1).await?;
        let steps = FixtureSteps::over(&fixture.transport, fixture.bound);
        let owned = runtime.lifecycle.admit_granted(FakeInput::new(1))?;
        assert!(matches!(
            // Other bytes conflict at once, never after a wait.
            tokio::time::timeout(
                Duration::from_secs(1),
                runtime.lifecycle.join([1; 16], [0x77; 32])
            )
            .await,
            Ok(Err(AttemptLifecycleError::RequestConflict))
        ));
        let joined = repeat_observes_reconciliation(&runtime.lifecycle);
        let ran = async {
            let ended = Box::pin(owned.run_with(&steps, (), budget()?)).await;
            cleaned(&ended)?;
            // The joined repeat now waits for the pending response.
            for _ in 0..4 {
                tokio::task::yield_now().await;
            }
            assert!(matches!(
                runtime.lifecycle.terminal_response([1; 16], grant(1)),
                Err(AttemptLifecycleError::ResponsePending)
            ));
            runtime.lifecycle.sign_for_test([1; 16])?;
            runtime
                .lifecycle
                .reconcile(&reconcile_request(1, grant(1)))?;
            TestResult::Ok(())
        };
        tokio::try_join!(joined, ran)?;
        // An owner dropped before its run ends the attempt; a response that
        // cannot be signed leaves a repeat nothing to receive.
        drop(runtime.lifecycle.admit_granted(FakeInput::new(2))?);
        assert!(matches!(
            runtime.lifecycle.join([2; 16], REQUEST).await,
            Err(AttemptLifecycleError::ResponseUnavailable)
        ));
        Ok(())
    }

    /// An owner dropped before its run never tombstones its attempt (ADR-069
    /// R15 §3.6 item 2(b)): the attempt ends with nothing committed and its
    /// response is signed in `Drop`. The fake admissions cannot be signed,
    /// so each response is a provider fault, which quarantines.
    #[tokio::test(start_paused = true)]
    async fn an_owner_dropped_before_its_run_started_ends_its_attempt() -> TestResult {
        let runtime = Runtime::new()?;
        drop(runtime.lifecycle.admit_granted(runtime.charged(1)?)?);
        let fixture = manager(2).await?;
        let steps = FixtureSteps::over(&fixture.transport, fixture.bound);
        let owned = runtime.lifecycle.admit_granted(FakeInput::new(2))?;
        drop(Box::pin(owned.run_with(&steps, (), budget()?)));
        // Nothing was committed, so nothing needs restart reconciliation,
        // and the admissions were released.
        assert!(!exists(&runtime.record(1)?));
        assert_eq!(runtime.reserved(), 0);
        assert!(!runtime.admits()?);
        for id in [1, 2] {
            assert!(matches!(
                runtime.lifecycle.admit_granted(FakeInput::new(id)),
                Err(AttemptLifecycleError::AttemptKnown)
            ));
            assert!(matches!(
                runtime
                    .lifecycle
                    .reconcile(&reconcile_request(id, grant(id))),
                Err(AttemptLifecycleError::ResponseUnavailable)
            ));
            assert_eq!(
                runtime
                    .lifecycle
                    .cancel(&cancel_request(id, grant(id)))
                    .await?,
                SandboxCancellationResult::AlreadyTerminal
            );
        }
        // An attempt that never ran is never in the snapshot.
        assert!(runtime
            .lifecycle
            .fence_and_snapshot()
            .await?
            .attempts()
            .is_empty());
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn a_cancellation_before_the_run_is_recorded_for_its_ending() -> TestResult {
        let runtime = Runtime::new()?;
        let fixture = manager(1).await?;
        let calls = fixture.calls();
        let steps = FixtureSteps::over(&fixture.transport, fixture.bound);
        let owned = runtime.lifecycle.admit_granted(runtime.charged(1)?)?;
        assert_eq!(runtime.reserved(), 1);
        // The owner has not run it: the cancellation needs no wait, and the
        // attempt is not tombstoned.
        assert_eq!(
            runtime
                .lifecycle
                .cancel(&cancel_request(1, grant(1)))
                .await?,
            SandboxCancellationResult::CancelledAndCleaned
        );
        assert!(matches!(
            runtime.lifecycle.reconcile(&reconcile_request(1, grant(1))),
            Err(AttemptLifecycleError::AttemptActive)
        ));
        assert_eq!(runtime.reserved(), 1);
        let ended = Box::pin(owned.run_with(&steps, (), budget()?)).await;
        // The run ended it with nothing committed, released its admission,
        // and its response is pending.
        assert_eq!(runtime.reserved(), 0);
        assert!(matches!(
            runtime.lifecycle.terminal_response([1; 16], grant(1)),
            Err(AttemptLifecycleError::ResponsePending)
        ));
        assert_eq!(ended.cancel_source(), Some(CancelSource::CancelRequest));
        assert!(matches!(ended.progress(), AttemptProgress::Withdrawn));
        assert!(matches!(ended.cleanup(), Ok(None)));
        let (progress, cleanup) = ended.into_parts();
        assert!(matches!(
            (progress, cleanup),
            (AttemptProgress::Withdrawn, Ok(None))
        ));
        assert!(!exists(&runtime.record(1)?));
        assert_eq!(calls.count()?, 0);
        assert!(runtime.admits()?);
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn a_cancellation_after_cleanup_is_reported_with_the_ending() -> TestResult {
        let runtime = Runtime::new()?;
        let fixture = manager(1).await?;
        let mut steps = FixtureSteps::over(&fixture.transport, fixture.bound);
        // The cancellation lands once the cleanup finished, before the run
        // records its end: the run reports it, and a later cancel finds the
        // attempt terminal.
        let lifecycle = &runtime.lifecycle;
        steps.after_cleanup = Some(Box::new(move || {
            assert!(lifecycle.signal_for_test(&cancel_request(1, grant(1))));
        }));
        let ended = runtime.run(FakeInput::new(1), &steps).await?;
        assert_eq!(ended.cancel_source(), Some(CancelSource::CancelRequest));
        cleaned(&ended)?;
        assert_eq!(
            runtime
                .lifecycle
                .cancel(&cancel_request(1, grant(1)))
                .await?,
            SandboxCancellationResult::AlreadyTerminal
        );
        Ok(())
    }

    /// Run one attempt that cannot be proved clean, and check what it leaves.
    async fn unproved(input: FakeInput, steps: FixtureSteps<'_>) -> TestResult<EndedAttempt<()>> {
        let runtime = Runtime::new()?;
        let id = input.id;
        let mut input = input;
        input.charge = Some(runtime.ledger.reserve_storage(1)?);
        let ended = runtime.run(input, &steps).await?;
        assert!(ended.cleanup().is_err(), "{:?}", ended.cleanup());
        // The ended attempt keeps its admission, and its reservation.
        assert_eq!(runtime.reserved(), 1);
        // A request for another grant is refused before anything else.
        assert!(matches!(
            runtime
                .lifecycle
                .cancel(&cancel_request(id, grant(id + 1)))
                .await,
            Err(AttemptLifecycleError::GrantMismatch)
        ));
        assert!(matches!(
            runtime
                .lifecycle
                .reconcile(&reconcile_request(id, grant(id + 1))),
            Err(AttemptLifecycleError::GrantMismatch)
        ));
        assert!(exists(&runtime.record(id)?));
        // Admission is closed before AGR1 as well as to new intents.
        assert!(!runtime.grants());
        assert!(!runtime.admits()?);
        assert!(matches!(
            runtime
                .lifecycle
                .reconcile(&reconcile_request(id, grant(id))),
            Err(AttemptLifecycleError::CleanupFailed)
        ));
        // An unproved attempt never looks cleanly terminal to a cancellation.
        assert!(matches!(
            runtime
                .lifecycle
                .cancel(&cancel_request(id, grant(id)))
                .await,
            Err(AttemptLifecycleError::CleanupFailed)
        ));
        Ok(ended)
    }

    #[tokio::test(start_paused = true)]
    async fn a_network_that_could_not_be_removed_leaves_the_cleanup_unproved() -> TestResult {
        for behaviour in [Behaviour::Completes, Behaviour::Fails] {
            let runtime = Runtime::new()?;
            let fixture = manager(1).await?;
            let steps = FixtureSteps::over(&fixture.transport, fixture.bound)
                .behaving(behaviour)
                .removing_badly();
            let ended = runtime.run(FakeInput::new(1), &steps).await?;
            assert!(
                matches!(
                    ended.cleanup(),
                    Err(AttemptLifecycleError::Cleanup(
                        AttemptCleanupError::Network(_)
                    ))
                ),
                "{behaviour:?}: {:?}",
                ended.cleanup()
            );
            assert!(!runtime.admits()?, "{behaviour:?}");
        }
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn a_substituted_cgroup_is_never_stopped_and_quarantines() -> TestResult {
        let fixture = manager(1).await?;
        let calls = fixture.calls();
        let steps =
            FixtureSteps::over(&fixture.transport, fixture.bound).behaving(Behaviour::Substitutes);
        let ended = unproved(FakeInput::new(1), steps).await?;
        assert!(matches!(
            ended.cleanup(),
            Err(AttemptLifecycleError::Cleanup(
                AttemptCleanupError::Registry(SystemdAttemptRegistryError::CleanupEvidence)
            ))
        ));
        assert_eq!(calls.count()?, 0);
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn a_unit_not_removed_before_the_cleanup_deadline_quarantines() -> TestResult {
        let fixture = TeardownFixture::new(1, TeardownStop::Empty, TeardownReset::Hang).await?;
        let steps = FixtureSteps::over(&fixture.transport, fixture.bound);
        let ended = unproved(FakeInput::new(1), steps).await?;
        assert!(matches!(
            ended.cleanup(),
            Err(AttemptLifecycleError::Cleanup(AttemptCleanupError::Unit(_)))
        ));
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn a_root_whose_devices_remain_quarantines() -> TestResult {
        let fixture = manager(1).await?;
        let steps = FixtureSteps::over(&fixture.transport, fixture.bound);
        let input = FakeInput::new(1).activating(Activation::Retained);
        let ended = unproved(input, steps).await?;
        assert!(matches!(
            ended.cleanup(),
            Err(AttemptLifecycleError::Cleanup(AttemptCleanupError::Root(_)))
        ));
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn a_failed_execution_is_still_cleaned_through_its_cgroup() -> TestResult {
        let runtime = Runtime::new()?;
        let fixture = manager(1).await?;
        let steps =
            FixtureSteps::over(&fixture.transport, fixture.bound).behaving(Behaviour::Fails);
        let ended = runtime.run(FakeInput::new(1), &steps).await?;
        assert!(matches!(
            ended.progress(),
            AttemptProgress::Failed {
                error: ExecuteError::HostTimeout,
                unit: UnitState::Killed,
                ..
            }
        ));
        cleaned(&ended)?;
        assert!(runtime.admits()?);
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn a_failure_preserved_for_reconciliation_skips_unit_teardown() -> TestResult {
        let runtime = Runtime::new()?;
        let fixture = manager(1).await?;
        let calls = fixture.calls();
        let steps = FixtureSteps::over(&fixture.transport, fixture.bound)
            .behaving(Behaviour::PreserveForReconciliation);
        let ended = runtime.run(FakeInput::new(1), &steps).await?;
        assert!(matches!(
            ended.progress(),
            AttemptProgress::Failed {
                cleanup: ExecuteFailureCleanup::PreserveForReconciliation,
                unit: UnitState::KillFailed,
                ..
            }
        ));
        assert!(matches!(
            ended.cleanup(),
            Err(AttemptLifecycleError::Cleanup(
                AttemptCleanupError::ReconciliationRequired
            ))
        ));
        assert_eq!(calls.count()?, 0);
        assert!(exists(&runtime.record(1)?));
        assert!(!runtime.admits()?);
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn conditional_preservation_runs_cleanup_without_cancellation() -> TestResult {
        let runtime = Runtime::new()?;
        let fixture = manager(1).await?;
        let calls = fixture.calls();
        let steps = FixtureSteps::over(&fixture.transport, fixture.bound)
            .behaving(Behaviour::PreserveIfCancelled);
        let ended = runtime.run(FakeInput::new(1), &steps).await?;
        assert!(matches!(
            ended.progress(),
            AttemptProgress::Failed {
                cleanup: ExecuteFailureCleanup::PreserveForReconciliationIfCancelled,
                ..
            }
        ));
        cleaned(&ended)?;
        assert!(calls.count()? > 0);
        assert!(runtime.admits()?);
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn conditional_preservation_skips_teardown_after_cancellation() -> TestResult {
        let runtime = Runtime::new()?;
        let fixture = manager(1).await?;
        let calls = fixture.calls();
        let steps = FixtureSteps::over(&fixture.transport, fixture.bound)
            .behaving(Behaviour::WaitThenPreserveIfCancelled);
        let owned = runtime.lifecycle.admit_granted(FakeInput::new(1))?;
        let run = Box::pin(owned.run_with(&steps, (), budget()?));
        let cancel = async {
            steps.executing().await;
            runtime.lifecycle.cancel(&cancel_request(1, grant(1))).await
        };
        let (cancelled, ended) = tokio::join!(cancel, run);
        assert!(matches!(
            cancelled,
            Err(AttemptLifecycleError::CleanupFailed)
        ));
        assert_eq!(ended.cancel_source(), Some(CancelSource::CancelRequest));
        assert!(matches!(
            ended.progress(),
            AttemptProgress::Failed {
                cleanup: ExecuteFailureCleanup::PreserveForReconciliationIfCancelled,
                unit: UnitState::KillFailed,
                ..
            }
        ));
        assert!(matches!(
            ended.cleanup(),
            Err(AttemptLifecycleError::Cleanup(
                AttemptCleanupError::ReconciliationRequired
            ))
        ));
        assert_eq!(calls.count()?, 0);
        assert!(exists(&runtime.record(1)?));
        assert!(!runtime.admits()?);
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn conditional_preservation_stops_escalation_when_cancelled_during_stop() -> TestResult {
        let runtime = Runtime::new()?;
        let fixture = TeardownFixture::new(1, TeardownStop::Hang, TeardownReset::Unload).await?;
        let calls = fixture.calls();
        let cgroup_kill = fixture.cgroup_directory().join("cgroup.kill");
        let steps = FixtureSteps::over(&fixture.transport, fixture.bound)
            .behaving(Behaviour::PreserveIfCancelled);
        let owned = runtime.lifecycle.admit_granted(FakeInput::new(1))?;
        let run = Box::pin(owned.run_with(&steps, (), budget()?));
        let cancel = async {
            while calls.count()? == 0 {
                tokio::task::yield_now().await;
            }
            Ok::<_, Box<dyn std::error::Error>>(
                runtime
                    .lifecycle
                    .cancel(&cancel_request(1, grant(1)))
                    .await?,
            )
        };
        let (cancelled, ended) = tokio::join!(cancel, run);
        assert!(cancelled.as_ref().err().is_some_and(|error| matches!(
            error.downcast_ref::<AttemptLifecycleError>(),
            Some(AttemptLifecycleError::CleanupFailed)
        )));
        assert_eq!(ended.cancel_source(), Some(CancelSource::CancelRequest));
        assert!(matches!(
            ended.cleanup(),
            Err(AttemptLifecycleError::Cleanup(
                AttemptCleanupError::ReconciliationRequired
            ))
        ));
        assert_eq!(calls.count()?, 1);
        assert_eq!(fs::read(cgroup_kill)?, b"0");
        assert!(exists(&runtime.record(1)?));
        assert!(!runtime.admits()?);
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn admitted_facts_of_another_directory_never_activate_a_root() -> TestResult {
        let runtime = Runtime::new()?;
        let fixture = manager(1).await?;
        let steps = FixtureSteps::over(&fixture.transport, fixture.bound);
        let mut input = FakeInput::new(1);
        input.foreign = true;
        let ended = runtime.run(input, &steps).await?;
        assert!(matches!(
            ended.progress(),
            AttemptProgress::Failed {
                error: ExecuteError::DirectoryIdentity,
                unit: UnitState::NotStarted,
                ..
            }
        ));
        cleaned(&ended)?;
        assert!(runtime.admits()?);
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn a_refused_activation_cleans_the_unmounted_directory() -> TestResult {
        let runtime = Runtime::new()?;
        let fixture = manager(1).await?;
        let steps = FixtureSteps::over(&fixture.transport, fixture.bound);
        let input = FakeInput::new(1).activating(Activation::Refused);
        let ended = runtime.run(input, &steps).await?;
        assert!(matches!(
            ended.progress(),
            AttemptProgress::NotActivated(ImageActivationError::EvidenceMismatch)
        ));
        cleaned(&ended)?;
        assert!(!exists(&runtime.record(1)?));
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn an_unpreparable_attempt_quarantines_before_any_resource() -> TestResult {
        let runtime = Runtime::new()?;
        let fixture = manager(1).await?;
        let steps = FixtureSteps::over(&fixture.transport, fixture.bound);
        let mut input = FakeInput::new(1);
        input.sim1 = [0; 32];
        let ended = runtime.run(input, &steps).await?;
        assert!(matches!(ended.progress(), AttemptProgress::NotPrepared));
        assert!(matches!(
            ended.cleanup(),
            Err(AttemptLifecycleError::Registry(
                SystemdAttemptRegistryError::InvalidIntent
            ))
        ));
        assert!(!exists(&runtime.attempt_directory(1)?));
        assert!(!runtime.grants());
        assert!(!runtime.admits()?);
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn a_budget_made_earlier_still_gives_every_phase_its_full_length() -> TestResult {
        let runtime = Runtime::new()?;
        let budget = budget()?;
        tokio::time::advance(Duration::from_secs(5)).await;
        // The stop leaves the cgroup populated, so grace runs out and the
        // escalation follows within the unit-kill phase.
        let fixture =
            TeardownFixture::new(1, TeardownStop::LeavesPopulated, TeardownReset::Unload).await?;
        let steps = FixtureSteps::over(&fixture.transport, fixture.bound);
        let owned = runtime.lifecycle.admit_granted(FakeInput::new(1))?;
        cleaned(&Box::pin(owned.run_with(&steps, (), budget)).await)?;
        assert!(runtime.admits()?);
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn a_recycled_main_pid_never_redirects_termination() -> TestResult {
        let runtime = Runtime::new()?;
        // The unit's MainPID was recycled: the manager now reports this test
        // process, which lives in another cgroup. An implementation that
        // signalled the MainPID, or killed the cgroup it maps to, would kill
        // this test or write the recycled cgroup's kill file.
        let recycled = tempfile::tempdir()?;
        let pid = std::process::id();
        fs::write(recycled.path().join("cgroup.procs"), format!("{pid}\n"))?;
        fs::write(recycled.path().join("cgroup.kill"), b"0")?;
        // The stop leaves the bound cgroup populated, so escalation follows.
        let fixture =
            TeardownFixture::new(1, TeardownStop::LeavesPopulated, TeardownReset::Unload).await?;
        fixture.report_main_pid(pid)?;
        let bound = fixture.cgroup_directory().to_owned();
        let steps = FixtureSteps::over(&fixture.transport, fixture.bound);
        cleaned(&runtime.run(FakeInput::new(1), &steps).await?)?;
        // Only the bound cgroup was killed, through its descriptor.
        assert_eq!(fs::read(bound.join("cgroup.kill"))?, b"1");
        assert_eq!(fs::read(recycled.path().join("cgroup.kill"))?, b"0");
        assert_eq!(
            fs::read_to_string(recycled.path().join("cgroup.procs"))?,
            format!("{pid}\n")
        );
        Ok(())
    }

    /// Admit `input` and start its run without running it, then drop it:
    /// the attempt ended without proved cleanup and nothing was committed.
    fn started_and_dropped(runtime: &Runtime, input: FakeInput) -> TestResult {
        let mut owned = runtime.lifecycle.admit_granted(input)?;
        let taken = owned.claim.begin();
        assert!(taken.is_some());
        drop(owned);
        drop(taken);
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn the_recovery_snapshot_lists_live_attempts_in_order_and_closes_admission() -> TestResult
    {
        let runtime = Runtime::new()?;
        // Attempt 1 ended clean and was reconciled: it is not live.
        let first = manager(1).await?;
        let steps = FixtureSteps::over(&first.transport, first.bound);
        cleaned(&runtime.run(FakeInput::new(1), &steps).await?)?;
        runtime.lifecycle.sign_for_test([1; 16])?;
        runtime
            .lifecycle
            .reconcile(&reconcile_request(1, grant(1)))?;
        // Attempt 2 bound a cgroup its cleanup could not prove: its intent
        // and directories remain.
        let second = manager(2).await?;
        let bound = second.bound.identity();
        let steps =
            FixtureSteps::over(&second.transport, second.bound).behaving(Behaviour::Substitutes);
        assert!(runtime
            .run(FakeInput::new(2).activating(Activation::Recorded), &steps)
            .await?
            .cleanup()
            .is_err());
        // Attempts 7 and 6 started and were dropped before committing.
        started_and_dropped(&runtime, FakeInput::new(7))?;
        started_and_dropped(&runtime, FakeInput::new(6))?;
        // Attempt 5's input failed after its grant: nothing to recover.
        runtime.lifecycle.granted_for_test([5; 16], grant(5))?;
        runtime.lifecycle.record_failed::<(), _>(&FakeFailed(5))?;
        // Attempt 3 was admitted and never started: it is cancelled by the
        // revocation, and its run records that ending with nothing committed.
        let idle = runtime.lifecycle.admit_granted(FakeInput::new(3))?;
        let snapshot = runtime.lifecycle.fence_and_snapshot().await?;
        let attempts = snapshot.attempts();
        assert_eq!(
            attempts
                .iter()
                .map(LiveAttemptIdentity::attempt_id)
                .collect::<Vec<_>>(),
            vec![[2; 16], [6; 16], [7; 16]]
        );
        // None of them proved its cleanup (R11 §8.5).
        assert!(attempts.iter().all(|attempt| !attempt.cleanup_proved()));
        let unproved = &attempts[0];
        assert_eq!(unproved.unit_name().attempt_component().len(), 32);
        assert_eq!(unproved.sim1_digest(), SIM1);
        assert_eq!(unproved.image(), Some(crate::FIXTURE_IMAGE));
        assert!(unproved.directories().is_some());
        assert_eq!(unproved.cgroup(), Some((bound.0, bound.1 + 1)));
        // Its PAI3 root facts were committed before launch.
        assert!(unproved.root().is_some_and(|root| root.mount_id() != 0));
        let dropped = &attempts[1];
        assert_eq!(dropped.sim1_digest(), SIM1);
        assert_eq!(
            (dropped.image(), dropped.directories(), dropped.cgroup()),
            (None, None, None)
        );
        // The cancelled attempt cannot start any more.
        let ended = Box::pin(idle.run_with(&steps, (), budget()?)).await;
        assert!(matches!(ended.progress(), AttemptProgress::Withdrawn));
        assert_eq!(ended.cancel_source(), Some(CancelSource::Revocation));
        // Admission is closed for good, and the snapshot is handed out once.
        assert!(matches!(
            runtime.lifecycle.admit_granted(FakeInput::new(4)),
            Err(AttemptLifecycleError::Fenced)
        ));
        assert!(matches!(
            runtime.lifecycle.fence_and_snapshot().await,
            Err(AttemptLifecycleError::Fenced)
        ));
        assert!(!runtime.grants());
        assert!(!runtime.admits()?);
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn the_revocation_responder_reads_each_live_attempt_of_the_fence() -> TestResult {
        use crate::provider_runtime::{fenced_attempt_states, AttemptCleanupState};
        let runtime = Runtime::new()?;
        // Attempt 1 ended clean and was not reconciled: it is live with its
        // cleanup proved.
        let fixture = manager(1).await?;
        let steps = FixtureSteps::over(&fixture.transport, fixture.bound);
        cleaned(&runtime.run(FakeInput::new(1), &steps).await?)?;
        // Attempts 7 and 6 started and were dropped: neither proved it.
        started_and_dropped(&runtime, FakeInput::new(7))?;
        started_and_dropped(&runtime, FakeInput::new(6))?;
        // Each live attempt in order.
        assert_eq!(
            fenced_attempt_states(&runtime.lifecycle).await,
            Some(vec![
                AttemptCleanupState {
                    attempt_id: [1; 16],
                    cleanup_proved: true,
                },
                AttemptCleanupState {
                    attempt_id: [6; 16],
                    cleanup_proved: false,
                },
                AttemptCleanupState {
                    attempt_id: [7; 16],
                    cleanup_proved: false,
                },
            ])
        );
        // The fence is permanent: no second view.
        assert_eq!(fenced_attempt_states(&runtime.lifecycle).await, None);
        Ok(())
    }

    #[cfg(feature = "test-support")]
    #[tokio::test(start_paused = true)]
    async fn the_fence_diagnostic_names_each_attempt_and_the_refusal() -> TestResult {
        use crate::provider_runtime::fence_diagnostic;
        let runtime = Runtime::new()?;
        started_and_dropped(&runtime, FakeInput::new(6))?;
        let taken = fence_diagnostic(&runtime.lifecycle.fence_and_snapshot().await);
        assert_eq!(
            taken,
            "control-exchange timing: fence view taken, cleanup_proved \
             [06060606060606060606060606060606=false]"
        );
        let refused = fence_diagnostic(&runtime.lifecycle.fence_and_snapshot().await);
        assert_eq!(
            refused,
            "control-exchange timing: fence view refused: the runtime was fenced for recovery"
        );
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn the_recovery_fence_quiesces_an_attempt_mid_activation() -> TestResult {
        let runtime = Runtime::new()?;
        let fixture = manager(1).await?;
        let calls = fixture.calls();
        let steps = FixtureSteps::over(&fixture.transport, fixture.bound);
        let owned = runtime
            .lifecycle
            .admit_granted(FakeInput::new(1).activating(Activation::Slow))?;
        let run = Box::pin(owned.run_with(&steps, (), budget()?));
        // Fence once the directory exists, while the root is being activated.
        let fence = async {
            loop {
                let held = lock(&runtime.lifecycle.attempts)
                    .get(&[1; 16])
                    .and_then(|slot| match slot {
                        Slot::Running { state, .. } => Some(Arc::clone(state)),
                        _ => None,
                    })
                    .is_some_and(|state| lock(&state.fence).is_some());
                if held {
                    return runtime.lifecycle.fence_and_snapshot().await;
                }
                tokio::task::yield_now().await;
            }
        };
        let (ended, snapshot) = tokio::join!(run, fence);
        // The execution's claim was fenced: no unit could start.
        assert_eq!(ended.cancel_source(), Some(CancelSource::Revocation));
        assert!(matches!(
            ended.progress(),
            AttemptProgress::Failed {
                error: ExecuteError::AttemptAlreadyClaimed,
                unit: UnitState::NotStarted,
                ..
            }
        ));
        cleaned(&ended)?;
        assert_eq!(calls.count()?, 0);
        // The snapshot was taken only after the attempt ended: its intent is
        // gone and no cgroup was bound.
        let snapshot = snapshot?;
        let attempts = snapshot.attempts();
        assert_eq!(attempts.len(), 1);
        assert_eq!(attempts[0].attempt_id(), [1; 16]);
        assert_eq!((attempts[0].image(), attempts[0].cgroup()), (None, None));
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn a_cancelled_running_attempt_is_waited_for_by_the_fence() -> TestResult {
        let runtime = Runtime::new()?;
        let fixture = manager(1).await?;
        let cgroup = fixture.bound.identity();
        let steps = FixtureSteps::over(&fixture.transport, fixture.bound)
            .behaving(Behaviour::RunsUntilCancelled);
        let owned = runtime.lifecycle.admit_granted(FakeInput::new(1))?;
        let run = Box::pin(owned.run_with(&steps, (), budget()?));
        let fence = async {
            steps.executing().await;
            runtime.lifecycle.fence_and_snapshot().await
        };
        let (ended, snapshot) = tokio::join!(run, fence);
        assert_eq!(ended.cancel_source(), Some(CancelSource::Revocation));
        cleaned(&ended)?;
        let snapshot = snapshot?;
        assert_eq!(snapshot.attempts()[0].cgroup(), Some(cgroup));
        assert_eq!(snapshot.attempts()[0].image(), None);
        assert!(snapshot.attempts()[0].cleanup_proved());
        Ok(())
    }

    /// The fence without the view cancels a running attempt and closes
    /// admission at once; the later snapshot still waits for the attempt to
    /// end.
    #[tokio::test(start_paused = true)]
    async fn the_fence_now_cancels_at_once_and_the_later_snapshot_still_waits() -> TestResult {
        let runtime = Runtime::new()?;
        let fixture = manager(1).await?;
        let steps = FixtureSteps::over(&fixture.transport, fixture.bound)
            .behaving(Behaviour::RunsUntilCancelled);
        let owned = runtime.lifecycle.admit_granted(FakeInput::new(1))?;
        let run = Box::pin(owned.run_with(&steps, (), budget()?));
        let fence = async {
            steps.executing().await;
            runtime.lifecycle.fence_now();
            // A second fence is harmless.
            runtime.lifecycle.fence_now();
            // Admission, intents and grants close at once, before any wait.
            let refused = matches!(
                runtime.lifecycle.admit_granted(FakeInput::new(2)),
                Err(AttemptLifecycleError::Fenced)
            );
            let commits = runtime.commits().map_err(|error| error.to_string());
            let closed = (refused, runtime.grants(), commits);
            let snapshot = runtime.lifecycle.fence_and_snapshot().await;
            (closed, snapshot)
        };
        let (ended, ((refused, grants, commits), snapshot)) = tokio::join!(run, fence);
        assert!(refused, "admission stays open after the fence");
        assert!(!grants, "grants stay open after the fence");
        assert!(!commits?, "intents stay open after the fence");
        assert_eq!(ended.cancel_source(), Some(CancelSource::Revocation));
        cleaned(&ended)?;
        // The snapshot was taken only after the cancelled attempt ended.
        let snapshot = snapshot?;
        assert_eq!(snapshot.attempts().len(), 1);
        assert!(snapshot.attempts()[0].cleanup_proved());
        assert!(!runtime.grants());
        assert!(!runtime.admits()?);
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn concurrent_recovery_fences_hand_out_one_snapshot() -> TestResult {
        let runtime = Runtime::new()?;
        let fixture = manager(1).await?;
        let steps = FixtureSteps::over(&fixture.transport, fixture.bound)
            .behaving(Behaviour::RunsUntilCancelled);
        let owned = runtime.lifecycle.admit_granted(FakeInput::new(1))?;
        let run = Box::pin(owned.run_with(&steps, (), budget()?));
        let fences = async {
            steps.executing().await;
            tokio::join!(
                runtime.lifecycle.fence_and_snapshot(),
                runtime.lifecycle.fence_and_snapshot()
            )
        };
        let (ended, (first, second)) = tokio::join!(run, fences);
        cleaned(&ended)?;
        let handed_out = [&first, &second]
            .iter()
            .filter(|snapshot| snapshot.is_ok())
            .count();
        assert_eq!(handed_out, 1);
        assert!([first, second]
            .into_iter()
            .any(|snapshot| matches!(snapshot, Err(AttemptLifecycleError::Fenced))));
        Ok(())
    }

    #[tokio::test]
    async fn the_live_attempts_are_capped_at_what_one_snapshot_carries() -> TestResult {
        let runtime = Runtime::new()?;
        for number in (1..=256).rev() {
            started_and_dropped(&runtime, FakeInput::numbered(number))?;
        }
        assert!(matches!(
            runtime.lifecycle.admit_granted(FakeInput::numbered(300)),
            Err(AttemptLifecycleError::TooManyLiveAttempts)
        ));
        let snapshot = runtime.lifecycle.fence_and_snapshot().await?;
        let ids = snapshot
            .attempts()
            .iter()
            .map(LiveAttemptIdentity::attempt_id)
            .collect::<Vec<_>>();
        assert_eq!(ids.len(), 256);
        assert!(ids.windows(2).all(|pair| pair[0] < pair[1]));
        Ok(())
    }

    /// A claim is refused once fenced, for a reconciled attempt, for other
    /// bytes under a known attempt or request ID, and for the same bytes,
    /// which join instead (ADR-069 R11 Amendment 1, §7.5 row A).
    #[tokio::test(start_paused = true)]
    async fn a_claim_is_refused_as_port_step_a_requires() -> TestResult {
        let runtime = Runtime::new()?;
        let lifecycle = &runtime.lifecycle;
        let claim = lifecycle.claim([1; 16], [1; 16], REQUEST)?;
        for (attempt, request, digest) in [
            ([1; 16], [1; 16], [0x77; 32]),
            ([2; 16], [1; 16], [0x77; 32]),
        ] {
            assert!(matches!(
                lifecycle.claim(attempt, request, digest),
                Err(AttemptLifecycleError::RequestConflict)
            ));
        }
        assert!(matches!(
            lifecycle.claim([1; 16], [1; 16], REQUEST),
            Err(AttemptLifecycleError::AttemptKnown)
        ));
        // A claim has no AGR1 that a cancellation, a reconcile or a response
        // could name, and admits nothing.
        assert!(matches!(
            lifecycle.cancel(&cancel_request(1, grant(1))).await,
            Err(AttemptLifecycleError::UnknownAttempt)
        ));
        assert!(matches!(
            lifecycle.reconcile(&reconcile_request(1, grant(1))),
            Err(AttemptLifecycleError::UnknownAttempt)
        ));
        assert!(matches!(
            lifecycle.terminal_response([1; 16], grant(1)),
            Err(AttemptLifecycleError::UnknownAttempt)
        ));
        assert!(matches!(
            lifecycle.admit_input(FakeInput::new(1), super::super::claim::test_signing()),
            Err(AttemptLifecycleError::UnknownAttempt)
        ));
        // Released, the attempt can be claimed again.
        drop(claim);
        let awaited = lifecycle
            .claim([1; 16], [1; 16], REQUEST)?
            .convert(grant(1))?
            .written_for_test(grant(1));
        assert!(matches!(
            lifecycle.reconcile(&reconcile_request(1, grant(1))),
            Err(AttemptLifecycleError::AttemptActive)
        ));
        assert!(matches!(
            lifecycle.terminal_response([1; 16], grant(1)),
            Err(AttemptLifecycleError::AttemptActive)
        ));
        // A granted attempt conflicts with other bytes, to a claim and to a
        // repeat alike.
        assert!(matches!(
            lifecycle.claim([1; 16], [1; 16], [0x77; 32]),
            Err(AttemptLifecycleError::RequestConflict)
        ));
        assert!(matches!(
            tokio::time::timeout(Duration::from_secs(1), lifecycle.join([1; 16], [0x77; 32])).await,
            Ok(Err(AttemptLifecycleError::RequestConflict))
        ));
        // The test seam leaves the lifecycle's diagnostics intact.
        assert!(format!("{lifecycle:?}").contains("BeginHook"));
        assert!(matches!(
            lifecycle.admit_input(
                FakeInput::new(2).with_attempt([1; 16]),
                super::super::claim::test_signing()
            ),
            Err(AttemptLifecycleError::GrantMismatch)
        ));
        let ended: EndedAttempt<()> = awaited.record_failed_admission(&FakeFailed(1))?;
        assert_eq!(ended.cancel_source(), None);
        lifecycle.sign_for_test([1; 16])?;
        lifecycle.reconcile(&reconcile_request(1, grant(1)))?;
        assert!(matches!(
            lifecycle.claim([1; 16], [1; 16], REQUEST),
            Err(AttemptLifecycleError::UnknownAttempt)
        ));
        // A request ID stays known once its AGR1 was written, but a claim
        // that admitted nothing frees it, whether released or voided.
        assert!(matches!(
            lifecycle.claim([5; 16], [1; 16], [0x77; 32]),
            Err(AttemptLifecycleError::RequestConflict)
        ));
        drop(lifecycle.claim([5; 16], [9; 16], REQUEST)?);
        drop(
            lifecycle
                .claim([6; 16], [9; 16], [0x77; 32])?
                .convert(grant(6))?,
        );
        let voided = lifecycle.claim([7; 16], [9; 16], [0x78; 32])?;
        lifecycle.fence_and_snapshot().await?;
        assert!(!lifecycle.lock_requests().contains_key(&[9; 16]));
        drop(voided);
        assert!(matches!(
            lifecycle.claim([3; 16], [3; 16], REQUEST),
            Err(AttemptLifecycleError::Fenced)
        ));
        Ok(())
    }

    /// An awaited input whose attempt was admitted elsewhere records nothing
    /// and faults nothing when it is dropped.
    #[test]
    fn an_awaited_input_admitted_through_the_table_faults_nothing() -> TestResult {
        let runtime = Runtime::new()?;
        let awaited = runtime
            .lifecycle
            .claim([1; 16], [1; 16], REQUEST)?
            .convert(grant(1))?
            .written_for_test(grant(1));
        let owned = runtime
            .lifecycle
            .admit_input(FakeInput::new(1), super::super::claim::test_signing())?;
        drop(awaited);
        assert!(runtime.admits()?);
        drop(owned);
        Ok(())
    }

    /// A fence that lands as an owner begins its run, before the owner
    /// takes the attempts lock, is seen by the run: the ending is recorded
    /// with nothing committed, so no run starts that the fence did not wait
    /// for.
    #[tokio::test(start_paused = true)]
    async fn a_fence_as_a_run_begins_records_the_cancelled_ending() -> TestResult {
        let runtime = Runtime::new()?;
        let fixture = manager(1).await?;
        let calls = fixture.calls();
        let steps = FixtureSteps::over(&fixture.transport, fixture.bound);
        let owned = runtime.lifecycle.admit_granted(FakeInput::new(1))?;
        *lock(&runtime.lifecycle.before_begin.0) = Some(Box::new(|lifecycle| {
            drop(lifecycle.fence());
        }));
        let ended = Box::pin(owned.run_with(&steps, (), budget()?)).await;
        assert_eq!(ended.cancel_source(), Some(CancelSource::Revocation));
        assert!(matches!(ended.progress(), AttemptProgress::Withdrawn));
        assert!(matches!(ended.cleanup(), Ok(None)));
        assert!(!exists(&runtime.record(1)?));
        assert_eq!(calls.count()?, 0);
        Ok(())
    }

    /// A released claim frees its place under the cap.
    #[test]
    fn a_released_claim_frees_its_place_under_the_cap() -> TestResult {
        let runtime = Runtime::new()?;
        for number in 1..=255 {
            started_and_dropped(&runtime, FakeInput::numbered(number))?;
        }
        for _ in 0..2 {
            drop(runtime.lifecycle.claim([2; 16], [2; 16], REQUEST)?);
        }
        drop(
            runtime
                .lifecycle
                .claim([2; 16], [2; 16], REQUEST)?
                .convert(grant(2))?,
        );
        let last = runtime.lifecycle.claim([3; 16], [3; 16], REQUEST)?;
        assert!(matches!(
            runtime.lifecycle.claim([4; 16], [4; 16], REQUEST),
            Err(AttemptLifecycleError::TooManyLiveAttempts)
        ));
        drop(last);
        Ok(())
    }

    /// A repeat waits on a claim; a released claim or a failed AGR1 write
    /// removes the slot, and the repeat re-enters as a new exchange.
    #[tokio::test(start_paused = true)]
    async fn a_repeat_of_a_released_claim_or_failed_write_is_a_new_exchange() -> TestResult {
        let runtime = Runtime::new()?;
        let lifecycle = &runtime.lifecycle;
        let claim = lifecycle.claim([1; 16], [1; 16], REQUEST)?;
        let (joined, ()) = tokio::join!(lifecycle.join([1; 16], REQUEST), async {
            tokio::task::yield_now().await;
            drop(claim);
        });
        assert!(joined?.is_none());
        let write = lifecycle
            .claim([1; 16], [1; 16], REQUEST)?
            .convert(grant(1))?;
        let (joined, ()) = tokio::join!(lifecycle.join([1; 16], REQUEST), async {
            tokio::task::yield_now().await;
            // The AGR1 write failed.
            drop(write);
        });
        assert!(joined?.is_none());
        assert!(lifecycle.terminal_response([1; 16], grant(1)).is_err());
        assert!(matches!(
            lifecycle.admit_input(FakeInput::new(1), super::super::claim::test_signing()),
            Err(AttemptLifecycleError::UnknownAttempt)
        ));
        Ok(())
    }

    /// A repeat during a claim waits through the conversion and the run,
    /// and joins the attempt the claim became.
    #[tokio::test(start_paused = true)]
    async fn a_repeat_during_a_claim_joins_the_attempt_it_becomes() -> TestResult {
        let runtime = Runtime::new()?;
        let lifecycle = &runtime.lifecycle;
        let fixture = manager(1).await?;
        let steps = FixtureSteps::over(&fixture.transport, fixture.bound);
        let claim = lifecycle.claim([1; 16], [1; 16], REQUEST)?;
        let joined = repeat_observes_reconciliation(lifecycle);
        let ran = async {
            tokio::task::yield_now().await;
            let awaited = claim.convert(grant(1))?.written_for_test(grant(1));
            tokio::task::yield_now().await;
            let owned = awaited.admit_owned(FakeInput::new(1))?;
            tokio::task::yield_now().await;
            let ended = Box::pin(owned.run_with(&steps, (), budget()?)).await;
            cleaned(&ended)?;
            for _ in 0..4 {
                tokio::task::yield_now().await;
            }
            lifecycle.sign_for_test([1; 16])?;
            lifecycle.reconcile(&reconcile_request(1, grant(1)))?;
            TestResult::Ok(())
        };
        tokio::try_join!(joined, ran)?;
        Ok(())
    }

    /// A fence voids a claim before its conversion: no AGR1 may follow. A
    /// fence after the conversion never refuses the admission or the failed
    /// input, which record a cancelled ending with nothing committed
    /// (invariant 32). The fence never waits for a grant write.
    #[tokio::test(start_paused = true)]
    async fn a_fence_voids_claims_and_keeps_converted_attempts() -> TestResult {
        let runtime = Runtime::new()?;
        let lifecycle = &runtime.lifecycle;
        let fixture = manager(1).await?;
        let calls = fixture.calls();
        let steps = FixtureSteps::over(&fixture.transport, fixture.bound);
        let voided = lifecycle.claim([4; 16], [4; 16], REQUEST)?;
        lifecycle.granted_for_test([1; 16], grant(1))?;
        lifecycle.granted_for_test([2; 16], grant(2))?;
        let writing = lifecycle
            .claim([3; 16], [3; 16], REQUEST)?
            .convert(grant(3))?;
        let (joined, snapshot) = tokio::join!(
            lifecycle.join([4; 16], REQUEST),
            tokio::time::timeout(Duration::from_millis(100), lifecycle.fence_and_snapshot())
        );
        assert!(snapshot??.attempts().is_empty());
        assert!(joined?.is_none());
        assert!(matches!(
            voided.convert(grant(4)),
            Err(AttemptLifecycleError::Fenced)
        ));
        // An exchange interrupted after its AGR1 records its failed input,
        // never an orphaned slot; this fixture's filler AGR1 cannot be
        // signed, so its response faults.
        drop(writing.written_for_test(grant(3)));
        assert!(matches!(
            lifecycle.terminal_response([3; 16], grant(3)),
            Err(AttemptLifecycleError::ResponseUnavailable)
        ));
        assert!(matches!(
            lifecycle.join([3; 16], REQUEST).await,
            Err(AttemptLifecycleError::ResponseUnavailable)
        ));
        // A faulted response never reconciles (ADR-069 R15 §3.3).
        assert!(matches!(
            lifecycle.reconcile(&reconcile_request(3, grant(3))),
            Err(AttemptLifecycleError::ResponseUnavailable)
        ));
        let owned =
            lifecycle.admit_input(FakeInput::new(1), super::super::claim::test_signing())?;
        // A repeat that joined it wakes when the ending is recorded.
        let joined = repeat_observes_reconciliation(lifecycle);
        let ran = async {
            let ended = Box::pin(owned.run_with(&steps, (), budget()?)).await;
            for _ in 0..4 {
                tokio::task::yield_now().await;
            }
            // Its response is retained when it is signed.
            assert!(matches!(
                lifecycle.terminal_response([1; 16], grant(1)),
                Err(AttemptLifecycleError::ResponsePending)
            ));
            lifecycle.sign_for_test([1; 16])?;
            lifecycle.reconcile(&reconcile_request(1, grant(1)))?;
            TestResult::Ok(ended)
        };
        let ((), ended) = tokio::try_join!(joined, ran)?;
        assert_eq!(ended.cancel_source(), Some(CancelSource::Revocation));
        assert!(matches!(ended.progress(), AttemptProgress::Withdrawn));
        assert!(matches!(ended.cleanup(), Ok(None)));
        assert!(!exists(&runtime.record(1)?));
        assert_eq!(calls.count()?, 0);
        let failed: EndedAttempt<()> = lifecycle.record_failed(&FakeFailed(2))?;
        assert_eq!(failed.cancel_source(), Some(CancelSource::Revocation));
        assert!(matches!(
            lifecycle.terminal_response([2; 16], grant(2)),
            Err(AttemptLifecycleError::ResponsePending)
        ));
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn a_cancellation_awaiting_input_is_recorded_by_its_ending() -> TestResult {
        let runtime = Runtime::new()?;
        let lifecycle = &runtime.lifecycle;
        lifecycle.granted_for_test([1; 16], grant(1))?;
        for _ in 0..2 {
            assert_eq!(
                lifecycle.cancel(&cancel_request(1, grant(1))).await?,
                SandboxCancellationResult::CancelledAndCleaned
            );
        }
        // A later revocation does not replace the first source.
        lifecycle.fence_and_snapshot().await?;
        let ended: EndedAttempt<()> = lifecycle.record_failed(&FakeFailed(1))?;
        assert_eq!(ended.cancel_source(), Some(CancelSource::CancelRequest));
        assert!(matches!(ended.cleanup(), Ok(None)));
        Ok(())
    }

    /// A running attempt has no terminal response yet.
    #[test]
    fn a_running_attempt_has_no_terminal_response() -> TestResult {
        let runtime = Runtime::new()?;
        let owned = runtime.lifecycle.admit_granted(FakeInput::new(3))?;
        assert!(matches!(
            runtime.lifecycle.terminal_response([3; 16], grant(3)),
            Err(AttemptLifecycleError::AttemptActive)
        ));
        drop(owned);
        Ok(())
    }

    /// An attempt that ended before its run keeps its place under the cap
    /// until it is reconciled (ADR-069 R15 §3.6 item 2): only reconcile
    /// tombstones it.
    #[test]
    fn only_a_reconciled_attempt_frees_its_place_under_the_cap() -> TestResult {
        let runtime = Runtime::new()?;
        for number in 1..=254 {
            started_and_dropped(&runtime, FakeInput::numbered(number))?;
        }
        runtime
            .lifecycle
            .granted_for_test([0xfe; 16], grant(0xfe))?;
        runtime
            .lifecycle
            .record_failed::<(), _>(&FakeFailed(0xfe))?;
        let last = runtime.lifecycle.admit_granted(FakeInput::numbered(256))?;
        assert!(matches!(
            runtime.lifecycle.admit_granted(FakeInput::numbered(257)),
            Err(AttemptLifecycleError::TooManyLiveAttempts)
        ));
        drop(last);
        assert!(matches!(
            runtime.lifecycle.admit_granted(FakeInput::numbered(257)),
            Err(AttemptLifecycleError::TooManyLiveAttempts)
        ));
        runtime.lifecycle.sign_for_test([0xfe; 16])?;
        runtime
            .lifecycle
            .reconcile(&reconcile_request(0xfe, grant(0xfe)))?;
        drop(runtime.lifecycle.admit_granted(FakeInput::numbered(257))?);
        Ok(())
    }

    #[tokio::test]
    async fn a_snapshot_that_cannot_read_an_identity_can_be_retried() -> TestResult {
        let runtime = Runtime::new()?;
        started_and_dropped(&runtime, FakeInput::new(5))?;
        let record = runtime.record(5)?;
        fs::write(&record, b"junk")?;
        fs::set_permissions(&record, fs::Permissions::from_mode(0o600))?;
        assert!(matches!(
            runtime.lifecycle.fence_and_snapshot().await,
            Err(AttemptLifecycleError::Registry(_))
        ));
        // Admission stays closed, but no snapshot was handed out.
        assert!(matches!(
            runtime.lifecycle.admit_granted(FakeInput::new(6)),
            Err(AttemptLifecycleError::Fenced)
        ));
        assert!(!runtime.grants());
        fs::remove_file(&record)?;
        let snapshot = runtime.lifecycle.fence_and_snapshot().await?;
        assert_eq!(snapshot.attempts()[0].attempt_id(), [5; 16]);
        // Once handed out, the snapshot is final, whatever the records say.
        std::os::unix::fs::symlink("elsewhere", &record)?;
        assert!(matches!(
            runtime.lifecycle.fence_and_snapshot().await,
            Err(AttemptLifecycleError::Fenced)
        ));
        Ok(())
    }

    #[tokio::test]
    async fn an_unreadable_record_fails_the_snapshot_closed() -> TestResult {
        let runtime = Runtime::new()?;
        started_and_dropped(&runtime, FakeInput::new(5))?;
        // A record that cannot be opened is not a missing one.
        std::os::unix::fs::symlink("elsewhere", runtime.record(5)?)?;
        assert!(matches!(
            runtime.lifecycle.fence_and_snapshot().await,
            Err(AttemptLifecycleError::Registry(
                SystemdAttemptRegistryError::Io(_)
            ))
        ));
        Ok(())
    }

    #[tokio::test]
    async fn an_attempt_without_a_unit_name_fails_the_snapshot_closed() -> TestResult {
        let runtime = Runtime::new()?;
        let mut input = FakeInput::new(1);
        input.attempt = [0; 16];
        started_and_dropped(&runtime, input)?;
        assert!(matches!(
            runtime.lifecycle.fence_and_snapshot().await,
            Err(AttemptLifecycleError::Registry(
                SystemdAttemptRegistryError::InvalidIntent
            ))
        ));
        assert!(!runtime.grants());
        Ok(())
    }

    #[test]
    fn recorded_root_facts_are_read_through_their_accessors() {
        let root = crate::RecordedRoot {
            mount_id: 11,
            inode: 12,
            mapper: ((13, 14), 15),
            mapper_uuid: "mapper".to_owned(),
            loop_name: "loop16".to_owned(),
            loop_device: ((17, 18), 19),
        };
        assert_eq!(
            (
                root.mount_id(),
                root.inode(),
                root.mapper(),
                root.loop_device()
            ),
            (11, 12, ((13, 14), 15), ((17, 18), 19))
        );
        assert_eq!((root.mapper_uuid(), root.loop_name()), ("mapper", "loop16"));
    }

    #[test]
    fn cleanup_budget_phases_must_be_strictly_increasing() {
        let millis = Duration::from_millis;
        for (phases, valid) in [
            ([1, 2, 3, 4, 5], true),
            ([2, 2, 3, 4, 5], false),
            ([1, 3, 3, 4, 5], false),
            ([1, 2, 4, 4, 5], false),
            ([1, 2, 3, 5, 5], false),
        ] {
            let [grace, kill, shutdown, absent, released] = phases.map(millis);
            assert_eq!(
                CleanupBudget::new(grace, kill, shutdown, absent, released).is_ok(),
                valid,
                "{phases:?}"
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn cleanup_deadlines_start_when_the_execution_returns() -> TestResult {
        let budget = budget()?;
        tokio::time::advance(Duration::from_secs(5)).await;
        let start = Instant::now();
        let deadlines = budget.deadlines(start);
        assert_eq!(
            deadlines.shutdown().overall(),
            start + Duration::from_millis(300)
        );
        assert_eq!(deadlines.unit_absent(), start + Duration::from_millis(500));
        assert_eq!(deadlines.released(), start + Duration::from_millis(700));
        Ok(())
    }

    /// The production steps over a fake manager, and the production admission
    /// of a staged, authenticated attempt in the isolated container.
    mod production {

        use std::os::fd::OwnedFd as StdOwnedFd;

        use super::*;
        use crate::test_fixtures::attempt_directory::{fixed_registry, require_isolated_root};
        use crate::{ActiveAttempt, FailClosedLocalNetwork, LauncherInvocation};

        #[derive(Debug, thiserror::Error)]
        #[error("refused by the test")]
        struct Refused;

        /// A barrier that holds the attempt's root recheck, rechecks the root
        /// as it prepares, hands over `/dev/null` and releases at once.
        struct OpenBarrier<'r> {
            root: crate::RootRecheck<'r>,
            rechecked: Arc<std::sync::OnceLock<bool>>,
        }

        impl LaunchBarrier for OpenBarrier<'_> {
            type Error = Refused;
            type Evidence = crate::ReleaseOutcome;

            fn prepare(
                &mut self,
                attempt: &AdmittedAttempt,
            ) -> Result<(LauncherInvocation, zbus::OwnedFd), Refused> {
                // The recheck yields this very attempt's root.
                let own = (self.root)().is_ok_and(|checked| checked.matches_attempt(attempt));
                self.rechecked.set(own).ok();
                let invocation = crate::test_fixtures::invocation().map_err(|_| Refused)?;
                File::open("/dev/null")
                    .map(|file| (invocation, zbus::OwnedFd::from(StdOwnedFd::from(file))))
                    .map_err(|_| Refused)
            }

            fn release(
                &mut self,
                _attempt: &ActiveAttempt,
                _cgroup: crate::CgroupView<'_>,
                _network: Option<&(dyn crate::NetworkReadback + Sync)>,
            ) -> impl Future<Output = Result<(), Refused>> + Send {
                std::future::ready(Ok(()))
            }

            fn evidence(&mut self) -> crate::ReleaseOutcome {
                crate::ReleaseOutcome::new(None, None, None)
            }
        }

        /// Builds an [`OpenBarrier`] over the attempt's root recheck, or
        /// refuses to.
        #[derive(Default)]
        struct Opening {
            refused: bool,
            rechecked: Arc<std::sync::OnceLock<bool>>,
        }

        impl crate::BarrierFactory for Opening {
            type Barrier<'r> = OpenBarrier<'r>;
            type Error = Refused;

            fn barrier<'r>(
                self,
                _attempt: &AdmittedAttempt,
                root: crate::RootRecheck<'r>,
                _cancel: crate::CancelSignal,
            ) -> Result<OpenBarrier<'r>, Refused> {
                if self.refused {
                    return Err(Refused);
                }
                Ok(OpenBarrier {
                    root,
                    rechecked: self.rechecked,
                })
            }
        }

        const fn launch(barrier: Opening) -> AttemptLaunch<Opening> {
            AttemptLaunch {
                mode: ModePlan::AirGapped,
                barrier,
            }
        }

        async fn run_production(
            runtime: &Runtime,
            transport: &crate::SystemdTransientUnitTransport,
            barrier: Opening,
        ) -> TestResult<EndedAttempt<SystemdVerifiedStart>> {
            let (_store_root, store) = crate::test_fixtures::capture_store()?;
            let steps = SystemdAttemptSteps::new(transport, &FailClosedLocalNetwork, store);
            let owned = runtime.lifecycle.admit_granted(FakeInput::new(1))?;
            let budget = budget()?;
            let ended = Box::pin(owned.run_with(&steps, launch(barrier), budget)).await;
            Ok(ended)
        }

        #[tokio::test(start_paused = true)]
        async fn a_barrier_that_cannot_be_built_starts_nothing_and_is_cleaned() -> TestResult {
            let runtime = Runtime::new()?;
            let fixture = manager(1).await?;
            let calls = fixture.calls();
            let refusing = Opening {
                refused: true,
                ..Opening::default()
            };
            let ended = run_production(&runtime, &fixture.transport, refusing).await?;
            assert!(matches!(
                ended.progress(),
                AttemptProgress::Failed {
                    error: ExecuteError::Barrier(_),
                    unit: UnitState::NotStarted,
                    ..
                }
            ));
            cleaned(&ended)?;
            assert_eq!(calls.count()?, 0);
            assert!(!exists(&runtime.record(1)?));
            assert!(runtime.admits()?);
            Ok(())
        }

        #[tokio::test(start_paused = true)]
        async fn a_requested_unit_start_without_a_bound_cgroup_quarantines() -> TestResult {
            let runtime = Runtime::new()?;
            let fixture = manager(1).await?;
            let opening = Opening::default();
            let rechecked = Arc::clone(&opening.rechecked);
            let ended = run_production(&runtime, &fixture.transport, opening).await?;
            // The barrier rechecked the attempt's own root before the start.
            assert_eq!(rechecked.get(), Some(&true));
            // The fake manager refuses the start, so no cgroup proves the unit gone.
            assert!(matches!(ended.progress(), AttemptProgress::Failed { .. }));
            assert!(matches!(
                ended.cleanup(),
                Err(AttemptLifecycleError::Cleanup(
                    AttemptCleanupError::Registry(SystemdAttemptRegistryError::CleanupEvidence)
                ))
            ));
            assert!(exists(&runtime.record(1)?));
            assert!(!runtime.admits()?);
            Ok(())
        }

        #[tokio::test]
        async fn an_authenticated_attempt_whose_root_cannot_activate_is_cleaned_and_reconciled(
        ) -> TestResult {
            if !require_isolated_root(
        "lifecycle::attempts::tests::cases::production::an_authenticated_attempt_whose_root_cannot_activate_is_cleaned_and_reconciled",
    )
    .map_err(|error| error.to_string())?
    {
        return Ok(());
    }
            let installation =
        pos_reference::provider_admission::test_support::StagedInstallation::stage_execution()
            .map_err(|error| error.to_string())?;
            let ledger = crate::StagingLedger::new(crate::StagingLimits {
                aggregate_bytes: 512 * 1024 * 1024,
            });
            let (_staging, input) =
                crate::test_fixtures::staged_execution::verified_input(&installation, &ledger)
                    .map_err(|error| error.to_string())?;
            fixed_registry().map_err(|error| error.to_string())?;
            let lifecycle: AttemptLifecycle = AttemptLifecycle::new(
                SystemdAttemptRegistry::open()?,
                ledger.clone(),
                &crate::ReconciledRestart::for_test(),
                crate::test_fixtures::provider_namespaces(),
            );
            let request = input.entry().admission().snapshot().request().clone();
            let grant_digest = input.entry().grant_digest();
            let owned = lifecycle
                .claim(
                    request.attempt_id,
                    request.request.request_id,
                    request.request_digest,
                )?
                .convert(grant_digest)?
                .written_for_test(grant_digest)
                .admit(input)?;
            assert_eq!(ledger.usage().attempts, 1);
            let fixture = manager(1).await?;
            let (_store_root, store) = crate::test_fixtures::capture_store()?;
            let steps =
                SystemdAttemptSteps::new(&fixture.transport, &FailClosedLocalNetwork, store);
            let ended = Box::pin(owned.run(&steps, launch(Opening::default()), budget()?)).await;
            assert_eq!(ended.attempt_id(), request.attempt_id);
            // No mountfsd serves the container: nothing was mounted or started.
            assert!(matches!(ended.progress(), AttemptProgress::NotActivated(_)));
            assert_eq!(
                cleaned(&ended)?.intent().sim1_digest(),
                request.authority.sim1_digest
            );
            // The admission is retained until the attempt is reconciled.
            assert_eq!(ledger.usage().attempts, 1);
            let reconcile = SandboxReconcileRequest {
                request: authority_of(1, 0x5c),
                attempt_id: request.attempt_id,
                agr1_digest: grant_digest,
                request_digest: [4; 32],
            };
            lifecycle.sign_for_test(request.attempt_id)?;
            lifecycle.reconcile(&reconcile)?;
            assert_eq!(ledger.usage().attempts, 0);
            // A quarantined lifecycle refuses the next exchange before AGR1.
            lifecycle.quarantine();
            let (provider, mut selector) = std::os::unix::net::UnixStream::pair()?;
            installation.write_source(&mut selector)?;
            let refused =
                pos_reference::provider_admission::test_support::StagedInstallation::admit_source(
                    provider, &ledger,
                )
                .err()
                .ok_or("the quarantined ledger admitted an exchange")?;
            assert!(refused.contains("closed: true"), "{refused}");
            Ok(())
        }

        #[tokio::test(start_paused = true)]
        async fn cancellation_during_terminal_conclusion_skips_unit_teardown() -> TestResult {
            use crate::terminal_capture::custody_tests::{terminal_fixture, INVOCATION};

            let runtime = Runtime::new()?;
            let mut terminal = terminal_fixture(INVOCATION, false).await?;
            terminal.processes.finish_before_helper_observation()?;
            terminal.processes.hold_settled_result();
            let result_gate = terminal.processes.settled_result_gate();
            let cgroup_kill = terminal.processes.cgroup_file("cgroup.kill");
            let intent = PlannedAttemptIntent::new([1; 16], SIM1)?;
            let planned = runtime.lifecycle.registry.commit_planned(&intent)?;
            let directory = planned.prepare_fixture_directory()?;
            let execution = directory.execution_ownership();
            execution.claim()?;
            execution.submit()?;
            execution.bind_cgroup(terminal.cgroup.identity());
            let mut progress = AttemptProgress::Failed {
                error: ExecuteError::HostTimeout,
                cleanup: ExecuteFailureCleanup::PreserveForReconciliationIfCancelled,
                unit: UnitState::KillFailed,
                started: Some(terminal.started),
                evidence: Some(ResourceEvidence::new(None, terminal.release)),
            };
            let (_store_root, store) = crate::test_fixtures::capture_store()?;
            let steps = SystemdAttemptSteps::new(&terminal.manager, &FailClosedLocalNetwork, store);
            let cancel = crate::AttemptCancel::new();
            let deadlines = budget()?.deadlines(Instant::now());
            let finish = Box::pin(
                <SystemdAttemptSteps<'_, FailClosedLocalNetwork, Opening> as AttemptSteps<
                    FakeInput,
                >>::finish(
                    &steps,
                    &mut progress,
                    directory,
                    Some(terminal.cgroup),
                    None,
                    deadlines,
                    Some(cancel.signal()),
                ),
            );
            let cancel_during_conclusion = async {
                result_gate
                    .wait_until_entered(Duration::from_secs(5))
                    .await?;
                cancel.cancel(CancelSource::CancelRequest);
                result_gate.release();
                Ok::<_, Box<dyn std::error::Error>>(())
            };
            let (cancelled, result) = tokio::join!(cancel_during_conclusion, finish);
            cancelled?;
            assert!(matches!(
                result,
                Err(AttemptCleanupError::ReconciliationRequired)
            ));
            assert_eq!(terminal.processes.stop_calls(), 0);
            assert_eq!(std::fs::read(cgroup_kill)?, b"0");
            Ok(())
        }
    }

    /// An authenticated exchange whose input fails after AGR1 (ADR-069 §4).
    mod failed_input {
        use std::io::Read as _;
        use std::os::unix::net::UnixStream;

        use pos_reference::provider_admission::execution::StagingDirectory;
        use pos_reference::provider_admission::test_support::StagedInstallation;

        use super::*;
        use crate::test_fixtures::attempt_directory::{fixed_registry, require_isolated_root};

        /// Grant the staged exchange, then end the input before any chunk.
        fn failed_exchange(
            installation: &StagedInstallation,
            ledger: &crate::StagingLedger,
        ) -> TestResult<FailedInput> {
            let directory = tempfile::tempdir()?;
            fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700))?;
            let held = File::open(directory.path())?;
            let staging =
                StagingDirectory::from_held_directory(held, directory.path().metadata()?.uid())?;
            let (provider, mut selector) = UnixStream::pair()?;
            installation
                .write_source(&mut selector)
                .map_err(|error| error.to_string())?;
            let prepared = StagedInstallation::admit_source(provider, ledger)?;
            let name = prepared.request().attempt_id;
            let granted = StagedInstallation::grant_staged(&staging, name, prepared)?;
            let mut prefix = [0; 4];
            selector.read_exact(&mut prefix)?;
            let mut sent = vec![0; usize::try_from(u32::from_be_bytes(prefix))?];
            selector.read_exact(&mut sent)?;
            selector.shutdown(std::net::Shutdown::Write)?;
            let received = granted.receive().0;
            match received {
                Err(failed) => {
                    assert_eq!(failed.grant().bytes(), sent.as_slice());
                    Ok(*failed)
                }
                Ok(_) => Err("an empty input was admitted".into()),
            }
        }

        #[tokio::test]
        async fn an_input_that_failed_after_its_grant_is_recorded_and_reconciled() -> TestResult {
            if !require_isolated_root(
        "lifecycle::attempts::tests::cases::failed_input::an_input_that_failed_after_its_grant_is_recorded_and_reconciled",
    )
    .map_err(|error| error.to_string())?
    {
        return Ok(());
    }
            let installation =
                StagedInstallation::stage_execution().map_err(|error| error.to_string())?;
            let ledger = crate::StagingLedger::new(crate::StagingLimits {
                aggregate_bytes: 512 * 1024 * 1024,
            });
            let failed = failed_exchange(&installation, &ledger)?;
            // Its staged bytes and reservations are already released.
            assert_eq!(ledger.usage(), crate::StagingUsage::default());
            let transfer = failed.transfer().ok_or("no transfer")?;
            assert_eq!(transfer.accepted_bytes, 0);
            assert!(!transfer.complete);
            assert!(failed
                .grant()
                .issued_at()
                .is_some_and(|issued_at| issued_at <= transfer.finish));
            fixed_registry().map_err(|error| error.to_string())?;
            let lifecycle: AttemptLifecycle = AttemptLifecycle::new(
                SystemdAttemptRegistry::open()?,
                ledger,
                &crate::ReconciledRestart::for_test(),
                crate::test_fixtures::provider_namespaces(),
            );
            let ended = lifecycle.failed_granted(&failed)?;
            assert_eq!(ended.attempt_id(), failed.attempt_id());
            assert!(matches!(ended.progress(), AttemptProgress::InputFailed));
            assert!(matches!(ended.cleanup(), Ok(None)));
            assert!(ended.cleanup_finished_at() >= Some(transfer.finish));
            assert!(matches!(
                lifecycle.failed_granted(&failed),
                Err(AttemptLifecycleError::AttemptKnown)
            ));
            lifecycle.sign_for_test(failed.attempt_id())?;
            let reconciled = lifecycle.reconcile(&SandboxReconcileRequest {
                request: authority_of(1, 0x5c),
                attempt_id: failed.attempt_id(),
                agr1_digest: failed.grant().digest(),
                request_digest: [4; 32],
            })?;
            assert_eq!(reconciled.attempt_id(), failed.attempt_id());
            Ok(())
        }
    }

    /// The resource evidence the lifecycle carries and completes before
    /// teardown (ADR-069 R9 §4.6.6 and §4.6.7).
    mod evidence {
        use super::*;
        use crate::{ReleaseOutcome, ResourceEvidence, TerminalServiceError};
        use std::io::Read as _;

        fn unreleased() -> ResourceEvidence {
            ResourceEvidence::new(None, ReleaseOutcome::new(None, None, None))
        }

        #[test]
        fn a_settling_unit_leaves_the_stop_half_of_its_grace() {
            let now = Instant::now();
            let grace = now + Duration::from_millis(100);
            assert_eq!(settle_deadline(now, grace), now + Duration::from_millis(50));
            // Past the grace deadline nothing is waited for.
            assert_eq!(settle_deadline(grace, now), grace);
        }

        #[tokio::test]
        async fn a_unit_whose_cgroup_was_bound_is_concluded_before_teardown() -> TestResult {
            let fixture = manager(1).await?;
            let started = SystemdVerifiedStart::for_test(
                TransientServiceUnitName::from_attempt_id([1; 16])?,
                "/org/freedesktop/systemd1/unit/attempt",
            )?;
            assert!(started.requested_configuration().is_empty());
            let mut progress = AttemptProgress::Executed {
                started,
                ending: AttemptEnding::CgroupEmpty,
                network: NetworkEvidence::None,
                evidence: unreleased(),
                adapter: crate::test_fixtures::adapter_io().ok_or("no empty charge")?,
            };
            let unit = TransientServiceUnitName::from_attempt_id([1; 16])?;
            let settle_by = Instant::now() + Duration::from_millis(100);
            conclude(
                &fixture.transport,
                &mut progress,
                &unit,
                Some(&fixture.bound),
                settle_by,
            )
            .await;
            let AttemptProgress::Executed { evidence, .. } = progress else {
                return Err("the progress changed".into());
            };
            let terminal = evidence.terminal().ok_or("not concluded")?;
            // The fake manager knows no result or pin; both are recorded as
            // missing, never invented.
            assert!(terminal.service().is_err());
            assert!(terminal.unpinned().is_err());
            Ok(())
        }

        /// ADR-069 R15 §3.6 item 3 and N9: `conclude` closes the provider's
        /// `/work` handle, with or without a bound cgroup, before the
        /// teardown's `StopUnit`. The handle is a pipe's write end, so the
        /// read end sees EOF exactly once no descriptor of it is open.
        #[tokio::test]
        async fn conclude_closes_the_work_handle_before_teardown() -> TestResult {
            for bound in [true, false] {
                let fixture = manager(1).await?;
                let (reader, writer) = std::io::pipe()?;
                rustix::fs::fcntl_setfl(&reader, rustix::fs::OFlags::NONBLOCK)?;
                let observation = crate::KernelObservation::fixture([0x11; 16]);
                let observed = crate::ObservedUnit::with_work_for_test(
                    &observation,
                    File::from(std::os::fd::OwnedFd::from(writer)),
                );
                let release = crate::ReleaseOutcome::new(
                    None,
                    Some((observed, observation.fixture_evidence()?)),
                    None,
                );
                let mut reader = reader;
                let mut byte = [0; 1];
                // Held open until `conclude`.
                assert!(matches!(
                    reader.read(&mut byte),
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock
                ));
                let mut progress = AttemptProgress::Executed {
                    started: SystemdVerifiedStart::for_test(
                        TransientServiceUnitName::from_attempt_id([1; 16])?,
                        "/org/freedesktop/systemd1/unit/attempt",
                    )?,
                    ending: AttemptEnding::CgroupEmpty,
                    network: NetworkEvidence::None,
                    evidence: ResourceEvidence::new(None, release),
                    adapter: crate::test_fixtures::adapter_io().ok_or("no empty charge")?,
                };
                let unit = TransientServiceUnitName::from_attempt_id([1; 16])?;
                conclude(
                    &fixture.transport,
                    &mut progress,
                    &unit,
                    bound.then_some(&fixture.bound),
                    Instant::now() + Duration::from_millis(100),
                )
                .await;
                let AttemptProgress::Executed { evidence, .. } = progress else {
                    return Err("the progress changed".into());
                };
                assert!(evidence.release().work().is_none());
                assert_eq!(evidence.terminal().is_some(), bound);
                let bytes_read = read_after_work_closed(&mut reader).await?;
                assert_eq!(bytes_read, 0, "bound: {bound}");
            }
            Ok(())
        }

        async fn read_after_work_closed(reader: &mut std::io::PipeReader) -> TestResult<usize> {
            // A concurrent test can fork while the writer is open. Its
            // close-on-exec copy may keep EOF pending briefly.
            Ok(tokio::time::timeout(Duration::from_secs(5), async {
                loop {
                    match reader.read(&mut [0; 1]) {
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                            tokio::time::sleep(Duration::from_millis(1)).await;
                        }
                        result => return result,
                    }
                }
            })
            .await??)
        }

        fn captured_counter(identity: (u64, u64)) -> TestResult<crate::AttemptLimitEventSnapshot> {
            // A historical read of the fixture cgroup would report max 0.
            Ok(crate::AttemptLimitEventSnapshot::for_test(
                identity,
                [
                    b"max 0\noom_kill 0\n".to_vec(),
                    b"max 0\n".to_vec(),
                    b"max 1\n".to_vec(),
                    b"nr_throttled 0\nthrottled_usec 0\n".to_vec(),
                ],
                (1, 0),
            )
            .map_err(|error| error.to_string())?)
        }

        #[tokio::test]
        async fn qualified_teardown_closes_work_without_rereading_terminal_evidence() -> TestResult
        {
            use crate::terminal_capture::custody_tests::{
                terminal_fixture, TerminalFixture, INVOCATION,
            };
            use crate::{AttemptLimitEventSource, TerminalResources};

            for captured in [true, false] {
                let TerminalFixture {
                    manager,
                    started,
                    cgroup,
                    release,
                    processes,
                    ..
                } = terminal_fixture(INVOCATION, false)
                    .await
                    .map_err(|error| error.to_string())?;
                let unit = started.unit_name().clone();
                let (mut reader, writer) = std::io::pipe()?;
                rustix::fs::fcntl_setfl(&reader, rustix::fs::OFlags::NONBLOCK)?;
                let observation = release.observation().ok_or("missing live observation")?;
                let observed = crate::ObservedUnit::with_work_for_test(
                    observation,
                    File::from(std::os::fd::OwnedFd::from(writer)),
                );
                let koe1 = release
                    .kernel_observation_evidence()
                    .ok_or("missing KOE1")?;
                let mut evidence = ResourceEvidence::new(
                    None,
                    ReleaseOutcome::new(
                        release.ready1_digest(),
                        Some((observed, koe1.clone())),
                        release.release().cloned(),
                    ),
                );
                let now = Instant::now();
                let deadlines = budget()?.deadlines(now);
                evidence.record_terminal_deadlines(deadlines);
                let settle_by = now + Duration::from_secs(5);
                if captured {
                    processes.settle_for_custody();
                    let service = manager
                        .settled_result(Some((&started, INVOCATION)), settle_by)
                        .await?;
                    manager.unpin(&unit).await?;
                    let binding = (INVOCATION, crate::UnitCgroup::identity(&cgroup));
                    let terminal = captured_counter(binding.1)?;
                    evidence.conclude(
                        Some(binding),
                        TerminalResources::new(Ok(terminal), None, Ok(service), Ok(())),
                    );
                }
                assert_eq!(processes.unpin_calls(), usize::from(captured));
                assert!(matches!(
                    reader.read(&mut [0; 1]),
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock
                ));
                let mut progress = if captured {
                    AttemptProgress::Executed {
                        started,
                        ending: AttemptEnding::CgroupEmpty,
                        network: NetworkEvidence::None,
                        evidence,
                        adapter: crate::test_fixtures::adapter_io().ok_or("no empty charge")?,
                    }
                } else {
                    AttemptProgress::Failed {
                        error: ExecuteError::HostTimeout,
                        cleanup: ExecuteFailureCleanup::Finish,
                        unit: UnitState::Killed,
                        started: Some(started),
                        evidence: Some(evidence),
                    }
                };
                conclude_attempt(&manager, &mut progress, &unit, Some(&cgroup), settle_by).await;
                let (_, evidence) = progress.reached().ok_or("missing qualified evidence")?;
                assert!(evidence.release().work().is_none());
                assert_eq!(read_after_work_closed(&mut reader).await?, 0);
                assert_eq!(processes.unpin_calls(), 1);
                if captured {
                    let snapshot = evidence
                        .terminal()
                        .ok_or("the qualified capture was lost")?
                        .terminal()
                        .as_ref()
                        .map_err(ToString::to_string)?;
                    assert_eq!(
                        snapshot.raw(AttemptLimitEventSource::PidsEventsLocal),
                        b"max 1\n"
                    );
                } else {
                    assert!(evidence.terminal().is_none());
                }
            }
            Ok(())
        }

        #[tokio::test]
        async fn a_failure_after_the_bind_is_concluded_without_a_result() -> TestResult {
            let fixture = manager(1).await?;
            let mut progress = AttemptProgress::<SystemdVerifiedStart>::Failed {
                error: ExecuteError::HostTimeout,
                cleanup: ExecuteFailureCleanup::Finish,
                unit: UnitState::Killed,
                started: None,
                evidence: Some(unreleased()),
            };
            let unit = TransientServiceUnitName::from_attempt_id([1; 16])?;
            conclude(
                &fixture.transport,
                &mut progress,
                &unit,
                Some(&fixture.bound),
                Instant::now(),
            )
            .await;
            let AttemptProgress::Failed {
                evidence: Some(evidence),
                ..
            } = progress
            else {
                return Err("the progress changed".into());
            };
            let terminal = evidence.terminal().ok_or("not concluded")?;
            assert!(matches!(
                terminal.service(),
                Err(TerminalServiceError::Unstarted)
            ));
            Ok(())
        }

        #[tokio::test]
        async fn a_unit_that_failed_after_its_release_is_read_by_its_bound_invocation() -> TestResult
        {
            let mut fixture = manager(1).await?;
            fixture.bound = fixture.bound.invoked([7; 16]);
            let unit = TransientServiceUnitName::from_attempt_id([1; 16])?;
            let started = SystemdVerifiedStart::for_test(
                unit.clone(),
                "/org/freedesktop/systemd1/unit/attempt",
            )?;
            let observation = crate::KernelObservation::fixture([7; 16]);
            let evidence = observation.fixture_evidence()?;
            let observed = crate::ObservedUnit::new(&observation);
            let release = ReleaseOutcome::new(Some([3; 32]), Some((observed, evidence)), None);
            let mut progress = AttemptProgress::Failed {
                error: ExecuteError::HostTimeout,
                cleanup: ExecuteFailureCleanup::Finish,
                unit: UnitState::Killed,
                started: Some(started),
                evidence: Some(ResourceEvidence::new(None, release)),
            };
            conclude(
                &fixture.transport,
                &mut progress,
                &unit,
                Some(&fixture.bound),
                Instant::now() + Duration::from_secs(5),
            )
            .await;
            let AttemptProgress::Failed {
                evidence: Some(evidence),
                ..
            } = progress
            else {
                return Err("the progress changed".into());
            };
            let terminal = evidence.terminal().ok_or("not concluded")?;
            // The fake manager serves the unit but omits its invocation property.
            assert!(matches!(
                terminal.service(),
                Err(TerminalServiceError::Read(
                    crate::SystemdUnitResultError::PropertyRead {
                        property: "InvocationID",
                        ..
                    }
                ))
            ));
            assert_eq!(
                evidence.unit(),
                Some(([7; 16], crate::UnitCgroup::identity(&fixture.bound)))
            );
            Ok(())
        }

        #[test]
        fn terminal_evidence_is_recorded_once() {
            let terminal = |unpinned| {
                crate::TerminalResources::new(
                    Err(crate::AttemptCgroupError::InvalidPath),
                    None,
                    Err(TerminalServiceError::Unstarted),
                    unpinned,
                )
            };
            let mut evidence = unreleased();
            evidence.conclude(Some(([5; 16], (1, 2))), terminal(Ok(())));
            evidence.conclude(
                None,
                terminal(Err(
                    crate::SystemdTransientUnitTransportError::ActivationUnset,
                )),
            );
            assert!(evidence
                .terminal()
                .is_some_and(|terminal| terminal.unpinned().is_ok()));
            assert_eq!(evidence.unit(), Some(([5; 16], (1, 2))));
        }

        /// An unpinned unit: no cgroup was bound, so `RefUnit` never ran and
        /// nothing is read or released.
        #[tokio::test]
        async fn an_unpinned_unit_is_neither_read_nor_released() -> TestResult {
            let fixture = manager(1).await?;
            let calls = fixture.calls();
            let mut progress = AttemptProgress::<SystemdVerifiedStart>::Failed {
                error: ExecuteError::HostTimeout,
                cleanup: ExecuteFailureCleanup::Finish,
                unit: UnitState::Unknown,
                started: None,
                evidence: Some(unreleased()),
            };
            let unit = TransientServiceUnitName::from_attempt_id([1; 16])?;
            conclude(
                &fixture.transport,
                &mut progress,
                &unit,
                None,
                Instant::now(),
            )
            .await;
            assert!(matches!(
                progress,
                AttemptProgress::Failed {
                    evidence: Some(ref evidence),
                    ..
                } if evidence.terminal().is_none()
            ));
            let mut progress = AttemptProgress::<SystemdVerifiedStart>::NotPrepared;
            conclude(
                &fixture.transport,
                &mut progress,
                &unit,
                Some(&fixture.bound),
                Instant::now(),
            )
            .await;
            assert_eq!(calls.count()?, 0);
            Ok(())
        }
    }

    /// ADR-069 R15: reconcile, cancel and the request ledger.
    mod control {
        use std::sync::Arc;

        use super::*;
        use crate::AdmittedRuntimeKey;

        /// A runtime whose attempt `[id; 16]` ended by a failed input after
        /// its AGR1, its response pending.
        fn ended_pending(id: u8) -> TestResult<Runtime> {
            let runtime = Runtime::new()?;
            runtime.lifecycle.granted_for_test([id; 16], grant(id))?;
            runtime.lifecycle.record_failed::<(), _>(&FakeFailed(id))?;
            Ok(runtime)
        }

        /// A reconcile of `[id; 16]` with request ID `[n; 16]`.
        fn reconcile_with(id: u8, n: u8) -> SandboxReconcileRequest {
            let mut request = reconcile_request(id, grant(id));
            request.request.request_id = [n; 16];
            request.request_digest = [n; 32];
            request
        }

        /// A cancel of `[id; 16]` with request ID `[n; 16]`.
        fn cancel_with(id: u8, n: u8) -> SandboxCancelRequest {
            let mut request = cancel_request(id, grant(id));
            request.request.request_id = [n; 16];
            request.request_digest = [n; 32];
            request
        }

        /// Invariants 3 and 7: the tuple binds the retained AGR1, SPY1 and
        /// final SAU1, is built once, and a repeat replays it: an exact one
        /// byte for byte, a new request ID with the same digest. The
        /// admission and response are released.
        #[test]
        fn the_evidence_is_built_once_and_replayed() -> TestResult {
            let runtime = ended_pending(1)?;
            let signed = runtime.lifecycle.sign_for_test([1; 16])?;
            let first = runtime.lifecycle.reconcile(&reconcile_with(1, 0x61))?;
            assert_eq!(first.evidence(), &evidence_of(1, &signed)?);
            assert!(signed.delivered());
            // The response was released with the slot.
            assert_eq!(Arc::strong_count(&signed), 1);
            assert!(matches!(
                runtime.lifecycle.terminal_response([1; 16], grant(1)),
                Err(AttemptLifecycleError::UnknownAttempt)
            ));
            assert_eq!(
                runtime.lifecycle.reconcile(&reconcile_with(1, 0x61))?,
                first
            );
            let again = runtime.lifecycle.reconcile(&reconcile_with(1, 0x62))?;
            assert_eq!(again.evidence_digest(), first.evidence_digest());
            assert_eq!(runtime.lifecycle.evidence_built(), 1);
            // Each answered request ID is one entry; a repeat adds none.
            assert_eq!(runtime.lifecycle.control_entries([1; 16]), 2);
            // After reconcile, cancel and execute are unknown (R11
            // Amendment 1 invariant 31).
            assert!(!runtime.lifecycle.signal_for_test(&cancel_with(1, 0x63)));
            assert!(matches!(
                runtime.lifecycle.claim([1; 16], [0x64; 16], REQUEST),
                Err(AttemptLifecycleError::UnknownAttempt)
            ));
            Ok(())
        }

        /// Invariants 8 and 13: refusals add no ledger entry, are answered
        /// from the current state, and an attempt refused any number of
        /// times reconciles later.
        #[test]
        fn refused_reconciles_record_nothing_and_a_clean_attempt_reconciles_later() -> TestResult {
            let runtime = ended_pending(1)?;
            for n in 0x61..0x6a {
                assert!(matches!(
                    runtime.lifecycle.reconcile(&reconcile_with(1, n)),
                    Err(AttemptLifecycleError::ResponsePending)
                ));
            }
            assert_eq!(runtime.lifecycle.control_entries([1; 16]), 0);
            runtime.lifecycle.sign_for_test([1; 16])?;
            runtime.lifecycle.reconcile(&reconcile_with(1, 0x70))?;
            // A faulted response is refused as not proved clean.
            let faulted = ended_pending(2)?;
            faulted.lifecycle.fault_for_test([2; 16]);
            assert!(matches!(
                faulted.lifecycle.reconcile(&reconcile_with(2, 0x61)),
                Err(AttemptLifecycleError::ResponseUnavailable)
            ));
            assert!(faulted.lifecycle.sign_for_test([2; 16]).is_err());
            assert!(faulted.lifecycle.sign_for_test([9; 16]).is_err());
            faulted.lifecycle.fault_for_test([9; 16]);
            assert_eq!(faulted.lifecycle.control_entries([2; 16]), 0);
            Ok(())
        }

        /// Invariant 13: one ledger for SPX1, SCQ1 and SRQ1. A recorded
        /// request ID with other bytes is a conflict across operations,
        /// and an exact repeat is answered.
        #[tokio::test(start_paused = true)]
        async fn a_recorded_request_id_with_other_bytes_conflicts_across_operations() -> TestResult
        {
            let runtime = ended_pending(1)?;
            runtime.lifecycle.sign_for_test([1; 16])?;
            // The SPX1 claim recorded `[1; 16]`.
            let mut reused = reconcile_with(1, 0x61);
            reused.request.request_id = [1; 16];
            assert!(matches!(
                runtime.lifecycle.reconcile(&reused),
                Err(AttemptLifecycleError::RequestConflict)
            ));
            let mut cancel = cancel_with(1, 0x62);
            cancel.request.request_id = [1; 16];
            assert!(matches!(
                runtime.lifecycle.cancel(&cancel).await,
                Err(AttemptLifecycleError::RequestConflict)
            ));
            // An SCQ1 answered with SCY1 records its ID.
            let cancel = cancel_with(1, 0x63);
            assert_eq!(
                runtime.lifecycle.cancel(&cancel).await?,
                SandboxCancellationResult::AlreadyTerminal
            );
            runtime
                .lifecycle
                .bind_cancel(&cancel, Instant::now(), Duration::ZERO)
                .await?;
            let mut other = reconcile_with(1, 0x63);
            other.request_digest = [0x77; 32];
            assert!(matches!(
                runtime.lifecycle.reconcile(&other),
                Err(AttemptLifecycleError::RequestConflict)
            ));
            assert!(matches!(
                runtime.lifecycle.claim([5; 16], [0x63; 16], REQUEST),
                Err(AttemptLifecycleError::RequestConflict)
            ));
            // The exact repeat is answered from the current state.
            assert_eq!(
                runtime.lifecycle.cancel(&cancel).await?,
                SandboxCancellationResult::AlreadyTerminal
            );
            runtime
                .lifecycle
                .bind_cancel(&cancel, Instant::now(), Duration::ZERO)
                .await?;
            assert_eq!(runtime.lifecycle.control_entries([1; 16]), 1);
            Ok(())
        }

        /// Invariant 13: once an attempt holds four entries, a further
        /// distinct ID is refused and adds nothing; exact repeats are still
        /// answered, and entries never count toward the live bound.
        #[tokio::test(start_paused = true)]
        async fn a_fifth_distinct_control_request_id_is_refused() -> TestResult {
            let runtime = ended_pending(1)?;
            runtime.lifecycle.sign_for_test([1; 16])?;
            let live = lock(&runtime.lifecycle.attempts).live;
            for n in 0x61..0x64 {
                let cancel = cancel_with(1, n);
                runtime.lifecycle.cancel(&cancel).await?;
                runtime
                    .lifecycle
                    .bind_cancel(&cancel, Instant::now(), Duration::ZERO)
                    .await?;
            }
            assert_eq!(runtime.lifecycle.control_entries([1; 16]), 3);
            runtime.lifecycle.reconcile(&reconcile_with(1, 0x64))?;
            assert_eq!(runtime.lifecycle.control_entries([1; 16]), 4);
            assert!(matches!(
                runtime.lifecycle.reconcile(&reconcile_with(1, 0x65)),
                Err(AttemptLifecycleError::ControlRequestsExhausted)
            ));
            // A cancel of the reconciled attempt is unknown before the cap
            // (R11 Amendment 1 invariant 31); a reconcile meets the cap.
            assert!(matches!(
                runtime.lifecycle.cancel(&cancel_with(1, 0x66)).await,
                Err(AttemptLifecycleError::UnknownAttempt)
            ));
            assert_eq!(runtime.lifecycle.control_entries([1; 16]), 4);
            runtime.lifecycle.reconcile(&reconcile_with(1, 0x64))?;
            // The reconciled attempt is no longer live; its entries stay with
            // its tombstone and count toward nothing.
            assert_eq!(lock(&runtime.lifecycle.attempts).live, live - 1);
            Ok(())
        }

        /// Invariant 10: a cancellation of a granted attempt waits on the
        /// slot, holding no lock, through its ending to its signed
        /// response, and binds it delivered; a pending response at the
        /// bound, a faulted one and an unproved cleanup are refused.
        #[tokio::test(start_paused = true)]
        async fn a_bound_cancellation_waits_for_the_signed_response() -> TestResult {
            let runtime = Runtime::new()?;
            runtime.lifecycle.granted_for_test([1; 16], grant(1))?;
            let cancel = cancel_with(1, 0x61);
            assert_eq!(
                runtime.lifecycle.cancel(&cancel).await?,
                SandboxCancellationResult::CancelledAndCleaned
            );
            let bound = runtime.lifecycle.bind_cancel(
                &cancel,
                Instant::now() + Duration::from_millis(10),
                Duration::from_secs(5),
            );
            let settle = async {
                // The wait holds no lock: the attempt still ends meanwhile.
                for _ in 0..4 {
                    tokio::task::yield_now().await;
                }
                let ended: EndedAttempt<()> = runtime.lifecycle.record_failed(&FakeFailed(1))?;
                assert_eq!(ended.cancel_source(), Some(CancelSource::CancelRequest));
                // Past the bound counted from the request, within the one
                // counted from the end.
                tokio::time::sleep(Duration::from_millis(50)).await;
                runtime.lifecycle.sign_for_test([1; 16])
            };
            let (bound, signed) = tokio::join!(bound, settle);
            let signed = signed?;
            assert!(Arc::ptr_eq(&bound?, &signed));
            assert!(signed.delivered());
            assert_eq!(runtime.lifecycle.control_entries([1; 16]), 1);
            // Pending at the bound: refused, and nothing recorded.
            let pending = ended_pending(2)?;
            let cancel = cancel_with(2, 0x61);
            pending.lifecycle.cancel(&cancel).await?;
            assert!(matches!(
                pending
                    .lifecycle
                    .bind_cancel(
                        &cancel,
                        Instant::now() + Duration::from_millis(5),
                        Duration::ZERO
                    )
                    .await,
                Err(AttemptLifecycleError::ResponsePending)
            ));
            pending.lifecycle.fault_for_test([2; 16]);
            assert!(matches!(
                pending
                    .lifecycle
                    .bind_cancel(&cancel, Instant::now(), Duration::ZERO)
                    .await,
                Err(AttemptLifecycleError::ResponseUnavailable)
            ));
            assert_eq!(pending.lifecycle.control_entries([2; 16]), 0);
            Ok(())
        }

        /// A cancellation that takes effect on an attempt awaiting its input
        /// reports it, holding no lock, before it waits for the attempt's
        /// ending; an exact repeat reports it again.
        #[tokio::test(start_paused = true)]
        async fn a_cancellation_reports_itself_recorded_before_it_waits_for_the_input() -> TestResult
        {
            let runtime = Runtime::new()?;
            runtime.lifecycle.granted_for_test([1; 16], grant(1))?;
            let calls = std::cell::Cell::new(0_u32);
            let awaiting = std::cell::Cell::new(false);
            let cancel = cancel_with(1, 0x61);
            let report = || {
                calls.set(calls.get() + 1);
                awaiting.set(matches!(
                    lock(&runtime.lifecycle.attempts).get(&[1; 16]),
                    Some(Slot::Granted {
                        cancel: Some(CancelSource::CancelRequest),
                        ..
                    })
                ));
                ControlFlow::Continue(())
            };
            let bound = runtime.lifecycle.cancel_and_bind(
                &cancel,
                Instant::now() + Duration::from_millis(10),
                Duration::from_secs(5),
                report,
            );
            let settle = async {
                for _ in 0..4 {
                    tokio::task::yield_now().await;
                }
                assert_eq!(calls.get(), 1);
                assert!(awaiting.get());
                let repeated = tokio::time::timeout(
                    Duration::from_millis(5),
                    runtime.lifecycle.cancel_and_bind(
                        &cancel,
                        Instant::now(),
                        Duration::from_secs(5),
                        || {
                            calls.set(calls.get() + 1);
                            ControlFlow::Continue(())
                        },
                    ),
                )
                .await;
                assert!(repeated.is_err());
                assert_eq!(calls.get(), 2);
                let ended: EndedAttempt<()> = runtime.lifecycle.record_failed(&FakeFailed(1))?;
                assert_eq!(ended.cancel_source(), Some(CancelSource::CancelRequest));
                tokio::time::sleep(Duration::from_millis(50)).await;
                runtime.lifecycle.sign_for_test([1; 16])
            };
            let (bound, signed) = tokio::join!(bound, settle);
            let (result, response) = bound?.ok_or("the exchange ended")?;
            assert_eq!(result, SandboxCancellationResult::CancelledAndCleaned);
            assert!(Arc::ptr_eq(&response, &signed?));
            Ok(())
        }

        /// A cancellation that signals a running attempt reports itself
        /// before it waits for the run to end, holding no lock.
        #[tokio::test(start_paused = true)]
        async fn a_cancellation_reports_itself_signalled_before_it_waits_for_a_run() -> TestResult {
            let runtime = Runtime::new()?;
            let fixture =
                TeardownFixture::new(1, TeardownStop::Empty, TeardownReset::Unload).await?;
            let steps = FixtureSteps::over(&fixture.transport, fixture.bound)
                .behaving(Behaviour::RunsUntilCancelled);
            let owned = runtime.lifecycle.admit_granted(FakeInput::new(1))?;
            let calls = std::cell::Cell::new(0_u32);
            let running = std::cell::Cell::new(false);
            let request = cancel_with(1, 0x61);
            let cancel = async {
                steps.executing().await;
                runtime
                    .lifecycle
                    .cancel_and_bind(
                        &request,
                        Instant::now() + Duration::from_mins(1),
                        Duration::from_secs(5),
                        || {
                            calls.set(calls.get() + 1);
                            running.set(matches!(
                                lock(&runtime.lifecycle.attempts).get(&[1; 16]),
                                Some(Slot::Running { started: true, .. })
                            ));
                            ControlFlow::Continue(())
                        },
                    )
                    .await
            };
            let run = async {
                let ended = Box::pin(owned.run_with(&steps, (), budget()?)).await;
                let signed = runtime.lifecycle.sign_for_test([1; 16])?;
                TestResult::Ok((ended, signed))
            };
            let (bound, ran) = tokio::join!(cancel, run);
            ran?;
            bound?;
            assert_eq!(calls.get(), 1);
            assert!(running.get());
            Ok(())
        }

        /// Every cancellation that reports itself recorded is in the ledger
        /// already, so the cap refuses before a report, never after one.
        #[tokio::test(start_paused = true)]
        async fn a_reported_cancellation_is_never_refused_by_the_request_cap() -> TestResult {
            let runtime = Runtime::new()?;
            runtime.lifecycle.granted_for_test([1; 16], grant(1))?;
            let before = runtime.lifecycle.control_entries([1; 16]);
            let calls = std::cell::Cell::new(0_u8);
            let mut refused = None;
            for n in 0x61..0x80 {
                let request = cancel_with(1, n);
                let cancelling = runtime.lifecycle.cancel_and_bind(
                    &request,
                    Instant::now(),
                    Duration::from_secs(5),
                    || {
                        calls.set(calls.get() + 1);
                        ControlFlow::Continue(())
                    },
                );
                match tokio::time::timeout(Duration::from_millis(5), cancelling).await {
                    Err(_) => {}
                    Ok(answer) => {
                        refused = Some(answer.map(|_| ()));
                        break;
                    }
                }
            }
            assert!(matches!(
                refused,
                Some(Err(AttemptLifecycleError::ControlRequestsExhausted))
            ));
            assert!(calls.get() >= 1);
            assert_eq!(
                runtime.lifecycle.control_entries([1; 16]),
                before + calls.get()
            );
            Ok(())
        }

        /// A cancellation that took effect keeps its ledger entry when its
        /// answer is refused afterwards, and an exact repeat is answered by
        /// the same refusal, never as exhausted or conflicting.
        #[tokio::test(start_paused = true)]
        async fn a_cancellation_refused_at_bind_keeps_its_entry() -> TestResult {
            let runtime = Runtime::new()?;
            runtime.lifecycle.granted_for_test([1; 16], grant(1))?;
            let before = runtime.lifecycle.control_entries([1; 16]);
            let cancel = cancel_with(1, 0x61);
            let cancelling = runtime.lifecycle.cancel_and_bind(
                &cancel,
                Instant::now() + Duration::from_millis(50),
                Duration::from_secs(5),
                || ControlFlow::Continue(()),
            );
            let settle = async {
                for _ in 0..4 {
                    tokio::task::yield_now().await;
                }
                runtime
                    .lifecycle
                    .record_failed(&FakeFailed(1))
                    .map(|_: EndedAttempt<()>| ())
            };
            let (bound, ended) = tokio::join!(cancelling, settle);
            ended?;
            assert!(matches!(bound, Err(AttemptLifecycleError::ResponsePending)));
            assert_eq!(runtime.lifecycle.control_entries([1; 16]), before + 1);
            let repeated = runtime
                .lifecycle
                .cancel_and_bind(&cancel, Instant::now(), Duration::ZERO, || {
                    ControlFlow::Continue(())
                })
                .await;
            assert!(matches!(
                repeated,
                Err(AttemptLifecycleError::ResponsePending)
            ));
            assert_eq!(runtime.lifecycle.control_entries([1; 16]), before + 1);
            Ok(())
        }

        /// Two cancellations that share a request ID but not their bytes:
        /// only the first reports itself recorded, the other conflicts.
        #[tokio::test(start_paused = true)]
        async fn a_conflicting_request_id_is_refused_before_any_report() -> TestResult {
            let runtime = Runtime::new()?;
            runtime.lifecycle.granted_for_test([1; 16], grant(1))?;
            let calls = std::cell::Cell::new(0_u8);
            let first = cancel_with(1, 0x61);
            let mut second = cancel_with(1, 0x61);
            second.request_digest = [0x77; 32];
            let (first, second) = tokio::join!(
                tokio::time::timeout(
                    Duration::from_millis(5),
                    runtime.lifecycle.cancel_and_bind(
                        &first,
                        Instant::now(),
                        Duration::from_secs(5),
                        || {
                            calls.set(calls.get() + 1);
                            ControlFlow::Continue(())
                        },
                    ),
                ),
                tokio::time::timeout(
                    Duration::from_millis(5),
                    runtime.lifecycle.cancel_and_bind(
                        &second,
                        Instant::now(),
                        Duration::from_secs(5),
                        || {
                            calls.set(calls.get() + 1);
                            ControlFlow::Continue(())
                        },
                    ),
                ),
            );
            assert!(first.is_err());
            assert!(matches!(
                second,
                Ok(Err(AttemptLifecycleError::RequestConflict))
            ));
            assert_eq!(calls.get(), 1);
            Ok(())
        }

        /// An attempt that already ended, an unknown one and a request the
        /// ledger refuses report nothing.
        #[tokio::test(start_paused = true)]
        async fn a_cancellation_that_changes_nothing_reports_nothing() -> TestResult {
            let runtime = ended_pending(1)?;
            runtime.lifecycle.sign_for_test([1; 16])?;
            let calls = std::cell::Cell::new(0_u32);
            let report = || {
                calls.set(calls.get() + 1);
                ControlFlow::Continue(())
            };
            let soon = || Instant::now() + Duration::from_millis(10);
            let interval = Duration::from_secs(5);
            let (result, _) = runtime
                .lifecycle
                .cancel_and_bind(&cancel_with(1, 0x61), soon(), interval, report)
                .await?
                .ok_or("the exchange ended")?;
            assert_eq!(result, SandboxCancellationResult::AlreadyTerminal);
            assert!(matches!(
                runtime
                    .lifecycle
                    .cancel_and_bind(&cancel_with(9, 0x62), soon(), interval, report)
                    .await,
                Err(AttemptLifecycleError::UnknownAttempt)
            ));
            let mut conflicting = cancel_with(1, 0x61);
            conflicting.request_digest = [0x77; 32];
            assert!(matches!(
                runtime
                    .lifecycle
                    .cancel_and_bind(&conflicting, soon(), interval, report)
                    .await,
                Err(AttemptLifecycleError::RequestConflict)
            ));
            assert_eq!(calls.get(), 0);
            Ok(())
        }

        /// A report that breaks ends the exchange on an attempt awaiting its
        /// input: nothing is waited for, the ledger entry stands, and an exact
        /// repeat reports again without a second entry.
        #[tokio::test(start_paused = true)]
        async fn a_broken_report_ends_the_exchange_and_the_entry_stands() -> TestResult {
            let runtime = Runtime::new()?;
            runtime.lifecycle.granted_for_test([1; 16], grant(1))?;
            let before = runtime.lifecycle.control_entries([1; 16]);
            let cancel = cancel_with(1, 0x61);
            let counted = std::cell::Cell::new(0_u32);
            let calls = &counted;
            let report = |flow: ControlFlow<()>| {
                move || {
                    calls.set(calls.get() + 1);
                    flow
                }
            };
            let ended = runtime
                .lifecycle
                .cancel_and_bind(
                    &cancel,
                    Instant::now() + Duration::from_mins(1),
                    Duration::from_secs(5),
                    report(ControlFlow::Break(())),
                )
                .await?;
            assert!(ended.is_none());
            assert_eq!(calls.get(), 1);
            assert_eq!(runtime.lifecycle.control_entries([1; 16]), before + 1);
            let repeated = tokio::time::timeout(
                Duration::from_millis(5),
                runtime.lifecycle.cancel_and_bind(
                    &cancel,
                    Instant::now() + Duration::from_mins(1),
                    Duration::from_secs(5),
                    report(ControlFlow::Continue(())),
                ),
            )
            .await;
            assert!(repeated.is_err());
            assert_eq!(calls.get(), 2);
            assert_eq!(runtime.lifecycle.control_entries([1; 16]), before + 1);
            Ok(())
        }

        /// A report that breaks on a running attempt does not wait for the run
        /// to end, and leaves its response undelivered.
        #[tokio::test(start_paused = true)]
        async fn a_broken_report_does_not_wait_for_a_run_or_deliver_its_response() -> TestResult {
            let runtime = Runtime::new()?;
            let fixture =
                TeardownFixture::new(1, TeardownStop::Empty, TeardownReset::Unload).await?;
            let steps = FixtureSteps::over(&fixture.transport, fixture.bound)
                .behaving(Behaviour::RunsUntilCancelled);
            let owned = runtime.lifecycle.admit_granted(FakeInput::new(1))?;
            let request = cancel_with(1, 0x61);
            let cancel = async {
                steps.executing().await;
                let ended = runtime
                    .lifecycle
                    .cancel_and_bind(
                        &request,
                        Instant::now() + Duration::from_mins(1),
                        Duration::from_secs(5),
                        || ControlFlow::Break(()),
                    )
                    .await;
                let running = matches!(
                    lock(&runtime.lifecycle.attempts).get(&[1; 16]),
                    Some(Slot::Running { .. })
                );
                (ended.map(|ended| ended.is_none()), running)
            };
            let run = async {
                let ended = Box::pin(owned.run_with(&steps, (), budget()?)).await;
                let signed = runtime.lifecycle.sign_for_test([1; 16])?;
                TestResult::Ok((ended, signed))
            };
            let (cancelled, ran) = tokio::join!(cancel, run);
            let (_, signed) = ran?;
            assert!(cancelled.0.is_ok_and(|ended| ended));
            assert!(cancelled.1);
            assert!(!signed.delivered());
            assert_eq!(runtime.lifecycle.control_entries([1; 16]), 1);
            Ok(())
        }

        /// Invariant 10: an unproved attempt and a reconciled one are
        /// refused by the binding as well.
        #[tokio::test(start_paused = true)]
        async fn a_binding_refuses_unproved_and_reconciled_attempts() -> TestResult {
            let fixture = manager(1).await?;
            let steps = FixtureSteps::over(&fixture.transport, fixture.bound)
                .behaving(Behaviour::Substitutes);
            let runtime = Runtime::new()?;
            runtime.run(FakeInput::new(1), &steps).await?;
            assert!(matches!(
                runtime
                    .lifecycle
                    .bind_cancel(&cancel_with(1, 0x61), Instant::now(), Duration::ZERO)
                    .await,
                Err(AttemptLifecycleError::CleanupFailed)
            ));
            let reconciled = ended_pending(2)?;
            reconciled.lifecycle.sign_for_test([2; 16])?;
            reconciled.lifecycle.reconcile(&reconcile_with(2, 0x61))?;
            assert!(matches!(
                reconciled
                    .lifecycle
                    .bind_cancel(&cancel_with(2, 0x62), Instant::now(), Duration::ZERO)
                    .await,
                Err(AttemptLifecycleError::UnknownAttempt)
            ));
            Ok(())
        }

        /// R15 §3.3, N7: a pending response is awaited until the bound,
        /// holding no lock; one that settles within it reconciles, one that
        /// does not is `ResponsePending`.
        #[tokio::test(start_paused = true)]
        async fn a_reconcile_waits_for_a_pending_response_within_its_bound() -> TestResult {
            let runtime = ended_pending(1)?;
            let request = reconcile_with(1, 0x61);
            let waiting = runtime
                .lifecycle
                .reconcile_within(&request, Instant::now() + Duration::from_secs(5));
            let signing = async {
                tokio::time::sleep(Duration::from_millis(10)).await;
                runtime.lifecycle.sign_for_test([1; 16])
            };
            let (reconciled, signed) = tokio::join!(waiting, signing);
            let signed = signed?;
            assert_eq!(reconciled?.evidence(), &evidence_of(1, &signed)?);
            let late = ended_pending(2)?;
            assert!(matches!(
                late.lifecycle
                    .reconcile_within(
                        &reconcile_with(2, 0x61),
                        Instant::now() + Duration::from_millis(5)
                    )
                    .await,
                Err(AttemptLifecycleError::ResponsePending)
            ));
            // A replaced slot wakes the wait; the next look answers.
            let replaced = ended_pending(3)?;
            let request = reconcile_with(3, 0x61);
            let waiting = replaced
                .lifecycle
                .reconcile_within(&request, Instant::now() + Duration::from_secs(5));
            let faulting = async {
                tokio::time::sleep(Duration::from_millis(10)).await;
                replaced.lifecycle.fault_for_test([3; 16]);
            };
            let (faulted, ()) = tokio::join!(waiting, faulting);
            assert!(matches!(
                faulted,
                Err(AttemptLifecycleError::ResponseUnavailable)
            ));
            Ok(())
        }

        /// Invariant 10, N6 (i): an owner dropped before its run signs its
        /// response in `Drop`: an `UnavailableAfterAdmission` by the code 2
        /// fallback, `cleanup.result = 2`, which quarantines; the slot is
        /// ended and signed, never reconciled, and the attempt reconciles.
        #[test]
        fn a_dropped_unstarted_owner_signs_its_unavailable_response() -> TestResult {
            let crate::test_fixtures::SignedAdmission {
                admission,
                digest,
                signer,
                key: public,
            } = AttemptAdmission::signed_for_test().map_err(|error| error.to_string())?;
            let attempt = [0x5a; 16];
            let runtime = Runtime::new()?;
            let mut input = FakeInput::new(0x5a);
            input.signed = Some((admission, digest));
            runtime.lifecycle.granted_for_test(attempt, digest)?;
            let owned = runtime.lifecycle.admit_input(
                input,
                (&signer, AdmittedRuntimeKey::new("runtime", &public)),
            )?;
            drop(owned);
            let response = runtime.lifecycle.terminal_response(attempt, digest)?;
            assert!(!runtime.admits()?);
            let records = response.records();
            assert!(records.classification().quarantined());
            assert_eq!(
                records.termination().fields().cleanup.result,
                pos_reference::sandbox_provider_protocol::CleanupResult::NothingCommitted
            );
            assert_eq!(records.termination().fields().cancel_source, None);
            let result = pos_reference::sandbox_provider_protocol::SandboxProviderResult::from_canonical_cbor(
                response.response().result,
            )?;
            result.verify_signature(&public)?;
            assert_eq!(
                result.outcome,
                pos_reference::sandbox_provider_protocol::SandboxTerminalOutcome::UnavailableAfterAdmission
            );
            assert_eq!(result.result_digest(), response.terminal_digests().0);
            // The retained SPY1 bytes are its canonical encoding, the last
            // frame of the stored response.
            assert_eq!(result.to_canonical_cbor()?, response.response().result);
            assert_eq!(response.frames().last(), Some(response.response().result));
            let mut request = reconcile_with(0x5a, 0x61);
            request.agr1_digest = digest;
            assert!(runtime.lifecycle.reconcile(&request).is_ok());
            // The same drop with a signer that cannot sign under the
            // admitted key is a provider fault, with no panic.
            let faulted = Runtime::new()?;
            let mut input = FakeInput::new(0x5a);
            let admission = AttemptAdmission::signed_for_test()
                .map_err(|error| error.to_string())?
                .admission;
            input.signed = Some((admission, digest));
            faulted.lifecycle.granted_for_test(attempt, digest)?;
            let foreign = crate::KeyFileRuntimeSigner::from_signing_key(
                ed25519_dalek::SigningKey::from_bytes(&[9; 32]),
                "runtime".to_owned(),
            );
            drop(faulted.lifecycle.admit_input(
                input,
                (&foreign, AdmittedRuntimeKey::new("runtime", &public)),
            )?);
            assert!(matches!(
                faulted.lifecycle.terminal_response(attempt, digest),
                Err(AttemptLifecycleError::ResponseUnavailable)
            ));
            assert!(!faulted.admits()?);
            // With a cancellation recorded first, the dropped owner's
            // response is Cancelled, with nothing committed.
            let cancelled = Runtime::new()?;
            let mut input = FakeInput::new(0x5a);
            let signed = AttemptAdmission::signed_for_test().map_err(|error| error.to_string())?;
            input.signed = Some((signed.admission, digest));
            cancelled.lifecycle.granted_for_test(attempt, digest)?;
            let owned = cancelled.lifecycle.admit_input(
                input,
                (&signed.signer, AdmittedRuntimeKey::new("runtime", &public)),
            )?;
            let mut cancel = cancel_with(0x5a, 0x61);
            cancel.agr1_digest = digest;
            assert!(cancelled.lifecycle.signal_for_test(&cancel));
            drop(owned);
            let response = cancelled.lifecycle.terminal_response(attempt, digest)?;
            let fields = response.records().termination().fields();
            assert_eq!(fields.cancel_source, Some(CancelSource::CancelRequest));
            assert_eq!(
                fields.cleanup.result,
                pos_reference::sandbox_provider_protocol::CleanupResult::NothingCommitted
            );
            let result =
                pos_reference::sandbox_provider_protocol::SandboxProviderResult::from_canonical_cbor(
                    response.response().result,
                )?;
            assert_eq!(
                result.outcome,
                pos_reference::sandbox_provider_protocol::SandboxTerminalOutcome::Cancelled
            );
            assert_eq!(result.to_canonical_cbor()?, response.response().result);
            Ok(())
        }

        /// Invariant 10, `Running { started: true }`: a cancellation that
        /// waited for the run to end gets one interval from that end for the
        /// signed response, not the bound counted from its request (R15
        /// §3.6 item 2(a)), and binds SCY1 `1`.
        #[tokio::test(start_paused = true)]
        async fn a_cancelled_started_run_binds_within_an_interval_from_its_end() -> TestResult {
            let runtime = Runtime::new()?;
            let fixture =
                TeardownFixture::new(1, TeardownStop::Empty, TeardownReset::Unload).await?;
            let steps = FixtureSteps::over(&fixture.transport, fixture.bound)
                .behaving(Behaviour::RunsUntilCancelled);
            let owned = runtime.lifecycle.admit_granted(FakeInput::new(1))?;
            let request = cancel_with(1, 0x61);
            let until = Instant::now() + Duration::from_millis(1);
            let cancel = async {
                steps.executing().await;
                runtime
                    .lifecycle
                    .cancel_and_bind(&request, until, Duration::from_secs(5), || {
                        ControlFlow::Continue(())
                    })
                    .await
            };
            let run = async {
                let ended = Box::pin(owned.run_with(&steps, (), budget()?)).await;
                // Signed well past the request's own bound.
                tokio::time::sleep(Duration::from_millis(100)).await;
                assert!(Instant::now() > until);
                let signed = runtime.lifecycle.sign_for_test([1; 16])?;
                TestResult::Ok((ended, signed))
            };
            let (bound, ran) = tokio::join!(cancel, run);
            let (ended, signed) = ran?;
            cleaned(&ended)?;
            let (result, response) = bound?.ok_or("the exchange ended")?;
            assert_eq!(result, SandboxCancellationResult::CancelledAndCleaned);
            assert!(Arc::ptr_eq(&response, &signed));
            assert!(signed.delivered());
            Ok(())
        }

        /// A binding that finds the cancelled attempt admitted but not yet
        /// running waits on its run's end, holding no lock, then one
        /// interval from that end for the signed response, though its own
        /// bound already passed (R15 §3.6 item 2(a)).
        #[tokio::test(start_paused = true)]
        async fn a_binding_follows_an_admitted_run_to_its_end() -> TestResult {
            let runtime = Runtime::new()?;
            let fixture = manager(1).await?;
            let steps = FixtureSteps::over(&fixture.transport, fixture.bound);
            let owned = runtime.lifecycle.admit_granted(FakeInput::new(1))?;
            let cancel = cancel_with(1, 0x61);
            assert_eq!(
                runtime.lifecycle.cancel(&cancel).await?,
                SandboxCancellationResult::CancelledAndCleaned
            );
            // Polled first, the binding finds the slot still running.
            let bound =
                runtime
                    .lifecycle
                    .bind_cancel(&cancel, Instant::now(), Duration::from_secs(5));
            let run = async {
                let ended = Box::pin(owned.run_with(&steps, (), budget()?)).await;
                tokio::time::sleep(Duration::from_millis(10)).await;
                let signed = runtime.lifecycle.sign_for_test([1; 16])?;
                TestResult::Ok((ended, signed))
            };
            let (bound, ran) = tokio::join!(bound, run);
            let (ended, signed) = ran?;
            assert!(matches!(ended.progress(), AttemptProgress::Withdrawn));
            assert!(Arc::ptr_eq(&bound?, &signed));
            Ok(())
        }

        /// A slot other than a running one gives a run nothing to start.
        #[test]
        fn only_a_running_slot_starts() {
            let mut ended = Slot::<FakeInput>::Claimed {
                request: REQUEST,
                request_id: [1; 16],
                changed: tokio::sync::watch::channel(false).0,
            };
            assert!(ended.start().is_none());
            // A claim has no AGR1 yet.
            assert_eq!(ended.agr1_digest(), None);
        }
    }

    #[cfg(feature = "test-support")]
    #[test]
    fn qualification_artifacts_are_exported_only_to_the_given_directory() -> TestResult {
        let (response, _, _) = crate::RetainedResponse::qualified_input_failure_for_test()
            .map_err(|error| error.to_string())?;
        let temp = tempfile::tempdir()?;
        let response = retention::export_qualification_to(response, None)?;
        assert_eq!(fs::read_dir(temp.path())?.count(), 0);
        let response = retention::export_qualification_to(response, Some(temp.path()))?;
        assert_eq!(fs::read_dir(temp.path())?.count(), 1);
        assert!(matches!(
            retention::export_qualification_to(response, Some(temp.path())),
            Err(ResponseFault::QualificationArtifact(_))
        ));
        Ok(())
    }
}

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use pos_core::trusted_clock::PluginTrustWallSourceV1;
use pos_core::{
    AppendDedupKey, AppendDedupScope, AppendIdentity, ErasureContainmentGateV1, ErasureGate, Event,
    FactualAdmissionPortV1, Hash, PipelineAttemptIdV1, PipelineCommitReceiptV1,
    PipelineEvidenceRefV1, PipelineSecurityRevisionsV1, PluginId, Seq, SeqRange, TimelineId,
    TimelineMeta,
};
use pos_runtime::community_plugin_host::{
    CommunityPassOutcomeV1, CommunityPassRequestV1, CommunityPluginExecutionProfileV1,
    CommunityPluginExpectationV1, CommunityPluginHostAbiV1, CommunityPluginHostErrorV1,
    CommunityPluginHostV1, CommunityPluginMemberV1, CommunityStageV1, GatedCommunityReleaseV1,
    HostInputs, NegotiatedCommunityPluginV1,
};
use pos_runtime::{
    LocalScheduledAdmissionHostV1, ObservationView, PluginRegistry, RuntimeError,
    ScheduledAdmissionStoreV1, ScheduledPassAdmissionV1,
};
use pos_store::composition_fallback_registry::CompositionFallbackRegistryV1;
use pos_store::memory::MemoryStore;
use pos_store::plugin_trust_registry::PluginTrustPolicyRegistryV1;
use pos_store::sqlite::SqliteStore;

use crate::test_support::{self, community_pin, negotiated_with, ok, DriverPlugin, SMALL_BUDGET};
use crate::{
    register_community_driver, CommunityDriverConfigV1, CommunityDriverSettingsV1,
    CommunityDriverV1, CommunityPluginHandleV1, CommunityPluginSupervisorV1, CommunityStateV1,
    InvocationBindingV1, InvocationContextSourceV1, InvocationContextV1, WorkerProgramV1,
};

type Error = CommunityPluginHostErrorV1;

#[must_use]
pub fn initial() -> CommunityStateV1 {
    CommunityStateV1 {
        schema: [9; 32],
        bytes: b"initial".to_vec(),
    }
}

fn host_abi() -> CommunityPluginHostAbiV1 {
    ok(CommunityPluginHostAbiV1::new(
        0,
        1,
        vec!["clock".to_owned()],
    ))
}

#[derive(Debug)]
pub struct Source {
    invocation_id: [u8; 16],
    refuse: Option<Arc<AtomicBool>>,
}

impl Source {
    #[must_use]
    pub const fn numbered(byte: u8) -> Self {
        Self {
            invocation_id: [byte; 16],
            refuse: None,
        }
    }

    #[must_use]
    pub const fn switched(byte: u8, refuse: Arc<AtomicBool>) -> Self {
        Self {
            invocation_id: [byte; 16],
            refuse: Some(refuse),
        }
    }
}

impl InvocationContextSourceV1 for Source {
    fn context(
        &mut self,
        timeline: TimelineId,
        observation: &ObservationView<'_>,
        binding: InvocationBindingV1,
    ) -> Result<InvocationContextV1, Error> {
        let refused = self
            .refuse
            .as_ref()
            .is_some_and(|flag| flag.load(Ordering::SeqCst));
        if refused {
            return Err(Error::InvalidInvocation);
        }
        let mut invocation = test_support::bound(test_support::invocation(b"observation"), binding);
        invocation.invocation_id = self.invocation_id;
        invocation.timeline_position.timeline_id = timeline.inner().to_bytes();
        invocation.timeline_position.seq = observation
            .anchor()
            .map_or(0, |anchor| anchor.observed_through().as_u64());
        Ok(InvocationContextV1 {
            invocation,
            host_inputs: HostInputs { simulation_time: 1 },
        })
    }
}

#[derive(Debug)]
pub struct PanickingSource;

impl InvocationContextSourceV1 for PanickingSource {
    fn context(
        &mut self,
        _timeline: TimelineId,
        _observation: &ObservationView<'_>,
        _binding: InvocationBindingV1,
    ) -> Result<InvocationContextV1, Error> {
        std::panic::resume_unwind(Box::new("the context source panicked"))
    }
}

pub trait PassStoreV1: ScheduledAdmissionStoreV1 + CompositionFallbackRegistryV1 {}

impl<T: ScheduledAdmissionStoreV1 + CompositionFallbackRegistryV1 + ?Sized> PassStoreV1 for T {}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StoreKind {
    Memory,
    Sqlite,
}

impl StoreKind {
    pub const ALL: [Self; 2] = [Self::Memory, Self::Sqlite];

    #[must_use]
    pub const fn tag(self) -> &'static str {
        match self {
            Self::Memory => "memory",
            Self::Sqlite => "sqlite",
        }
    }

    fn open(self) -> Box<dyn PassStoreV1> {
        match self {
            Self::Memory => Box::new(MemoryStore::new()),
            Self::Sqlite => Box::new(ok(SqliteStore::open(":memory:"))),
        }
    }
}

#[derive(Debug)]
pub struct Staged {
    head: Seq,
    revisions: PipelineSecurityRevisionsV1,
}

struct Member {
    handle: CommunityPluginHandleV1,
    negotiated: NegotiatedCommunityPluginV1,
    component: Vec<u8>,
}

struct Observed {
    revisions: PipelineSecurityRevisionsV1,
    head: Seq,
    prefix: Vec<Event>,
    chain: Vec<TimelineMeta>,
}

#[derive(Debug)]
pub struct Prepared {
    timeline: TimelineId,
    ancestry: Vec<TimelineMeta>,
    prefix: Vec<Event>,
    head: Seq,
    admission: ScheduledPassAdmissionV1,
}

impl Prepared {
    #[must_use]
    pub fn request<'a>(
        &'a self,
        tick: u64,
        port: &'a mut dyn FactualAdmissionPortV1,
    ) -> CommunityPassRequestV1<'a> {
        CommunityPassRequestV1 {
            tick,
            timeline: self.timeline,
            ancestry: &self.ancestry,
            observed_through: self.head,
            stage: CommunityStageV1::WithEvents(&self.prefix),
            admission: self.admission,
            port,
        }
    }

    #[must_use]
    pub fn anchored_request<'a>(
        &'a self,
        tick: u64,
        port: &'a mut dyn FactualAdmissionPortV1,
    ) -> CommunityPassRequestV1<'a> {
        CommunityPassRequestV1 {
            stage: CommunityStageV1::Anchored,
            ..self.request(tick, port)
        }
    }
}

pub struct GatedSpec {
    pub name: &'static str,
    pub event_type: &'static str,
    pub gated: GatedCommunityReleaseV1,
    pub profile: CommunityPluginExecutionProfileV1,
    pub watchdog: Duration,
    pub source: Box<dyn InvocationContextSourceV1>,
    pub register: bool,
}

#[derive(Debug)]
pub struct GatedMember {
    pub handle: CommunityPluginHandleV1,
    pub expected: CommunityPluginExpectationV1,
    pub supervisor: CommunityPluginSupervisorV1,
}

pub struct World {
    program: PathBuf,
    fixture_members: Vec<Member>,
    kind: StoreKind,
    pub store: Box<dyn PassStoreV1>,
    pub registry: PluginRegistry,
    pub gate: Arc<ErasureContainmentGateV1>,
    pub timeline: TimelineId,
    member_count: u8,
    attempt_count: u8,
}

impl World {
    #[must_use]
    pub fn new(program: impl Into<PathBuf>) -> Self {
        Self::on(StoreKind::Memory, program)
    }

    #[must_use]
    pub fn on(kind: StoreKind, program: impl Into<PathBuf>) -> Self {
        Self::with_store(kind, kind.open(), program)
    }

    #[must_use]
    pub fn with_store(
        kind: StoreKind,
        mut store: Box<dyn PassStoreV1>,
        program: impl Into<PathBuf>,
    ) -> Self {
        let gate = Arc::new(ErasureContainmentGateV1::new_test_open());
        let shared: Arc<dyn ErasureGate> = gate.clone();
        let () = ok(store.bind_erasure_gate(Arc::clone(&gate)));
        let timeline = ok(store.create_timeline("community-pass")).id();
        Self {
            program: program.into(),
            fixture_members: Vec::new(),
            kind,
            store,
            registry: PluginRegistry::new().with_erasure_gate(shared),
            gate,
            timeline,
            member_count: 0,
            attempt_count: 0,
        }
    }

    #[must_use]
    pub const fn kind(&self) -> StoreKind {
        self.kind
    }

    fn supervisor(&self, watchdog: Duration) -> CommunityPluginSupervisorV1 {
        let supervisor = WorkerProgramV1::new(self.program.clone())
            .and_then(|program| CommunityPluginSupervisorV1::new(program, watchdog));
        supervisor.unwrap_or_else(|| std::panic::resume_unwind(Box::new("invalid supervisor")))
    }

    fn settings_for(
        &self,
        plugin: &DriverPlugin,
        watchdog: Duration,
        source: Box<dyn InvocationContextSourceV1>,
    ) -> CommunityDriverSettingsV1 {
        CommunityDriverSettingsV1 {
            plugin_id: plugin.id,
            name: plugin.name,
            tick_interval: Duration::from_millis(100),
            subscriptions: Vec::new(),
            supervisor: self.supervisor(watchdog),
            source,
            initial_state: initial(),
        }
    }

    fn register(&mut self, plugin: &DriverPlugin, driver: CommunityDriverV1) {
        let pin = community_pin(self.member_count, &format!("community-{}", plugin.name));
        let () = ok(register_community_driver(
            &mut self.registry,
            plugin,
            pin,
            driver,
        ));
    }

    pub fn add(
        &mut self,
        name: &'static str,
        event_type: &'static str,
        component: &[u8],
        watchdog: Duration,
    ) -> CommunityPluginHandleV1 {
        self.member_count += 1;
        let plugin = DriverPlugin {
            id: PluginId::new(),
            name,
            event_type,
            has_driver: true,
        };
        let source = Box::new(Source::numbered(self.member_count));
        let settings = self.settings_for(&plugin, watchdog, source);
        let (driver, handle) =
            CommunityDriverV1::new(test_support::config_with(name, component, settings));
        self.fixture_members.push(Member {
            handle: handle.clone(),
            negotiated: negotiated_with(name, SMALL_BUDGET, Vec::new()),
            component: component.to_vec(),
        });
        self.register(&plugin, driver);
        handle
    }

    /// # Errors
    /// Returns any refusal from `CommunityDriverConfigV1::from_gated`.
    pub fn add_gated(&mut self, spec: GatedSpec) -> Result<GatedMember, Error> {
        let GatedSpec {
            name,
            event_type,
            gated,
            profile,
            watchdog,
            source,
            register,
        } = spec;
        self.member_count += 1;
        let identity = gated.identity();
        let expected = CommunityPluginExpectationV1 {
            plugin_id: gated.plugin_id().to_owned(),
            release: Some((identity.pmf1_digest, identity.release_digest)),
        };
        let plugin = DriverPlugin {
            id: PluginId::new(),
            name,
            event_type,
            has_driver: true,
        };
        let settings = self.settings_for(&plugin, watchdog, source);
        let supervisor = settings.supervisor.clone();
        let config = CommunityDriverConfigV1::from_gated(
            gated,
            &host_abi(),
            &profile,
            &expected.plugin_id,
            settings,
        )?;
        let (driver, handle) = CommunityDriverV1::new(config);
        if register {
            self.register(&plugin, driver);
        }
        Ok(GatedMember {
            handle,
            expected,
            supervisor,
        })
    }

    pub fn offer_all(&self) {
        for member in &self.fixture_members {
            member.handle.close_pass();
            let authorization =
                test_support::authorization_for(&member.negotiated, &member.component);
            let () = ok(member.handle.offer_authorization(authorization));
        }
    }

    fn observe(&mut self) -> Result<Observed, RuntimeError> {
        let revisions = LocalScheduledAdmissionHostV1::shared(
            &pos_core::AuthorityTrustRootSealV1::for_composition_root(),
        )?
        .observe(&self.registry, self.store.as_mut(), self.timeline)?;
        let head = self.store.logical_head(self.timeline)?;
        let prefix = self.store.read(self.timeline, SeqRange::all())?;
        let chain = pos_core::fork_ancestry(&*self.store, self.timeline)?;
        Ok(Observed {
            revisions,
            head,
            prefix,
            chain,
        })
    }

    /// # Errors
    /// Returns any registry observation or staging error.
    pub fn stage(&mut self) -> Result<Staged, RuntimeError> {
        self.offer_all();
        self.stage_offered()
    }

    /// # Errors
    /// Returns any registry observation or staging error.
    pub fn stage_offered(&mut self) -> Result<Staged, RuntimeError> {
        let Observed {
            revisions,
            head,
            prefix,
            chain,
        } = self.observe()?;
        self.registry
            .step_all_anchored_with_events(self.timeline, &chain, head, &prefix)
            .map(|_| Staged { head, revisions })
    }

    fn admission_at(
        &mut self,
        revisions: PipelineSecurityRevisionsV1,
        head: Seq,
    ) -> ScheduledPassAdmissionV1 {
        self.attempt_count += 1;
        let key = self.attempt_count;
        let host = ok(LocalScheduledAdmissionHostV1::shared(
            &pos_core::AuthorityTrustRootSealV1::for_composition_root(),
        ));
        ScheduledPassAdmissionV1 {
            attempt_id: ok(PipelineAttemptIdV1::try_new([key; 16])),
            idempotency: AppendIdentity::new(
                AppendDedupKey::from_keyed_hash([key; 32]),
                AppendDedupScope::from_keyed_hash([62; 32]),
            ),
            provider_validation: ok(PipelineEvidenceRefV1::try_new(Hash::from_bytes([60; 32]))),
            security_revisions: revisions,
            authority_grant: host.authority_grant(),
            commit_head: head,
            commit_now_secs: 1,
        }
    }

    pub fn admission(&mut self, staged: &Staged) -> ScheduledPassAdmissionV1 {
        self.admission_at(staged.revisions, staged.head)
    }

    /// # Errors
    /// Returns any registry admission error.
    pub fn admit(
        &mut self,
        staged: &Staged,
    ) -> Result<Option<PipelineCommitReceiptV1>, RuntimeError> {
        let admission = self.admission(staged);
        self.registry
            .admit_scheduled_pass(self.store.as_mut(), &admission)
    }

    /// # Errors
    /// Returns any registry staging or admission error.
    pub fn pass(&mut self) -> Result<Option<PipelineCommitReceiptV1>, RuntimeError> {
        let staged = self.stage()?;
        self.admit(&staged)
    }

    /// # Errors
    /// Returns any registry observation error.
    pub fn prepare(&mut self) -> Result<Prepared, RuntimeError> {
        let observed = self.observe()?;
        let admission = self.admission_at(observed.revisions, observed.head);
        Ok(Prepared {
            timeline: self.timeline,
            ancestry: observed.chain,
            prefix: observed.prefix,
            head: observed.head,
            admission,
        })
    }

    /// # Errors
    /// Returns any registry observation error; pass failures are reported in the outcome.
    pub fn run<M: CommunityPluginMemberV1>(
        &mut self,
        host: &mut CommunityPluginHostV1<M>,
        trust: &impl PluginTrustPolicyRegistryV1,
        wall: &mut impl PluginTrustWallSourceV1,
        tick: u64,
    ) -> Result<CommunityPassOutcomeV1, RuntimeError> {
        let prepared = self.prepare()?;
        let request = prepared.request(tick, self.store.as_mut());
        Ok(host.run_pass(&mut self.registry, trust, wall, request))
    }

    #[must_use]
    pub fn events(&self) -> Vec<Event> {
        ok(self.store.read(self.timeline, SeqRange::all()))
    }

    pub fn sync(&mut self, handles: &[&CommunityPluginHandleV1]) {
        for handle in handles {
            let () = ok(handle.sync_registry(&mut self.registry));
        }
    }
}

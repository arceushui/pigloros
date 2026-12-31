//! R8-W2: the evaluation world, with a fake member and a fake Driver that stages one draft, on
//! the shared signed-release test world (installed at second 50 and Tick 5).

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use pos_core::trusted_clock::ScriptedTrustedWallSourceV1;
use pos_core::{CanonicalBytes, Capability, EventDraft, Kind, Plugin, PluginId, TimelineId};
use pos_crypto::plugin_execution::PluginExecutionProjectionV1;
use pos_plugin_publisher::test_support::{
    encoding::{Material, TICK},
    release::Shape,
    world::World,
    BoxResult,
};
use pos_plugin_release::{ContentValidationV1, LocalOciPublisherV1};
use pos_store::plugin_trust_registry::PluginTrustCommitOutcomeV1;

use super::*;
use crate::community_plugin_host::{
    CommunityPassAuthorizationV1, FixedTrustMaterialSourceV1, PassResultV1, TrustDenialBasisV1,
    PLUGIN_RELEASE_ACTIVATED_EVENT_TYPE_V1,
};
use crate::{Driver, ObservationView, RuntimeError, StepOutput};

type TestResult = BoxResult<()>;

/// The deterministic refusal of an unusable trust state (a failed clock sample).
const TSU: CommunityPluginHostErrorV1 = CommunityPluginHostErrorV1::ArtifactTrustDenied {
    basis: TrustDenialBasisV1::TrustStateUnavailable,
};

const PLUGIN_ID: &str = "plugin-a";
const EVENT_TYPE: &str = "world.test.staged";

/// The wall source of an install: the evidence sample, then the installer's.
fn install_wall() -> ScriptedTrustedWallSourceV1 {
    ScriptedTrustedWallSourceV1::from_micros([50_000_000, 50_000_000])
}

fn one_second() -> ScriptedTrustedWallSourceV1 {
    ScriptedTrustedWallSourceV1::from_micros([50_000_000])
}

fn trust_material(world: &World, material: &Material) -> CommunityPluginTrustMaterialV1 {
    CommunityPluginTrustMaterialV1::new(
        world.anchor.clone(),
        material.root_anchor().clone(),
        material.tps1.clone(),
        vec![material.ptr1().to_vec()],
        material.prv1_records().to_vec(),
    )
}

fn expectation() -> CommunityPluginExpectationV1 {
    CommunityPluginExpectationV1 {
        plugin_id: PLUGIN_ID.to_owned(),
        release: None,
    }
}

/// `ArtifactTrustDenied{PolicyMismatch}`: the registry is provisioned but has adopted no policy
/// (`PolicyNotAdvanced`), which is the state of a world before its first install or refresh.
const fn policy_unadopted() -> CommunityPluginHostErrorV1 {
    CommunityPluginHostErrorV1::ArtifactTrustDenied {
        basis: TrustDenialBasisV1::PolicyMismatch,
    }
}

struct StagingPlugin(PluginId);

impl Plugin for StagingPlugin {
    fn id(&self) -> PluginId {
        self.0
    }

    fn name(&self) -> &'static str {
        "staging"
    }

    fn capability(&self) -> Capability {
        Capability {
            owned_event_types: vec![Kind::new(EVENT_TYPE)],
            has_driver: true,
            ..Capability::default()
        }
    }
}

/// A Driver that stages either one draft or an empty output per step.
struct StagingDriver {
    emit_event: bool,
}

impl Driver for StagingDriver {
    fn name(&self) -> &'static str {
        "staging"
    }

    fn step(&mut self, _: TimelineId, _: ObservationView<'_>) -> Result<StepOutput, RuntimeError> {
        let draft = self.emit_event.then(|| {
            EventDraft::new(
                EntityId::new(),
                Kind::new(EVENT_TYPE),
                CanonicalBytes::from_static(b"staged"),
            )
        });
        Ok(StepOutput::new(draft.into_iter().collect()))
    }

    fn model_closure(&self) -> Option<crate::ModelClosureV1> {
        None
    }
}

/// A reachable commit fault poisons the registry without private-state injection.
struct CommitPanickingDriver;

impl Driver for CommitPanickingDriver {
    fn name(&self) -> &'static str {
        "commit-panicking"
    }

    fn step(&mut self, _: TimelineId, _: ObservationView<'_>) -> Result<StepOutput, RuntimeError> {
        Ok(StepOutput::new(Vec::new()))
    }

    fn commit_step(&mut self) {
        std::panic::resume_unwind(Box::new("injected Driver commit panic"));
    }

    fn model_closure(&self) -> Option<crate::ModelClosureV1> {
        None
    }
}

/// A member over the release of the test world.
struct FakeMember {
    plugin: PluginId,
    expectation: CommunityPluginExpectationV1,
    source: LocalOciPublisherV1,
    address: BundleAddressV1,
    material: FixedTrustMaterialSourceV1,
    offers: Rc<Cell<usize>>,
    offer_result: Result<(), CommunityPluginHostErrorV1>,
    refusals: Rc<RefCell<Vec<CommunityPluginHostErrorV1>>>,
    calls: Rc<Cell<usize>>,
}

impl CommunityPluginMemberV1 for FakeMember {
    fn plugin(&self) -> PluginId {
        self.calls.set(self.calls.get() + 1);
        self.plugin
    }

    fn expectation(&self) -> &CommunityPluginExpectationV1 {
        self.calls.set(self.calls.get() + 1);
        &self.expectation
    }

    fn release_source(&self) -> &dyn ReleaseSourceV1 {
        self.calls.set(self.calls.get() + 1);
        &self.source
    }

    fn release_address(&self) -> &BundleAddressV1 {
        self.calls.set(self.calls.get() + 1);
        &self.address
    }

    fn trust_material(&self) -> &dyn PluginTrustMaterialSourceV1 {
        self.calls.set(self.calls.get() + 1);
        &self.material
    }

    fn offer_authorization(
        &self,
        _authorization: CommunityPassAuthorizationV1,
    ) -> Result<(), CommunityPluginHostErrorV1> {
        self.calls.set(self.calls.get() + 1);
        self.offers.set(self.offers.get() + 1);
        self.offer_result
    }

    fn record_refusal(&self, error: CommunityPluginHostErrorV1) {
        self.calls.set(self.calls.get() + 1);
        self.refusals.borrow_mut().push(error);
    }

    fn close_pass(&self) {
        self.calls.set(self.calls.get() + 1);
    }

    fn pass_failure(&self) -> Option<CommunityPluginHostErrorV1> {
        self.calls.set(self.calls.get() + 1);
        None
    }

    fn pass_invocation_id(&self) -> Option<[u8; 16]> {
        self.calls.set(self.calls.get() + 1);
        None
    }

    fn sync_registry(&self, _registry: &mut PluginRegistry) -> Result<(), RuntimeError> {
        self.calls.set(self.calls.get() + 1);
        Ok(())
    }
}

struct Rig {
    publisher: World,
    material: CommunityPluginTrustMaterialV1,
    address: BundleAddressV1,
    eval: CommunityEvaluationWorldV1,
}

impl Rig {
    fn new() -> BoxResult<Self> {
        let mut publisher = World::new()?;
        let material = trust_material(&publisher, &publisher.material()?);
        let address = publisher.publish(Shape::first())?.address().clone();
        let eval = CommunityEvaluationWorldV1::open(
            &material,
            &pos_core::AuthorityTrustRootSealV1::for_composition_root(),
        )
        .map_err(|e| format!("{e:?}"))?;
        Ok(Self {
            publisher,
            material,
            address,
            eval,
        })
    }

    fn install(&mut self) -> BoxResult<PluginTrustCommitOutcomeV1> {
        let installed = self
            .eval
            .install(
                &self.publisher.store,
                &self.address,
                &self.material,
                &mut install_wall(),
                TICK,
            )
            .map_err(|e| format!("{e:?}"))?;
        Ok(installed.admission().outcome())
    }

    /// A world with the release installed and gated.
    fn ready() -> BoxResult<Self> {
        let mut rig = Self::new()?;
        rig.install()?;
        rig.gate().map_err(|e| format!("{e:?}"))?;
        Ok(rig)
    }

    fn member(&self) -> BoxResult<FakeMember> {
        Ok(FakeMember {
            plugin: PluginId::new(),
            expectation: expectation(),
            source: self.publisher.root.store()?,
            address: self.address.clone(),
            material: FixedTrustMaterialSourceV1::new(self.material.clone()),
            offers: Rc::default(),
            offer_result: Ok(()),
            refusals: Rc::default(),
            calls: Rc::default(),
        })
    }

    fn gate(&mut self) -> Result<GatedCommunityReleaseV1, CommunityPluginHostErrorV1> {
        let material = self.material.clone();
        self.gate_with(&material)
    }

    /// Gate the release at `address` with the rig's material.
    fn gate_at(
        &mut self,
        address: &BundleAddressV1,
    ) -> Result<GatedCommunityReleaseV1, CommunityPluginHostErrorV1> {
        let material = self.material.clone();
        self.gate_release(address, &material)
    }

    /// Gate the release at `address` with `material`.
    fn gate_release(
        &mut self,
        address: &BundleAddressV1,
        material: &CommunityPluginTrustMaterialV1,
    ) -> Result<GatedCommunityReleaseV1, CommunityPluginHostErrorV1> {
        let source = FixedTrustMaterialSourceV1::new(material.clone());
        self.eval.gate_for_driver(
            &expectation(),
            &self.publisher.store,
            address,
            &source,
            &mut one_second(),
            TICK,
        )
    }

    /// Install the release at `address` with the rig's material.
    fn install_at(&mut self, address: &BundleAddressV1) -> WorldResult<InstalledPluginReleaseV1> {
        self.eval.install(
            &self.publisher.store,
            address,
            &self.material,
            &mut install_wall(),
            TICK,
        )
    }

    /// Roll back to the release at `address` with the rig's material and `wall`.
    fn rollback_with(
        &mut self,
        address: &BundleAddressV1,
        wall: &mut ScriptedTrustedWallSourceV1,
    ) -> WorldResult<RolledBackPluginReleaseV1> {
        self.eval
            .rollback(&self.publisher.store, address, &self.material, wall, TICK)
    }

    /// The activation Events committed on the registry store.
    fn activations(&mut self) -> BoxResult<Vec<Event>> {
        let timeline = self.eval.target.timeline;
        read_all(&mut self.eval.registry_host, timeline).map_err(|e| format!("{e:?}").into())
    }

    /// Install the rig's release R1 and then its direct successor R2, so R2 is active; the
    /// address of R2.
    fn two_installed() -> BoxResult<(Self, BundleAddressV1)> {
        let mut rig = Self::new()?;
        let second = rig.publish_successor()?;
        for address in [rig.address.clone(), second.clone()] {
            rig.install_at(&address).map_err(|e| format!("{e:?}"))?;
        }
        Ok((rig, second))
    }

    /// Publish the direct successor R2 of the rig's release R1; the address of R2.
    fn publish_successor(&mut self) -> BoxResult<BundleAddressV1> {
        let first = self.publisher.store.read_verified(&self.address)?;
        let first = PluginExecutionProjectionV1::from_verified_bundle(&first)?;
        let successor = Shape {
            version: "2.0.0",
            previous: Some(first.release_digest()),
            ..Shape::first()
        };
        Ok(self.publisher.publish(successor)?.address().clone())
    }

    fn gate_with(
        &mut self,
        material: &CommunityPluginTrustMaterialV1,
    ) -> Result<GatedCommunityReleaseV1, CommunityPluginHostErrorV1> {
        let address = self.address.clone();
        self.gate_release(&address, material)
    }
}

/// Register the staging Driver of `plugin`.
fn register_staging(rig: &mut Rig, plugin: PluginId) -> BoxResult<()> {
    let plugins = rig.eval.plugins_mut();
    plugins.register_generated(
        &StagingPlugin(plugin),
        None,
        Some(Box::new(StagingDriver { emit_event: true })),
    )?;
    plugins.compose_non_participant_drivers()?;
    Ok(())
}

/// A world with the release installed and gated, a Driver that stages one Event per step, and
/// the host of one member.
fn staged_world() -> BoxResult<(Rig, CommunityPluginHostV1<FakeMember>)> {
    let mut rig = Rig::ready()?;
    let member = rig.member()?;
    register_staging(&mut rig, member.plugin)?;
    Ok((rig, CommunityPluginHostV1::new(vec![member])))
}

#[test]
fn unavailable_trusted_time_reports_and_records_every_member_refusal() -> TestResult {
    let mut rig = Rig::ready()?;
    let members = members(&rig, 2)?;
    register_staging(&mut rig, members[0].plugin)?;
    let ids: Vec<_> = members.iter().map(|member| member.plugin).collect();
    let offers: Vec<_> = members
        .iter()
        .map(|member| Rc::clone(&member.offers))
        .collect();
    let refusals: Vec<_> = members
        .iter()
        .map(|member| Rc::clone(&member.refusals))
        .collect();
    let mut host = CommunityPluginHostV1::new(members);
    let outcome = rig
        .eval
        .run_pass(
            &mut host,
            &mut ScriptedTrustedWallSourceV1::from_micros([]),
            TICK,
        )
        .map_err(|e| format!("{e:?}"))?;
    assert!(matches!(outcome.result, PassResultV1::Refused));
    assert_eq!(outcome.gates.len(), 2);
    for (entry, (id, recorded)) in outcome.gates.iter().zip(ids.iter().zip(refusals)) {
        assert_eq!(entry.plugin, *id);
        assert_eq!(entry.gate.as_ref().err(), Some(&TSU));
        assert_eq!(entry.content_validation, ContentValidationV1::NotPerformed);
        assert_eq!(*recorded.borrow(), vec![TSU]);
    }
    assert!(offers.iter().all(|count| count.get() == 0));
    assert!(rig
        .eval
        .committed_events()
        .map_err(|e| format!("{e:?}"))?
        .is_empty());
    Ok(())
}

#[test]
fn failed_authorization_offer_refuses_pass_and_never_offers_later_members() -> TestResult {
    let mut rig = Rig::ready()?;
    let mut members = members(&rig, 3)?;
    register_staging(&mut rig, members[0].plugin)?;
    members[1].offer_result = Err(CommunityPluginHostErrorV1::InvalidInvocation);
    let ids: Vec<_> = members.iter().map(|member| member.plugin).collect();
    let offers: Vec<_> = members
        .iter()
        .map(|member| Rc::clone(&member.offers))
        .collect();
    let refusals = Rc::clone(&members[1].refusals);
    let mut host = CommunityPluginHostV1::new(members);
    let outcome = rig
        .eval
        .run_pass(&mut host, &mut one_second(), TICK)
        .map_err(|e| format!("{e:?}"))?;
    assert!(matches!(outcome.result, PassResultV1::Refused));
    assert_eq!(outcome.gates.len(), 3);
    for (entry, id) in outcome.gates.iter().zip(ids) {
        assert_eq!(entry.plugin, id);
        assert_eq!(
            entry.content_validation,
            ContentValidationV1::BasicPackageV1
        );
    }
    assert!(outcome.gates[0].gate.is_ok());
    assert_eq!(
        outcome.gates[1].gate.as_ref().err(),
        Some(&CommunityPluginHostErrorV1::InvalidInvocation)
    );
    assert!(outcome.gates[2].gate.is_ok());
    assert_eq!(
        offers.iter().map(|count| count.get()).collect::<Vec<_>>(),
        vec![1, 1, 0]
    );
    assert_eq!(
        *refusals.borrow(),
        vec![CommunityPluginHostErrorV1::InvalidInvocation]
    );
    assert!(rig
        .eval
        .committed_events()
        .map_err(|e| format!("{e:?}"))?
        .is_empty());
    Ok(())
}

#[test]
fn consecutive_passes_commit_one_event_each_with_fresh_attempts() -> TestResult {
    let (mut rig, mut members) = staged_world()?;
    for expected in 1..=2 {
        let outcome = rig
            .eval
            .run_pass(&mut members, &mut one_second(), TICK)
            .map_err(|e| format!("{e:?}"))?;
        let committed = matches!(outcome.result, PassResultV1::Committed(Some(_)));
        assert!(committed, "{:?}", outcome.result);
        let events = rig.eval.committed_events().map_err(|e| format!("{e:?}"))?;
        assert_eq!(events.len(), expected);
    }
    Ok(())
}

/// An unfinished pass owns the member slots, even when it emitted no Event. A new host
/// request must reject before sampling, gating, offering, reporting, closing or syncing them.
#[test]
fn an_unfinished_pass_rejects_a_new_request_without_touching_members() -> TestResult {
    for emit_event in [false, true] {
        let mut rig = Rig::ready()?;
        let member = rig.member()?;
        let calls = Rc::clone(&member.calls);
        rig.eval.plugins_mut().register_generated(
            &StagingPlugin(member.plugin),
            None,
            Some(Box::new(StagingDriver { emit_event })),
        )?;
        rig.eval.plugins_mut().compose_non_participant_drivers()?;
        let mut host = CommunityPluginHostV1::new(vec![member]);
        let timeline = rig.eval.pass_timeline;
        let observed = observe(
            rig.eval.local,
            &mut rig.eval.pass_host,
            &rig.eval.plugins,
            timeline,
        )
        .map_err(|e| format!("{e:?}"))?;
        let drafts = rig.eval.plugins.step_all_anchored_with_events(
            timeline,
            &observed.chain,
            observed.head,
            &observed.prefix,
        )?;
        assert_eq!(drafts.len(), usize::from(emit_event));

        let mut clock = one_second();
        let outcome = rig
            .eval
            .run_pass(&mut host, &mut clock, TICK + 1)
            .map_err(|e| format!("{e:?}"))?;
        assert_eq!(outcome.tick, TICK + 1);
        assert_eq!(outcome.utc, None);
        assert!(outcome.gates.is_empty(), "{outcome:?}");
        let PassResultV1::Failed { host: None, error } = outcome.result else {
            return Err(format!("unexpected result: {:?}", outcome.result).into());
        };
        assert!(matches!(*error, RuntimeError::PendingDriverStep));
        assert_eq!(clock.remaining(), 1);
        assert_eq!(calls.get(), 0, "the pending pass still owns every member");
        assert_eq!(rig.eval.committed_events().map(|e| e.len()), Ok(0));
        let still_pending =
            rig.eval
                .plugins
                .step_all_anchored(timeline, &observed.chain, observed.head);
        assert!(matches!(
            still_pending,
            Err(RuntimeError::PendingDriverStep)
        ));

        rig.eval.plugins.abort_step();
        let resumed = rig
            .eval
            .run_pass(&mut host, &mut clock, TICK + 1)
            .map_err(|e| format!("{e:?}"))?;
        assert!(matches!(resumed.result, PassResultV1::Committed(_)));
        assert_eq!(clock.remaining(), 0);
        assert!(calls.get() > 0);
        assert_eq!(
            rig.eval.committed_events().map(|e| e.len()),
            Ok(usize::from(emit_event)),
        );
    }
    Ok(())
}

#[test]
fn a_poisoned_driver_rejects_a_new_pass_without_touching_members() -> TestResult {
    let mut rig = Rig::ready()?;
    let member = rig.member()?;
    let calls = Rc::clone(&member.calls);
    rig.eval.plugins_mut().register_generated(
        &StagingPlugin(member.plugin),
        None,
        Some(Box::new(CommitPanickingDriver)),
    )?;
    rig.eval.plugins_mut().compose_non_participant_drivers()?;
    let mut host = CommunityPluginHostV1::new(vec![member]);
    let timeline = rig.eval.pass_timeline;
    let observed = observe(
        rig.eval.local,
        &mut rig.eval.pass_host,
        &rig.eval.plugins,
        timeline,
    )
    .map_err(|e| format!("{e:?}"))?;
    rig.eval
        .plugins
        .step_all_anchored(timeline, &observed.chain, observed.head)?;
    rig.eval.plugins.commit_step_at(observed.head, 1)?;

    let mut clock = one_second();
    let outcome = rig
        .eval
        .run_pass(&mut host, &mut clock, TICK + 1)
        .map_err(|e| format!("{e:?}"))?;
    assert_eq!(outcome.tick, TICK + 1);
    assert_eq!(outcome.utc, None);
    assert!(outcome.gates.is_empty(), "{outcome:?}");
    let PassResultV1::Failed { host: None, error } = outcome.result else {
        return Err(format!("unexpected result: {:?}", outcome.result).into());
    };
    let RuntimeError::DriverCommitPanicked { name } = *error else {
        return Err(format!("unexpected error: {error:?}").into());
    };
    assert_eq!(name, "commit-panicking");
    assert_eq!(clock.remaining(), 1);
    assert_eq!(calls.get(), 0);
    assert_eq!(rig.eval.committed_events().map(|e| e.len()), Ok(0));
    Ok(())
}

#[test]
fn install_gate_and_one_pass_commit_one_event_on_each_store() -> TestResult {
    let (mut rig, mut members) = staged_world()?;
    let outcome = rig
        .eval
        .run_pass(&mut members, &mut one_second(), TICK)
        .map_err(|e| format!("{e:?}"))?;
    let committed = matches!(outcome.result, PassResultV1::Committed(Some(_)));
    assert!(committed, "{:?}", outcome.result);
    let events = rig.eval.committed_events().map_err(|e| format!("{e:?}"))?;
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].event_type.as_str(), EVENT_TYPE);
    let timeline = rig.eval.target.timeline;
    let activation = rig
        .eval
        .registry_host
        .read_sender()
        .and_then(|mut reader| reader.read_bounded(timeline, SeqRange::all(), unbounded()))
        .map_err(|e| format!("{e:?}"))?;
    assert_eq!(activation.len(), 1);
    assert_eq!(
        activation[0].event_type.as_str(),
        PLUGIN_RELEASE_ACTIVATED_EVENT_TYPE_V1
    );
    Ok(())
}

#[test]
fn a_second_install_of_the_same_release_is_an_idempotent_replay() -> TestResult {
    let mut rig = Rig::new()?;
    assert_eq!(rig.install()?, PluginTrustCommitOutcomeV1::Committed);
    assert_eq!(rig.install()?, PluginTrustCommitOutcomeV1::IdempotentReplay);
    Ok(())
}

#[test]
fn two_worlds_share_nothing() -> TestResult {
    let mut first = Rig::new()?;
    let mut second = Rig::new()?;
    first.install()?;
    first.gate().map_err(|e| format!("{e:?}"))?;
    assert_eq!(second.gate().err(), Some(policy_unadopted()));
    assert_eq!(second.eval.committed_events().map(|e| e.len()), Ok(0));
    Ok(())
}

/// Installing at the first expired second is refused by the trust verification or the registry,
/// and nothing is activated.
#[test]
fn an_install_at_the_expiry_second_is_refused() -> TestResult {
    let mut rig = Rig::new()?;
    let mut wall = ScriptedTrustedWallSourceV1::from_micros([60_000_000, 60_000_000]);
    let refused = rig.eval.install(
        &rig.publisher.store,
        &rig.address,
        &rig.material,
        &mut wall,
        TICK,
    );
    let basis = TrustDenialBasisV1::Expired;
    let expired = CommunityPluginHostErrorV1::ArtifactTrustDenied { basis };
    assert_eq!(refused.err(), Some(expired));
    assert_eq!(rig.gate().err(), Some(policy_unadopted()));
    Ok(())
}

/// The installer samples `wall` again: a source that moves to another second between the two
/// samples is refused, and nothing is activated. This pins the documented choice of `install`.
#[test]
fn an_install_whose_two_samples_differ_is_refused() -> TestResult {
    let mut rig = Rig::new()?;
    let mut wall = ScriptedTrustedWallSourceV1::from_micros([50_000_000, 51_000_000]);
    let refused = rig.eval.install(
        &rig.publisher.store,
        &rig.address,
        &rig.material,
        &mut wall,
        TICK,
    );
    assert!(refused.is_err());
    assert_eq!(rig.gate().err(), Some(policy_unadopted()));
    Ok(())
}

/// An address that holds no release of this store is refused by the installer.
#[test]
fn an_install_of_an_address_the_store_does_not_hold_is_refused() -> TestResult {
    let mut rig = Rig::new()?;
    let other = Rig::new()?;
    let refused = rig.eval.install(
        &rig.publisher.store,
        &other.address,
        &rig.material,
        &mut install_wall(),
        TICK,
    );
    assert!(refused.is_err());
    assert_eq!(rig.gate().err(), Some(policy_unadopted()));
    Ok(())
}

/// Unverifiable PTR1 bytes fail the trust verification before the installer runs.
#[test]
fn unverifiable_trust_material_is_refused_before_the_install() -> TestResult {
    let mut rig = Rig::new()?;
    let current = rig.publisher.material()?;
    let broken = CommunityPluginTrustMaterialV1::new(
        rig.publisher.anchor.clone(),
        current.root_anchor().clone(),
        current.tps1.clone(),
        vec![vec![0_u8; 4]],
        current.prv1_records().to_vec(),
    );
    let refused = rig.eval.install(
        &rig.publisher.store,
        &rig.address,
        &broken,
        &mut install_wall(),
        TICK,
    );
    assert!(refused.is_err());
    assert_ne!(refused.err(), Some(TSU));
    assert_eq!(rig.gate().err(), Some(policy_unadopted()));
    Ok(())
}

/// Newer policy is adopted by `refresh`: before it the newer material is a policy mismatch,
/// after it the gate accepts the newer material.
#[test]
fn a_refresh_adopts_a_newer_tps1() -> TestResult {
    let mut rig = Rig::new()?;
    rig.install()?;
    let newer = rig.publisher.unadopted_material(&[[0x77; 32]], TICK)?;
    let newer = trust_material(&rig.publisher, &newer);
    assert_eq!(rig.gate_with(&newer).err(), Some(policy_unadopted()));
    let mut members = CommunityPluginHostV1::new(vec![rig.member()?]);
    let adopted = rig
        .eval
        .refresh(&mut members, &newer, &mut one_second(), TICK);
    assert_eq!(adopted, Ok(()));
    assert!(rig.gate_with(&newer).is_ok());
    Ok(())
}

#[test]
fn a_failed_sample_is_refused_before_any_install() -> TestResult {
    let mut rig = Rig::new()?;
    let mut empty = ScriptedTrustedWallSourceV1::from_micros([]);
    let refused = rig.eval.install(
        &rig.publisher.store,
        &rig.address,
        &rig.material,
        &mut empty,
        TICK,
    );
    assert_eq!(refused.err(), Some(TSU));
    Ok(())
}

#[test]
fn a_refresh_with_the_adopted_policy_is_ok_and_a_failed_clock_is_refused() -> TestResult {
    let mut rig = Rig::new()?;
    rig.install()?;
    let mut members = CommunityPluginHostV1::new(vec![rig.member()?]);
    let adopted = rig
        .eval
        .refresh(&mut members, &rig.material, &mut one_second(), TICK);
    assert_eq!(adopted, Ok(()));
    let mut empty = ScriptedTrustedWallSourceV1::from_micros([]);
    let refused = rig
        .eval
        .refresh(&mut members, &rig.material, &mut empty, TICK);
    assert_eq!(refused, Err(TSU));
    Ok(())
}

#[test]
fn a_host_fault_is_operational_never_a_trust_verdict() -> TestResult {
    let mut rig = Rig::new()?;
    rig.eval.registry_host = ErasureExecutionHostV1::open_gateway_verified_empty(
        StoreConfig::Memory,
        ErasureRecoveryLimitsV1::compiled_maximum(),
    )
    .map_err(|e| format!("{e:?}"))?;
    assert!(rig.install().is_err());
    assert_ne!(OPERATIONAL, TSU);
    assert_eq!(rig.gate().err(), Some(OPERATIONAL));
    let mut members = CommunityPluginHostV1::new(vec![rig.member()?]);
    let outcome = rig.eval.run_pass(&mut members, &mut one_second(), TICK);
    assert_eq!(outcome.err(), Some(OPERATIONAL));
    let refreshed = rig
        .eval
        .refresh(&mut members, &rig.material, &mut one_second(), TICK);
    assert_eq!(refreshed, Err(OPERATIONAL));
    Ok(())
}

/// `count` fresh members over the rig's release.
fn members(rig: &Rig, count: usize) -> BoxResult<Vec<FakeMember>> {
    (0..count).map(|_| rig.member()).collect()
}

#[test]
fn replace_member_swaps_one_schedule_slot_and_keeps_the_others() -> TestResult {
    let rig = Rig::new()?;
    let four: [FakeMember; 4] = members(&rig, 4)?.try_into().map_err(|_| "four members")?;
    let ids: Vec<PluginId> = four.iter().map(|member| member.plugin).collect();
    let [head, primary, candidate, spare] = four;
    let mut host = CommunityPluginHostV1::new(vec![head, primary]);
    assert_eq!(host.member_index(ids[1]), Some(1));
    assert_eq!(host.member_index(ids[2]), None);

    let replaced = host
        .replace_member(1, candidate)
        .map_err(|_| "index 1 is a member index")?;
    assert_eq!(replaced.plugin, ids[1]);
    assert_eq!(host.member_index(ids[0]), Some(0));
    assert_eq!(host.member_index(ids[2]), Some(1));
    assert_eq!(host.member_index(ids[1]), None);

    // An index past the members hands the member back and changes nothing.
    let refused = host.replace_member(2, spare);
    assert!(matches!(refused, Err(member) if member.plugin == ids[3]));
    assert_eq!(host.member_index(ids[2]), Some(1));
    assert_eq!(host.member_index(ids[3]), None);
    Ok(())
}

/// R7-T9: the world's rollback re-activates R1 with the target's activation Event, after which
/// the gate of R1 succeeds and the gate of R2 is `NotActive`.
#[test]
fn a_rollback_reactivates_the_earlier_release_for_the_gate() -> TestResult {
    let (mut rig, second) = Rig::two_installed()?;
    let first = rig.address.clone();
    let not_active = CommunityPluginHostErrorV1::ArtifactTrustDenied {
        basis: TrustDenialBasisV1::NotActive,
    };
    assert!(rig.gate_at(&second).is_ok());
    assert_eq!(rig.gate_at(&first).err(), Some(not_active));
    let rolled = rig
        .rollback_with(&first, &mut install_wall())
        .map_err(|e| format!("{e:?}"))?;
    assert_eq!(
        rolled.receipt().outcome(),
        PluginTrustCommitOutcomeV1::Committed
    );
    assert!(rig.gate_at(&first).is_ok());
    assert_eq!(rig.gate_at(&second).err(), Some(not_active));
    let activations = rig.activations()?;
    assert_eq!(activations.len(), 3);
    let event = &activations[2];
    assert_eq!(
        event.event_type.as_str(),
        PLUGIN_RELEASE_ACTIVATED_EVENT_TYPE_V1
    );
    assert_eq!(event.entity, rig.eval.target.entity);
    assert_eq!(event.payload, activations[0].payload);
    assert_ne!(event.payload, activations[1].payload);
    // The same rollback again is the registry's idempotent replay and appends nothing.
    let replay = rig
        .rollback_with(&first, &mut install_wall())
        .map_err(|e| format!("{e:?}"))?;
    assert_eq!(
        replay.receipt().outcome(),
        PluginTrustCommitOutcomeV1::IdempotentReplay
    );
    assert_eq!(rig.activations()?.len(), 3);
    Ok(())
}

/// A rollback to the active release is the registry's `RollbackTargetActive`, which the
/// rollback mapping makes `TrustStateUnavailable`; nothing is activated.
#[test]
fn a_rollback_to_the_active_release_is_refused() -> TestResult {
    let mut rig = Rig::new()?;
    rig.install()?;
    let address = rig.address.clone();
    let refused = rig.rollback_with(&address, &mut install_wall());
    assert_eq!(refused.err(), Some(TSU));
    assert_eq!(rig.activations()?.len(), 1);
    Ok(())
}

#[test]
fn a_failed_sample_is_refused_before_any_rollback() -> TestResult {
    let (mut rig, _second) = Rig::two_installed()?;
    let address = rig.address.clone();
    let refused = rig.rollback_with(&address, &mut ScriptedTrustedWallSourceV1::from_micros([]));
    assert_eq!(refused.err(), Some(TSU));
    assert_eq!(rig.activations()?.len(), 2);
    Ok(())
}

#[test]
fn a_host_fault_during_a_rollback_is_operational() -> TestResult {
    let mut rig = Rig::new()?;
    rig.eval.registry_host = ErasureExecutionHostV1::open_gateway_verified_empty(
        StoreConfig::Memory,
        ErasureRecoveryLimitsV1::compiled_maximum(),
    )
    .map_err(|e| format!("{e:?}"))?;
    let address = rig.address.clone();
    let refused = rig.rollback_with(&address, &mut install_wall());
    assert_eq!(refused.err(), Some(OPERATIONAL));
    Ok(())
}

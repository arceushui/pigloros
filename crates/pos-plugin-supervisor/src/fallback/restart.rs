use std::collections::BTreeMap;

use pos_core::trusted_clock::PluginTrustWallSourceV1;
use pos_core::{
    CompositionPinV1, FallbackActivationModeV1, FallbackActivationOriginV1,
    FallbackSkipReasonV1 as Skip, FallbackSkippedCandidateV1, FallbackTriggerCodeV1, PluginId, Seq,
    SeqRange,
};
use pos_runtime::community_plugin_host::{
    CommunityPluginHostErrorV1 as HostError, CommunityPluginHostV1, TrustDenialBasisV1,
};
use pos_runtime::composition_fallback::{classify_fallback_trigger_v1, enforce_required_plugin_v1};
use pos_runtime::{FallbackTriggerCauseV1, PluginRegistry, ScheduledDriverBindingV1};
use pos_store::composition_fallback_registry::{
    CompositionFallbackTargetV1, FallbackActivateRequestV1,
};
use pos_store::plugin_trust_registry::PluginTrustPolicyRegistryV1;

use super::candidate::{build_in, skip_of, BuiltV1, RefusalV1};
use super::closure::{fallback_tenures_v1, FallbackTenuresV1};
use super::derive::{
    effective_composition_v1, read_prefix, FallbackEffectiveCompositionV1, FallbackEffectiveEntryV1,
};
use super::{
    CompositionBoundaryV1, Context, FallbackBoundaryErrorV1 as Error, FallbackBoundaryStoreV1,
    FallbackEntryOutcomeV1 as Outcome,
};
use crate::member::CommunityMemberV1;

const RESTART_FAILED: Error =
    Error::InvariantFault("a restart step after the activation commit failed");
const TENURES_UNRESOLVED: Error =
    Error::InvariantFault("the tenures of the restart slots cannot be derived");
const TENURES_DIVERGED: Error =
    Error::InvariantFault("a declared entry's registry state differs from its Events");

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FallbackRestartSlotV1 {
    pub entry_key: String,
    pub base: CompositionPinV1,
}

pub struct FallbackRestartV1 {
    pub boundary: CompositionBoundaryV1,
    pub host: CommunityPluginHostV1<CommunityMemberV1>,
    pub outcomes: Vec<Outcome>,
}

struct ComposedV1 {
    revision: u64,
    bindings: BTreeMap<String, PluginId>,
    members: Vec<CommunityMemberV1>,
    outcomes: Vec<Outcome>,
}

/// # Errors
/// Returns derivation errors, [`Error::SlotUnavailable`], [`Error::StoreUnavailable`],
/// [`Error::Registry`], or an invariant fault if tenures, registry state, or install fail.
pub fn compose_restart_v1<S, T, W>(
    context: Context<'_, '_, S, T, W>,
    scope: String,
    target: CompositionFallbackTargetV1,
    slots: &[FallbackRestartSlotV1],
) -> Result<FallbackRestartV1, Error>
where
    S: FallbackBoundaryStoreV1 + ?Sized,
    T: PluginTrustPolicyRegistryV1 + ?Sized,
    W: PluginTrustWallSourceV1,
{
    let composition = effective_composition_v1(&*context.store, &scope, target.timeline)?;
    let restart = RestartV1 {
        scope: &scope,
        target,
        composition: &composition,
    };
    let slots = restart.slots(&*context.store, slots)?;
    let composed = ComposedV1 {
        revision: composition.state_revision,
        bindings: BTreeMap::new(),
        members: Vec::new(),
        outcomes: Vec::new(),
    };
    let composed = slots.iter().try_fold(composed, |composed, slot| {
        restart.slot(context, composed, slot)
    })?;
    let prefix = read_prefix(&*context.store, target.timeline).or(Err(RESTART_FAILED));
    let restored = prefix.and_then(|prefix| {
        let restored = context
            .registry
            .restore_driver_state(&prefix.segments, &prefix.events);
        restored.or(Err(RESTART_FAILED))
    });
    restored.map(|()| FallbackRestartV1 {
        boundary: CompositionBoundaryV1::new(scope, target, composed.bindings),
        host: CommunityPluginHostV1::new(composed.members),
        outcomes: composed.outcomes,
    })
}

impl RestartV1<'_> {
    fn slots<S: FallbackBoundaryStoreV1 + ?Sized>(
        &self,
        store: &S,
        slots: &[FallbackRestartSlotV1],
    ) -> Result<Vec<FallbackRestartSlotV1>, Error> {
        let events = store.read(self.target.timeline, SeqRange::all());
        let events = events.or(Err(Error::StoreUnavailable));
        let tenures = events.and_then(|events| {
            let tenures = fallback_tenures_v1(self.scope, slots, &events);
            tenures.or(Err(TENURES_UNRESOLVED))
        });
        let agreed = tenures.and_then(|tenures| {
            let agrees = self.agrees(&tenures);
            agrees.then_some(tenures).ok_or(TENURES_DIVERGED)
        });
        agreed.map(|tenures| {
            let resolved = slots.iter().map(|slot| tenures.restart_slot(slot));
            resolved.collect()
        })
    }

    fn agrees(&self, tenures: &FallbackTenuresV1) -> bool {
        self.composition.entries.iter().all(|effective| {
            let key = effective.entry.entry_key();
            tenures.effective(key) == Some(effective.effective.implementation())
        })
    }
}

const KEY_UNBOUND: RefusalV1 = RefusalV1 {
    reason: Skip::PrepareRefused,
    gate: None,
};

type RestartTriggerV1 = (FallbackTriggerCodeV1, FallbackTriggerCauseV1);

struct RestartCommitV1 {
    revision: u64,
    head: Seq,
    tick: u64,
    trigger: RestartTriggerV1,
    skipped: Vec<FallbackSkippedCandidateV1>,
}

struct RestartV1<'r> {
    scope: &'r str,
    target: CompositionFallbackTargetV1,
    composition: &'r FallbackEffectiveCompositionV1,
}

fn restart_trigger(refusal: RefusalV1) -> Option<RestartTriggerV1> {
    let not_active = HostError::ArtifactTrustDenied {
        basis: TrustDenialBasisV1::NotActive,
    };
    let missing = FallbackTriggerCauseV1::MissingImplementation;
    let cause = match (refusal.reason, refusal.gate) {
        (Skip::SourceUnavailable, _) | (Skip::ReleaseNotCurrent, None) => Some(missing),
        (Skip::ReleaseNotCurrent, Some(error)) if error == not_active => Some(missing),
        (Skip::ReleaseNotCurrent, Some(error)) => {
            Some(FallbackTriggerCauseV1::from_host_error(error))
        }
        _ => None,
    };
    let restartable = |code: &FallbackTriggerCodeV1| {
        matches!(
            code,
            FallbackTriggerCodeV1::MissingImplementation | FallbackTriggerCodeV1::ArtifactRevoked
        )
    };
    cause.and_then(|cause| {
        let code = classify_fallback_trigger_v1(cause).filter(restartable);
        code.map(|code| (code, cause))
    })
}

impl RestartV1<'_> {
    fn slot<S, T, W>(
        &self,
        context: Context<'_, '_, S, T, W>,
        composed: ComposedV1,
        slot: &FallbackRestartSlotV1,
    ) -> Result<ComposedV1, Error>
    where
        S: FallbackBoundaryStoreV1 + ?Sized,
        T: PluginTrustPolicyRegistryV1 + ?Sized,
        W: PluginTrustWallSourceV1,
    {
        let effective = self.composition.entry(&slot.entry_key);
        let pin = effective.map_or(&slot.base, |effective| &effective.effective);
        let built = build_fresh(context, &slot.entry_key, pin, false);
        match (built, effective) {
            (Ok(built), _) => {
                let installed = install(context.registry, composed, &slot.entry_key, built);
                installed.ok_or(Error::SlotUnavailable(Skip::PrepareRefused))
            }
            (Err(refusal), Some(effective)) => self.replace(context, composed, effective, refusal),
            (Err(refusal), None) => Err(Error::SlotUnavailable(refusal.reason)),
        }
    }

    fn replace<S, T, W>(
        &self,
        context: Context<'_, '_, S, T, W>,
        composed: ComposedV1,
        effective: &FallbackEffectiveEntryV1,
        refusal: RefusalV1,
    ) -> Result<ComposedV1, Error>
    where
        S: FallbackBoundaryStoreV1 + ?Sized,
        T: PluginTrustPolicyRegistryV1 + ?Sized,
        W: PluginTrustWallSourceV1,
    {
        let entry = &effective.entry;
        let automatic = entry.activation_mode() == FallbackActivationModeV1::Automatic;
        let declared = |(code, _): &RestartTriggerV1| automatic && entry.triggers().contains(code);
        let trigger = restart_trigger(refusal).filter(declared);
        let Some(trigger) = trigger else {
            return Err(Error::SlotUnavailable(refusal.reason));
        };
        self.walk(context, composed, effective, trigger)
    }

    fn walk<S, T, W>(
        &self,
        context: Context<'_, '_, S, T, W>,
        composed: ComposedV1,
        effective: &FallbackEffectiveEntryV1,
        trigger: RestartTriggerV1,
    ) -> Result<ComposedV1, Error>
    where
        S: FallbackBoundaryStoreV1 + ?Sized,
        T: PluginTrustPolicyRegistryV1 + ?Sized,
        W: PluginTrustWallSourceV1,
    {
        let key = effective.entry.entry_key();
        let start = usize::from(effective.chain_position) + 1;
        let mut skipped = Vec::new();
        for pin in effective.chain().into_iter().skip(start) {
            match build_fresh(context, key, pin, true) {
                Ok(built) => {
                    let timeline = self.target.timeline;
                    let head = context.store.logical_head(timeline);
                    let head = head.or(Err(Error::StoreUnavailable));
                    return head.and_then(|head| {
                        let commit = RestartCommitV1 {
                            revision: composed.revision,
                            head,
                            tick: context.tick,
                            trigger,
                            skipped,
                        };
                        let request = self.request(effective, pin, commit);
                        Self::activate(context, composed, request, built)
                    });
                }
                Err(refusal) => skipped.push(skip_of(pin, refusal.reason)),
            }
        }
        Err(Error::SlotUnavailable(Skip::SourceUnavailable))
    }

    fn request(
        &self,
        effective: &FallbackEffectiveEntryV1,
        pin: &CompositionPinV1,
        commit: RestartCommitV1,
    ) -> FallbackActivateRequestV1 {
        let (code, cause) = commit.trigger;
        FallbackActivateRequestV1 {
            scope: self.scope.to_owned(),
            target: self.target,
            expected_state_revision: commit.revision,
            expected_logical_head: commit.head,
            entry_key: effective.entry.entry_key().to_owned(),
            closing_tenure_ordinal: effective.tenure_ordinal,
            from: effective.effective.implementation().clone(),
            to: pin.implementation().clone(),
            trigger_code: code,
            trigger_basis: cause.basis(FallbackActivationOriginV1::Automatic),
            skipped: commit.skipped,
            tick: commit.tick,
        }
    }

    fn activate<S, T, W>(
        context: Context<'_, '_, S, T, W>,
        composed: ComposedV1,
        request: FallbackActivateRequestV1,
        built: BuiltV1,
    ) -> Result<ComposedV1, Error>
    where
        S: FallbackBoundaryStoreV1 + ?Sized,
        T: ?Sized,
    {
        let committed = context.store.activate(&request);
        let committed = committed.map_err(Error::Registry);
        committed.and_then(|receipt| {
            let row = receipt.row().clone();
            let key = request.entry_key.clone();
            let installed = install(context.registry, composed, &key, built);
            installed.ok_or(RESTART_FAILED).map(|mut composed| {
                composed.revision = row.state_revision();
                composed.outcomes.push(Outcome::Activated {
                    entry_key: request.entry_key,
                    to: Box::new(request.to),
                    skipped: request.skipped,
                    row: Box::new(row),
                });
                composed
            })
        })
    }
}

fn build_fresh<S, T, W>(
    context: Context<'_, '_, S, T, W>,
    entry_key: &str,
    pin: &CompositionPinV1,
    verify_facts: bool,
) -> Result<BuiltV1, RefusalV1>
where
    S: ?Sized,
    T: PluginTrustPolicyRegistryV1 + ?Sized,
    W: PluginTrustWallSourceV1,
{
    let built = build_in(context, entry_key, pin, None, verify_facts);
    built.and_then(|built| {
        let prepared = &built.prepared;
        let bound = enforce_required_plugin_v1(prepared.version(), prepared.pin(), pin);
        bound.map(|()| built).or(Err(KEY_UNBOUND))
    })
}

fn install(
    registry: &mut PluginRegistry,
    mut composed: ComposedV1,
    entry_key: &str,
    built: BuiltV1,
) -> Option<ComposedV1> {
    let BuiltV1 { prepared, member } = built;
    let id = prepared.plugin_id();
    let binding = [(id, ScheduledDriverBindingV1::NonParticipant)];
    let installed = registry.install_prepared_v1(prepared).ok();
    let profiled = installed.and_then(|()| registry.compose_scheduled_profiles(&binding).ok());
    profiled.map(|()| {
        composed.bindings.insert(entry_key.to_owned(), id);
        composed.members.push(member);
        composed
    })
}

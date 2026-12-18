use pos_core::trusted_clock::PluginTrustWallSourceV1;
use pos_core::{
    CompositionPinV1, Event, FallbackActivatedPayloadV1, FallbackActivationModeV1,
    FallbackActivationOriginV1 as Origin, FallbackSkipReasonV1 as Skip, FallbackSkippedCandidateV1,
    FallbackTriggerBasisV1, FallbackTriggerCodeV1, ImplementationKeyV1, Seq, SeqRange, TimelineId,
};
use pos_runtime::community_plugin_host::{CommunityPassOutcomeV1, PassResultV1};
use pos_runtime::composition_fallback::{classify_fallback_trigger_v1, enforce_required_plugin_v1};
use pos_runtime::{FallbackHostGrantsV1, PluginRegistry, RegisteredPlugin};
use pos_store::composition_fallback_registry::{
    CompositionFallbackRegistryErrorV1, FallbackActivateRequestV1, FallbackLedgerRowV1,
};
use pos_store::plugin_trust_registry::PluginTrustPolicyRegistryV1;

use super::candidate::{build_in, skip_of, BuiltV1};
use super::closure::activation_events;
use super::derive::{
    effective_composition_v1, read_prefix, FallbackEffectiveCompositionV1,
    FallbackEffectiveEntryV1, PrefixV1,
};
use super::trigger::fallback_trigger_cause_v1;
use super::{
    CompositionBoundaryV1, Context, FallbackBoundaryErrorV1 as Error, FallbackBoundaryStoreV1,
    FallbackEntryOutcomeV1 as Outcome, Host, ObservationV1, COMPOSITION_FALLBACK_ACTIVATE_GRANT_V1,
};

type AttemptV1<'p> = Result<(SwapV1, &'p CompositionPinV1), (Skip, &'p CompositionPinV1)>;

const LIVE_DIVERGED: Error =
    Error::InvariantFault("the live registry differs from the effective composition");
const SWAP_FAILED: Error = Error::InvariantFault("a step after the activation commit failed");
const TENURE_UNRESOLVED: Error =
    Error::InvariantFault("the activation that opened the tenure is not readable");

#[derive(Clone, Copy)]
struct TriggerV1 {
    code: FallbackTriggerCodeV1,
    basis: FallbackTriggerBasisV1,
}

struct SwapV1 {
    built: BuiltV1,
    index: usize,
    prefix: PrefixV1,
}

struct FoldedV1 {
    revision: u64,
    outcomes: Vec<Outcome>,
}

impl FoldedV1 {
    fn push(mut self, reaction: Option<Outcome>) -> Self {
        if let Some(Outcome::Activated { row, .. }) = &reaction {
            self.revision = row.state_revision();
        }
        self.outcomes.extend(reaction);
        self
    }
}

impl CompositionBoundaryV1 {
    /// # Errors
    /// Returns [`Error::Faulted`] after an earlier invariant fault, a registry refusal,
    /// or a latched invariant fault if live state diverges or a post-commit step fails.
    pub fn run_boundary_v1<S, T, W>(
        &mut self,
        context: Context<'_, '_, S, T, W>,
        host: &mut Host,
        outcome: &CommunityPassOutcomeV1,
    ) -> Result<Vec<Outcome>, Error>
    where
        S: FallbackBoundaryStoreV1 + ?Sized,
        T: PluginTrustPolicyRegistryV1 + ?Sized,
        W: PluginTrustWallSourceV1,
    {
        if matches!(outcome.result, PassResultV1::Committed(_)) {
            self.observations.clear();
        }
        let composition = self.checked(&*context.store, context.registry)?;
        let folded = FoldedV1 {
            revision: composition.state_revision,
            outcomes: Vec::new(),
        };
        let mut entries = composition.entries.iter();
        let folded = entries.try_fold(folded, |folded, effective| {
            self.step(context, host, outcome, effective, folded)
        });
        folded.map(|folded| folded.outcomes)
    }

    /// # Errors
    /// Returns [`Error::NotGranted`] without the activation grant, derivation errors,
    /// [`Error::UnknownEntry`], [`Error::InvalidTarget`], [`Error::NoObservation`],
    /// [`Error::TriggerNotDeclared`], [`Error::StoreUnavailable`], or commit invariant faults.
    pub fn owner_activate_v1<S, T, W>(
        &mut self,
        context: Context<'_, '_, S, T, W>,
        host: &mut Host,
        grants: &FallbackHostGrantsV1,
        entry_key: &str,
        target: &ImplementationKeyV1,
    ) -> Result<Outcome, Error>
    where
        S: FallbackBoundaryStoreV1 + ?Sized,
        T: PluginTrustPolicyRegistryV1 + ?Sized,
        W: PluginTrustWallSourceV1,
    {
        if !grants.holds(COMPOSITION_FALLBACK_ACTIVATE_GRANT_V1) {
            return Err(Error::NotGranted);
        }
        let composition = self.checked(&*context.store, context.registry)?;
        let effective = composition.entry(entry_key).ok_or(Error::UnknownEntry)?;
        let position = target_position(effective, target)?;
        let trigger = self.owner_trigger(&*context.store, effective, position);
        let revision = composition.state_revision;
        trigger.and_then(|trigger| {
            let pin = effective.chain()[position];
            let attempt = self.attempt(context, host, effective, pin, position > 0);
            self.settle(context, host, effective, attempt, trigger, revision)
        })
    }

    fn owner_trigger<S: FallbackBoundaryStoreV1 + ?Sized>(
        &self,
        store: &S,
        effective: &FallbackEffectiveEntryV1,
        position: usize,
    ) -> Result<TriggerV1, Error> {
        if position == 0 {
            self.returning(store, effective)
        } else {
            self.observed(effective)
        }
    }

    fn checked<S: FallbackBoundaryStoreV1 + ?Sized>(
        &mut self,
        store: &S,
        registry: &PluginRegistry,
    ) -> Result<FallbackEffectiveCompositionV1, Error> {
        if self.faulted {
            return Err(Error::Faulted);
        }
        let composition = effective_composition_v1(store, &self.scope, self.target.timeline)?;
        let plugins = registry.composition().plugins;
        let live = composition
            .entries
            .iter()
            .all(|effective| self.runs(&plugins, effective));
        self.faulted = !live;
        live.then_some(composition).ok_or(LIVE_DIVERGED)
    }

    fn runs(&self, plugins: &[RegisteredPlugin], effective: &FallbackEffectiveEntryV1) -> bool {
        let bound = self.binding(effective.entry.entry_key());
        let registered = bound.and_then(|id| plugins.iter().find(|plugin| plugin.id == id));
        registered.is_some_and(|plugin| {
            let pin = plugin.pin.as_ref();
            enforce_required_plugin_v1(&plugin.version, pin, &effective.effective).is_ok()
        })
    }

    fn observe(
        &self,
        effective: &FallbackEffectiveEntryV1,
        outcome: &CommunityPassOutcomeV1,
    ) -> Option<ObservationV1> {
        let bound = self.binding(effective.entry.entry_key());
        let cause = bound.and_then(|plugin| fallback_trigger_cause_v1(outcome, plugin));
        let code = cause.and_then(classify_fallback_trigger_v1);
        let digest = effective.effective.implementation().digest();
        cause.zip(code).map(|(cause, code)| ObservationV1 {
            effective: digest,
            cause,
            code,
        })
    }

    fn step<S, T, W>(
        &mut self,
        context: Context<'_, '_, S, T, W>,
        host: &mut Host,
        outcome: &CommunityPassOutcomeV1,
        effective: &FallbackEffectiveEntryV1,
        folded: FoldedV1,
    ) -> Result<FoldedV1, Error>
    where
        S: FallbackBoundaryStoreV1 + ?Sized,
        T: PluginTrustPolicyRegistryV1 + ?Sized,
        W: PluginTrustWallSourceV1,
    {
        match self.observe(effective, outcome) {
            None => Ok(folded),
            Some(observation) => {
                let key = effective.entry.entry_key().to_owned();
                self.observations.insert(key, observation);
                let revision = folded.revision;
                let reaction = self.react(context, host, effective, observation, revision);
                reaction.map(|reaction| folded.push(reaction))
            }
        }
    }

    fn react<S, T, W>(
        &mut self,
        context: Context<'_, '_, S, T, W>,
        host: &mut Host,
        effective: &FallbackEffectiveEntryV1,
        observation: ObservationV1,
        revision: u64,
    ) -> Result<Option<Outcome>, Error>
    where
        S: FallbackBoundaryStoreV1 + ?Sized,
        T: PluginTrustPolicyRegistryV1 + ?Sized,
        W: PluginTrustWallSourceV1,
    {
        let entry = &effective.entry;
        if !entry.triggers().contains(&observation.code) {
            return Ok(None);
        }
        if entry.activation_mode() == FallbackActivationModeV1::Manual {
            return Ok(Some(Outcome::AwaitingOwner {
                entry_key: entry.entry_key().to_owned(),
                code: observation.code,
            }));
        }
        let trigger = TriggerV1 {
            code: observation.code,
            basis: observation.cause.basis(Origin::Automatic),
        };
        self.advance(context, host, effective, trigger, revision)
            .map(Some)
    }

    fn advance<S, T, W>(
        &mut self,
        context: Context<'_, '_, S, T, W>,
        host: &mut Host,
        effective: &FallbackEffectiveEntryV1,
        trigger: TriggerV1,
        revision: u64,
    ) -> Result<Outcome, Error>
    where
        S: FallbackBoundaryStoreV1 + ?Sized,
        T: PluginTrustPolicyRegistryV1 + ?Sized,
        W: PluginTrustWallSourceV1,
    {
        let start = usize::from(effective.chain_position) + 1;
        let mut skipped = Vec::new();
        for pin in effective.chain().into_iter().skip(start) {
            match self.attempt(context, host, effective, pin, true) {
                Ok((swap, _)) => {
                    let commit = CommitV1 {
                        effective,
                        pin,
                        trigger,
                        skipped,
                        revision,
                    };
                    return self.commit_and_swap(context, host, swap, commit);
                }
                Err((reason, _)) => skipped.push(skip_of(pin, reason)),
            }
        }
        Ok(Outcome::Exhausted {
            entry_key: effective.entry.entry_key().to_owned(),
            skipped,
        })
    }

    fn settle<S, T, W>(
        &mut self,
        context: Context<'_, '_, S, T, W>,
        host: &mut Host,
        effective: &FallbackEffectiveEntryV1,
        attempt: AttemptV1<'_>,
        trigger: TriggerV1,
        revision: u64,
    ) -> Result<Outcome, Error>
    where
        S: FallbackBoundaryStoreV1 + ?Sized,
        T: PluginTrustPolicyRegistryV1 + ?Sized,
        W: PluginTrustWallSourceV1,
    {
        match attempt {
            Ok((swap, pin)) => {
                let commit = CommitV1 {
                    effective,
                    pin,
                    trigger,
                    skipped: Vec::new(),
                    revision,
                };
                self.commit_and_swap(context, host, swap, commit)
            }
            Err((reason, pin)) => Ok(Outcome::Exhausted {
                entry_key: effective.entry.entry_key().to_owned(),
                skipped: vec![skip_of(pin, reason)],
            }),
        }
    }

    fn attempt<'p, S, T, W>(
        &self,
        context: Context<'_, '_, S, T, W>,
        host: &Host,
        effective: &FallbackEffectiveEntryV1,
        pin: &'p CompositionPinV1,
        verify_facts: bool,
    ) -> AttemptV1<'p>
    where
        S: FallbackBoundaryStoreV1 + ?Sized,
        T: PluginTrustPolicyRegistryV1 + ?Sized,
        W: PluginTrustWallSourceV1,
    {
        let entry_key = effective.entry.entry_key();
        let replacing = self.binding(entry_key);
        let built = build_in(context, entry_key, pin, replacing, verify_facts);
        let built = built.map_err(|refusal| refusal.reason);
        let timeline = self.target.timeline;
        let swap = built.and_then(|built| {
            validate_swap(
                context.registry,
                host,
                &*context.store,
                timeline,
                pin,
                built,
            )
        });
        swap.map(|swap| (swap, pin)).map_err(|reason| (reason, pin))
    }

    fn commit_and_swap<S, T, W>(
        &mut self,
        context: Context<'_, '_, S, T, W>,
        host: &mut Host,
        swap: SwapV1,
        commit: CommitV1<'_>,
    ) -> Result<Outcome, Error>
    where
        S: FallbackBoundaryStoreV1 + ?Sized,
        T: ?Sized,
    {
        let request = commit.request(self, swap.prefix.head, context.tick);
        let committed = commit_activation(&mut *context.store, &request);
        committed.map_or_else(Ok, |row| self.activated(context, host, swap, request, row))
    }

    fn activated<S, T, W>(
        &mut self,
        context: Context<'_, '_, S, T, W>,
        host: &mut Host,
        swap: SwapV1,
        request: FallbackActivateRequestV1,
        row: FallbackLedgerRowV1,
    ) -> Result<Outcome, Error>
    where
        S: FallbackBoundaryStoreV1 + ?Sized,
        T: ?Sized,
    {
        self.faulted = true;
        let candidate = swap.built.prepared.plugin_id();
        let timeline = self.target.timeline;
        let event = activation_event(&*context.store, timeline, &row, &request);
        let applied = event.and_then(|event| apply(context.registry, host, swap, event));
        self.faulted = applied.is_none();
        let activated = applied.map(|()| {
            let FallbackActivateRequestV1 {
                entry_key,
                to,
                skipped,
                ..
            } = request;
            self.observations.remove(&entry_key);
            self.bindings.insert(entry_key.clone(), candidate);
            Outcome::Activated {
                entry_key,
                to: Box::new(to),
                skipped,
                row: Box::new(row),
            }
        });
        activated.ok_or(SWAP_FAILED)
    }

    fn observed(&self, effective: &FallbackEffectiveEntryV1) -> Result<TriggerV1, Error> {
        let digest = effective.effective.implementation().digest();
        let observation = self
            .observations
            .get(effective.entry.entry_key())
            .filter(|observation| observation.effective == digest)
            .ok_or(Error::NoObservation)?;
        let trigger = TriggerV1 {
            code: observation.code,
            basis: observation.cause.basis(Origin::Owner),
        };
        let declared = effective.entry.triggers().contains(&observation.code);
        declared.then_some(trigger).ok_or(Error::TriggerNotDeclared)
    }

    fn returning<S: FallbackBoundaryStoreV1 + ?Sized>(
        &self,
        store: &S,
        effective: &FallbackEffectiveEntryV1,
    ) -> Result<TriggerV1, Error> {
        let closing = effective.tenure_ordinal.saturating_sub(1);
        let key = effective.entry.entry_key();
        let events = store.read(self.target.timeline, SeqRange::all());
        let events = events.or(Err(Error::StoreUnavailable));
        let payload = events.and_then(|events| {
            let opening = opening_activation(&events, &self.scope, key, closing);
            opening.ok_or(TENURE_UNRESOLVED)
        });
        payload.map(|payload| {
            let input = payload.as_input();
            TriggerV1 {
                code: input.trigger_code,
                basis: FallbackTriggerBasisV1 {
                    cause: input.trigger_basis.cause,
                    origin: Origin::Owner,
                },
            }
        })
    }
}

struct CommitV1<'e> {
    effective: &'e FallbackEffectiveEntryV1,
    pin: &'e CompositionPinV1,
    trigger: TriggerV1,
    skipped: Vec<FallbackSkippedCandidateV1>,
    revision: u64,
}

impl CommitV1<'_> {
    fn request(
        self,
        boundary: &CompositionBoundaryV1,
        head: Seq,
        tick: u64,
    ) -> FallbackActivateRequestV1 {
        FallbackActivateRequestV1 {
            scope: boundary.scope.clone(),
            target: boundary.target,
            expected_state_revision: self.revision,
            expected_logical_head: head,
            entry_key: self.effective.entry.entry_key().to_owned(),
            closing_tenure_ordinal: self.effective.tenure_ordinal,
            from: self.effective.effective.implementation().clone(),
            to: self.pin.implementation().clone(),
            trigger_code: self.trigger.code,
            trigger_basis: self.trigger.basis,
            skipped: self.skipped,
            tick,
        }
    }
}

fn target_position(
    effective: &FallbackEffectiveEntryV1,
    target: &ImplementationKeyV1,
) -> Result<usize, Error> {
    let current = usize::from(effective.chain_position);
    let position = effective
        .chain()
        .iter()
        .position(|pin| pin.implementation() == target);
    position
        .filter(|position| *position != current)
        .ok_or(Error::InvalidTarget)
}

fn validate_swap<S: FallbackBoundaryStoreV1 + ?Sized>(
    registry: &mut PluginRegistry,
    host: &Host,
    store: &S,
    timeline: TimelineId,
    pin: &CompositionPinV1,
    built: BuiltV1,
) -> Result<SwapV1, Skip> {
    let prepared = &built.prepared;
    let bound = enforce_required_plugin_v1(prepared.version(), prepared.pin(), pin).is_ok();
    let index = prepared
        .replacing()
        .and_then(|primary| host.member_index(primary))
        .filter(|_| bound);
    let prefix = checked_prefix(read_prefix(store, timeline));
    let checked = index
        .ok_or(Skip::SwapRefused)
        .and_then(|index| prefix.map(|prefix| (index, prefix)));
    let (index, prefix) = checked?;
    registry
        .validate_swap_v1(&built.prepared)
        .or(Err(Skip::SwapRefused))?;
    Ok(SwapV1 {
        built,
        index,
        prefix,
    })
}

pub(super) fn checked_prefix(
    read: Result<PrefixV1, pos_core::CoreError>,
) -> Result<PrefixV1, Skip> {
    let valid = |prefix: &PrefixV1| {
        PluginRegistry::validate_recovery_prefix_v1(&prefix.segments, &prefix.events).is_ok()
    };
    read.ok().filter(valid).ok_or(Skip::SwapRefused)
}

pub(super) fn commit_activation<S: FallbackBoundaryStoreV1 + ?Sized>(
    store: &mut S,
    request: &FallbackActivateRequestV1,
) -> Result<FallbackLedgerRowV1, Outcome> {
    let committed = store.activate(request);
    let committed = committed
        .map(|receipt| receipt.row().clone())
        .or_else(|error| adopt(&*store, request, error));
    committed.map_err(|error| Outcome::NotCommitted {
        entry_key: request.entry_key.clone(),
        error,
    })
}

fn adopt<S: FallbackBoundaryStoreV1 + ?Sized>(
    store: &S,
    request: &FallbackActivateRequestV1,
    error: CompositionFallbackRegistryErrorV1,
) -> Result<FallbackLedgerRowV1, CompositionFallbackRegistryErrorV1> {
    let timeline = request.target.timeline;
    let (key, closing) = (&request.entry_key, request.closing_tenure_ordinal);
    let found = store.lookup_activation(&request.scope, timeline, key, closing);
    let unknown = error == CompositionFallbackRegistryErrorV1::StorageIndeterminate;
    found.ok().flatten().filter(|_| unknown).ok_or(error)
}

fn read_event<S: FallbackBoundaryStoreV1 + ?Sized>(
    store: &S,
    timeline: TimelineId,
    row: &FallbackLedgerRowV1,
) -> Option<Event> {
    let identity = row.event();
    let events = store
        .read(timeline, SeqRange::from_seq(identity.seq()))
        .ok();
    let mut events = events.into_iter().flatten();
    events.find(|event| event.id == identity.event_id())
}

fn decoded_activation(event: &Event) -> Option<FallbackActivatedPayloadV1> {
    FallbackActivatedPayloadV1::from_canonical_cbor(event.payload.as_slice()).ok()
}

fn opening_activation(
    events: &[Event],
    scope: &str,
    entry_key: &str,
    closing: u64,
) -> Option<FallbackActivatedPayloadV1> {
    let activations = activation_events(events);
    let mut payloads = activations.filter_map(decoded_activation);
    payloads.find(|payload| {
        let input = payload.as_input();
        let opened = input.entry_key == entry_key && input.closing_tenure_ordinal == closing;
        input.scope == scope && opened
    })
}

fn activation_event<S: FallbackBoundaryStoreV1 + ?Sized>(
    store: &S,
    timeline: TimelineId,
    row: &FallbackLedgerRowV1,
    request: &FallbackActivateRequestV1,
) -> Option<Event> {
    let event = read_event(store, timeline, row);
    event.filter(|event| {
        decoded_activation(event).is_some_and(|payload| {
            let input = payload.as_input();
            input.entry_key == request.entry_key && input.to == request.to
        })
    })
}

fn apply(
    registry: &mut PluginRegistry,
    host: &mut Host,
    swap: SwapV1,
    activation: Event,
) -> Option<()> {
    let SwapV1 {
        built,
        index,
        prefix,
    } = swap;
    let BuiltV1 { prepared, member } = built;
    let candidate = prepared.plugin_id();
    let prefix = prefix.extended(activation);
    let (segments, events) = (&prefix.segments, &prefix.events);
    registry
        .swap_entry_v1(prepared)
        .ok()
        .and_then(|()| host.replace_member(index, member).ok())
        .and_then(|_primary| {
            let restored = registry.restore_entry_from_history_v1(candidate, segments, events);
            restored.ok()
        })
}

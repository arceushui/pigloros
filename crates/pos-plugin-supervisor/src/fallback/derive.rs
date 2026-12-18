use pos_core::{
    CompositionPinV1, CoreError, DomainFallbackPolicyV1, Event, FallbackEntryV1, Hash, Seq,
    SeqRange, TimelineId, TimelineMeta,
};
use pos_runtime::TimelineHistorySegment;
use pos_store::composition_fallback_registry::{
    derived_fallback_state_v1, FallbackRegistryStateV1,
};

use super::{FallbackBoundaryErrorV1 as Error, FallbackBoundaryStoreV1};

const POLICY_NOT_RETAINED: Error = Error::InvariantFault("the current policy is not retained");
const POLICY_UNREADABLE: Error = Error::InvariantFault("the current policy does not decode");
const ENTRY_DIVERGED: Error = Error::InvariantFault("an entry's state diverges from the policy");

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FallbackEffectiveEntryV1 {
    pub entry: FallbackEntryV1,
    pub tenure_ordinal: u64,
    pub chain_position: u8,
    pub effective: CompositionPinV1,
}

impl FallbackEffectiveEntryV1 {
    #[must_use]
    pub fn chain(&self) -> Vec<&CompositionPinV1> {
        std::iter::once(self.entry.primary())
            .chain(self.entry.candidates())
            .collect()
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct FallbackEffectiveCompositionV1 {
    pub state_revision: u64,
    pub entries: Vec<FallbackEffectiveEntryV1>,
}

impl FallbackEffectiveCompositionV1 {
    #[must_use]
    pub fn entry(&self, entry_key: &str) -> Option<&FallbackEffectiveEntryV1> {
        self.entries
            .iter()
            .find(|effective| effective.entry.entry_key() == entry_key)
    }
}

/// # Errors
/// Returns [`FallbackBoundaryErrorV1::Registry`](Error::Registry) on a refused read,
/// or an invariant fault if retained policy or entry state diverges.
pub fn effective_composition_v1<S: FallbackBoundaryStoreV1 + ?Sized>(
    store: &S,
    scope: &str,
    timeline: TimelineId,
) -> Result<FallbackEffectiveCompositionV1, Error> {
    let row = store.registry_row(scope, timeline);
    row.map_err(Error::Registry).and_then(|row| {
        row.map_or_else(
            || inherited_composition(store, scope, timeline),
            |row| composition_of(store, row.state()),
        )
    })
}

fn inherited_composition<S: FallbackBoundaryStoreV1 + ?Sized>(
    store: &S,
    scope: &str,
    timeline: TimelineId,
) -> Result<FallbackEffectiveCompositionV1, Error> {
    let state = derived_fallback_state_v1(store, scope, timeline).map_err(Error::Registry);
    state.and_then(|state| match state.policy_digest() {
        None => Ok(FallbackEffectiveCompositionV1::default()),
        Some(_) => composition_of(store, &state),
    })
}

fn composition_of<S: FallbackBoundaryStoreV1 + ?Sized>(
    store: &S,
    state: &FallbackRegistryStateV1,
) -> Result<FallbackEffectiveCompositionV1, Error> {
    let policy = state
        .policy_digest()
        .ok_or(POLICY_NOT_RETAINED)
        .and_then(|digest| retained_policy(store, digest));
    policy.and_then(|policy| {
        let entries = policy.entries().iter();
        let entries = entries.map(|entry| effective_entry(state, entry));
        let entries = entries.collect::<Result<Vec<_>, _>>();
        entries.map(|entries| FallbackEffectiveCompositionV1 {
            state_revision: state.state_revision(),
            entries,
        })
    })
}

fn retained_policy<S: FallbackBoundaryStoreV1 + ?Sized>(
    store: &S,
    digest: Hash,
) -> Result<DomainFallbackPolicyV1, Error> {
    let bytes = store.retained_policy(digest).map_err(Error::Registry);
    let bytes = bytes.and_then(|bytes| bytes.ok_or(POLICY_NOT_RETAINED));
    bytes.and_then(|bytes| decoded(&bytes))
}

fn decoded(bytes: &[u8]) -> Result<DomainFallbackPolicyV1, Error> {
    DomainFallbackPolicyV1::from_canonical_cbor(bytes).or(Err(POLICY_UNREADABLE))
}

fn effective_entry(
    state: &FallbackRegistryStateV1,
    entry: &FallbackEntryV1,
) -> Result<FallbackEffectiveEntryV1, Error> {
    let recorded = state.entries().get(entry.entry_key());
    let effective = recorded.and_then(|recorded| {
        let position = usize::from(recorded.chain_position());
        let listed = std::iter::once(entry.primary())
            .chain(entry.candidates())
            .nth(position);
        let digest = recorded.effective_digest();
        let listed = listed.filter(|pin| pin.implementation().digest() == digest);
        listed.map(|pin| FallbackEffectiveEntryV1 {
            entry: entry.clone(),
            tenure_ordinal: recorded.tenure_ordinal(),
            chain_position: recorded.chain_position(),
            effective: pin.clone(),
        })
    });
    effective.ok_or(ENTRY_DIVERGED)
}

pub(super) struct PrefixV1 {
    pub(super) head: Seq,
    pub(super) segments: Vec<TimelineHistorySegment>,
    pub(super) events: Vec<Event>,
}

impl PrefixV1 {
    pub(super) fn extended(mut self, activation: Event) -> Self {
        let through = activation.seq;
        if let Some(last) = self.segments.pop() {
            let advanced = TimelineHistorySegment::new(last.timeline_id(), through);
            self.segments.push(advanced);
        }
        self.events.push(activation);
        self.head = through;
        self
    }
}

pub(super) fn read_prefix<S: FallbackBoundaryStoreV1 + ?Sized>(
    store: &S,
    timeline: TimelineId,
) -> Result<PrefixV1, CoreError> {
    let head = store.logical_head(timeline);
    let ancestry = pos_core::fork_ancestry(store, timeline);
    let events = store.read(timeline, SeqRange::all());
    head.and_then(|head| {
        ancestry.and_then(|ancestry| {
            events.map(|events| PrefixV1 {
                head,
                segments: segments_of(&ancestry, head),
                events,
            })
        })
    })
}

pub(super) fn segments_of(ancestry: &[TimelineMeta], head: Seq) -> Vec<TimelineHistorySegment> {
    let mut through = head;
    let mut segments = Vec::with_capacity(ancestry.len());
    for meta in ancestry {
        segments.push(TimelineHistorySegment::new(meta.id, through));
        through = meta.fork_point.unzip().1.unwrap_or(Seq::ZERO);
    }
    segments.reverse();
    segments
}

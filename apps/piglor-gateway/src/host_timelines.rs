//! The host Timelines of a Gateway store (ADR-136 §1 and §4a; #1447).
//!
//! A host Timeline is a root that only the host creates, under an identity
//! no client can claim: the Local Principal's Consent Timeline and its
//! authority Timeline, the `decision-previews` Timeline, the
//! `exports` Timeline, the `world-bodies` Timeline, the
//! `counterfactual-requests` Timeline, and the Erasure Host Timeline (ELHT1)
//! once `provision-local-erasure` has recorded the store's erasure store
//! identity. No client route reaches one: a read,
//! a signal or action append and a Fork-admission parent naming one are
//! answered exactly as for a Timeline the store does not hold, and none of
//! them counts against the client root-Timeline ceiling. The
//! `decision-previews`, `exports`, `world-bodies` and `counterfactual-requests`
//! identities are listed whether or not the store holds them yet; none is an
//! ELB1 host Timeline. No erasure fence may name a host Timeline.
//!
//! The set is read once, when the Gateway's executor takes ownership of the
//! host. The erasure store identity is write-once and only
//! `provision-local-erasure` writes it, whose unit conflicts with `serve`,
//! so the set cannot change while the Gateway serves.

use std::collections::BTreeMap;

use pos_core::{fixed_host_timelines, EntityId, ErasureHostErrorV1, TimelineId};
use pos_runtime::ErasureExecutionHostV1;
use ulid::Ulid;

const ACTOR_ROOT_CONTEXT: &str = "pigloros gateway counterfactual results v1";

/// The `counterfactual-results` root Timeline of one actor under one key epoch.
///
/// It is no host Timeline: the actor owns it. Its identity is derived here,
/// outside the counterfactual executor, because every build leaves it out of
/// an export's `events` members. Each epoch of the actor's key has its own
/// root, since an erasure or a lost key closes the older one for good.
#[must_use]
pub fn actor_results_root(actor: Ulid, epoch: u64) -> TimelineId {
    let mut material = [0; 24];
    material[..16].copy_from_slice(&actor.to_bytes());
    material[16..].copy_from_slice(&epoch.to_be_bytes());
    let key = blake3::derive_key(ACTOR_ROOT_CONTEXT, &material);
    let mut id = [0; 16];
    id.copy_from_slice(&key[..16]);
    TimelineId::from_ulid(Ulid::from_bytes(id))
}

/// The results roots of every actor, as the key epochs of one store command
/// give them.
///
/// An actor has one root for each epoch from 1 to the current one, which is
/// the highest epoch of their key rows, or 1 before their first key.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct ResultsRootsV1 {
    epochs: BTreeMap<EntityId, u64>,
}

impl ResultsRootsV1 {
    /// The roots as the store that `host` owns has them now.
    ///
    /// # Errors
    /// Returns the payload-free host error of unreadable key rows.
    pub(crate) fn of_host(host: &mut ErasureExecutionHostV1) -> Result<Self, ErasureHostErrorV1> {
        host.read_sender()
            .and_then(|mut reads| reads.person_key_epochs())
            .map(|epochs| Self { epochs })
    }

    /// The current key epoch of `actor`.
    pub(crate) fn current_epoch(&self, actor: EntityId) -> u64 {
        self.epochs.get(&actor).copied().unwrap_or(1)
    }

    /// The root that new results of `actor` are written to.
    pub(crate) fn current(&self, actor: EntityId) -> TimelineId {
        actor_results_root(actor.inner(), self.current_epoch(actor))
    }

    /// Every root of `actor`, the oldest epoch first.
    pub(crate) fn every(&self, actor: EntityId) -> impl Iterator<Item = TimelineId> + use<> {
        (1..=self.current_epoch(actor)).map(move |epoch| actor_results_root(actor.inner(), epoch))
    }

    /// Whether `timeline` is a results root of `actor`, of any epoch up to
    /// the current one.
    pub(crate) fn is_results_root(&self, actor: EntityId, timeline: TimelineId) -> bool {
        self.every(actor).any(|root| root == timeline)
    }
}

/// The host Timelines of one store.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct HostTimelinesV1 {
    /// The Erasure Host Timeline, once the store records its identity.
    erasure_host: Option<TimelineId>,
}

impl HostTimelinesV1 {
    /// The host Timelines of a store whose Erasure Host Timeline is
    /// `erasure_host`, if it records one.
    pub(crate) const fn new(erasure_host: Option<TimelineId>) -> Self {
        Self { erasure_host }
    }

    /// The host Timelines of the store `host` owns.
    ///
    /// # Errors
    /// Returns the payload-free host error of an unreadable erasure store
    /// identity.
    pub(crate) fn of_host(host: &mut ErasureExecutionHostV1) -> Result<Self, ErasureHostErrorV1> {
        host.read_sender()
            .and_then(|mut reads| reads.local_erasure_host_timeline())
            .map(Self::new)
    }

    /// Every host Timeline identity, each once.
    pub(crate) fn roots(self) -> Vec<TimelineId> {
        fixed_host_timelines()
            .into_iter()
            .chain(self.erasure_host)
            .collect()
    }

    /// Whether `timeline` is a host Timeline.
    pub(crate) fn contains(self, timeline: TimelineId) -> bool {
        self.roots().contains(&timeline)
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use super::{actor_results_root, HostTimelinesV1, ResultsRootsV1};
    use pos_core::{EntityId, TimelineId};

    /// Every listed root is a host Timeline and nothing else is, with and
    /// without an Erasure Host Timeline.
    #[test]
    fn contains_exactly_the_listed_roots() {
        let erasure_host = TimelineId::new();
        for (host_timelines, count) in [
            (HostTimelinesV1::new(None), 6),
            (HostTimelinesV1::new(Some(erasure_host)), 7),
        ] {
            let roots = host_timelines.roots();
            assert_eq!(roots.len(), count);
            assert!(roots.iter().all(|root| host_timelines.contains(*root)));
            assert!(!host_timelines.contains(TimelineId::new()));
        }
        assert!(!HostTimelinesV1::new(None).contains(erasure_host));
    }

    /// An actor has one root for each epoch from 1 to the current one, each
    /// its own, and no other Timeline or actor shares it.
    #[test]
    fn every_epoch_up_to_the_current_one_has_its_own_root() {
        let (actor, other) = (EntityId::new(), EntityId::new());
        let roots = ResultsRootsV1 {
            epochs: BTreeMap::from([(actor, 3)]),
        };
        let expected = [1, 2, 3].map(|epoch| actor_results_root(actor.inner(), epoch));
        assert_eq!(expected.into_iter().collect::<BTreeSet<_>>().len(), 3);
        assert_eq!(roots.current_epoch(actor), 3);
        assert_eq!(roots.current(actor), expected[2]);
        assert_eq!(roots.every(actor).collect::<Vec<_>>(), expected);
        assert!(expected
            .iter()
            .all(|root| roots.is_results_root(actor, *root)));
        assert!(!roots.is_results_root(actor, actor_results_root(actor.inner(), 4)));
        assert!(!roots.is_results_root(actor, TimelineId::new()));
        assert!(!roots.is_results_root(other, expected[0]));
    }

    /// Before the first key an actor has the root of epoch 1 alone.
    #[test]
    fn an_actor_without_a_key_has_the_first_epoch_root() {
        let actor = EntityId::new();
        let roots = ResultsRootsV1::default();
        assert_eq!(roots.current(actor), actor_results_root(actor.inner(), 1));
        assert_eq!(roots.every(actor).count(), 1);
    }
}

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

use pos_core::{fixed_host_timelines, ErasureHostErrorV1, TimelineId};
use pos_runtime::ErasureExecutionHostV1;
use ulid::Ulid;

const ACTOR_ROOT_CONTEXT: &str = "pigloros gateway counterfactual results v1";

/// The `counterfactual-results` root Timeline of one actor.
///
/// It is no host Timeline: the actor owns it. Its identity is derived here,
/// outside the counterfactual executor, because every build leaves it out of
/// an export's `events` members.
#[must_use]
pub fn actor_results_root(actor: Ulid) -> TimelineId {
    let key = blake3::derive_key(ACTOR_ROOT_CONTEXT, &actor.to_bytes());
    let mut id = [0; 16];
    id.copy_from_slice(&key[..16]);
    TimelineId::from_ulid(Ulid::from_bytes(id))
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
    use super::HostTimelinesV1;
    use pos_core::TimelineId;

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
}

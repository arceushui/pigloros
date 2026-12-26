//! The in-memory set of counterfactual Timelines and its startup rebuild.
//!
//! The set holds every actor's results root and every counterfactual Fork
//! Timeline, with the map from a claim member to its Fork Timeline. The
//! rebuild looks up the stored Fork admission receipt of every member of every
//! claim, so a child stays in the set after an erasure and a restart.

use std::collections::{BTreeMap, BTreeSet};

use pos_core::{ErasureReferenceV1, TimelineId};
use ulid::Ulid;

use super::records::{fork_operation, truncated, ClaimRecordV1, MAX_MEMBERS};

const ACTOR_ROOT_CONTEXT: &str = "pigloros gateway counterfactual results v1";

/// The `counterfactual-results` root Timeline of one actor.
#[must_use]
pub fn actor_results_root(actor: Ulid) -> TimelineId {
    let key = blake3::derive_key(ACTOR_ROOT_CONTEXT, &actor.to_bytes());
    TimelineId::from_ulid(Ulid::from_bytes(truncated(key)))
}

/// One stored claim as the startup rebuild reads it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RebuildClaimV1 {
    claim_event_id: Ulid,
    actor: Option<Ulid>,
    members: u8,
}

impl RebuildClaimV1 {
    /// A claim that decoded: its actor root and every member count.
    #[must_use]
    pub const fn readable(claim_event_id: Ulid, record: &ClaimRecordV1) -> Self {
        Self {
            claim_event_id,
            actor: Some(record.actor_entity_id),
            members: record.member_count,
        }
    }

    /// A claim that did not decode: every possible member is looked up.
    #[must_use]
    pub const fn corrupt(claim_event_id: Ulid) -> Self {
        Self {
            claim_event_id,
            actor: None,
            members: MAX_MEMBERS,
        }
    }
}

/// Every Timeline a client route must treat as host-owned.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CounterfactualTimelinesV1 {
    actor_roots: BTreeSet<TimelineId>,
    members: BTreeMap<(Ulid, u8), TimelineId>,
    // Indexed by id so a client route answers in logarithmic time.
    children: BTreeSet<TimelineId>,
}

impl CounterfactualTimelinesV1 {
    /// Rebuild the set from every stored claim and the receipt lookup.
    ///
    /// # Errors
    /// The first lookup error, which refuses startup.
    pub fn rebuild<E>(
        claims: impl IntoIterator<Item = RebuildClaimV1>,
        mut lookup: impl FnMut(ErasureReferenceV1) -> Result<Option<TimelineId>, E>,
    ) -> Result<Self, E> {
        let mut set = Self::default();
        for claim in claims {
            set.absorb(claim, &mut lookup)?;
        }
        Ok(set)
    }

    fn absorb<E>(
        &mut self,
        claim: RebuildClaimV1,
        lookup: &mut impl FnMut(ErasureReferenceV1) -> Result<Option<TimelineId>, E>,
    ) -> Result<(), E> {
        if let Some(actor) = claim.actor {
            self.insert_actor(actor);
        }
        for member in 0..claim.members {
            let operation =
                ErasureReferenceV1::from_digest(fork_operation(claim.claim_event_id, member));
            if let Some(child) = lookup(operation)? {
                self.insert_member(claim.claim_event_id, member, child);
            }
        }
        Ok(())
    }

    /// Add the results root of `actor`.
    pub fn insert_actor(&mut self, actor: Ulid) {
        self.actor_roots.insert(actor_results_root(actor));
    }

    /// Add the Fork Timeline of one claim member.
    pub fn insert_member(&mut self, claim_event_id: Ulid, member: u8, child: TimelineId) {
        self.members.insert((claim_event_id, member), child);
        self.children.insert(child);
    }

    /// The Fork Timeline of one claim member, once it exists.
    #[must_use]
    pub fn member(&self, claim_event_id: Ulid, member: u8) -> Option<TimelineId> {
        self.members.get(&(claim_event_id, member)).copied()
    }

    /// The claim member whose Fork Timeline `child` is.
    #[must_use]
    pub fn claim_of(&self, child: TimelineId) -> Option<(Ulid, u8)> {
        self.members
            .iter()
            .find(|(_, member)| **member == child)
            .map(|(claim_member, _)| *claim_member)
    }

    /// Whether `timeline` is a recorded results root or Fork Timeline.
    #[must_use]
    pub fn contains(&self, timeline: TimelineId) -> bool {
        self.actor_roots.contains(&timeline) || self.children.contains(&timeline)
    }

    /// Whether `timeline` is in the set or is the derived root of `actor`.
    #[must_use]
    pub fn contains_for_actor(&self, timeline: TimelineId, actor: Ulid) -> bool {
        timeline == actor_results_root(actor) || self.contains(timeline)
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;

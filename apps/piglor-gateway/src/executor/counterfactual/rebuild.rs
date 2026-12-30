//! The startup classification of the host `counterfactual-requests` Timeline.
//!
//! One pass over the Events in Timeline order finds every claim Event, each
//! claim's first marker and every stray Event. A claim Event is an Event of
//! the claim type, decoded or not. A claim's first marker is the first marker
//! Event after it whose cause is that claim. Every other Event is a stray: a
//! later marker of the same claim, a marker with no cause or a cause that is
//! no earlier claim, or an Event of any other type.

use std::collections::BTreeMap;

use pos_core::Event;
use ulid::Ulid;

use super::{
    host::{REQUEST_EVENT_TYPE, TERMINAL_EVENT_TYPE},
    quota::CounterfactualQuotaV1,
    records::{is_replay_claim, replay::ReplayClaimRecordV1, ClaimRecordV1},
    timelines::RebuildClaimV1,
};

/// How a claim Event reads.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HostClaimV1 {
    /// A Fork or Ensemble claim that decoded.
    Readable(Box<ClaimRecordV1>),
    /// A claim that did not decode.
    Corrupt,
    /// A Replay claim, with its record when it decodes.
    Replay(Option<Box<ReplayClaimRecordV1>>),
}

/// One claim Event and its first marker.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClassifiedClaimV1 {
    /// The claim Event.
    pub claim_event_id: Ulid,
    /// How the claim reads.
    pub claim: HostClaimV1,
    /// The Event ID of the claim's first marker, if it has one.
    pub marker: Option<Ulid>,
}

/// Every claim and stray Event of the host Timeline.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HostClassificationV1 {
    /// The claims in Timeline order.
    pub claims: Vec<ClassifiedClaimV1>,
    /// The stray Events in Timeline order.
    pub strays: Vec<Ulid>,
}

fn read_claim(payload: &[u8]) -> HostClaimV1 {
    match ClaimRecordV1::from_payload(payload) {
        Ok(record) => HostClaimV1::Readable(Box::new(record)),
        Err(_) if is_replay_claim(payload) => read_replay_claim(payload),
        Err(_) => HostClaimV1::Corrupt,
    }
}

fn read_replay_claim(payload: &[u8]) -> HostClaimV1 {
    HostClaimV1::Replay(
        ReplayClaimRecordV1::from_payload(payload)
            .ok()
            .map(Box::new),
    )
}

/// Count a claim that has no member to restore.
fn restore_unrun(
    quota: &mut CounterfactualQuotaV1,
    claim_event_id: Ulid,
    claim: &HostClaimV1,
    marked: bool,
) {
    match claim {
        HostClaimV1::Replay(Some(record)) => {
            quota.restore_replay(claim_event_id, record, marked);
        }
        _ => {
            quota.restore_corrupt(claim_event_id);
        }
    }
}

fn rebuild_claim(claim: &ClassifiedClaimV1) -> Option<RebuildClaimV1> {
    match &claim.claim {
        HostClaimV1::Readable(record) => {
            Some(RebuildClaimV1::readable(claim.claim_event_id, record))
        }
        HostClaimV1::Corrupt => Some(RebuildClaimV1::corrupt(claim.claim_event_id)),
        HostClaimV1::Replay(_) => None,
    }
}

impl HostClassificationV1 {
    /// Classify `events`, which must be in Timeline order.
    #[must_use]
    pub fn of<'a>(events: impl IntoIterator<Item = &'a Event>) -> Self {
        let mut classified = Self::default();
        let mut positions = BTreeMap::new();
        for event in events {
            classified.absorb(event, &mut positions);
        }
        classified
    }

    fn absorb(&mut self, event: &Event, positions: &mut BTreeMap<Ulid, usize>) {
        let id = event.id.inner();
        match event.event_type.as_str() {
            REQUEST_EVENT_TYPE => {
                positions.insert(id, self.claims.len());
                self.claims.push(ClassifiedClaimV1 {
                    claim_event_id: id,
                    claim: read_claim(event.payload.as_slice()),
                    marker: None,
                });
            }
            TERMINAL_EVENT_TYPE => self.absorb_marker(event, positions),
            _ => self.strays.push(id),
        }
    }

    fn absorb_marker(&mut self, event: &Event, positions: &BTreeMap<Ulid, usize>) {
        let id = event.id.inner();
        let position = event
            .causation_id
            .and_then(|cause| positions.get(&cause.inner()).copied());
        let open = position
            .and_then(|at| self.claims.get_mut(at))
            .filter(|claim| claim.marker.is_none());
        if let Some(claim) = open {
            claim.marker = Some(id);
            return;
        }
        self.strays.push(id);
    }

    /// The Event ID of the first marker of `claim_event_id`, if it has one.
    #[must_use]
    pub fn marker_of(&self, claim_event_id: Ulid) -> Option<Ulid> {
        self.claims
            .iter()
            .find(|claim| claim.claim_event_id == claim_event_id)
            .and_then(|claim| claim.marker)
    }

    /// The claims the Timelines set rebuilds from; a Replay claim has no member.
    #[must_use]
    pub fn rebuild_claims(&self) -> Vec<RebuildClaimV1> {
        self.claims.iter().filter_map(rebuild_claim).collect()
    }

    /// The corrupt claims that have no marker yet, which the worker must end.
    #[must_use]
    pub fn unended_corrupt(&self) -> Vec<Ulid> {
        self.claims
            .iter()
            .filter(|claim| matches!(claim.claim, HostClaimV1::Corrupt) && claim.marker.is_none())
            .map(|claim| claim.claim_event_id)
            .collect()
    }

    /// Record every claim and stray Event in `quota`.
    ///
    /// `ended_members` runs only for a readable claim without a marker and
    /// answers the members that already wrote a result.
    ///
    /// # Errors
    /// The first error of `ended_members`.
    pub fn restore<E>(
        &self,
        quota: &mut CounterfactualQuotaV1,
        mut ended_members: impl FnMut(Ulid, &ClaimRecordV1) -> Result<Vec<u8>, E>,
    ) -> Result<(), E> {
        for claim in &self.claims {
            claim.restore(quota, &mut ended_members)?;
        }
        for stray in &self.strays {
            quota.restore_stray(*stray);
        }
        Ok(())
    }
}

impl ClassifiedClaimV1 {
    fn restore<E>(
        &self,
        quota: &mut CounterfactualQuotaV1,
        ended_members: &mut impl FnMut(Ulid, &ClaimRecordV1) -> Result<Vec<u8>, E>,
    ) -> Result<(), E> {
        match &self.claim {
            HostClaimV1::Readable(record) => {
                let ended = self.ended_members(record, ended_members)?;
                quota.restore_claim(self.claim_event_id, record, &ended, self.marker.is_some());
            }
            unrun => restore_unrun(quota, self.claim_event_id, unrun, self.marker.is_some()),
        }
        Ok(())
    }

    fn ended_members<E>(
        &self,
        record: &ClaimRecordV1,
        ended_members: &mut impl FnMut(Ulid, &ClaimRecordV1) -> Result<Vec<u8>, E>,
    ) -> Result<Vec<u8>, E> {
        if self.marker.is_some() {
            return Ok(Vec::new());
        }
        ended_members(self.claim_event_id, record)
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;

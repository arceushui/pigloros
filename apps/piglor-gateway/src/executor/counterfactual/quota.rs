//! The resource accounting of counterfactual requests.
//!
//! One ledger holds, per Principal, the in-flight requests and the fixed
//! per-minute window, and, per claim, the members that have not yet ended.
//! The running-member quota and the actor-root reservation are both sums over
//! those open members, so a claim that ends frees both at once. A claim with a
//! terminal marker holds no open member, and a claim that did not decode holds
//! none and no owner, yet still fills the host Timeline.

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use ulid::Ulid;

use super::records::{replay::ReplayClaimRecordV1, ClaimRecordV1};

const WINDOW: Duration = Duration::from_mins(1);

/// The bounds a counterfactual request runs under.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QuotaLimitsV1 {
    /// The most create requests of one Principal in flight.
    pub in_flight: usize,
    /// The most new claims of one Principal per window.
    pub per_minute: u32,
    /// The most members of one Principal running at once.
    pub running: u64,
    /// The most claims on the host Timeline.
    pub requests: usize,
}

impl QuotaLimitsV1 {
    /// The served limits.
    pub const SERVED: Self = Self {
        in_flight: 4,
        per_minute: 32,
        running: 16,
        requests: 5_000,
    };
}

/// The bound a request ran into.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuotaRefusalV1 {
    /// Too many requests of the Principal are in flight.
    InFlight,
    /// The Principal's window is full; it reopens after `retry_after`.
    PerMinute {
        /// The time left in the window.
        retry_after: Duration,
    },
    /// Too many members of the Principal are running.
    Running,
    /// The host Timeline holds as many claims as it may.
    HostCeiling,
    /// The store has no room for another root Timeline.
    RootTimelines,
    /// The actor root has no room for the request and its unwritten results.
    ActorRoot,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct OpenClaim {
    principal: Ulid,
    actor: Ulid,
    open: u64,
    /// Whether an Ensemble's result Event is still to be written.
    result_due: bool,
}

impl OpenClaim {
    fn open_members(&self) -> u64 {
        u64::from(self.open.count_ones())
    }

    /// The Events that the claim has yet to write to its actor root.
    fn unwritten_events(&self) -> u64 {
        self.open_members() + u64::from(self.result_due)
    }
}

fn member_bit(member: u8) -> u64 {
    1_u64.checked_shl(u32::from(member)).unwrap_or(0)
}

fn counted_members(members: u8) -> u64 {
    u64::from(all_members(members).count_ones())
}

fn all_members(members: u8) -> u64 {
    1_u64
        .checked_shl(u32::from(members))
        .map_or(u64::MAX, |bit| bit - 1)
}

fn is_live(opened: Instant, now: Instant) -> bool {
    now < opened + WINDOW
}

/// The ledger of in-flight requests, windows and open members.
///
/// Checks never change it; only the recording calls do.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CounterfactualQuotaV1 {
    limits: QuotaLimitsV1,
    in_flight: BTreeMap<Ulid, usize>,
    windows: BTreeMap<Ulid, (Instant, u32)>,
    claims: BTreeMap<Ulid, OpenClaim>,
    corrupt: BTreeSet<Ulid>,
    stray: BTreeSet<Ulid>,
}

impl CounterfactualQuotaV1 {
    /// An empty ledger under `limits`.
    #[must_use]
    pub const fn new(limits: QuotaLimitsV1) -> Self {
        Self {
            limits,
            in_flight: BTreeMap::new(),
            windows: BTreeMap::new(),
            claims: BTreeMap::new(),
            corrupt: BTreeSet::new(),
            stray: BTreeSet::new(),
        }
    }

    /// Take an in-flight slot of `principal`; pair it with `end_in_flight` on every exit path.
    ///
    /// # Errors
    /// [`QuotaRefusalV1::InFlight`] when every slot is taken.
    pub fn begin_in_flight(&mut self, principal: Ulid) -> Result<(), QuotaRefusalV1> {
        let taken = self.in_flight.get(&principal).copied().unwrap_or(0);
        if taken >= self.limits.in_flight {
            return Err(QuotaRefusalV1::InFlight);
        }
        self.in_flight.insert(principal, taken + 1);
        Ok(())
    }

    /// Give back an in-flight slot of `principal`.
    pub fn end_in_flight(&mut self, principal: Ulid) {
        let Some(taken) = self.in_flight.get(&principal).copied() else {
            return;
        };
        match taken.checked_sub(1).filter(|left| *left > 0) {
            Some(left) => self.in_flight.insert(principal, left),
            None => self.in_flight.remove(&principal),
        };
    }

    /// Run every commit check in the order of the admission steps and return the first refusal.
    ///
    /// `root_slot_free` runs only when the earlier checks pass and tells whether
    /// the store can open one more root Timeline; it must return true when the
    /// actor root already exists, since the root ceiling applies only to an
    /// absent root. `free_slots` is the room left on the actor root, and `now`
    /// must never go backwards between calls. Windows are held in memory only
    /// and start empty after a restart.
    ///
    /// # Errors
    /// The first [`QuotaRefusalV1`] in the order per-minute, running, host
    /// ceiling, root Timelines, actor root.
    pub fn check_commit(
        &self,
        principal: Ulid,
        actor: Ulid,
        members: u8,
        free_slots: u64,
        now: Instant,
        root_slot_free: impl FnOnce() -> bool,
    ) -> Result<(), QuotaRefusalV1> {
        self.check_request(principal, members, now)?;
        if !root_slot_free() {
            return Err(QuotaRefusalV1::RootTimelines);
        }
        self.check_actor_root(actor, members, free_slots)
    }

    /// Record a committed claim and count it in the window; false and no change for a known id.
    pub fn admit_claim(
        &mut self,
        claim_event_id: Ulid,
        principal: Ulid,
        actor: Ulid,
        members: u8,
        now: Instant,
    ) -> bool {
        let claim = OpenClaim {
            principal,
            actor,
            open: all_members(members),
            result_due: members > 1,
        };
        if !self.insert(claim_event_id, claim) {
            return false;
        }
        self.windows.retain(|_, (opened, _)| is_live(*opened, now));
        self.windows.entry(principal).or_insert((now, 0)).1 += 1;
        true
    }

    /// Record a stored claim at startup; false and no change for a known id.
    ///
    /// `ended_members` are the members that wrote a result; a terminal claim
    /// ignores them and has no open member at all.
    pub fn restore_claim(
        &mut self,
        claim_event_id: Ulid,
        record: &ClaimRecordV1,
        ended_members: &[u8],
        terminal: bool,
    ) -> bool {
        let members = if terminal { 0 } else { record.member_count };
        let open = ended_members
            .iter()
            .fold(all_members(members), |open, member| {
                open & !member_bit(*member)
            });
        let claim = OpenClaim {
            principal: record.principal_id,
            actor: record.actor_entity_id,
            open,
            result_due: members > 1,
        };
        self.insert(claim_event_id, claim)
    }

    /// Record a stored Replay claim at startup, which counts as one running
    /// member until its marker; false and no change for a known id.
    pub(crate) fn restore_replay(
        &mut self,
        claim_event_id: Ulid,
        record: &ReplayClaimRecordV1,
        terminal: bool,
    ) -> bool {
        let claim = OpenClaim {
            principal: record.principal_id,
            actor: record.actor_entity_id,
            open: u64::from(!terminal),
            result_due: false,
        };
        self.insert(claim_event_id, claim)
    }

    /// Record a claim that did not decode; it fills the host Timeline only.
    ///
    /// False and no change for a known id.
    pub fn restore_corrupt(&mut self, claim_event_id: Ulid) -> bool {
        !self.claims.contains_key(&claim_event_id) && self.corrupt.insert(claim_event_id)
    }

    /// Record a host-Timeline Event that is no claim and no first marker; it takes one slot.
    ///
    /// False and no change for an id already recorded as stray.
    pub fn restore_stray(&mut self, event_id: Ulid) -> bool {
        self.stray.insert(event_id)
    }

    /// Record that one member of a claim wrote its result; a repeat changes nothing.
    pub fn member_ended(&mut self, claim_event_id: Ulid, member: u8) {
        if let Some(claim) = self.claims.get_mut(&claim_event_id) {
            claim.open &= !member_bit(member);
        }
    }

    /// Record that an Ensemble claim wrote its result; a repeat changes
    /// nothing.
    pub fn result_written(&mut self, claim_event_id: Ulid) {
        if let Some(claim) = self.claims.get_mut(&claim_event_id) {
            claim.result_due = false;
        }
    }

    /// [`Self::result_written`] for each of the claims.
    pub(crate) fn results_written(&mut self, claim_event_ids: &[Ulid]) {
        for claim_event_id in claim_event_ids {
            self.result_written(*claim_event_id);
        }
    }

    /// Record that a claim got its terminal marker.
    pub fn claim_ended(&mut self, claim_event_id: Ulid) {
        if let Some(claim) = self.claims.get_mut(&claim_event_id) {
            claim.open = 0;
            claim.result_due = false;
        }
    }

    fn insert(&mut self, claim_event_id: Ulid, claim: OpenClaim) -> bool {
        if self.claims.contains_key(&claim_event_id) || self.corrupt.contains(&claim_event_id) {
            return false;
        }
        self.claims.insert(claim_event_id, claim);
        true
    }

    fn check_request(
        &self,
        principal: Ulid,
        members: u8,
        now: Instant,
    ) -> Result<(), QuotaRefusalV1> {
        self.check_per_minute(principal, now)?;
        self.check_running(principal, members)?;
        self.check_host_ceiling()
    }

    fn check_per_minute(&self, principal: Ulid, now: Instant) -> Result<(), QuotaRefusalV1> {
        let live = self
            .windows
            .get(&principal)
            .copied()
            .filter(|(opened, _)| is_live(*opened, now));
        let (opened, count) = live.unwrap_or((now, 0));
        if count < self.limits.per_minute {
            return Ok(());
        }
        Err(QuotaRefusalV1::PerMinute {
            retry_after: opened + WINDOW - now,
        })
    }

    fn check_running(&self, principal: Ulid, members: u8) -> Result<(), QuotaRefusalV1> {
        let running = self.open_where(|claim| claim.principal == principal);
        if running + counted_members(members) > self.limits.running {
            return Err(QuotaRefusalV1::Running);
        }
        Ok(())
    }

    fn check_host_ceiling(&self) -> Result<(), QuotaRefusalV1> {
        let used = self
            .claims
            .len()
            .saturating_add(self.corrupt.len())
            .saturating_add(1)
            .saturating_mul(2)
            .saturating_add(self.stray.len());
        if used > self.limits.requests.saturating_mul(2) {
            return Err(QuotaRefusalV1::HostCeiling);
        }
        Ok(())
    }

    fn check_actor_root(
        &self,
        actor: Ulid,
        members: u8,
        free_slots: u64,
    ) -> Result<(), QuotaRefusalV1> {
        let unwritten: u64 = self
            .claims
            .values()
            .filter(|claim| claim.actor == actor)
            .map(OpenClaim::unwritten_events)
            .sum();
        let result_event = u64::from(members > 1);
        if free_slots < 1 + counted_members(members) + result_event + unwritten {
            return Err(QuotaRefusalV1::ActorRoot);
        }
        Ok(())
    }

    fn open_where(&self, keep: impl Fn(&OpenClaim) -> bool) -> u64 {
        self.claims
            .values()
            .filter(|claim| keep(claim))
            .map(OpenClaim::open_members)
            .sum()
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;

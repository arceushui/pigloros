//! The resource accounting of counterfactual requests.
//!
//! One ledger holds, per Principal, the in-flight requests and the fixed
//! per-minute window, and, per claim, the members that have not yet ended.
//! The running-member quota and the actor-root reservation are both sums over
//! those open members, so a claim that ends frees both at once. A claim with a
//! terminal marker or one that did not decode holds no open member.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use ulid::Ulid;

use super::records::ClaimRecordV1;

const WINDOW: Duration = Duration::from_mins(1);

/// The bounds a counterfactual request runs under.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QuotaLimitsV1 {
    /// The most create requests of one Principal in flight.
    pub in_flight: usize,
    /// The most new claims of one Principal per window.
    pub per_minute: u32,
    /// The most members of one Principal running at once.
    pub running: usize,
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
    /// The actor root has no room for the request and its unwritten results.
    ActorRoot,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct OpenClaim {
    principal: Ulid,
    actor: Ulid,
    open: u8,
}

/// The ledger of in-flight requests, windows and open members.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CounterfactualQuotaV1 {
    limits: QuotaLimitsV1,
    in_flight: BTreeMap<Ulid, usize>,
    windows: BTreeMap<Ulid, (Instant, u32)>,
    claims: BTreeMap<Ulid, OpenClaim>,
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
        }
    }

    /// Take an in-flight slot of `principal`.
    ///
    /// # Errors
    /// [`QuotaRefusalV1::InFlight`] when every slot is taken.
    pub fn begin_in_flight(&mut self, principal: Ulid) -> Result<(), QuotaRefusalV1> {
        let taken = self.in_flight.entry(principal).or_default();
        if *taken >= self.limits.in_flight {
            return Err(QuotaRefusalV1::InFlight);
        }
        *taken += 1;
        Ok(())
    }

    /// Give back an in-flight slot of `principal`.
    pub fn end_in_flight(&mut self, principal: Ulid) {
        let taken = self.in_flight.entry(principal).or_default();
        *taken = taken.saturating_sub(1);
    }

    /// Whether `principal` may commit a new claim at `now`.
    ///
    /// # Errors
    /// [`QuotaRefusalV1::PerMinute`] when the window is full.
    pub fn check_per_minute(
        &mut self,
        principal: Ulid,
        now: Instant,
    ) -> Result<(), QuotaRefusalV1> {
        let (opened, count) = *self.window(principal, now);
        if count < self.limits.per_minute {
            return Ok(());
        }
        Err(QuotaRefusalV1::PerMinute {
            retry_after: (opened + WINDOW).saturating_duration_since(now),
        })
    }

    /// Whether `principal` may start `members` more members.
    ///
    /// # Errors
    /// [`QuotaRefusalV1::Running`] when that exceeds the running bound.
    pub fn check_running(&self, principal: Ulid, members: u8) -> Result<(), QuotaRefusalV1> {
        let running = self.open_where(|claim| claim.principal == principal);
        if running + usize::from(members) > self.limits.running {
            return Err(QuotaRefusalV1::Running);
        }
        Ok(())
    }

    /// Whether the host Timeline may take one more claim.
    ///
    /// # Errors
    /// [`QuotaRefusalV1::HostCeiling`] when it holds as many as it may.
    pub fn check_host_ceiling(&self) -> Result<(), QuotaRefusalV1> {
        if self.claims.len() >= self.limits.requests {
            return Err(QuotaRefusalV1::HostCeiling);
        }
        Ok(())
    }

    /// Whether the actor root, with `free_slots` Events of room, can take the
    /// content Event and `members` result Events of a new request beside the
    /// results every unfinished request of `actor` has yet to write.
    ///
    /// # Errors
    /// [`QuotaRefusalV1::ActorRoot`] when it cannot.
    pub fn check_actor_root(
        &self,
        actor: Ulid,
        members: u8,
        free_slots: u64,
    ) -> Result<(), QuotaRefusalV1> {
        let unwritten = self.open_where(|claim| claim.actor == actor);
        let needed = 1 + u64::from(members) + u64::try_from(unwritten).unwrap_or(u64::MAX);
        if free_slots < needed {
            return Err(QuotaRefusalV1::ActorRoot);
        }
        Ok(())
    }

    /// Record a committed claim of `members` open members, and count it in the
    /// window of `principal`.
    pub fn admit_claim(
        &mut self,
        claim_event_id: Ulid,
        principal: Ulid,
        actor: Ulid,
        members: u8,
        now: Instant,
    ) {
        self.window(principal, now).1 += 1;
        self.claims.insert(
            claim_event_id,
            OpenClaim {
                principal,
                actor,
                open: members,
            },
        );
    }

    /// Record a stored claim at startup.
    ///
    /// The claim has `results_written` member results, and no open member at
    /// all once it has a terminal marker.
    pub fn restore_claim(
        &mut self,
        claim_event_id: Ulid,
        record: &ClaimRecordV1,
        results_written: u8,
        terminal: bool,
    ) {
        let open = if terminal {
            0
        } else {
            record.member_count.saturating_sub(results_written)
        };
        self.claims.insert(
            claim_event_id,
            OpenClaim {
                principal: record.principal_id,
                actor: record.actor_entity_id,
                open,
            },
        );
    }

    /// Record that one member of a claim wrote its result.
    pub fn member_ended(&mut self, claim_event_id: Ulid) {
        if let Some(claim) = self.claims.get_mut(&claim_event_id) {
            claim.open = claim.open.saturating_sub(1);
        }
    }

    /// Record that a claim got its terminal marker.
    pub fn claim_ended(&mut self, claim_event_id: Ulid) {
        if let Some(claim) = self.claims.get_mut(&claim_event_id) {
            claim.open = 0;
        }
    }

    fn open_where(&self, keep: impl Fn(&OpenClaim) -> bool) -> usize {
        self.claims
            .values()
            .filter(|claim| keep(claim))
            .map(|claim| usize::from(claim.open))
            .sum()
    }

    fn window(&mut self, principal: Ulid, now: Instant) -> &mut (Instant, u32) {
        let window = self.windows.entry(principal).or_insert((now, 0));
        if now >= window.0 + WINDOW {
            *window = (now, 0);
        }
        window
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;

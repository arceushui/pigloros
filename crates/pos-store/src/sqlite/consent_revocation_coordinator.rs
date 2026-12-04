#![cfg(all(target_os = "linux", any(test, feature = "test-support")))]
//! The coordinator that drives one consent revocation through the journal.
//!
//! [`run_consent_revocation`] runs I2 and then I3 on the I4 outcome table, and
//! [`recover_consent_revocation`] runs I5 steps 3 to 6 at startup. Both work
//! through a [`ConsentRevocationPortV1`], so the outcome mapping is decided in
//! one place whatever composes the store, the permit and the signing identity.
//!
//! Quarantine happens only while a `Pending` row exists, and it is one-way: a
//! quarantined request answers [`ConsentAuthorityErrorV1::Quarantined`] and the
//! row is completed by the next startup.
//!
//! Everything here stays test-support gated until owner activation.

use super::consent_revocation_types::{
    ConsentAuthorityErrorV1, ConsentRevocationAbortV1, ConsentRevocationAppendV1,
    ConsentRevocationIntentV1, ConsentRevocationJournalErrorV1 as Refusal,
    ConsentRevocationOperationIdV1, ConsentRevocationPublishedStateV1, ConsentRevocationReceiptV1,
    ConsentRevocationRequestV1,
};
use pos_core::EventId;

/// How many successors one revocation request may chain after a moved coordinate.
pub const K_REDRIVE: u32 = 8;

/// Why the authority was quarantined.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConsentQuarantineCauseV1 {
    /// The outcome of a journal write is unknown or its closure is unproved.
    Unknown,
    /// A retry bound ran out while a `Pending` row existed.
    RetryExhausted,
    /// A definite refusal that recurs until an operator acts.
    PermanentRefusal(ConsentPermanentRefusalV1),
}

/// The closed list of permanent refusals.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConsentPermanentRefusalV1 {
    /// The Gateway's signing identity is absent, inactive, destroyed or pending destruction.
    SigningIdentityUnavailable,
}

/// A `Pending` row and what I3 needs to complete it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PendingConsentRevocationV1 {
    /// The row's operation identity.
    pub operation_id: ConsentRevocationOperationIdV1,
    /// The session the row revokes.
    pub request: ConsentRevocationRequestV1,
    /// The head the Event must land after, plus one.
    pub requested_fence: u64,
}

/// What happens to the reservation `R-1` a request installed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConsentReservationV1 {
    /// The revocation committed: `R-1` becomes the revocation fence.
    Promote,
    /// The request ended without an Event of its own: `R-1` is dropped.
    Release,
}

/// How a request that was not refused ended.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConsentRevocationResolutionV1 {
    /// The revocation Event is committed.
    Committed {
        /// The committed `consent.revoked.v1` Event.
        event_id: EventId,
    },
    /// The session was already revoked, so no Event was needed.
    SessionResolved,
}

/// What the coordinator needs from the journal, the reservation and the authority.
pub trait ConsentRevocationPortV1 {
    /// I2: record the durable intent, retried on the I4 schedule.
    ///
    /// # Errors
    /// Returns the journal refusal of the write.
    fn begin_intent(
        &mut self,
        request: &ConsentRevocationRequestV1,
        published: ConsentRevocationPublishedStateV1,
    ) -> Result<ConsentRevocationIntentV1, Refusal>;

    /// I3: append for `pending`, retried on the I4 schedule.
    ///
    /// # Errors
    /// Returns the journal refusal of the write.
    fn append(
        &mut self,
        pending: &PendingConsentRevocationV1,
    ) -> Result<ConsentRevocationAppendV1, Refusal>;

    /// Install the reservation `R-1` for `requested_fence`.
    fn install_reservation(&mut self, requested_fence: u64);

    /// Promote or release the installed reservation.
    fn settle_reservation(&mut self, settlement: ConsentReservationV1);

    /// I5 steps 3 and 4: verify every `Committed` row and reject extra rows.
    ///
    /// # Errors
    /// Returns the readback refusal.
    fn verify_journal(&mut self) -> Result<(), Refusal>;

    /// I5 step 5: re-stamp the `Pending` row to the held lease generation.
    ///
    /// # Errors
    /// Returns the journal refusal of the write.
    fn restamp_pending(&mut self) -> Result<Option<PendingConsentRevocationV1>, Refusal>;

    /// I5 step 6: publish the authority and cursor.
    fn publish(&mut self);

    /// Quarantine the authority, one way.
    fn quarantine(&mut self, cause: ConsentQuarantineCauseV1);
}

const QUARANTINED: Refusal = Refusal::Authority(ConsentAuthorityErrorV1::Quarantined);

/// The quarantine cause a refusal of a write with a `Pending` row maps to.
const fn cause_of(refusal: Refusal) -> ConsentQuarantineCauseV1 {
    match refusal {
        Refusal::SigningIdentityUnavailable => ConsentQuarantineCauseV1::PermanentRefusal(
            ConsentPermanentRefusalV1::SigningIdentityUnavailable,
        ),
        Refusal::RetryBoundExhausted => ConsentQuarantineCauseV1::RetryExhausted,
        _ => ConsentQuarantineCauseV1::Unknown,
    }
}

/// Quarantine for `cause` and answer the quarantined refusal.
fn quarantine(port: &mut dyn ConsentRevocationPortV1, cause: ConsentQuarantineCauseV1) -> Refusal {
    port.quarantine(cause);
    QUARANTINED
}

/// Settle the reservation and report the session as already resolved.
fn resolved(port: &mut dyn ConsentRevocationPortV1) -> ConsentRevocationResolutionV1 {
    port.settle_reservation(ConsentReservationV1::Release);
    ConsentRevocationResolutionV1::SessionResolved
}

/// I3 on the I4 outcome table: run `pending` and every successor it creates.
fn drive(
    port: &mut dyn ConsentRevocationPortV1,
    mut pending: PendingConsentRevocationV1,
) -> Result<ConsentRevocationResolutionV1, Refusal> {
    let mut successors = 0_u32;
    loop {
        match port.append(&pending) {
            Ok(ConsentRevocationAppendV1::Receipt(ConsentRevocationReceiptV1::Committed {
                event_id,
            })) => {
                port.settle_reservation(ConsentReservationV1::Promote);
                return Ok(ConsentRevocationResolutionV1::Committed { event_id });
            }
            Ok(ConsentRevocationAppendV1::Receipt(ConsentRevocationReceiptV1::Aborted(
                ConsentRevocationAbortV1::SessionResolved,
            ))) => return Ok(resolved(port)),
            Ok(ConsentRevocationAppendV1::CoordinateChanged {
                successor,
                requested_fence,
            }) if successors < K_REDRIVE => {
                successors += 1;
                pending = PendingConsentRevocationV1 {
                    operation_id: successor,
                    requested_fence,
                    ..pending
                };
            }
            Ok(ConsentRevocationAppendV1::CoordinateChanged { .. }) => {
                return Err(quarantine(port, ConsentQuarantineCauseV1::RetryExhausted));
            }
            Ok(ConsentRevocationAppendV1::Receipt(_)) => {
                return Err(quarantine(port, ConsentQuarantineCauseV1::Unknown));
            }
            Err(Refusal::NoConsent) => {
                resolved(port);
                return Err(Refusal::NoConsent);
            }
            Err(refusal) => return Err(quarantine(port, cause_of(refusal))),
        }
    }
}

/// Run one revocation request through I2 and I3.
///
/// `published` is the state of the session the caller read under the
/// coordinator and the authority guard. A request that was never durably
/// accepted leaves the authority `Serving`; once I2 committed, every exit that
/// does not end the row quarantines the authority.
///
/// # Errors
/// Returns the refusal of I2 for a request that was never accepted,
/// `NoConsent` when the stitched history holds no such grant, and
/// `Authority(Quarantined)` when the authority was quarantined.
pub fn run_consent_revocation(
    port: &mut dyn ConsentRevocationPortV1,
    request: &ConsentRevocationRequestV1,
    published: ConsentRevocationPublishedStateV1,
) -> Result<ConsentRevocationResolutionV1, Refusal> {
    match port.begin_intent(request, published) {
        Ok(ConsentRevocationIntentV1::AlreadyRevoked) => {
            Ok(ConsentRevocationResolutionV1::SessionResolved)
        }
        Ok(ConsentRevocationIntentV1::Recorded {
            operation_id,
            requested_fence,
        }) => {
            port.install_reservation(requested_fence);
            drive(
                port,
                PendingConsentRevocationV1 {
                    operation_id,
                    request: *request,
                    requested_fence,
                },
            )
        }
        Err(Refusal::Indeterminate) => Err(quarantine(port, ConsentQuarantineCauseV1::Unknown)),
        Err(refusal) => Err(refusal),
    }
}

/// I5 steps 3 to 6: read the journal back, resolve the `Pending` row and publish.
///
/// Any failure of the readback or of the re-driven I3 keeps the authority
/// quarantined, and the authority is published only once no `Pending` row is
/// left. The re-driven row gets fresh retry and successor budgets. A row whose
/// grant is gone is resolved by I3 and counts as resolved.
///
/// # Errors
/// Returns the readback or write refusal, or `Authority(Quarantined)` when
/// the re-driven row did not end.
pub fn recover_consent_revocation(
    port: &mut dyn ConsentRevocationPortV1,
) -> Result<Option<ConsentRevocationResolutionV1>, Refusal> {
    let pending = port
        .verify_journal()
        .and_then(|()| port.restamp_pending())
        .map_err(|refusal| quarantine(port, cause_of(refusal)))?;
    let resolution = pending
        .map(|row| {
            port.install_reservation(row.requested_fence);
            match drive(port, row) {
                Err(Refusal::NoConsent) => Ok(ConsentRevocationResolutionV1::SessionResolved),
                other => other,
            }
        })
        .transpose()?;
    port.publish();
    Ok(resolution)
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;

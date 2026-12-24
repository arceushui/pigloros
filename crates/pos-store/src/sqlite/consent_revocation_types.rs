//! I1, I3 and I8: the revocation journal's identities, receipts and closed errors.
//!
//! Every error is payload-free: it names a refusal and carries no path, row
//! content, token or `SQLite` diagnostic.

use std::fmt;

use pos_core::{CoreError, EntityId, EventId, TimelineId};

/// The operation identity of one revocation intent, a fresh ULID.
///
/// Only the coordinator that created the row uses it; it is never accepted
/// from a client.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct ConsentRevocationOperationIdV1([u8; 16]);

impl ConsentRevocationOperationIdV1 {
    /// A fresh identity from the store's Event ID source.
    #[must_use]
    pub fn fresh() -> Self {
        Self(EventId::new().inner().to_bytes())
    }

    /// The identity with these 16 bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    /// The 16 bytes the journal stores.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }
}

/// Why a journal row ended without an Event (`abort_reason`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConsentRevocationAbortV1 {
    /// The Timeline moved; a successor `Pending` row carries the intent on.
    CoordinateChanged,
    /// The session was already revoked or is gone, so no Event is needed.
    SessionResolved,
}

/// The finished outcome of one revocation operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConsentRevocationReceiptV1 {
    /// The revocation Event is committed.
    Committed {
        /// The committed `consent.revoked.v1` Event.
        event_id: EventId,
    },
    /// The operation ended without an Event.
    Aborted(ConsentRevocationAbortV1),
}

/// What one I3 transaction decided.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConsentRevocationAppendV1 {
    /// The row is, or just became, terminal.
    Receipt(ConsentRevocationReceiptV1),
    /// The coordinate moved: the row aborted and `successor` is `Pending`.
    CoordinateChanged {
        /// The new operation to run I3 on.
        successor: ConsentRevocationOperationIdV1,
        /// The head the successor's Event must land after, plus one.
        requested_fence: u64,
    },
}

/// The published state of the session, as the caller read it under its guard (I2 step 2).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConsentRevocationPublishedStateV1 {
    /// The grant is verified and has no revocation.
    Active,
    /// The grant already has a revocation.
    Revoked,
    /// The grant is not in the published state.
    Absent,
    /// The Timeline is frozen (E5); the published-state check is skipped.
    Frozen,
}

/// The session one revocation request names.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ConsentRevocationRequestV1 {
    /// The Timeline that holds the grant.
    pub timeline: TimelineId,
    /// The subject that granted.
    pub subject_id: EntityId,
    /// The grantee whose session is revoked.
    pub grantee_id: EntityId,
    /// The grant's logical sequence in the stitched Timeline.
    pub grant_seq: u64,
}

/// What I2 decided.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConsentRevocationIntentV1 {
    /// A `Pending` row was committed; install `R-1` for `requested_fence` now.
    Recorded {
        /// The new operation identity.
        operation_id: ConsentRevocationOperationIdV1,
        /// The head the Event must land after, plus one.
        requested_fence: u64,
    },
    /// The revocation is already in effect; nothing was written.
    AlreadyRevoked,
}

/// Why a Gateway consent path outside the journal writes refused (I8).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConsentAuthorityErrorV1 {
    /// The store's lease generation differs from the caller's, or the caller holds no bound authority.
    LeaseFenced,
    /// A read snapshot could not start within the backoff schedule.
    Busy,
    /// The authority is quarantined.
    Quarantined,
}

impl ConsentAuthorityErrorV1 {
    const fn text(self) -> &'static str {
        match self {
            Self::LeaseFenced => "consent authority lease fenced",
            Self::Busy => "consent authority busy",
            Self::Quarantined => "consent authority quarantined",
        }
    }
}

impl fmt::Display for ConsentAuthorityErrorV1 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.text())
    }
}

impl std::error::Error for ConsentAuthorityErrorV1 {}

/// Why a consent revocation journal operation refused (I8).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConsentRevocationJournalErrorV1 {
    /// The authority refused the write.
    Authority(ConsentAuthorityErrorV1),
    /// No grant exists for the named session.
    NoConsent,
    /// The caller's fence is not the Timeline's next sequence.
    FenceMismatch,
    /// A `Pending` row already exists.
    JournalBusy,
    /// The Timeline is an admitted Fork, whose Events need classified append authority.
    AdmittedFork,
    /// The Gateway's signing identity is absent, inactive, destroyed or pending destruction.
    ///
    /// The refusal is rolled back and recurs on every attempt until an operator registers an
    /// active signing identity.
    SigningIdentityUnavailable,
    /// No row carries the operation identity.
    UnknownOperation,
    /// The outcome of the transaction is unknown, or its closure is unproved.
    Indeterminate,
    /// The transaction never began within the backoff schedule.
    RetryBoundExhausted,
    /// The erasure containment state was unavailable; the refusal is transient and never an unknown outcome.
    ContainmentUnavailable,
    /// The startup inventory found a row it cannot verify.
    InventoryIncomplete,
    /// A row or an Event contradicts the journal's invariants.
    Corrupt,
}

impl ConsentRevocationJournalErrorV1 {
    const fn text(self) -> &'static str {
        match self {
            Self::Authority(authority) => authority.text(),
            Self::NoConsent | Self::FenceMismatch => self.request_text(),
            Self::JournalBusy => "consent revocation journal busy",
            Self::AdmittedFork => "consent revocation names an admitted fork",
            Self::SigningIdentityUnavailable => "consent revocation signing identity unavailable",
            Self::UnknownOperation => "consent revocation operation unknown",
            _ => self.unproved_text(),
        }
    }

    const fn request_text(self) -> &'static str {
        if matches!(self, Self::FenceMismatch) {
            "consent revocation fence mismatch"
        } else {
            "consent revocation names no grant"
        }
    }

    const fn unproved_text(self) -> &'static str {
        match self {
            Self::Indeterminate => "consent revocation outcome indeterminate",
            Self::RetryBoundExhausted => "consent revocation retry bound exhausted",
            Self::ContainmentUnavailable => "consent revocation containment unavailable",
            Self::InventoryIncomplete => "consent revocation inventory incomplete",
            _ => "consent revocation journal corrupt",
        }
    }
}

impl fmt::Display for ConsentRevocationJournalErrorV1 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.text())
    }
}

impl std::error::Error for ConsentRevocationJournalErrorV1 {}

impl From<ConsentAuthorityErrorV1> for ConsentRevocationJournalErrorV1 {
    fn from(error: ConsentAuthorityErrorV1) -> Self {
        Self::Authority(error)
    }
}

impl From<CoreError> for ConsentRevocationJournalErrorV1 {
    /// Unavailable containment state is transient; any other store refusal
    /// leaves the outcome unproved, so it fails closed.
    fn from(error: CoreError) -> Self {
        match error {
            CoreError::ErasureContainmentUnavailable => Self::ContainmentUnavailable,
            _ => Self::Indeterminate,
        }
    }
}

impl From<rusqlite::Error> for ConsentRevocationJournalErrorV1 {
    /// Any `SQLite` failure leaves the outcome unproved, so it fails closed.
    fn from(_: rusqlite::Error) -> Self {
        Self::Indeterminate
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;

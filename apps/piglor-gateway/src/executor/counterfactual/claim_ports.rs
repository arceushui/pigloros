//! The production ports of one counterfactual claim's run.

use pos_core::EntityId;
use ulid::Ulid;

use super::{claim_records::ClaimRefV1, records::ClaimRecordV1};

pub mod store;

/// A claim as the host requests Timeline holds it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredClaimV1 {
    /// The claim Event.
    pub claim_event_id: Ulid,
    /// The claim Event's entity, which every record of the claim shares.
    pub entity: EntityId,
    /// The claim record.
    pub record: ClaimRecordV1,
}

impl StoredClaimV1 {
    /// The claim as the record reads and writes take it.
    #[must_use]
    pub const fn claim_ref(&self) -> ClaimRefV1<'_> {
        ClaimRefV1 {
            claim_event_id: self.claim_event_id,
            entity: self.entity,
            record: &self.record,
        }
    }
}

//! The store port of the one consent grant writer of an ordinary store.
//!
//! The Event id and sequence of a grant are bound into its encrypted purpose,
//! so the payload is built inside the append's own transaction.

use crate::{
    CanonicalBytes, CoreError, EntityId, Event, KeyIdentityV1, KeyRegistryStateV1, Signature,
    TimelineEventEnvelopeInputV1, TimelineEventEnvelopeV1, TimelineId,
};

/// Which consent grant to append, and under which keys.
#[derive(Clone, Copy, Debug)]
pub struct ConsentGrantAppendV1<'a> {
    /// The consent Timeline.
    pub timeline: TimelineId,
    /// The key registry as the caller read it.
    pub expected_registry: &'a KeyRegistryStateV1,
    /// The registered identity that signs the grant.
    pub signer: KeyIdentityV1,
    /// The person who grants, whose person key encrypts the purpose.
    pub grantor: EntityId,
    /// The epoch of that person key.
    pub person_key_epoch: u64,
}

/// Builds the grant's payload for the Event that will be signed.
pub type ConsentGrantBuildV1<'a> =
    dyn FnMut(&TimelineEventEnvelopeInputV1) -> Result<CanonicalBytes, CoreError> + 'a;

/// Signs the finalized envelope and payload.
pub type ConsentGrantSignV1<'a> = dyn FnMut(
        &mut KeyRegistryStateV1,
        &TimelineEventEnvelopeV1,
        &CanonicalBytes,
    ) -> Result<Signature, CoreError>
    + 'a;

/// Appends consent grants to a store that is not an owner signing store.
pub trait ConsentGrantAppendPortV1 {
    /// Append one `consent.granted.v1` Event in one transaction.
    ///
    /// # Errors
    /// Refuses, and writes nothing, when the registry is not the expected
    /// one, the grantor's person key or its registry record is not active at
    /// that epoch, the Timeline is not a root Timeline that holds only consent
    /// Events, `build` does not answer a grant of the grantor whose purpose is
    /// under that key and sealed for this Event, the signer is not registered,
    /// or `sign` does not answer its signature.
    fn append_consent_grant(
        &mut self,
        grant: &ConsentGrantAppendV1<'_>,
        build: &mut ConsentGrantBuildV1<'_>,
        sign: &mut ConsentGrantSignV1<'_>,
    ) -> Result<Event, CoreError>;
}

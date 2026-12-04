//! Signed Timeline range verification against the host's own store.

use super::{ErasureReadSenderV1, MapStoreErrorV1};
use pos_core::{
    store::{EventStore, SeqRange},
    ErasureHostErrorV1, Event, KeyIdentityV1, PublicKey, Seq, TimelineId,
};
use pos_store::{verify_signed_timeline_range_v1, TimelineSignedRangeReportV1};

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;

impl ErasureReadSenderV1<'_> {
    /// Verify signed `events` of `timeline` against the host's own store and
    /// the caller's trust anchors, under the current inventory generation.
    ///
    /// # Errors
    /// Returns a stale-generation error, or a payload-free host error when
    /// the store cannot supply trusted metadata or the anchors are invalid.
    pub fn verify_signed_timeline_range(
        &mut self,
        timeline: TimelineId,
        range: SeqRange,
        events: &[Event],
        trust_anchors: &[(KeyIdentityV1, PublicKey)],
        trusted_head: Option<Seq>,
    ) -> Result<TimelineSignedRangeReportV1, ErasureHostErrorV1> {
        self.host.ensure_generation(self.generation)?;
        let store: &dyn EventStore = self.host.store.host_store();
        let report = verify_signed_timeline_range_v1(
            store,
            timeline,
            range,
            events,
            trust_anchors,
            trusted_head,
        );
        report.map_store_error()
    }
}

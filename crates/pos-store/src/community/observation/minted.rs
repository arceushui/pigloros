//! The counted facts of a minted materialization, derived from the same stage-1
//! facts and quote function the planner priced the pass with, so the token and
//! the quote cannot drift.

use pos_core::community_lifecycle::{
    CommunityLifecycleErrorV1 as Error, CommunityProtectionSizesV1, CommunitySharedCountsV1,
    CommunityTypedInputRefV1,
};
use pos_core::{Hash, TimelineId};

use super::{CommunityObservationRecordsV1, CommunityObservationSourcesV1};
use crate::community::extractor::CommunityRetainedSourceV1;
use crate::community::pass_writer::CommunityMintedObservationV1;

/// What a Reserve that mints a materialization takes from stage 1: its token
/// and the owning Timelines whose CES1 cohort keys it supplies.
pub struct CommunityMintedReserveV1 {
    /// The token the Reserve carries.
    pub token: CommunityMintedObservationV1,
    /// The sorted owning Timelines with a CES1 still to protect.
    pub fresh_timelines: Vec<TimelineId>,
}

impl CommunityObservationSourcesV1 {
    /// The token and cohort-key Timelines of a Reserve that mints this
    /// materialization, before any key protects a record.
    ///
    /// `horizon_micros` is the pass's generation horizon, which every
    /// retained CES1 must reach. The horizons are the caller's claims, an
    /// early refusal; publication checks them against the stored admissions.
    ///
    /// # Errors
    /// `EvidenceExpired` when a retained CES1 ends before `horizon_micros`;
    /// the errors of [`Self::minted`].
    pub fn reserve_minted(
        &self,
        sizes: &CommunityProtectionSizesV1,
        (retained, horizon_micros): (&[CommunityRetainedSourceV1], u64),
        records: &CommunityObservationRecordsV1,
    ) -> Result<CommunityMintedReserveV1, Error> {
        let token = self.minted(sizes, retained, records)?;
        if retained
            .iter()
            .any(|source| source.evidence_not_after_micros < horizon_micros)
        {
            return Err(Error::EvidenceExpired);
        }
        Ok(CommunityMintedReserveV1 {
            token,
            fresh_timelines: self.fresh_timelines(retained),
        })
    }

    /// The token a Reserve that mints this materialization carries.
    ///
    /// `retained` is the set of CES1s an earlier materialization holds, the
    /// same slice given to [`Self::protect_sources`]. Publication judges each
    /// one's horizon against the pass's.
    /// `sizes` is the pass quote's ([`Self::quote_terms`]) and `records` are
    /// the stage-2 records minted from this same value at the allocated
    /// producer ordinal.
    ///
    /// The token's `graph`, `rows` and `scope` are the quote's, so `graph` is
    /// measured at the 9-byte unallocated ordinal, an upper bound. Its
    /// `additions` are the actual counts of `records` less the bytes of every
    /// CES1 in `retained`, and its declared inputs are 0. Its horizon and cut
    /// are the ones stage 1 minted and read.
    ///
    /// # Errors
    /// `InvalidBinding` when `retained` names a CES1 that is not a row of
    /// this materialization; the record errors of [`Self::quote_terms`].
    pub fn minted(
        &self,
        sizes: &CommunityProtectionSizesV1,
        retained: &[CommunityRetainedSourceV1],
        records: &CommunityObservationRecordsV1,
    ) -> Result<CommunityMintedObservationV1, Error> {
        let holds = |digest: Hash| retained.iter().any(|source| source.digest == digest);
        if !retained
            .iter()
            .all(|source| self.sources.iter().any(|row| row.digest == source.digest))
        {
            return Err(Error::InvalidBinding);
        }
        self.quote_terms(sizes, holds)
            .map(|quote| CommunityMintedObservationV1 {
                reference: records.observation_reference,
                graph: quote.graph,
                additions: self.additions(records, holds),
                rows: quote.erasure_rows,
                scope_reference: CommunityTypedInputRefV1::Native(records.observation_reference)
                    .digest(),
                scope: quote.scope,
                not_after_micros: self.evidence_not_after_micros,
                cut: self.cut.clone(),
            })
    }

    /// The actual counts `records` add: the Observation row less the bytes
    /// of the CES1s `holds` names.
    fn additions(
        &self,
        records: &CommunityObservationRecordsV1,
        holds: impl Fn(Hash) -> bool,
    ) -> CommunitySharedCountsV1 {
        let row = self.observation_row(records).terms;
        let reused: u64 = self
            .sources
            .iter()
            .filter(|source| holds(source.digest))
            .map(|source| source.bytes.len() as u64)
            .sum();
        CommunitySharedCountsV1 {
            nodes: row.nodes,
            edges: row.edges,
            declared_inputs: 0,
            // `reused` sums a subset of the CES1 bytes the row counts, so it
            // never exceeds the row.
            encoded_record_bytes: row.bytes - reused,
        }
    }
}

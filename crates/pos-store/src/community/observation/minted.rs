//! The counted facts of a minted materialization (ADR-129 revision 9, R9.7;
//! #560 D3).
//!
//! The Reserve writer takes a [`CommunityMintedObservationV1`] and adds its
//! counted facts in the Reserve transaction; the publication cannot recompute
//! them (see `CommunityObservationPublicationV1`). The pipeline derives them
//! here, from the same stage-1 facts and the same quote function the planner
//! priced the pass with, so the token and the quote cannot drift.

use pos_core::community_lifecycle::{
    CommunityLifecycleErrorV1 as Error, CommunityProtectionSizesV1, CommunitySharedCountsV1,
    CommunityTypedInputRefV1,
};
use pos_core::Hash;

use super::{CommunityObservationRecordsV1, CommunityObservationSourcesV1};
use crate::community::extractor::CommunityRetainedSourceV1;
use crate::community::pass_writer::CommunityMintedObservationV1;

impl CommunityObservationSourcesV1 {
    /// The token a Reserve that mints this materialization carries.
    ///
    /// `retained` is the one set of CES1s an earlier materialization holds:
    /// the same slice the pipeline gives
    /// [`Self::protect_sources`],
    /// and it is the pipeline's to filter by the ADR-129 I76 horizon first
    /// (open owner question: nothing here judges a retained CES1's horizon).
    /// `sizes` is the pass quote's ([`Self::quote_terms`]) and `records` are
    /// the stage-2 records minted from this same value at the allocated
    /// producer ordinal; the publication binds the Observation CPN1 to the
    /// token, so records of another value are refused there.
    ///
    /// The token's `graph`, `rows` and `scope` are the quote's. Its `graph`
    /// is therefore measured at the 9-byte unallocated ordinal, an upper
    /// bound, while its `additions` are the actual counts of `records`
    /// (revision 10, R10.3(6)): the Observation row's nodes, edges and
    /// bytes, less the bytes of every CES1 in `retained`, which this
    /// materialization does not write again. Its declared inputs are 0, as a
    /// V1 pass's are (R10.3(5)); that is not stated for a materialization
    /// and stays an open owner question. Its `scope_reference` is the digest
    /// of the typed ref the pass's CIR1 names the Observation CPN1 by
    /// (R11.4(3)); its horizon and cut are the ones stage 1 minted and read.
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

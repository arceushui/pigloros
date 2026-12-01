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
use crate::community::pass_writer::CommunityMintedObservationV1;

impl CommunityObservationSourcesV1 {
    /// The token a Reserve that mints this materialization carries.
    ///
    /// `sizes` and `retained` are the arguments the pass quote was priced
    /// with ([`Self::quote_terms`]); `records` are the stage-2 records minted
    /// at the allocated producer ordinal. The token's `graph`, `rows` and
    /// `scope` are the quote's. Its `additions` are the actual counts of the
    /// records the Reserve transaction adds (revision 10, R10.3(6)): the
    /// Observation row's nodes, edges and bytes, less the bytes of every CES1
    /// an earlier materialization already holds, which this one does not
    /// write again. Its declared inputs are 0, as a V1 pass's are (R10.3(5)).
    /// Its `scope_reference` is the digest of the typed ref the pass's CIR1
    /// names the Observation CPN1 by (R11.4(3)), and its horizon and cut are
    /// the ones stage 1 minted and read.
    ///
    /// # Errors
    /// The record errors of [`Self::quote_terms`].
    pub fn minted(
        &self,
        sizes: &CommunityProtectionSizesV1,
        retained: impl Fn(Hash) -> bool,
        records: &CommunityObservationRecordsV1,
    ) -> Result<CommunityMintedObservationV1, Error> {
        self.quote_terms(sizes, &retained).map(|quote| {
            let row = self.observation_row(records).terms;
            let reused: u64 = self
                .sources
                .iter()
                .filter(|source| retained(source.digest))
                .map(|source| source.bytes.len() as u64)
                .sum();
            CommunityMintedObservationV1 {
                reference: records.observation_reference,
                graph: quote.graph,
                additions: CommunitySharedCountsV1 {
                    nodes: row.nodes,
                    edges: row.edges,
                    declared_inputs: 0,
                    encoded_record_bytes: row.bytes.saturating_sub(reused),
                },
                rows: quote.erasure_rows,
                scope_reference: CommunityTypedInputRefV1::Native(records.observation_reference)
                    .digest(),
                scope: quote.scope,
                not_after_micros: self.evidence_not_after_micros,
                cut: self.cut.clone(),
            }
        })
    }
}

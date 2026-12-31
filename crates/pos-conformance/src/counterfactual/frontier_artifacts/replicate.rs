//! ADR-064 `RCF2` frontier and `SIV2` invalidation of seeded replicates.
//!
//! `RCF2` is the `RCF1` array with three differences: the Intervention seed
//! list may be empty when the plan carries a replicate input, the affected-node
//! and owner-frontier lists may always be empty, and field 16 holds the digest
//! of the plan's replicate input, or `null`, ahead of the frontier digest.
//! Only version value 1, a prefix that is not sealed, is accepted.
//!
//! `SIV2` is the `SIV1` array with one more reason, `ReplicateSeed`, for the
//! record and for each artifact invalidated only by a replicate input.

use super::{
    contract_error, decode_bounded, decoded_invalidation, frontier_fields, invalidation_digest,
    matching_digest, read_frontier_body, sealed_invalidation, signed_encoding, unsigned_digest,
    unsigned_encoding, validate_frontier_content, verified_invalidation, verify_record_digest,
    FrontierArtifactErrorV1, ReasonSet, FRONTIER_LIMITS, MAX_AFFECTED_NODES, MAX_OWNER_FRONTIERS,
    MAX_RECOMPUTATION_FRONTIER_BYTES_V1, MAX_SEED_NODES, MAX_UNKNOWN_EDGE_COORDINATES_V1,
};
use crate::counterfactual::codec::{bytes_value, nonzero, text_value, FieldReader};
use crate::{InvalidArtifactV1, RecomputationFrontierV1, SuffixInvalidationV1};
use ciborium::value::Value;

/// Magic for the replicate-aware recomputation frontier.
pub const RECOMPUTATION_FRONTIER_MAGIC_V2: &str = "RCF2";
/// Magic for the replicate-aware suffix invalidation.
pub const SUFFIX_INVALIDATION_MAGIC_V2: &str = "SIV2";

const FRONTIER_FIELDS_V2: usize = 18;
/// Index of the replicate input digest, just ahead of the frontier digest.
const REPLICATE_INPUT_FIELD: usize = 16;
const FRONTIER_DIGEST_DOMAIN_V2: &[u8] = b"PiglorOS.RecomputationFrontier.v2";
const INVALIDATION_DIGEST_DOMAIN_V2: &[u8] = b"PiglorOS.SuffixInvalidation.v2";

/// Closed invalidation reasons of `SIV2`, indexed by wire code.
const REASONS_V2: [SuffixInvalidationReasonV2; 6] = [
    SuffixInvalidationReasonV2::NewIntervention,
    SuffixInvalidationReasonV2::ChangedIntervention,
    SuffixInvalidationReasonV2::UnknownEdgeFallback,
    SuffixInvalidationReasonV2::RetryAfterAtomicFailure,
    SuffixInvalidationReasonV2::TrustOrErasureChange,
    SuffixInvalidationReasonV2::ReplicateSeed,
];

/// Why an `SIV2` record or one of its artifacts was invalidated.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SuffixInvalidationReasonV2 {
    /// A new Intervention.
    NewIntervention,
    /// A changed Intervention.
    ChangedIntervention,
    /// The unknown-edge policy fell back to the full suffix.
    UnknownEdgeFallback,
    /// A retry after an atomic failure.
    RetryAfterAtomicFailure,
    /// A trust or erasure change.
    TrustOrErasureChange,
    /// Only a replicate input invalidated it.
    ReplicateSeed,
}

impl ReasonSet for SuffixInvalidationReasonV2 {
    const MAGIC: &'static str = SUFFIX_INVALIDATION_MAGIC_V2;
    const DOMAIN: &'static [u8] = INVALIDATION_DIGEST_DOMAIN_V2;
    const ALL: &'static [Self] = &REASONS_V2;

    fn code(self) -> u64 {
        self as u64
    }

    fn admits(self, artifact: Self) -> bool {
        artifact == self || artifact == Self::ReplicateSeed
    }
}

/// One invalidated artifact of an `SIV2` record.
pub type InvalidArtifactV2 = InvalidArtifactV1<SuffixInvalidationReasonV2>;

/// Suffix invalidation in the `SIV2` schema.
///
/// The record has the `SIV1` fields; only the reason set, magic, and digest
/// domain differ.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SuffixInvalidationV2(pub SuffixInvalidationV1<SuffixInvalidationReasonV2>);

impl SuffixInvalidationV2 {
    /// Validate the fields, then return this invalidation with its digest
    /// computed.
    ///
    /// # Errors
    ///
    /// Returns a closed safe error when any field, ordering, coordinate range,
    /// generation rule, or the encoded size is invalid.
    pub fn seal(self) -> Result<Self, FrontierArtifactErrorV1> {
        sealed_invalidation(self.0).map(Self)
    }

    /// Validate the closed `SIV2` contract and its digest.
    ///
    /// # Errors
    ///
    /// Returns a closed safe error when any field or the digest is invalid.
    pub fn validate(&self) -> Result<(), FrontierArtifactErrorV1> {
        verified_invalidation(&self.0).map(drop)
    }

    /// Encode this invalidation as an exact 18-field `SIV2` array.
    ///
    /// # Errors
    ///
    /// Returns a closed safe error when validation or encoding fails.
    pub fn to_canonical_cbor(&self) -> Result<Vec<u8>, FrontierArtifactErrorV1> {
        verified_invalidation(&self.0)
            .map(|unsigned| signed_encoding(unsigned, self.0.invalidation_digest))
    }

    /// Decode and validate exact canonical `SIV2` bytes.
    ///
    /// # Errors
    ///
    /// Returns a closed safe error for oversized, malformed, noncanonical, or
    /// invalid `SIV2` records.
    pub fn from_canonical_cbor(bytes: &[u8]) -> Result<Self, FrontierArtifactErrorV1> {
        decoded_invalidation(bytes).map(Self)
    }

    /// Compute the `SIV2` domain-separated digest over fields 0 through 16.
    ///
    /// # Errors
    ///
    /// Returns a closed safe error if the unsigned fields cannot be encoded.
    pub fn digest(&self) -> Result<[u8; 32], FrontierArtifactErrorV1> {
        invalidation_digest(&self.0)
    }
}

/// Recomputation frontier in the `RCF2` schema.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecomputationFrontierV2 {
    /// The fields shared with `RCF1`; its `frontier_digest` holds the `RCF2`
    /// digest.
    pub frontier: RecomputationFrontierV1,
    /// Digest of the plan's replicate input, or `None` when the plan has none.
    pub replicate_input_digest: Option<[u8; 32]>,
}

impl RecomputationFrontierV2 {
    /// Validate the fields, then return this frontier with its digest
    /// computed.
    ///
    /// # Errors
    ///
    /// Returns a closed safe error when any field, ordering, coordinate range,
    /// or the encoded size is invalid.
    pub fn seal(mut self) -> Result<Self, FrontierArtifactErrorV1> {
        validate_replicate_frontier(&self)
            .and_then(|()| {
                unsigned_encoding(
                    &replicate_frontier_fields(&self),
                    FRONTIER_DIGEST_DOMAIN_V2,
                    MAX_RECOMPUTATION_FRONTIER_BYTES_V1,
                )
            })
            .map(|(digest, _)| {
                self.frontier.frontier_digest = digest;
                self
            })
    }

    /// Validate the closed `RCF2` contract and its digest.
    ///
    /// # Errors
    ///
    /// Returns a closed safe error when any field or the digest is invalid.
    pub fn validate(&self) -> Result<(), FrontierArtifactErrorV1> {
        self.verified_unsigned().map(drop)
    }

    /// Encode this frontier as an exact 18-field `RCF2` array.
    ///
    /// # Errors
    ///
    /// Returns a closed safe error when validation or encoding fails.
    pub fn to_canonical_cbor(&self) -> Result<Vec<u8>, FrontierArtifactErrorV1> {
        self.verified_unsigned()
            .map(|unsigned| signed_encoding(unsigned, self.frontier.frontier_digest))
    }

    fn verified_unsigned(&self) -> Result<Vec<u8>, FrontierArtifactErrorV1> {
        validate_replicate_frontier(self)
            .and_then(|()| {
                unsigned_encoding(
                    &replicate_frontier_fields(self),
                    FRONTIER_DIGEST_DOMAIN_V2,
                    MAX_RECOMPUTATION_FRONTIER_BYTES_V1,
                )
            })
            .and_then(|(digest, unsigned)| {
                matching_digest(digest, self.frontier.frontier_digest).map(|()| unsigned)
            })
    }

    /// Decode and validate exact canonical `RCF2` bytes.
    ///
    /// # Errors
    ///
    /// Returns a closed safe error for oversized, malformed, noncanonical, or
    /// invalid `RCF2` records.
    pub fn from_canonical_cbor(bytes: &[u8]) -> Result<Self, FrontierArtifactErrorV1> {
        decode_bounded(bytes, FRONTIER_LIMITS)
            .and_then(|value| decode_replicate_frontier(&value))
            .and_then(|record| {
                validate_replicate_frontier(&record)
                    .and_then(|()| {
                        verify_record_digest(
                            &replicate_frontier_fields(&record),
                            record.frontier.frontier_digest,
                            FRONTIER_DIGEST_DOMAIN_V2,
                        )
                    })
                    .map(|()| record)
            })
    }

    /// Compute the `RCF2` domain-separated digest over fields 0 through 16.
    ///
    /// # Errors
    ///
    /// Returns a closed safe error if the unsigned fields cannot be encoded.
    pub fn digest(&self) -> Result<[u8; 32], FrontierArtifactErrorV1> {
        unsigned_digest(&replicate_frontier_fields(self), FRONTIER_DIGEST_DOMAIN_V2)
    }
}

fn replicate_frontier_fields(record: &RecomputationFrontierV2) -> Vec<Value> {
    let mut fields = frontier_fields(&record.frontier);
    fields[0] = text_value(RECOMPUTATION_FRONTIER_MAGIC_V2);
    fields.insert(
        REPLICATE_INPUT_FIELD,
        record
            .replicate_input_digest
            .map_or(Value::Null, |digest| bytes_value(&digest)),
    );
    fields
}

fn decode_replicate_frontier(
    value: &Value,
) -> Result<RecomputationFrontierV2, FrontierArtifactErrorV1> {
    let mut fields = FieldReader::with_header(
        value,
        FRONTIER_FIELDS_V2,
        RECOMPUTATION_FRONTIER_MAGIC_V2,
        1,
    );
    let mut frontier = read_frontier_body(&mut fields);
    let replicate_input_digest = fields.read_optional_bytes();
    frontier.frontier_digest = fields.read_bytes();
    fields
        .finish()
        .map_err(contract_error)
        .map(|()| RecomputationFrontierV2 {
            frontier,
            replicate_input_digest,
        })
}

fn validate_replicate_frontier(
    record: &RecomputationFrontierV2,
) -> Result<(), FrontierArtifactErrorV1> {
    let frontier = &record.frontier;
    let has_replicate_input = record.replicate_input_digest.is_some();
    let digest_usable = record
        .replicate_input_digest
        .is_none_or(|digest| nonzero(&digest));
    let counted = replicate_frontier_counts_within_bounds(
        has_replicate_input,
        frontier.intervention_seed_nodes.len(),
        frontier.affected_nodes.len(),
        frontier.owner_frontiers.len(),
        frontier.unknown_edge_coordinates.len(),
    );
    if digest_usable && counted {
        validate_frontier_content(frontier)
    } else {
        Err(FrontierArtifactErrorV1::FieldOutOfBounds)
    }
}

/// The `RCF2` list counts: only a replicate input permits zero seeds.
const fn replicate_frontier_counts_within_bounds(
    has_replicate_input: bool,
    seeds: usize,
    affected: usize,
    owners: usize,
    unknown_edges: usize,
) -> bool {
    (has_replicate_input || seeds != 0)
        && seeds <= MAX_SEED_NODES
        && affected <= MAX_AFFECTED_NODES
        && owners <= MAX_OWNER_FRONTIERS
        && unknown_edges <= MAX_UNKNOWN_EDGE_COORDINATES_V1
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;

    /// The million-entry limit is checked on counts alone, so it is exercised
    /// here without allocating a million-entry record.
    #[test]
    fn replicate_counts_accept_each_limit_and_reject_one_more() {
        let limits = [
            MAX_SEED_NODES,
            MAX_AFFECTED_NODES,
            MAX_OWNER_FRONTIERS,
            MAX_UNKNOWN_EDGE_COORDINATES_V1,
        ];
        let within = |replicate, counts: [usize; 4]| {
            replicate_frontier_counts_within_bounds(
                replicate, counts[0], counts[1], counts[2], counts[3],
            )
        };
        for replicate in [false, true] {
            assert!(within(replicate, limits));
            assert!(within(replicate, [1, 0, 0, 0]));
            for (index, limit) in limits.into_iter().enumerate() {
                let mut over = [1, 0, 0, 0];
                over[index] = limit + 1;
                assert!(!within(replicate, over));
            }
        }
        assert!(within(true, [0; 4]));
        assert!(!within(false, [0; 4]));
    }
}

//! The evaluator build provenance a published report carries.
//!
//! It is canonical JSON with exactly the members `cargo_lock_blake3`, `commit`,
//! `evaluator_blake3`, `evaluator_sha256`, `repository`, `run_attempt`, `run_id`,
//! `runner_image`, `rustc_version`, `workflow_path` and `workflow_ref`. Its BLAKE3 digest is the
//! one the evaluator release signs, every member is a non-empty string, and its evaluator
//! digests name the evaluator binary. The stored object is permanent.

use super::ConformancePublicationErrorV1;
use crate::{hex_digest, ConformanceReportV1};
use pos_crypto::jcs::JsonV1;
use sha2::{Digest as _, Sha256};

/// The largest build provenance (1 MiB, inclusive), the bound of a permanent record.
pub const MAX_BUILD_PROVENANCE_BYTES_V1: usize = 1 << 20;

/// The two evaluator digests first.
const MEMBERS: [&str; 11] = [
    "evaluator_blake3",
    "evaluator_sha256",
    "cargo_lock_blake3",
    "commit",
    "repository",
    "run_attempt",
    "run_id",
    "runner_image",
    "rustc_version",
    "workflow_path",
    "workflow_ref",
];

/// Refuse a provenance that is not the one `report` commits to for `evaluator_binary`.
pub(super) fn check_build_provenance(
    provenance: &[u8],
    report: &ConformanceReportV1,
    evaluator_binary: &[u8],
) -> Result<(), ConformancePublicationErrorV1> {
    let digests = [
        JsonV1::Text(hex_digest(&report.evaluator_binary_digest)),
        JsonV1::Text(hex_digest(&Sha256::digest(evaluator_binary).into())),
    ];
    let named = JsonV1::parse_canonical(provenance)
        .and_then(|value| value.into_members(MEMBERS))
        .is_some_and(|members| {
            members.starts_with(&digests)
                && members
                    .iter()
                    .all(|member| matches!(member, JsonV1::Text(text) if !text.is_empty()))
        });
    if named && *blake3::hash(provenance).as_bytes() == report.evaluator_build_provenance_digest {
        Ok(())
    } else {
        Err(ConformancePublicationErrorV1::BuildProvenanceMismatch)
    }
}

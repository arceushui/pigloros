//! The error of a Gateway read that ran inside the fenced consent snapshot.

use super::host_error_to_core;
use pos_core::{CoreError, ErasureHostErrorV1};
use pos_runtime::ConsentSnapshotReadErrorV1;

/// The error of a host sender read inside the fenced consent snapshot.
pub(super) type FencedReadErrorV1 = ConsentSnapshotReadErrorV1<ErasureHostErrorV1>;

/// The result of a host sender read inside the fenced consent snapshot.
pub(super) type FencedReadV1<T> = Result<T, FencedReadErrorV1>;

/// The store error of a fenced read: an authority refusal keeps its kind so
/// the Gateway answers it as a retryable unavailability.
pub(super) fn core_error(error: FencedReadErrorV1) -> CoreError {
    match error {
        ConsentSnapshotReadErrorV1::Host(error) | ConsentSnapshotReadErrorV1::Read(error) => {
            host_error_to_core(error)
        }
        ConsentSnapshotReadErrorV1::Authority(refusal) => CoreError::ConsentAuthority(refusal),
    }
}

/// Whether a fenced read was refused because its Timeline is access-frozen.
pub(super) const fn is_frozen<T>(read: &FencedReadV1<T>) -> bool {
    matches!(
        read,
        Err(
            ConsentSnapshotReadErrorV1::Host(ErasureHostErrorV1::AccessFrozen)
                | ConsentSnapshotReadErrorV1::Read(ErasureHostErrorV1::AccessFrozen)
        )
    )
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
pub(in crate::executor) mod fixtures;

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;

//! The error of a Gateway read that ran inside the fenced consent snapshot.

use super::{host_error_to_core, StoreExecutorError};
use pos_core::{CoreError, ErasureHostErrorV1};
use pos_runtime::ConsentSnapshotReadErrorV1;

/// The error of a host sender read inside the fenced consent snapshot.
pub(super) type FencedReadErrorV1 = ConsentSnapshotReadErrorV1<ErasureHostErrorV1>;

/// The result of a host sender read inside the fenced consent snapshot.
pub(super) type FencedReadV1<T> = Result<T, FencedReadErrorV1>;

/// The store error of a snapshot read: an authority refusal keeps its kind so
/// the Gateway answers it as a retryable unavailability.
pub(super) fn snapshot_core_error<E>(
    error: ConsentSnapshotReadErrorV1<E>,
    read: impl FnOnce(E) -> CoreError,
) -> CoreError {
    match error {
        ConsentSnapshotReadErrorV1::Host(error) => host_error_to_core(error),
        ConsentSnapshotReadErrorV1::Authority(refusal) => CoreError::ConsentAuthority(refusal),
        ConsentSnapshotReadErrorV1::Read(error) => read(error),
    }
}

/// The store error of a fenced host sender read.
pub(super) fn core_error(error: FencedReadErrorV1) -> CoreError {
    snapshot_core_error(error, host_error_to_core)
}

/// The executor error of a fenced page read: a stale generation keeps its own
/// answer.
pub(super) fn executor_error(error: FencedReadErrorV1) -> StoreExecutorError {
    match error {
        ConsentSnapshotReadErrorV1::Host(ErasureHostErrorV1::StaleGeneration)
        | ConsentSnapshotReadErrorV1::Read(ErasureHostErrorV1::StaleGeneration) => {
            StoreExecutorError::StaleGeneration
        }
        error => StoreExecutorError::Store(core_error(error)),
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

#[cfg(all(test, target_os = "linux"))]
#[cfg_attr(coverage_nightly, coverage(off))]
pub(in crate::executor) mod fixtures;

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;

#[cfg(all(test, target_os = "linux"))]
#[cfg_attr(coverage_nightly, coverage(off))]
mod command_tests;

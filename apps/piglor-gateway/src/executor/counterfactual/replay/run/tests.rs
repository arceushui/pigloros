use pos_core::ConsentAuthorityErrorV1;

use super::*;

#[test]
fn a_refused_write_or_read_ends_its_step() {
    for (error, step) in [
        (ErasureHostErrorV1::AccessFrozen, ReplayStepV1::Erased),
        (ErasureHostErrorV1::ModeBindingStale, ReplayStepV1::Stale),
        (ErasureHostErrorV1::AdapterFailure, ReplayStepV1::Retry),
    ] {
        assert_eq!(host_step(error), step);
    }
    for (error, step) in [
        (ReplayInputErrorV1::Erased, ReplayStepV1::Erased),
        (ReplayInputErrorV1::Corrupt, ReplayStepV1::Corrupt),
        (
            ReplayInputErrorV1::Read(WriteRefusalV1::Refused),
            ReplayStepV1::Retry,
        ),
    ] {
        assert_eq!(input_step(error), step);
    }
}

#[test]
fn a_failed_rebuild_repeats_erases_or_fails() {
    let frozen = SubjectExportFailureV1::Store(CoreError::ErasureAccessFrozen);
    assert_eq!(export_failure(&frozen), Err(ReplayStepV1::Erased));
    let store = SubjectExportFailureV1::Store(CoreError::ModeBindingStale);
    assert_eq!(export_failure(&store), Err(ReplayStepV1::Retry));
    assert_eq!(
        export_failure(&SubjectExportFailureV1::Internal),
        Ok(internal())
    );
}

#[test]
fn a_history_that_is_not_read_repeats_or_fails() {
    assert_eq!(
        history_failure(ExportReadErrorV1::ReadBytesExceeded),
        Ok(internal())
    );
    let host = ExportReadErrorV1::Host(ErasureHostErrorV1::ModeBindingStale);
    assert_eq!(history_failure(host), Err(ReplayStepV1::Stale));
    let consent = ExportReadErrorV1::Consent(ConsentAuthorityErrorV1::Quarantined);
    for error in [ExportReadErrorV1::DeadlineExceeded, consent] {
        assert_eq!(history_failure(error), Err(ReplayStepV1::Retry));
    }
}

#[test]
fn only_an_erasure_leaves_a_replay_without_a_history() {
    let frozen = ExportReadErrorV1::Host(ErasureHostErrorV1::AccessFrozen);
    for error in [frozen, ExportReadErrorV1::Incomplete] {
        assert!(matches!(folded_history(Err(error)), Ok(None)));
    }
    assert!(matches!(
        folded_history(Err(ExportReadErrorV1::DeadlineExceeded)),
        Err(Err(ReplayStepV1::Retry))
    ));
}

use pos_core::ConsentAuthorityErrorV1;

use super::{super::export_error, *};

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
    assert_eq!(export_error(&frozen), ReplayInputErrorV1::Erased);
    let store = SubjectExportFailureV1::Store(CoreError::ModeBindingStale);
    assert_eq!(export_failure(&store), Err(ReplayStepV1::Retry));
    assert_eq!(
        export_error(&store),
        ReplayInputErrorV1::Read(WriteRefusalV1::Refused)
    );
    assert_eq!(
        export_failure(&SubjectExportFailureV1::Internal),
        Ok(internal())
    );
    assert_eq!(
        export_error(&SubjectExportFailureV1::Internal),
        ReplayInputErrorV1::Corrupt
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

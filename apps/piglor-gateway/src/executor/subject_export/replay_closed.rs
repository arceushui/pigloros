//! Without the Replay code an export has no seal, record or signature.

use pos_runtime::{ErasureExecutionHostV1, ExportClaimV1, ExportReplayReleaseV1};

use super::{
    BuiltExportMemberV1, ExportBuiltRecordsV1, ExportLimitsV1, ExportResult, StoredExportV1,
};
use crate::{
    export_signer::ExportSignerV1,
    subject_export::{SubjectExportFailureV1, SubjectExportSignatureV1},
};

pub(super) fn seal_new_export(
    _host: &mut ErasureExecutionHostV1,
    _claim: &ExportClaimV1,
    _built: &[BuiltExportMemberV1],
    _release: Option<&ExportReplayReleaseV1>,
    _limits: &ExportLimitsV1,
) -> ExportResult<Option<[u8; 16]>> {
    Ok(None)
}

pub(super) fn export_built_records(
    _host: &mut ErasureExecutionHostV1,
    _stored: &StoredExportV1,
    _built: &[BuiltExportMemberV1],
) -> ExportResult<Option<ExportBuiltRecordsV1>> {
    Ok(None)
}

pub(super) fn export_manifest_signature(
    _host: &mut ErasureExecutionHostV1,
    _signer: &ExportSignerV1,
    _manifest_digest: [u8; 32],
) -> ExportResult<SubjectExportSignatureV1> {
    Err(SubjectExportFailureV1::Internal)
}

//! The `destroy` command.

use pos_core::TimelineId;
use pos_crypto::subject_key::subject_owner_id;
use pos_owner_adapter::destruction::{destroy_owner, DestructionFailureV1, DestructionReportV1};
use pos_store::sqlite::owner_store_adapters::require_destroy_fence_readable;

use crate::command::Request;
use crate::confirm::confirm_subject;
use crate::env::Env;
use crate::error::CliError;
use crate::session::Session;
use crate::subject::{self, Standing};

/// Destroy every data key of the subject.
///
/// The subject ID is typed on the terminal first, and no authenticator is
/// touched. Every live epoch becomes pending in one transaction and is then
/// destroyed in ascending epoch order. A valid erasure fence row never blocks
/// the command. The owner signing identity is never touched.
///
/// # Errors
/// Returns `SubjectUnavailable` unless the subject owns exactly one root,
/// before any fence row is read, `RegistryRefused` for an unreadable
/// registry, `NotEnrolled` without a live data key,
/// `ErasureFenceUnreadable` for a fence row that cannot be read or parsed, the
/// refusal of the confirmation, and then the first failure in epoch order:
/// `DestructionFailed` for a definite one, `DestructionRetryLater` for one a
/// later run can clear, `DestructionConflict` for a pending destruction of
/// another authorization (nothing is marked), and `StoreUnavailable` for a
/// quarantined store. An
/// epoch that failed stays pending and a rerun finishes it.
pub fn run<E: Env>(env: &mut E, request: &Request) -> Result<(), CliError> {
    Session::with(env, request, |env, session| {
        let timeline = subject::root_timeline(session, request.subject)?;
        subject::standing(session, request.subject).and_then(Standing::require_live)?;
        require_fence_rows_readable(session, timeline)?;
        confirm_subject(env, request)?;
        destroy_all(session, request)
    })
}

fn require_fence_rows_readable(
    session: &mut Session,
    timeline: TimelineId,
) -> Result<(), CliError> {
    session
        .root()
        .seams()
        .store
        .guarded(|binding| require_destroy_fence_readable(binding, timeline))
        .ok()
        .and_then(Result::ok)
        .ok_or(CliError::ErasureFenceUnreadable)
}

fn destroy_all(session: &mut Session, request: &Request) -> Result<(), CliError> {
    let owner_id = subject_owner_id(request.subject)
        .ok()
        .ok_or(CliError::SubjectUnavailable)?;
    let seams = session.root().seams();
    destroy_owner(seams.lock, seams.store, &owner_id)
        .map_err(refusal)
        .and_then(|report| first_failure(&report))
}

/// The first failure of the report, in epoch order.
fn first_failure(report: &DestructionReportV1) -> Result<(), CliError> {
    report
        .failed
        .first()
        .map_or(Ok(()), |(_, failure)| Err(refusal(*failure)))
}

const fn refusal(failure: DestructionFailureV1) -> CliError {
    match failure {
        DestructionFailureV1::ArtifactIdentityMismatch
        | DestructionFailureV1::ArtifactInventoryUnrecognized => CliError::DestructionFailed,
        DestructionFailureV1::DestructionRetryLater => CliError::DestructionRetryLater,
        DestructionFailureV1::ContextQuarantined => CliError::StoreUnavailable,
        DestructionFailureV1::AuthorizationConflict => CliError::DestructionConflict,
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;

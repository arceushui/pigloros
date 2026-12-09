//! The `enroll` command.

use pos_core::EntityId;
use pos_owner_adapter::enrollment::OwnerEnrollmentAdapter;
use pos_owner_adapter::stores::QualifiedOwnerStores;
use pos_owner_bridge::BridgeError;
use pos_store::owner_store_binding::QualifiedSqliteStoreV1;
use pos_store::sqlite::owner_store_adapters::subject_root_timeline;

use crate::command::Request;
use crate::env::Env;
use crate::error::CliError;
use crate::host;
use crate::session::Session;

/// Enroll the subject's key through the authenticator ceremony.
///
/// # Errors
/// Returns the refusal of the store, the subject lookup, the registry or the
/// ceremony; nothing is enrolled then.
pub fn run<E: Env>(env: &mut E, request: &Request) -> Result<(), CliError> {
    Session::with(env, request, |env, session| {
        let seams = session.root().seams();
        require_root_timeline(seams.store, request.subject)?;
        let mut adapter = OwnerEnrollmentAdapter::open(
            seams.lock,
            request.subject_id(),
            None,
            QualifiedOwnerStores::new(seams.store),
            env.random(),
        )
        .map_err(refused)?;
        let context = adapter.context().clone();
        let mut bridge = host::bridge(env)?;
        bridge.enroll(&context, &mut adapter).map_err(refused)
    })
}

fn require_root_timeline(
    store: &mut QualifiedSqliteStoreV1,
    subject: EntityId,
) -> Result<(), CliError> {
    store
        .guarded(|binding| subject_root_timeline(binding, subject))
        .ok()
        .and_then(Result::ok)
        .is_some()
        .then_some(())
        .ok_or(CliError::SubjectUnavailable)
}

const fn refused(error: BridgeError) -> CliError {
    match error {
        BridgeError::Owner(_) => CliError::RegistryRefused,
        _ => CliError::CeremonyFailed,
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;

//! The `enroll` command.

use pos_owner_adapter::enrollment::OwnerEnrollmentAdapter;
use pos_owner_adapter::stores::QualifiedOwnerStores;

use crate::command::Request;
use crate::env::Env;
use crate::error::CliError;
use crate::host;
use crate::session::Session;
use crate::subject;

/// Enroll the subject's key through the authenticator ceremony.
///
/// # Errors
/// Returns the refusal of the store, the subject lookup, the registry or the
/// ceremony; nothing is enrolled then.
pub fn run<E: Env>(env: &mut E, request: &Request) -> Result<(), CliError> {
    Session::with(env, request, |env, session| {
        subject::root_timeline(session, request.subject)?;
        let seams = session.root().seams();
        let mut adapter = OwnerEnrollmentAdapter::open(
            seams.lock,
            request.subject_id(),
            None,
            QualifiedOwnerStores::new(seams.store),
            env.random(),
        )?;
        let context = adapter.context().clone();
        let mut bridge = host::bridge(env)?;
        bridge
            .enroll(&context, &mut adapter)
            .map_err(CliError::from)
    })
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;

//! The `enroll` command.

use pos_owner_adapter::ceremony::{enroll_subject, next_enrollment_epoch};
use pos_store::sqlite::owner_store_adapters::owner_signing_identity_registered;

use crate::command::Request;
use crate::env::Env;
use crate::error::CliError;
use crate::host;
use crate::session::Session;
use crate::subject;

/// Enroll the subject's key through the authenticator ceremony.
///
/// The first enrollment of a store also registers the owner's signing
/// identity at the epoch it enrolls, before the ceremony, so that a refusal to
/// register it enrolls nothing; a ceremony that then fails leaves only the
/// registered identity, which a retry finds again.
///
/// # Errors
/// Returns the refusal of the store, the subject lookup, the signing identity,
/// the registry or the ceremony; no key is enrolled then.
pub fn run<E: Env>(env: &mut E, request: &Request) -> Result<(), CliError> {
    Session::with(env, request, |env, session| {
        subject::root_timeline(session, request.subject)?;
        register_signing_identity(env, session, request)?;
        let mut seams = session.root().seams();
        enroll_subject(&mut seams, request.subject_id(), env.random(), || {
            host::bridge(env)
        })
    })
}

/// Register the owner signing identity at the epoch this enrollment takes,
/// unless the registry already holds it, in which case its key file must load at
/// the registered epoch.
fn register_signing_identity<E: Env>(
    env: &mut E,
    session: &mut Session,
    request: &Request,
) -> Result<(), CliError> {
    session
        .root()
        .seams()
        .store
        .guarded(owner_signing_identity_registered)
        .ok()
        .and_then(Result::ok)
        .ok_or(CliError::RegistryRefused)
        .and_then(|registered| {
            if registered {
                subject::verify_signing_key(session)
            } else {
                let epoch = next_enrollment_epoch(
                    &mut session.root().seams(),
                    request.subject_id(),
                    env.random(),
                )?;
                session
                    .root()
                    .load_or_create_signing_identity(epoch)
                    .map(drop)
                    .map_err(CliError::from)
            }
        })
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;

//! The `enroll` command.

use pos_owner_adapter::enrollment::OwnerEnrollmentAdapter;
use pos_owner_adapter::stores::QualifiedOwnerStores;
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

/// Register the owner signing identity at the epoch this enrollment takes,
/// unless the registry already holds it, in which case its key file must load at
/// the registered epoch.
fn register_signing_identity<E: Env>(
    env: &mut E,
    session: &mut Session,
    request: &Request,
) -> Result<(), CliError> {
    let registered = session
        .root()
        .seams()
        .store
        .guarded(owner_signing_identity_registered)
        .ok()
        .and_then(Result::ok)
        .ok_or(CliError::RegistryRefused)?;
    if registered {
        subject::verify_signing_key(session)
    } else {
        let seams = session.root().seams();
        let epoch = OwnerEnrollmentAdapter::open(
            seams.lock,
            request.subject_id(),
            None,
            QualifiedOwnerStores::new(seams.store),
            env.random(),
        )
        .map(|adapter| adapter.context().epoch)?;
        session
            .root()
            .load_or_create_signing_identity(epoch)
            .map(drop)
            .map_err(CliError::from)
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;

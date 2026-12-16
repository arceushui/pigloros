//! The `enroll` command.

use pos_owner_adapter::ceremony::enroll_subject;
use pos_owner_adapter::stores::Enrollment;
use pos_store::sqlite::owner_store_adapters::owner_signing_identity_registered;

use crate::command::Request;
use crate::env::Env;
use crate::error::CliError;
use crate::host;
use crate::session::Session;
use crate::subject::{self, Standing};

/// The epoch at which a store first registers the owner signing identity.
const SIGNING_EPOCH: u64 = 1;

/// Enroll the subject's first key through the authenticator ceremony.
///
/// A subject that already has an active or retained key is refused, and one
/// whose keys are only pending destruction must retry later, or is refused
/// when another authorization recorded the destruction, both before any
/// effect; a further key is added by `rotate`.
///
/// The first enrollment of a store also registers the owner's signing
/// identity at the store's signing epoch, `1`, before the ceremony, so that a
/// refusal to register it enrolls nothing; a ceremony that then fails leaves
/// only the registered identity, which a retry finds again.
///
/// # Errors
/// Returns `AlreadyEnrolled`, `DestructionRetryLater` or, for a destruction
/// pending under another authorization, `DestructionConflict` for the standing
/// of the subject's keys, `RegistryRefused` for an unreadable registry, and the refusal of the store, the subject lookup, the
/// signing identity, the registry or the ceremony; no key is enrolled then.
pub fn run<E: Env>(env: &mut E, request: &Request) -> Result<(), CliError> {
    Session::with(env, request, |env, session| {
        subject::root_timeline(session, request.subject)?;
        subject::standing(session, request.subject).and_then(Standing::require_first_enrollment)?;
        register_signing_identity(session)?;
        let mut seams = session.root().seams();
        enroll_subject(
            &mut seams,
            request.subject_id(),
            Enrollment::First,
            env.random(),
            || host::bridge(env),
        )
    })
}

/// Register the owner signing identity at the store's signing epoch, unless
/// the registry already holds it, in which case its key file must load at the
/// registered epoch.
fn register_signing_identity(session: &mut Session) -> Result<(), CliError> {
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
                session
                    .root()
                    .load_or_create_signing_identity(SIGNING_EPOCH)
                    .map(drop)
                    .map_err(CliError::from)
            }
        })
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;

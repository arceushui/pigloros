//! The `rotate` command.

use pos_core::{EntityId, KeyRegistryStateV1, KeyRoleV1, OwnerIdV1};
use pos_crypto::subject_key::subject_owner_id;
use pos_owner_adapter::ceremony::enroll_subject;
use pos_store::sqlite::owner_subject_append::read_owner_key_registry;

use crate::command::Request;
use crate::confirm::confirm_subject;
use crate::env::Env;
use crate::error::CliError;
use crate::host;
use crate::session::Session;
use crate::subject;

/// Rotate the subject's data key: enroll a new credential at the next epoch.
///
/// The earlier epoch stays registered and only decrypts; no wrap, binding,
/// nonce row or Event is rewritten. The subject must have an active data key.
/// The subject ID is typed on the terminal before the ceremony. A rerun after
/// an unknown outcome is a new rotation.
///
/// # Errors
/// Returns `SubjectUnavailable` unless the subject owns exactly one root,
/// `NotEnrolled` or `DestructionRetryLater` without an active data key, the
/// refusal of the confirmation, and the refusal of the store, the registry or
/// the ceremony; no key is registered then.
pub fn run<E: Env>(env: &mut E, request: &Request) -> Result<(), CliError> {
    Session::with(env, request, |env, session| {
        subject::root_timeline(session, request.subject)?;
        require_active_key(session, request.subject)?;
        confirm_subject(env, request)?;
        let mut seams = session.root().seams();
        enroll_subject(&mut seams, request.subject_id(), env.random(), || {
            host::bridge(env)
        })
    })
}

/// Whether the registry holds an active data key of the subject; a registry
/// that cannot be read counts as one without it, so the command refuses.
fn require_active_key(session: &mut Session, subject: EntityId) -> Result<(), CliError> {
    let registry = read_owner_key_registry(session.root().seams().store)
        .ok()
        .flatten();
    let owner = subject_owner_id(subject)
        .ok()
        .and_then(|owner| OwnerIdV1::new(owner).ok());
    match registry.zip(owner) {
        Some((registry, owner)) => standing(&registry, &owner),
        None => Err(CliError::NotEnrolled),
    }
}

fn standing(registry: &KeyRegistryStateV1, owner: &OwnerIdV1) -> Result<(), CliError> {
    if registry
        .active_key(owner, KeyRoleV1::SubjectDataEncryption)
        .is_some()
    {
        Ok(())
    } else if registry.pending_destruction_requests().any(|request| {
        request.identity.owner_id == *owner
            && request.identity.role == KeyRoleV1::SubjectDataEncryption
    }) {
        Err(CliError::DestructionRetryLater)
    } else {
        Err(CliError::NotEnrolled)
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;

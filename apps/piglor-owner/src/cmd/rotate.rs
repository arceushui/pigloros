//! The `rotate` command.

use pos_owner_adapter::ceremony::enroll_subject;
use pos_owner_adapter::stores::Enrollment;

use crate::command::Request;
use crate::confirm::confirm_subject;
use crate::env::Env;
use crate::error::CliError;
use crate::host;
use crate::session::Session;
use crate::subject::{self, Standing};

/// Rotate the subject's data key: enroll a new credential at the next epoch.
///
/// The earlier epoch stays registered and only decrypts; no wrap, binding,
/// nonce row or Event is rewritten. The subject must have an active data key.
/// The subject ID is typed on the terminal before the ceremony. A rerun after
/// an unknown outcome is a new rotation.
///
/// # Errors
/// Returns `SubjectUnavailable` unless the subject owns exactly one root,
/// `RegistryRefused` for an unreadable registry, `NotEnrolled`,
/// `DestructionRetryLater` or, for a destruction pending under
/// another authorization, `DestructionConflict` without an active data key, the
/// refusal of the confirmation, and the refusal of the store, the registry or
/// the ceremony; no key is registered then.
pub fn run<E: Env>(env: &mut E, request: &Request) -> Result<(), CliError> {
    Session::with(env, request, |env, session| {
        subject::root_timeline(session, request.subject)?;
        let active_epoch = subject::standing(session, request.subject)
            .and_then(Standing::require_active)
            .and_then(|()| subject::active_epoch(session, request.subject))?;
        confirm_subject(env, request)?;
        let mut seams = session.root().seams();
        enroll_subject(
            &mut seams,
            request.subject_id(),
            Enrollment::Rotation { active_epoch },
            env.random(),
            || host::bridge(env),
        )
    })
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;

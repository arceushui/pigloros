//! The `read-field` command.

use pos_core::{CanonicalBytes, EntityId, FieldStateV1, TimelineId};
use pos_crypto::subject_field_read::{SubjectFieldOwnerReadPortV1, SubjectFieldSelectorV1};
use pos_owner_adapter::ceremony::unlock_subject;
use pos_store::owner_store_binding::QualifiedSqliteStoreV1;
use pos_store::sqlite::owner_subject_field_read::OwnerSubjectFieldReaderV1;
use pos_store::subject_data_consumer::{SubjectKeyringV1, PERSONA_PREFERENCE_WEIGHTS_FIELD_TAG};
use zeroize::Zeroizing;

use crate::command::Request;
use crate::env::{require_redirected_stdout, write_output, Env};
use crate::error::CliError;
use crate::host::bridge;
use crate::session::Session;
use crate::subject;

/// Run the command.
///
/// Only the subject's active data epoch is unlocked, so a value written under
/// an earlier epoch and not rewritten since a later enrollment is refused.
///
/// # Errors
/// Returns the first refusal; standard output stays empty on every failure.
pub fn run<E: Env>(env: &mut E, request: &Request) -> Result<(), CliError> {
    require_redirected_stdout(env)?;
    let (_, selector) = registered_field(request.tag.as_deref())?;
    let plaintext = Session::with(env, request, |env, session| {
        read_plaintext(env, session, request, selector)
    })?;
    write_output(env, &plaintext)
}

/// The tag and selector of a registered field.
pub(super) fn registered_field(
    tag: Option<&str>,
) -> Result<(&'static str, SubjectFieldSelectorV1), CliError> {
    if tag == Some(PERSONA_PREFERENCE_WEIGHTS_FIELD_TAG) {
        Ok((
            PERSONA_PREFERENCE_WEIGHTS_FIELD_TAG,
            SubjectFieldSelectorV1::PersonaPreferenceWeights,
        ))
    } else {
        Err(CliError::InvalidFieldTag)
    }
}

fn read_plaintext<E: Env>(
    env: &mut E,
    session: &mut Session,
    request: &Request,
    selector: SubjectFieldSelectorV1,
) -> Result<Zeroizing<Vec<u8>>, CliError> {
    let timeline = subject::root_timeline(session, request.subject)?;
    let (mut keys, epoch) = subject::reader(session, request.subject)?;
    let mut seams = session.root().seams();
    unlock_subject(&mut seams, request.subject_id(), epoch, || bridge(env))?
        .install_into(&mut keys)
        .ok()
        .ok_or(CliError::RegistryRefused)
        .and_then(|_| read_value(seams.store, &keys, (timeline, request.subject), selector))
}

/// The latest value of the field through the reader, which refuses every
/// state but a present value.
pub(super) fn read_value(
    store: &mut QualifiedSqliteStoreV1,
    keys: &SubjectKeyringV1,
    (timeline, subject): (TimelineId, EntityId),
    selector: SubjectFieldSelectorV1,
) -> Result<Zeroizing<Vec<u8>>, CliError> {
    let mut delivered = None;
    let finished = OwnerSubjectFieldReaderV1::new(store, keys).with_subject_field_read(
        timeline,
        subject,
        selector,
        &mut |outcome| {
            delivered = Some(outcome);
            Ok(())
        },
    );
    let state = finished.ok().and(delivered).and_then(Result::ok);
    let Some(FieldStateV1::Present(bytes)) = state else {
        return Err(CliError::ReadRefused);
    };
    Ok(plaintext_of(bytes))
}

fn plaintext_of(bytes: CanonicalBytes) -> Zeroizing<Vec<u8>> {
    let plaintext = Zeroizing::new(bytes.as_slice().to_vec());
    drop(bytes.try_zeroize_owned());
    plaintext
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;

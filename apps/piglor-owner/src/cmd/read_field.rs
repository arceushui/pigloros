//! The `read-field` command.

use pos_core::{CanonicalBytes, EntityId, FieldStateV1, TimelineId};
use pos_crypto::subject_field_read::{SubjectFieldOwnerReadPortV1, SubjectFieldSelectorV1};
use pos_owner_adapter::stores::QualifiedOwnerStores;
use pos_owner_adapter::unlock::{OwnerUnlockAdapter, SubjectKeyringEntry};
use pos_owner_bridge::encryptor_lock::linux::SubjectEncryptorLock;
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
/// # Errors
/// Returns the first refusal; standard output stays empty on every failure.
pub fn run<E: Env>(env: &mut E, request: &Request) -> Result<(), CliError> {
    require_redirected_stdout(env)?;
    require_registered_tag(request)?;
    let plaintext = Session::with(env, request, |env, session| {
        read_plaintext(env, session, request)
    })?;
    write_output(env, &plaintext)
}

fn require_registered_tag(request: &Request) -> Result<(), CliError> {
    if request.tag.as_deref() == Some(PERSONA_PREFERENCE_WEIGHTS_FIELD_TAG) {
        Ok(())
    } else {
        Err(CliError::InvalidFieldTag)
    }
}

fn read_plaintext<E: Env>(
    env: &mut E,
    session: &mut Session,
    request: &Request,
) -> Result<Zeroizing<Vec<u8>>, CliError> {
    let timeline = subject::root_timeline(session, request.subject)?;
    let (mut keys, epoch) = subject::reader(session, request.subject)?;
    let seams = session.root().seams();
    unlock(env, seams.lock, seams.store, request, epoch)?
        .install_into(&mut keys)
        .ok()
        .ok_or(CliError::RegistryRefused)?;
    read_value(seams.store, &keys, timeline, request.subject)
}

fn unlock<E: Env>(
    env: &mut E,
    lock: &SubjectEncryptorLock,
    store: &mut QualifiedSqliteStoreV1,
    request: &Request,
    epoch: u64,
) -> Result<SubjectKeyringEntry, CliError> {
    let mut stores = QualifiedOwnerStores::new(store);
    let mut adapter = OwnerUnlockAdapter::open(lock, request.subject_id(), epoch, &mut stores)?;
    let prepared = adapter.request();
    let mut owner_bridge = bridge(env)?;
    prepared
        .binding()
        .and_then(|binding| owner_bridge.unlock(&binding, prepared.prf_input(), &mut adapter))
        .map_err(CliError::from)
}

/// The latest value of the field through the reader, which refuses every
/// state but a present value.
pub(super) fn read_value(
    store: &mut QualifiedSqliteStoreV1,
    keys: &SubjectKeyringV1,
    timeline: TimelineId,
    subject: EntityId,
) -> Result<Zeroizing<Vec<u8>>, CliError> {
    let mut delivered = None;
    let finished = OwnerSubjectFieldReaderV1::new(store, keys).with_subject_field_read(
        timeline,
        subject,
        SubjectFieldSelectorV1::PersonaPreferenceWeights,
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

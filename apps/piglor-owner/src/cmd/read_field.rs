//! The `read-field` command.

use pos_core::{
    CanonicalBytes, EntityId, FieldStateV1, KeyRegistryStateV1, KeyRoleV1, OwnerIdV1, TimelineId,
    RESERVED_OWNER_PROCESS_OWNER_ID,
};
use pos_crypto::subject_field_read::{SubjectFieldOwnerReadPortV1, SubjectFieldSelectorV1};
use pos_owner_adapter::stores::QualifiedOwnerStores;
use pos_owner_adapter::unlock::{OwnerUnlockAdapter, SubjectKeyringEntry};
use pos_owner_bridge::encryptor_lock::linux::SubjectEncryptorLock;
use pos_owner_bridge::BridgeError;
use pos_store::owner_store_binding::QualifiedSqliteStoreV1;
use pos_store::sqlite::owner_store_adapters::subject_root_timeline;
use pos_store::sqlite::owner_subject_append::read_owner_key_registry;
use pos_store::sqlite::owner_subject_field_read::OwnerSubjectFieldReaderV1;
use pos_store::subject_data_consumer::{SubjectKeyringV1, PERSONA_PREFERENCE_WEIGHTS_FIELD_TAG};
use zeroize::Zeroizing;

use crate::command::Request;
use crate::env::{require_redirected_stdout, write_output, Env};
use crate::error::CliError;
use crate::host::bridge;
use crate::session::Session;

const REGISTRY_REFUSED: CliError = CliError::RegistryRefused;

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
    let seams = session.root().seams();
    let timeline = subject_timeline(seams.store, request.subject)?;
    let keys = unlocked_keyring(env, seams.lock, seams.store, request)?;
    read_value(seams.store, &keys, timeline, request.subject)
}

fn subject_timeline(
    store: &mut QualifiedSqliteStoreV1,
    subject: EntityId,
) -> Result<TimelineId, CliError> {
    store
        .guarded(|binding| subject_root_timeline(binding, subject))
        .ok()
        .and_then(Result::ok)
        .ok_or(CliError::SubjectUnavailable)
}

fn unlocked_keyring<E: Env>(
    env: &mut E,
    lock: &SubjectEncryptorLock,
    store: &mut QualifiedSqliteStoreV1,
    request: &Request,
) -> Result<SubjectKeyringV1, CliError> {
    let registry = read_owner_key_registry(store).ok().flatten();
    let (mut keys, epoch) = registry
        .and_then(|registry| keyring(&registry, request.subject))
        .ok_or(REGISTRY_REFUSED)?;
    unlock(env, lock, store, request, epoch)
        .and_then(|entry| entry.install_into(&mut keys).ok().ok_or(REGISTRY_REFUSED))
        .map(|_identity| keys)
}

fn keyring(registry: &KeyRegistryStateV1, subject: EntityId) -> Option<(SubjectKeyringV1, u64)> {
    let signing_owner = OwnerIdV1::from_static(RESERVED_OWNER_PROCESS_OWNER_ID);
    registry
        .active_key(&signing_owner, KeyRoleV1::TimelineIntegritySigning)
        .and_then(|record| {
            record
                .public_verification_key
                .map(|key| (record.identity, key))
        })
        .and_then(|(identity, key)| SubjectKeyringV1::new(subject, identity, key).ok())
        .and_then(|keys| {
            let owner = keys.key_identity(0).owner_id;
            registry
                .active_key(&owner, KeyRoleV1::SubjectDataEncryption)
                .map(|record| (keys, record.identity.epoch))
        })
}

fn unlock<E: Env>(
    env: &mut E,
    lock: &SubjectEncryptorLock,
    store: &mut QualifiedSqliteStoreV1,
    request: &Request,
    epoch: u64,
) -> Result<SubjectKeyringEntry, CliError> {
    let mut stores = QualifiedOwnerStores::new(store);
    let mut adapter = OwnerUnlockAdapter::open(lock, request.subject_id(), epoch, &mut stores)
        .map_err(unlock_refusal)?;
    let prepared = adapter.request();
    let mut owner_bridge = bridge(env)?;
    prepared
        .binding()
        .and_then(|binding| owner_bridge.unlock(&binding, prepared.prf_input(), &mut adapter))
        .map_err(unlock_refusal)
}

const fn unlock_refusal(error: BridgeError) -> CliError {
    if matches!(error, BridgeError::Owner(_)) {
        REGISTRY_REFUSED
    } else {
        CliError::CeremonyFailed
    }
}

fn read_value(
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

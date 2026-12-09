//! The `write-field` command.

use pos_core::{
    EntityId, EventId, KeyIdentityV1, KeyRoleV1, OwnerIdV1, TimelineId,
    RESERVED_OWNER_PROCESS_OWNER_ID,
};
use pos_crypto::key_roles::SigningKeyMaterial;
use pos_crypto::preference_weights::validate_preference_weights;
use pos_crypto::subject_data::MAX_SUBJECT_DATA_BYTES;
use pos_crypto::subject_key::subject_owner_id;
use pos_owner_adapter::root::OwnerRootSeamsV1;
use pos_owner_adapter::stores::QualifiedOwnerStores;
use pos_owner_adapter::unlock::{OwnerUnlockAdapter, SubjectKeyringEntry};
use pos_owner_bridge_codec::SubjectId;
use pos_store::owner_store_binding::QualifiedSqliteStoreV1;
use pos_store::sqlite::owner_store_adapters::{
    latest_subject_field_event_id, subject_root_timeline,
};
use pos_store::sqlite::owner_subject_append::read_owner_key_registry;
use pos_store::subject_data_consumer::owner_write::{
    append_owner_subject_field, OwnerSubjectFieldAppendV1,
};
use pos_store::subject_data_consumer::{SubjectKeyringV1, PERSONA_PREFERENCE_WEIGHTS_FIELD_TAG};

use crate::command::Request;
use crate::env::{read_input, Env};
use crate::error::CliError;
use crate::host::bridge;
use crate::session::Session;

/// The subject, Timeline, epoch and value of one field write.
struct Target<'a> {
    subject: EntityId,
    timeline: TimelineId,
    epoch: u64,
    tag: &'a str,
    plaintext: &'a [u8],
}

/// Write standard input as the next value of the subject's field.
///
/// The input is read and checked before anything is composed; the subject
/// is then unlocked through the ceremony and the value appended to the
/// subject's root Timeline after the latest value of the field. A retry of the
/// same input is idempotent.
///
/// # Errors
/// Returns the refusal of the input, the owner root, the subject lookup, the
/// signing identity, the ceremony or the append.
pub fn run<E: Env>(env: &mut E, request: &Request) -> Result<(), CliError> {
    let tag = request.tag.as_deref().unwrap_or_default();
    let plaintext = read_input(env, MAX_SUBJECT_DATA_BYTES)?;
    require_document(tag, &plaintext)?;
    Session::with(env, request, |env, session| {
        write(env, session, request.subject, (tag, &plaintext))
    })
}

fn require_document(tag: &str, plaintext: &[u8]) -> Result<(), CliError> {
    (tag == PERSONA_PREFERENCE_WEIGHTS_FIELD_TAG && validate_preference_weights(plaintext).is_ok())
        .then_some(())
        .ok_or(CliError::InvalidDocument)
}

fn write<E: Env>(
    env: &mut E,
    session: &mut Session,
    subject: EntityId,
    (tag, plaintext): (&str, &[u8]),
) -> Result<(), CliError> {
    let root = session.root();
    let (timeline, epoch) =
        locate(root.seams().store, subject).ok_or(CliError::SubjectUnavailable)?;
    let signing = root.load_or_create_signing_identity(epoch)?;
    let mut seams = root.seams();
    let entry = unlock(
        env,
        &mut seams,
        SubjectId::from_bytes(subject.inner().to_bytes()),
        epoch,
    )?;
    let target = Target {
        subject,
        timeline,
        epoch,
        tag,
        plaintext,
    };
    append(&mut seams, entry, &signing, &target).ok_or(CliError::WriteRefused)
}

/// The subject's root Timeline and the epoch of its active data key.
fn locate(store: &mut QualifiedSqliteStoreV1, subject: EntityId) -> Option<(TimelineId, u64)> {
    let timeline = store
        .guarded(|binding| subject_root_timeline(binding, subject))
        .ok()
        .and_then(Result::ok);
    let epoch = read_owner_key_registry(store)
        .ok()
        .flatten()
        .zip(
            subject_owner_id(subject)
                .ok()
                .and_then(|owner| OwnerIdV1::new(owner).ok()),
        )
        .and_then(|(registry, owner)| registry.active_key(&owner, KeyRoleV1::SubjectDataEncryption))
        .map(|record| record.identity.epoch);
    timeline.zip(epoch)
}

fn unlock<E: Env>(
    env: &mut E,
    seams: &mut OwnerRootSeamsV1<'_>,
    subject: SubjectId,
    epoch: u64,
) -> Result<SubjectKeyringEntry, CliError> {
    let mut owner_bridge = bridge(env)?;
    OwnerUnlockAdapter::open(
        seams.lock,
        subject,
        epoch,
        &mut QualifiedOwnerStores::new(&mut *seams.store),
    )
    .and_then(|mut adapter| {
        let request = adapter.request();
        request
            .binding()
            .and_then(|binding| owner_bridge.unlock(&binding, request.prf_input(), &mut adapter))
    })
    .map_err(|_| CliError::CeremonyFailed)
}

/// Install the unlocked key and append the value after the field's latest value.
fn append(
    seams: &mut OwnerRootSeamsV1<'_>,
    entry: SubjectKeyringEntry,
    signing: &SigningKeyMaterial,
    target: &Target<'_>,
) -> Option<()> {
    let anchor = KeyIdentityV1::from_parts(
        OwnerIdV1::from_static(RESERVED_OWNER_PROCESS_OWNER_ID),
        KeyRoleV1::TimelineIntegritySigning,
        target.epoch,
    );
    SubjectKeyringV1::new(target.subject, anchor, signing.public_verification_key())
        .ok()
        .and_then(|mut keys| entry.install_into(&mut keys).ok().map(|_| keys))
        .and_then(|mut keys| {
            latest(seams.store, target).ok().and_then(|predecessor| {
                append_owner_subject_field(
                    seams.store,
                    &mut keys,
                    &mut seams.nonces,
                    seams.mac_key,
                    &OwnerSubjectFieldAppendV1 {
                        timeline_id: target.timeline,
                        epoch: target.epoch,
                        field_tag: target.tag,
                        plaintext: target.plaintext,
                        retry_identity: &retry_identity(
                            target.subject,
                            target.tag,
                            target.plaintext,
                        ),
                        expected_predecessor: predecessor,
                        signing,
                    },
                )
                .ok()
            })
        })
        .map(drop)
}

/// The latest value of the field, which is `None` before the first one.
fn latest(
    store: &mut QualifiedSqliteStoreV1,
    target: &Target<'_>,
) -> Result<Option<EventId>, CliError> {
    store
        .guarded(|binding| {
            latest_subject_field_event_id(binding, target.timeline, target.subject, target.tag)
        })
        .ok()
        .and_then(Result::ok)
        .ok_or(CliError::WriteRefused)
}

/// The identity under which a retry of the same write is recognized.
fn retry_identity(subject: EntityId, tag: &str, plaintext: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&subject.inner().to_bytes());
    hasher.update(&tag.len().to_le_bytes());
    hasher.update(tag.as_bytes());
    hasher.update(plaintext);
    *hasher.finalize().as_bytes()
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;

//! The `write-field` command.

use pos_core::{EntityId, EventId, TimelineId};
use pos_crypto::key_roles::SigningKeyMaterial;
use pos_crypto::preference_weights::validate_preference_weights;
use pos_crypto::subject_data::MAX_SUBJECT_DATA_BYTES;
use pos_owner_adapter::root::OwnerRootSeamsV1;
use pos_owner_adapter::stores::QualifiedOwnerStores;
use pos_owner_adapter::unlock::{OwnerUnlockAdapter, SubjectKeyringEntry};
use pos_owner_bridge_codec::SubjectId;
use pos_store::owner_store_binding::QualifiedSqliteStoreV1;
use pos_store::sqlite::owner_store_adapters::latest_subject_field_event_id;
use pos_store::subject_data_consumer::owner_write::{
    append_owner_subject_field, OwnerSubjectFieldAppendV1,
};
use pos_store::subject_data_consumer::{SubjectKeyringV1, PERSONA_PREFERENCE_WEIGHTS_FIELD_TAG};
use zeroize::Zeroize;

use crate::cmd::read_field::read_value;
use crate::command::Request;
use crate::env::{read_input, Env};
use crate::error::CliError;
use crate::host::bridge;
use crate::session::Session;
use crate::subject::{self, Signer};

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
/// The tag and the input are checked before anything is composed; the subject
/// is then unlocked through the ceremony and the value appended to the
/// subject's root Timeline after the latest value of the field.
///
/// A write whose value already is the field's latest value succeeds without
/// appending, so a retry, or a rerun after a crash that left the Event
/// committed, is idempotent. The retry identity covers the subject, the tag and
/// the plaintext only, so a value that was written once and then replaced is
/// never written again: its receipt exists and the append is refused.
///
/// # Errors
/// Returns the refusal of the input, the owner root, the subject lookup, the
/// signing identity, the ceremony or the append.
pub fn run<E: Env>(env: &mut E, request: &Request) -> Result<(), CliError> {
    let tag = require_tag(request)?;
    let plaintext = read_input(env, MAX_SUBJECT_DATA_BYTES)?;
    require_document(&plaintext)?;
    Session::with(env, request, |env, session| {
        write(env, session, request.subject, (tag, &plaintext))
    })
}

fn require_tag(request: &Request) -> Result<&str, CliError> {
    request
        .tag
        .as_deref()
        .filter(|tag| *tag == PERSONA_PREFERENCE_WEIGHTS_FIELD_TAG)
        .ok_or(CliError::InvalidFieldTag)
}

fn require_document(plaintext: &[u8]) -> Result<(), CliError> {
    validate_preference_weights(plaintext)
        .ok()
        .ok_or(CliError::InvalidDocument)
}

fn write<E: Env>(
    env: &mut E,
    session: &mut Session,
    subject: EntityId,
    (tag, plaintext): (&str, &[u8]),
) -> Result<(), CliError> {
    let timeline = subject::root_timeline(session, subject)?;
    let Signer {
        epoch,
        signing,
        mut keys,
    } = subject::signer(session, subject)?;
    let mut seams = session.root().seams();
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
    append(&mut seams, (entry, &mut keys), &signing, &target).ok_or(CliError::WriteRefused)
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
    .map_err(CliError::from)
}

/// Install the unlocked key and append the value after the field's latest
/// value, unless that already is the value.
fn append(
    seams: &mut OwnerRootSeamsV1<'_>,
    (entry, keys): (SubjectKeyringEntry, &mut SubjectKeyringV1),
    signing: &SigningKeyMaterial,
    target: &Target<'_>,
) -> Option<()> {
    entry
        .install_into(keys)
        .ok()
        .and_then(|_| latest(seams.store, target).ok())
        .and_then(|predecessor| {
            if already_current(seams.store, keys, target, predecessor) {
                Some(())
            } else {
                append_owner_subject_field(
                    seams.store,
                    keys,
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
                .map(drop)
            }
        })
}

/// Whether the field's latest value, when there is one, is the plaintext.
fn already_current(
    store: &mut QualifiedSqliteStoreV1,
    keys: &SubjectKeyringV1,
    target: &Target<'_>,
    predecessor: Option<EventId>,
) -> bool {
    predecessor
        .and_then(|_| read_value(store, keys, target.timeline, target.subject).ok())
        .is_some_and(|stored| stored.as_slice() == target.plaintext)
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
///
/// The plaintext passes through the hasher, which is wiped before it drops; the
/// stack copies the compiler may make of it cannot be wiped.
fn retry_identity(subject: EntityId, tag: &str, plaintext: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&subject.inner().to_bytes());
    hasher.update(&u32::try_from(tag.len()).unwrap_or(u32::MAX).to_le_bytes());
    hasher.update(tag.as_bytes());
    hasher.update(plaintext);
    let identity = *hasher.finalize().as_bytes();
    hasher.zeroize();
    identity
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;

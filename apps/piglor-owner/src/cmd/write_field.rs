//! The `write-field` command.

use pos_core::{EntityId, EventId, TimelineId};
use pos_crypto::key_roles::SigningKeyMaterial;
use pos_crypto::preference_weights::validate_preference_weights;
use pos_crypto::subject_data::MAX_SUBJECT_DATA_BYTES;
use pos_crypto::subject_field_read::SubjectFieldSelectorV1;
use pos_owner_adapter::ceremony::unlock_subject;
use pos_owner_adapter::root::OwnerRootSeamsV1;
use pos_owner_adapter::unlock::SubjectKeyringEntry;
use pos_owner_bridge_codec::SubjectId;
use pos_store::owner_store_binding::QualifiedSqliteStoreV1;
use pos_store::sqlite::owner_store_adapters::latest_subject_field_event_id;
use pos_store::subject_data_consumer::owner_write::{
    append_owner_subject_field, OwnerSubjectFieldAppendV1,
};
use pos_store::subject_data_consumer::SubjectKeyringV1;
use zeroize::Zeroize;

use crate::cmd::read_field::{read_value, registered_field};
use crate::command::Request;
use crate::env::{read_input, Env};
use crate::error::CliError;
use crate::host::bridge;
use crate::session::Session;
use crate::subject::{self, Signer};

const RETRY_IDENTITY_CONTEXT: &str = "pigloros/owner-write-field-retry/v1";

/// The subject, Timeline, epoch and value of one field write.
struct Target<'a> {
    subject: EntityId,
    timeline: TimelineId,
    epoch: u64,
    tag: &'a str,
    selector: SubjectFieldSelectorV1,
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
/// committed, is idempotent. The retry identity covers the predecessor too, so
/// a value that was replaced can be written again after its replacement.
///
/// # Errors
/// Returns the refusal of the input, the owner root, the subject lookup, the
/// signing identity, the ceremony or the append.
pub fn run<E: Env>(env: &mut E, request: &Request) -> Result<(), CliError> {
    let field = registered_field(request.tag.as_deref())?;
    let plaintext = read_input(env, MAX_SUBJECT_DATA_BYTES)?;
    require_document(&plaintext)?;
    Session::with(env, request, |env, session| {
        write(env, session, request.subject, (field, &plaintext))
    })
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
    ((tag, selector), plaintext): ((&str, SubjectFieldSelectorV1), &[u8]),
) -> Result<(), CliError> {
    let timeline = subject::root_timeline(session, subject)?;
    let Signer {
        epoch,
        signing,
        mut keys,
    } = subject::signer(session, subject)?;
    let mut seams = session.root().seams();
    let entry = unlock_subject(
        &mut seams,
        SubjectId::from_bytes(subject.inner().to_bytes()),
        epoch,
        || bridge(env),
    )?;
    let target = Target {
        subject,
        timeline,
        epoch,
        tag,
        selector,
        plaintext,
    };
    append(&mut seams, (entry, &mut keys), &signing, &target).ok_or(CliError::WriteRefused)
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
                        retry_identity: &retry_identity(target, predecessor),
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
///
/// The decrypted value is compared in constant time and wiped when the
/// comparison ends.
///
/// A failed read counts as not current, which is deliberate: the append is
/// bound to the correct predecessor, so the worst case is one more identical
/// Event after a transient read failure.
fn already_current(
    store: &mut QualifiedSqliteStoreV1,
    keys: &SubjectKeyringV1,
    target: &Target<'_>,
    predecessor: Option<EventId>,
) -> bool {
    predecessor
        .and_then(|_| {
            read_value(
                store,
                keys,
                (target.timeline, target.subject),
                target.selector,
            )
            .ok()
        })
        .is_some_and(|stored| same_bytes(&stored, target.plaintext))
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
/// It is a domain-separated keyed derivation over the subject, the tag, the
/// predecessor (a marker when there is none) and the plaintext, each of variable
/// length behind a fixed-width big-endian length. The plaintext passes through
/// the hasher, which is wiped before it drops; the stack copies the compiler may
/// make of it cannot be wiped.
fn retry_identity(target: &Target<'_>, predecessor: Option<EventId>) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_derive_key(RETRY_IDENTITY_CONTEXT);
    hasher.update(&target.subject.inner().to_bytes());
    hasher.update(&[low_byte(target.tag.len())]);
    hasher.update(target.tag.as_bytes());
    hasher.update(&predecessor.map_or([0; 17], |event| {
        let mut marked = [1; 17];
        marked[1..].copy_from_slice(&event.inner().to_bytes());
        marked
    }));
    hasher.update(&low_u32_be(target.plaintext.len()));
    hasher.update(target.plaintext);
    let identity = *hasher.finalize().as_bytes();
    hasher.zeroize();
    identity
}

/// The low byte of a length; the registered tags are far shorter than 256.
const fn low_byte(length: usize) -> u8 {
    let [.., low] = length.to_be_bytes();
    low
}

/// The low four big-endian bytes of a length; the input limit keeps plaintext
/// lengths far below 2^32.
const fn low_u32_be(length: usize) -> [u8; 4] {
    let [.., one, two, three, four] = length.to_be_bytes();
    [one, two, three, four]
}

/// Whether two byte strings are equal, without an early exit on the content.
///
/// Only the content comparison is constant-time; the length is not hidden.
fn same_bytes(left: &[u8], right: &[u8]) -> bool {
    left.len() == right.len()
        && left
            .iter()
            .zip(right)
            .fold(0_u8, |difference, (one, other)| difference | (one ^ other))
            == 0
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;

//! What the field and consent commands resolve from one open session, the same way.

use pos_core::{
    EntityId, KeyRegistryStateV1, KeyRoleV1, OwnerIdV1, TimelineId, RESERVED_OWNER_PROCESS_OWNER_ID,
};
use pos_crypto::key_roles::SigningKeyMaterial;
use pos_crypto::subject_key::subject_owner_id;
use pos_store::sqlite::owner_store_adapters::subject_root_timeline;
use pos_store::sqlite::owner_subject_append::read_owner_key_registry;
use pos_store::subject_data_consumer::SubjectKeyringV1;

use crate::error::CliError;
use crate::session::Session;

/// The owner signing key registered at the subject's data epoch, the keyring
/// anchored at it and the epoch.
pub struct Signer {
    /// The epoch of the subject's active data key.
    pub epoch: u64,
    /// The owner signing key.
    pub signing: SigningKeyMaterial,
    /// The keyring pinned to the registry's active owner signing key.
    pub keys: SubjectKeyringV1,
}

/// The subject's one root Timeline.
///
/// # Errors
/// Returns `SubjectUnavailable` unless the subject owns exactly one root.
pub fn root_timeline(session: &mut Session, subject: EntityId) -> Result<TimelineId, CliError> {
    session
        .root()
        .seams()
        .store
        .guarded(|binding| subject_root_timeline(binding, subject))
        .ok()
        .and_then(Result::ok)
        .ok_or(CliError::SubjectUnavailable)
}

/// The keyring pinned to the registry's active owner signing key and the epoch
/// of the subject's active data key.
///
/// # Errors
/// Returns `RegistryRefused` when the registry cannot be read, holds no owner
/// signing key or holds no active data key of the subject.
pub fn reader(
    session: &mut Session,
    subject: EntityId,
) -> Result<(SubjectKeyringV1, u64), CliError> {
    registry(session).and_then(|registry| anchored_epoch(&registry, subject))
}

/// The owner signing key registered at the subject's active data epoch, with
/// the keyring pinned to it.
///
/// The signing identity is registered at the epoch of the subject's active data
/// key, as the owner decided. The registry is read before the registration, for
/// the epoch, and after it, for the anchor, because the keyring must be pinned
/// to the key the registry holds.
///
/// # Errors
/// Returns `RegistryRefused` as [`reader`] does, and the refusal of the signing
/// key custody or of its registration.
pub fn signer(session: &mut Session, subject: EntityId) -> Result<Signer, CliError> {
    let before = registry(session)?;
    let active = data_epoch(&before, subject).ok_or(CliError::RegistryRefused)?;
    let signing = session.root().load_or_create_signing_identity(active)?;
    registry(session)
        .and_then(|after| anchored_epoch(&after, subject))
        .map(|(keys, epoch)| Signer {
            epoch,
            signing,
            keys,
        })
}

fn registry(session: &mut Session) -> Result<KeyRegistryStateV1, CliError> {
    read_owner_key_registry(session.root().seams().store)
        .ok()
        .flatten()
        .ok_or(CliError::RegistryRefused)
}

fn anchored_epoch(
    registry: &KeyRegistryStateV1,
    subject: EntityId,
) -> Result<(SubjectKeyringV1, u64), CliError> {
    anchored(registry, subject)
        .zip(data_epoch(registry, subject))
        .ok_or(CliError::RegistryRefused)
}

fn data_epoch(registry: &KeyRegistryStateV1, subject: EntityId) -> Option<u64> {
    subject_owner_id(subject)
        .ok()
        .and_then(|owner| OwnerIdV1::new(owner).ok())
        .and_then(|owner| registry.active_key(&owner, KeyRoleV1::SubjectDataEncryption))
        .map(|record| record.identity.epoch)
}

fn anchored(registry: &KeyRegistryStateV1, subject: EntityId) -> Option<SubjectKeyringV1> {
    let owner = OwnerIdV1::from_static(RESERVED_OWNER_PROCESS_OWNER_ID);
    registry
        .active_key(&owner, KeyRoleV1::TimelineIntegritySigning)
        .and_then(|record| {
            record
                .public_verification_key
                .map(|key| (record.identity, key))
        })
        .and_then(|(identity, key)| SubjectKeyringV1::new(subject, identity, key).ok())
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;

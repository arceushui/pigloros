//! What the field and consent commands resolve from one open session, the same way.

use pos_core::{
    EntityId, KeyIdentityV1, KeyRegistryStateV1, KeyRoleV1, OwnerIdV1, PublicKey, TimelineId,
    RESERVED_OWNER_PROCESS_OWNER_ID,
};
use pos_crypto::key_roles::SigningKeyMaterial;
use pos_crypto::subject_key::subject_owner_id;
use pos_store::sqlite::owner_store_adapters::subject_root_timeline;
use pos_store::sqlite::owner_subject_append::read_owner_key_registry;
use pos_store::subject_data_consumer::SubjectKeyringV1;

use crate::error::CliError;
use crate::session::Session;

/// The owner signing key, the keyring anchored at it and the data epoch.
pub struct Signer {
    /// The epoch of the subject's active data key.
    pub epoch: u64,
    /// The owner signing key.
    pub signing: SigningKeyMaterial,
    /// The keyring pinned to the registry's active owner signing key.
    pub keys: SubjectKeyringV1,
}

/// Which data keys of a subject the registry holds.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Standing {
    /// A key is the active one.
    pub active: bool,
    /// A live key is neither active nor pending destruction.
    pub retained: bool,
    /// A key is pending destruction.
    pub pending: bool,
}

impl Standing {
    /// The standing of `owner`'s data keys in `registry`.
    #[must_use]
    pub fn of(registry: &KeyRegistryStateV1, owner: &OwnerIdV1) -> Self {
        let ours = |identity: &KeyIdentityV1| {
            identity.owner_id == *owner && identity.role == KeyRoleV1::SubjectDataEncryption
        };
        let pending: Vec<KeyIdentityV1> = registry
            .pending_destruction_requests()
            .map(|request| request.identity)
            .filter(ours)
            .collect();
        let active = registry
            .active_key(owner, KeyRoleV1::SubjectDataEncryption)
            .map(|record| record.identity);
        let retained = registry.key_records().any(|record| {
            ours(&record.identity)
                && record.private_material_digest.is_some()
                && Some(record.identity) != active
                && !pending.contains(&record.identity)
        });
        Self {
            active: active.is_some(),
            retained,
            pending: !pending.is_empty(),
        }
    }

    /// Accept a subject that has no active, retained or pending key.
    ///
    /// # Errors
    /// Returns `AlreadyEnrolled` for an active or retained key, otherwise
    /// `DestructionRetryLater` for a pending one.
    pub const fn require_first_enrollment(self) -> Result<(), CliError> {
        if self.active || self.retained {
            Err(CliError::AlreadyEnrolled)
        } else if self.pending {
            Err(CliError::DestructionRetryLater)
        } else {
            Ok(())
        }
    }

    /// Accept a subject that has an active, retained or pending key.
    ///
    /// # Errors
    /// Returns `NotEnrolled` when the subject has no live key.
    pub const fn require_live(self) -> Result<(), CliError> {
        if self.active || self.retained || self.pending {
            Ok(())
        } else {
            Err(CliError::NotEnrolled)
        }
    }

    /// Accept a subject that has an active key.
    ///
    /// # Errors
    /// Returns `DestructionRetryLater` without an active key while one is
    /// pending, otherwise `NotEnrolled`.
    pub const fn require_active(self) -> Result<(), CliError> {
        if self.active {
            Ok(())
        } else if self.pending {
            Err(CliError::DestructionRetryLater)
        } else {
            Err(CliError::NotEnrolled)
        }
    }
}

/// The standing of the subject's data keys; a registry that cannot be read
/// counts as holding none.
pub fn standing(session: &mut Session, subject: EntityId) -> Standing {
    registry_and_owner(session, subject)
        .map(|(registry, owner)| Standing::of(&registry, &owner))
        .unwrap_or_default()
}

/// The epoch of the subject's active data key.
///
/// # Errors
/// Returns `RegistryRefused` when the registry cannot be read or holds no
/// active data key of the subject.
pub fn active_epoch(session: &mut Session, subject: EntityId) -> Result<u64, CliError> {
    registry_and_owner(session, subject)
        .and_then(|(registry, owner)| registry.active_key(&owner, KeyRoleV1::SubjectDataEncryption))
        .map(|record| record.identity.epoch)
        .ok_or(CliError::RegistryRefused)
}

fn registry_and_owner(
    session: &mut Session,
    subject: EntityId,
) -> Option<(KeyRegistryStateV1, OwnerIdV1)> {
    let registry = read_owner_key_registry(session.root().seams().store)
        .ok()
        .flatten();
    let owner = subject_owner_id(subject)
        .ok()
        .and_then(|owner| OwnerIdV1::new(owner).ok());
    registry.zip(owner)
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

/// The keyring pinned to the registry's active owner signing key, and the
/// registry it was read from.
///
/// # Errors
/// Returns `RegistryRefused` when the registry cannot be read or holds no owner
/// signing key.
pub fn reader(
    session: &mut Session,
    subject: EntityId,
) -> Result<(SubjectKeyringV1, KeyRegistryStateV1), CliError> {
    registry(session).and_then(|registry| {
        anchored(&registry, subject)
            .map(|keys| (keys, registry))
            .ok_or(CliError::RegistryRefused)
    })
}

/// Whether the registry lets the subject's data key of `epoch` decrypt: it is
/// active or retained.
///
/// # Errors
/// Returns `RegistryRefused` for an epoch the registry does not hold and
/// `ReadRefused` for one whose destruction is pending or complete.
pub fn require_decryptable(
    registry: &KeyRegistryStateV1,
    subject: EntityId,
    epoch: u64,
) -> Result<(), CliError> {
    let identity = owner_of(subject)
        .map(|owner| KeyIdentityV1::new(owner, KeyRoleV1::SubjectDataEncryption, epoch))
        .ok_or(CliError::RegistryRefused)?;
    registry
        .key_record(identity)
        .ok_or(CliError::RegistryRefused)?;
    if registry.tombstone(identity).is_some()
        || registry
            .pending_destruction_requests()
            .any(|request| request.identity == identity)
    {
        Err(CliError::ReadRefused)
    } else {
        Ok(())
    }
}

/// The owner signing key the store's first enrollment registered at epoch 1,
/// not tied to a subject, with the keyring pinned to it, and the epoch of the
/// subject's active data key.
///
/// The registry is read once. The key file is loaded at the epoch of the
/// registered identity, which can be below the data epoch; loading registers
/// that same identity again at the same epoch, which the registry accepts
/// idempotently, and creates nothing.
///
/// # Errors
/// Returns `RegistryRefused` as [`reader`] does, and the refusal of the signing
/// key custody.
pub fn signer(session: &mut Session, subject: EntityId) -> Result<Signer, CliError> {
    registry(session).and_then(|registry| {
        anchored_signing(session, &registry).and_then(|(identity, key, signing)| {
            data_epoch(&registry, subject)
                .ok_or(CliError::RegistryRefused)
                .and_then(|epoch| {
                    SubjectKeyringV1::new(subject, identity, key)
                        .ok()
                        .ok_or(CliError::RegistryRefused)
                        .map(|keys| Signer {
                            epoch,
                            signing,
                            keys,
                        })
                })
        })
    })
}

/// Whether the key file loads at the epoch of the registered signing identity.
///
/// # Errors
/// Returns `RegistryRefused` without a registered identity and the refusal of
/// the signing key custody.
pub fn verify_signing_key(session: &mut Session) -> Result<(), CliError> {
    registry(session).and_then(|registry| anchored_signing(session, &registry).map(drop))
}

fn anchored_signing(
    session: &mut Session,
    registry: &KeyRegistryStateV1,
) -> Result<(KeyIdentityV1, PublicKey, SigningKeyMaterial), CliError> {
    let (identity, key) = anchor(registry).ok_or(CliError::RegistryRefused)?;
    session
        .root()
        .load_or_create_signing_identity(identity.epoch)
        .map(|signing| (identity, key, signing))
        .map_err(CliError::from)
}

fn registry(session: &mut Session) -> Result<KeyRegistryStateV1, CliError> {
    read_owner_key_registry(session.root().seams().store)
        .ok()
        .flatten()
        .ok_or(CliError::RegistryRefused)
}

fn data_epoch(registry: &KeyRegistryStateV1, subject: EntityId) -> Option<u64> {
    owner_of(subject)
        .and_then(|owner| registry.active_key(&owner, KeyRoleV1::SubjectDataEncryption))
        .map(|record| record.identity.epoch)
}

fn owner_of(subject: EntityId) -> Option<OwnerIdV1> {
    subject_owner_id(subject)
        .ok()
        .and_then(|owner| OwnerIdV1::new(owner).ok())
}

fn anchor(registry: &KeyRegistryStateV1) -> Option<(KeyIdentityV1, PublicKey)> {
    let owner = OwnerIdV1::from_static(RESERVED_OWNER_PROCESS_OWNER_ID);
    registry
        .active_key(&owner, KeyRoleV1::TimelineIntegritySigning)
        .and_then(|record| {
            record
                .public_verification_key
                .map(|key| (record.identity, key))
        })
}

fn anchored(registry: &KeyRegistryStateV1, subject: EntityId) -> Option<SubjectKeyringV1> {
    anchor(registry).and_then(|(identity, key)| SubjectKeyringV1::new(subject, identity, key).ok())
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;

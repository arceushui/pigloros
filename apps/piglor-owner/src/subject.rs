//! What the field and consent commands resolve from one open session, the same way.

use pos_core::{
    EntityId, KeyDestructionRequestV1, KeyIdentityV1, KeyRegistryStateV1, KeyRoleV1, OwnerIdV1,
    PublicKey, TimelineId, RESERVED_OWNER_PROCESS_OWNER_ID,
};
use pos_crypto::key_roles::SigningKeyMaterial;
use pos_crypto::subject_key::subject_owner_id;
use pos_store::sqlite::owner_store_adapters::{
    destroy_authorization_digest, subject_root_timeline,
};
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

/// The keys of a subject that are pending destruction.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum Pending {
    /// No key is pending destruction.
    #[default]
    None,
    /// Every pending destruction was recorded by the owner destroy command, so
    /// a later run can finish it.
    Own,
    /// A pending destruction was recorded under another authorization, so
    /// waiting cannot finish it.
    Foreign,
}

impl Pending {
    /// The standing of the keys among `requests`.
    fn of(requests: &[KeyDestructionRequestV1]) -> Self {
        if requests.iter().any(is_foreign) {
            Self::Foreign
        } else if requests.is_empty() {
            Self::None
        } else {
            Self::Own
        }
    }

    /// The refusal a subject whose keys are in this state earns, if any.
    const fn refusal(self) -> Option<CliError> {
        match self {
            Self::None => None,
            Self::Own => Some(CliError::DestructionRetryLater),
            Self::Foreign => Some(CliError::DestructionConflict),
        }
    }
}

/// Which data keys of a subject the registry holds.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Standing {
    /// A key is the active one.
    pub active: bool,
    /// A live key is neither active nor pending destruction.
    pub retained: bool,
    /// The keys pending destruction.
    pub pending: Pending,
}

impl Standing {
    /// The standing of `owner`'s data keys in `registry`.
    #[must_use]
    pub fn of(registry: &KeyRegistryStateV1, owner: &OwnerIdV1) -> Self {
        let ours = |identity: &KeyIdentityV1| {
            identity.owner_id == *owner && identity.role == KeyRoleV1::SubjectDataEncryption
        };
        let requests: Vec<KeyDestructionRequestV1> = registry
            .pending_destruction_requests()
            .filter(|request| ours(&request.identity))
            .collect();
        let pending: Vec<KeyIdentityV1> = requests.iter().map(|request| request.identity).collect();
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
            pending: Pending::of(&requests),
        }
    }

    /// Accept a subject that has no active, retained or pending key.
    ///
    /// # Errors
    /// Returns `AlreadyEnrolled` for an active or retained key, otherwise
    /// `DestructionConflict` for a pending destruction of another
    /// authorization and `DestructionRetryLater` for any other pending one.
    pub const fn require_first_enrollment(self) -> Result<(), CliError> {
        if self.active || self.retained {
            Err(CliError::AlreadyEnrolled)
        } else if let Some(refusal) = self.pending.refusal() {
            Err(refusal)
        } else {
            Ok(())
        }
    }

    /// Accept a subject that has an active, retained or pending key.
    ///
    /// # Errors
    /// Returns `NotEnrolled` when the subject has no live key.
    pub const fn require_live(self) -> Result<(), CliError> {
        if self.active || self.retained || !matches!(self.pending, Pending::None) {
            Ok(())
        } else {
            Err(CliError::NotEnrolled)
        }
    }

    /// Accept a subject that has an active key.
    ///
    /// # Errors
    /// Returns `DestructionConflict` without an active key while a pending
    /// destruction is of another authorization, `DestructionRetryLater` while
    /// one is pending, otherwise `NotEnrolled`.
    pub const fn require_active(self) -> Result<(), CliError> {
        if self.active {
            Ok(())
        } else if let Some(refusal) = self.pending.refusal() {
            Err(refusal)
        } else {
            Err(CliError::NotEnrolled)
        }
    }
}

fn is_foreign(request: &KeyDestructionRequestV1) -> bool {
    request.authorization_digest
        != destroy_authorization_digest(&request.identity, &request.expected_material_digest)
}

/// The standing of the subject's data keys; a store without a registry holds
/// none.
///
/// # Errors
/// Returns `RegistryRefused` when the registry cannot be read.
pub fn standing(session: &mut Session, subject: EntityId) -> Result<Standing, CliError> {
    owner_of(subject)
        .ok_or(CliError::RegistryRefused)
        .and_then(|owner| {
            read_owner_key_registry(session.root().seams().store)
                .ok()
                .ok_or(CliError::RegistryRefused)
                .map(|registry| {
                    registry.map_or_else(Standing::default, |held| Standing::of(&held, &owner))
                })
        })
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
    registry.zip(owner_of(subject))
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

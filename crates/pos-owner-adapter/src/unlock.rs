#![cfg(any(test, feature = "test-support"))]

use std::sync::Mutex;

use pos_core::{EntityId, KeyIdentityV1};
use pos_crypto::subject_key::{
    subject_owner_id, SubjectKeyWrapV1, SubjectPrfOutputV1, SubjectRootKeyV1,
};
use pos_owner_bridge::encryptor_lock::linux::{
    SubjectEncryptorLock, SubjectKeyArtifactKind, SubjectKeyArtifactName, SubjectOwnerSharedGuard,
};
use pos_owner_bridge::{
    BindingUpdate, BridgeError, OwnerError, OwnerErrorKind, PrfOutput, RootFingerprint, UnlockPort,
};
use pos_owner_bridge_codec::{
    encode_subject_credential_binding, SubjectCredentialBindingV1, SubjectId,
    MAX_SUBJECT_CREDENTIAL_BINDING_BYTES,
};
use pos_store::subject_data_consumer::{SubjectDataConsumerErrorV1, SubjectKeyringV1};
use ulid::Ulid;

use crate::inventory::{Inventory, Parsed, StoredBinding};
use crate::RP_ID;

mod store;

pub use store::UnlockStore;

const WRAP: OwnerError = OwnerError::new(OwnerErrorKind::Wrap);
const REGISTRY: OwnerError = OwnerError::new(OwnerErrorKind::Registry);
const DURABLE_WRITE: OwnerError = OwnerError::new(OwnerErrorKind::DurableWrite);

static BINDING_UPDATES: Mutex<()> = Mutex::new(());

pub struct UnlockRequest {
    binding: StoredBinding,
    prf_input: [u8; 32],
}

impl UnlockRequest {
    /// # Errors
    /// Returns `Owner(Registry)` if the codec rejects the stored binding fields.
    pub fn binding(&self) -> Result<SubjectCredentialBindingV1<'_>, BridgeError> {
        SubjectCredentialBindingV1::new(self.binding.input()).or(Err(BridgeError::Owner(REGISTRY)))
    }

    #[must_use]
    pub const fn prf_input(&self) -> &[u8; 32] {
        &self.prf_input
    }
}

pub struct PendingRoot {
    root: SubjectRootKeyV1,
}

pub struct SubjectKeyringEntry {
    root: SubjectRootKeyV1,
    wrap: SubjectKeyWrapV1,
}

impl SubjectKeyringEntry {
    #[must_use]
    pub const fn wrap(&self) -> &SubjectKeyWrapV1 {
        &self.wrap
    }

    #[must_use]
    pub fn root_material_digest(&self) -> [u8; 32] {
        *self.root.material_digest().as_bytes()
    }

    /// # Errors
    /// Returns the keyring refusal if the wrap belongs to another subject or is already unlocked.
    pub fn install_into(
        self,
        keyring: &mut SubjectKeyringV1,
    ) -> Result<KeyIdentityV1, SubjectDataConsumerErrorV1> {
        keyring.install_opened(self.wrap, self.root)
    }
}

struct Names {
    wrap: SubjectKeyArtifactName,
    binding: SubjectKeyArtifactName,
}

impl Names {
    fn new(owner_id: &str, epoch: u64) -> Option<Self> {
        SubjectKeyArtifactName::new(SubjectKeyArtifactKind::Wrap, owner_id, epoch)
            .zip(SubjectKeyArtifactName::new(
                SubjectKeyArtifactKind::Binding,
                owner_id,
                epoch,
            ))
            .map(|(wrap, binding)| Self { wrap, binding })
    }
}

struct Loaded {
    wrap: SubjectKeyWrapV1,
    binding: StoredBinding,
}

pub struct OwnerUnlockAdapter<'lock> {
    lock: &'lock SubjectEncryptorLock,
    _owner: SubjectOwnerSharedGuard<'lock>,
    owner_id: String,
    subject_id: SubjectId,
    epoch: u64,
    names: Names,
    wrap: SubjectKeyWrapV1,
    binding: StoredBinding,
    registered: RootFingerprint,
    opened: bool,
}

impl<'lock> OwnerUnlockAdapter<'lock> {
    /// # Errors
    /// Returns `Owner(Registry)` for an invalid subject or epoch, unreadable or unrecognized
    /// artifacts, or mismatched wrap/binding, plus any store refusal or
    /// `Unavailable(InterfaceUnavailable)` if the exclusive owner lock is held.
    pub fn open(
        lock: &'lock SubjectEncryptorLock,
        subject_id: SubjectId,
        epoch: u64,
        store: &mut impl UnlockStore,
    ) -> Result<Self, BridgeError> {
        let subject = EntityId::from_ulid(Ulid::from_bytes(*subject_id.as_bytes()));
        let owner_id = subject_owner_id(subject).or(Err(BridgeError::Owner(REGISTRY)))?;
        let owner = lock.try_lock_subject_owner_shared(&owner_id)?;
        let (names, loaded, registered) = Names::new(&owner_id, epoch)
            .ok_or(REGISTRY)
            .and_then(|names| {
                load(lock, &names, &owner_id, subject_id, epoch).map(|loaded| (names, loaded))
            })
            .and_then(|(names, loaded)| {
                store
                    .registered_root_material_digest(&owner_id, subject, epoch)
                    .map(|digest| (names, loaded, RootFingerprint::from_bytes(digest)))
            })
            .map_err(BridgeError::Owner)?;
        Ok(Self {
            lock,
            _owner: owner,
            owner_id,
            subject_id,
            epoch,
            names,
            wrap: loaded.wrap,
            binding: loaded.binding,
            registered,
            opened: false,
        })
    }

    #[must_use]
    pub fn request(&self) -> UnlockRequest {
        UnlockRequest {
            binding: self.binding.clone(),
            prf_input: self.wrap.params().prf_input,
        }
    }

    fn updated_binding(
        &self,
        update: BindingUpdate,
    ) -> Result<(Vec<u8>, StoredBinding), OwnerError> {
        let mut input = self.binding.input();
        input.backup_state = update.backup_state;
        input.sign_count = update.sign_count;
        let mut buffer = [0_u8; MAX_SUBJECT_CREDENTIAL_BINDING_BYTES];
        accept(counter_advanced(self.binding.sign_count, update.sign_count))
            // Reachable: the codec refuses a backup state without backup
            // eligibility.
            .and_then(|()| SubjectCredentialBindingV1::new(input).or(Err(REGISTRY)))
            .and_then(|binding| {
                encode_subject_credential_binding(&binding, &mut buffer)
                    // Unreachable error: new() admits only a binding whose
                    // exact encoding fits 4,096 bytes, and so does this
                    // buffer. The encoder has no infallible form.
                    .or(Err(REGISTRY))
                    .map(|length| (buffer[..length].to_vec(), StoredBinding::new(binding)))
            })
    }
}

impl UnlockPort for OwnerUnlockAdapter<'_> {
    type Pending = PendingRoot;
    type Session = SubjectKeyringEntry;

    fn open_pending(&mut self, prf: PrfOutput<'_>) -> Result<PendingRoot, OwnerError> {
        self.opened = false;
        self.wrap
            .open(&SubjectPrfOutputV1::from_bytes(*prf.as_bytes()))
            .or(Err(WRAP))
            .and_then(|root| {
                let opened = RootFingerprint::from_bytes(*root.material_digest().as_bytes());
                accept(opened.constant_time_eq(&self.registered)).map(|()| root)
            })
            .map(|root| {
                self.opened = true;
                PendingRoot { root }
            })
    }

    fn persist_binding_update(&mut self, update: &BindingUpdate) -> Result<(), OwnerError> {
        accept(self.opened)
            .and_then(|()| self.updated_binding(*update))
            .and_then(|(bytes, binding)| {
                serialized(&BINDING_UPDATES, || {
                    load(
                        self.lock,
                        &self.names,
                        &self.owner_id,
                        self.subject_id,
                        self.epoch,
                    )
                    .and_then(|current| {
                        accept(current.wrap == self.wrap && current.binding == self.binding)
                    })
                    .and_then(|()| {
                        self.lock
                            .replace_subject_key_artifact(&self.names.binding, &bytes)
                            .or(Err(DURABLE_WRITE))
                    })
                })
                .map(|()| binding)
            })
            .map(|binding| self.binding = binding)
    }

    fn release(&mut self, pending: PendingRoot) -> SubjectKeyringEntry {
        SubjectKeyringEntry {
            root: pending.root,
            wrap: self.wrap.clone(),
        }
    }
}

fn load(
    lock: &SubjectEncryptorLock,
    names: &Names,
    owner_id: &str,
    subject_id: SubjectId,
    epoch: u64,
) -> Result<Loaded, OwnerError> {
    Inventory::read(lock).and_then(|inventory| {
        let wrap = sole(&inventory, &names.wrap, owner_id, epoch, Parsed::wrap);
        let binding = sole(&inventory, &names.binding, owner_id, epoch, Parsed::binding);
        wrap.zip(binding)
            .filter(|(wrap, binding)| cross_checked(wrap, binding, subject_id))
            .map(|(wrap, binding)| Loaded {
                wrap: wrap.clone(),
                binding: binding.clone(),
            })
            .ok_or(REGISTRY)
    })
}

fn sole<'a, T>(
    inventory: &'a Inventory,
    name: &SubjectKeyArtifactName,
    owner_id: &'a str,
    epoch: u64,
    select: impl Fn(&'a Parsed) -> Option<&'a T>,
) -> Option<&'a T> {
    let canonical = name.canonical();
    let mut matches = inventory.artifacts(owner_id, epoch).filter_map(|artifact| {
        select(&artifact.parsed).map(|value| (artifact.name.as_slice(), value))
    });
    matches
        .next()
        .filter(|(found, _)| *found == canonical.as_bytes() && matches.next().is_none())
        .map(|(_, value)| value)
}

fn cross_checked(wrap: &SubjectKeyWrapV1, binding: &StoredBinding, subject_id: SubjectId) -> bool {
    wrap.params().rp_id == RP_ID
        && binding.subject_id == subject_id
        && binding.credential_id == wrap.params().credential_id
}

const fn counter_advanced(stored: u32, current: u32) -> bool {
    (stored == 0 && current == 0) || current > stored
}

fn serialized<T>(
    mutex: &Mutex<()>,
    update: impl FnOnce() -> Result<T, OwnerError>,
) -> Result<T, OwnerError> {
    mutex.lock().or(Err(DURABLE_WRITE)).and_then(|guard| {
        let outcome = update();
        drop(guard);
        outcome
    })
}

fn accept(accepted: bool) -> Result<(), OwnerError> {
    accepted.then_some(()).ok_or(REGISTRY)
}

#[cfg(test)]
mod tests;

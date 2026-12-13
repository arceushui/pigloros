#![cfg(any(test, feature = "test-support"))]
//! The matrix's bound store: the durable subject key staging store (ADR-137
//! P1, P3, P3a and P5) behind the owner adapter's store traits.
//!
//! `DurableEnrollmentStore` implements [`EnrollmentStore`] and [`UnlockStore`]
//! over the plain-value methods of `SqliteStore`. It holds what those traits
//! leave out of their calls: the bound store's file identity, which
//! `commit_staging_record` returns and the store takes as input, and the
//! Timeline of each subject, which keys the B6 fence in the store while the
//! traits key it by subject. The wrapper for the owner executable is part of
//! the activation (#1438); this one exists for the acceptance matrix only.
//! The type itself lives in the matrix root, whose lints admit no `pub` item
//! in a private module.

use pos_core::{
    error::CoreError, ids::TimelineId, EntityId, EventStore, Hash, KeyRegistryStateV1, KeyRoleV1,
};
use pos_crypto::subject_key::subject_owner_id;
use pos_crypto::subject_nonce_ledger::SubjectStoreFileIdV1;
use pos_owner_adapter::enrollment::{EnrollmentStore, RegistrationError, SubjectKeyRegistration};
use pos_owner_adapter::unlock::UnlockStore;
use pos_owner_bridge::{OwnerError, OwnerErrorKind};
use pos_store::sqlite::subject_key_staging::SubjectKeyStagingIdentityV1;
use pos_store::sqlite::SqliteStore;

use super::{BoundStoreFile, DurableEnrollmentStore, Registered};

const REGISTRY: OwnerError = OwnerError::new(OwnerErrorKind::Registry);

impl DurableEnrollmentStore {
    /// A store bound to `file`, with the Timeline of each subject.
    pub(super) fn new(
        file: BoundStoreFile,
        timelines: impl IntoIterator<Item = (EntityId, TimelineId)>,
    ) -> Result<Self, CoreError> {
        SqliteStore::open_in_memory()
            .and_then(|mut store| {
                store
                    .save_key_registry(&KeyRegistryStateV1::new())
                    .map(|()| store)
            })
            .map(|store| Self::over(store, file, timelines))
    }

    /// A store bound to `file` over the already provisioned `SQLite` file at
    /// `path`, as an owner restart reopens it.
    pub(super) fn reopen(
        path: &str,
        file: BoundStoreFile,
        timelines: impl IntoIterator<Item = (EntityId, TimelineId)>,
    ) -> Result<Self, CoreError> {
        SqliteStore::open(path).map(|store| Self::over(store, file, timelines))
    }

    /// A store bound to `file` over a durable file that holds an empty P1
    /// registry.
    pub(super) fn create(
        path: &str,
        file: BoundStoreFile,
        timelines: impl IntoIterator<Item = (EntityId, TimelineId)>,
    ) -> Result<Self, CoreError> {
        SqliteStore::open(path)
            .and_then(|mut store| {
                store
                    .save_key_registry(&KeyRegistryStateV1::new())
                    .map(|()| store)
            })
            .map(|store| Self::over(store, file, timelines))
    }

    fn over(
        store: SqliteStore,
        file: BoundStoreFile,
        timelines: impl IntoIterator<Item = (EntityId, TimelineId)>,
    ) -> Self {
        Self {
            store,
            file,
            timelines: timelines.into_iter().collect(),
        }
    }

    /// The `(owner_id, epoch)` records bound to this store, in order.
    /// The read-only store snapshot preserves foreign and settled rows for P5.
    pub(super) fn staging_records(&self) -> Result<Vec<(String, u64)>, CoreError> {
        self.store
            .read_subject_key_staging_records()
            .map(|records| {
                records
                    .into_iter()
                    .filter(|record| record.store_file_id.as_slice() == self.file.bytes.as_slice())
                    .map(|record| (record.owner_id, record.epoch))
                    .collect()
            })
    }

    /// The live `SubjectDataEncryption` identities of the registry.
    pub(super) fn registrations(&self) -> Result<Vec<Registered>, CoreError> {
        self.store.load_key_registry().map(|registry| {
            registry
                .map(|registry| {
                    registry
                        .key_records()
                        .filter(|record| record.identity.role == KeyRoleV1::SubjectDataEncryption)
                        .filter_map(|record| {
                            record.private_material_digest.map(|digest| Registered {
                                owner_id: record.identity.owner_id.as_str().to_owned(),
                                epoch: record.identity.epoch,
                                root_material_digest: *digest.as_bytes(),
                            })
                        })
                        .collect()
                })
                .unwrap_or_default()
        })
    }

    fn stage(
        &self,
        identity: &SubjectKeyStagingIdentityV1<'_>,
        timeline: TimelineId,
    ) -> Result<SubjectStoreFileIdV1, OwnerError> {
        sealed(
            self.store
                .commit_subject_key_staging_record(identity, timeline),
        )
        .map(|()| self.file.id)
    }

    /// The Timeline of `subject`; an unknown subject refuses.
    fn timeline(&self, subject_id: EntityId) -> Result<TimelineId, OwnerError> {
        self.timelines.get(&subject_id).copied().ok_or(REGISTRY)
    }
}

/// Every store failure becomes the one registry refusal, as the volatile
/// store's: the adapter cannot tell a definite refusal from an unknown commit.
fn sealed<T>(result: Result<T, CoreError>) -> Result<T, OwnerError> {
    result.map_err(|_| REGISTRY)
}

impl EnrollmentStore for DurableEnrollmentStore {
    fn registry_epoch_ceiling(
        &mut self,
        owner_id: &str,
        subject_id: EntityId,
    ) -> Result<u64, OwnerError> {
        self.timeline(subject_id).and_then(|timeline| {
            sealed(
                self.store
                    .subject_registry_epoch_ceiling(owner_id, timeline),
            )
        })
    }

    fn staged_epoch_ceiling(&mut self, owner_id: &str, epoch: u64) -> Result<u64, OwnerError> {
        let identity =
            SubjectKeyStagingIdentityV1::new(owner_id, epoch, self.file.bytes.as_slice());
        sealed(self.store.staged_registry_epoch_ceiling(&identity))
    }

    fn commit_staging_record(
        &mut self,
        owner_id: &str,
        subject_id: EntityId,
        epoch: u64,
    ) -> Result<SubjectStoreFileIdV1, OwnerError> {
        let identity =
            SubjectKeyStagingIdentityV1::new(owner_id, epoch, self.file.bytes.as_slice());
        self.timeline(subject_id)
            .and_then(|timeline| self.stage(&identity, timeline))
    }

    fn register(&mut self, registration: &SubjectKeyRegistration) -> Result<(), RegistrationError> {
        self.timeline(registration.subject_id)
            .and_then(|timeline| {
                let identity = SubjectKeyStagingIdentityV1::new(
                    &registration.owner_id,
                    registration.epoch,
                    self.file.bytes.as_slice(),
                );
                sealed(self.store.register_subject_key(
                    &identity,
                    timeline,
                    Hash::from_bytes(registration.root_material_digest),
                ))
            })
            .map_err(RegistrationError::Unconfirmed)
    }

    fn delete_staging_record(&mut self, owner_id: &str, epoch: u64) -> Result<(), OwnerError> {
        let identity =
            SubjectKeyStagingIdentityV1::new(owner_id, epoch, self.file.bytes.as_slice());
        sealed(self.store.delete_subject_key_staging_record(&identity))
    }
}

impl UnlockStore for DurableEnrollmentStore {
    fn registered_root_material_digest(
        &mut self,
        owner_id: &str,
        subject_id: EntityId,
        epoch: u64,
    ) -> Result<[u8; 32], OwnerError> {
        subject_owner_id(subject_id)
            .map_err(|_| REGISTRY)
            .and_then(|expected_owner| {
                (expected_owner.as_str() == owner_id)
                    .then_some(())
                    .ok_or(REGISTRY)
            })
            .and_then(|()| self.timeline(subject_id).map(|_| ()))
            .and_then(|()| {
                sealed(
                    self.store
                        .registered_subject_root_material_digest(owner_id, epoch),
                )
                .map(|digest| *digest.as_bytes())
            })
    }
}

#![cfg(any(test, feature = "test-support"))]
//! The enrollment and unlock stores over the qualified owner store.
//!
//! [`QualifiedOwnerStores`] holds the owner root's qualified store and runs
//! each store step as one guarded transaction. The registry keys its B6
//! fence by Timeline while the adapter traits name the subject, so the owner
//! supplies the Timeline of each subject when it builds the stores; enrollment
//! of a subject without one refuses, and unlock needs none. The store has no
//! subject to Timeline lookup of its own: the only subject-scoped Timeline
//! read is the erasure host's, which needs a host permit and lives outside the
//! guarded store path. Every store failure becomes the one registry refusal,
//! because the adapter cannot tell a definite refusal from an unknown commit.

use std::collections::BTreeMap;

use pos_core::{error::CoreError, ids::TimelineId, EntityId, Hash};
use pos_crypto::subject_key::subject_owner_id;
use pos_crypto::subject_nonce_ledger::SubjectStoreFileIdV1;
use pos_owner_bridge::{OwnerError, OwnerErrorKind};
use pos_store::owner_store_binding::{ProtectedStoreFileBindingV1, QualifiedSqliteStoreV1};
use pos_store::sqlite::owner_store_adapters::{
    commit_key_staging_record, delete_key_staging_record, register_staged_key,
    registered_key_root_digest, staging_epoch_ceiling,
};

use crate::enrollment::{EnrollmentStore, SubjectKeyRegistration};
use crate::unlock::UnlockStore;

const REGISTRY: OwnerError = OwnerError::new(OwnerErrorKind::Registry);

/// The [`EnrollmentStore`] and [`UnlockStore`] of the qualified owner store.
#[derive(Debug)]
pub struct QualifiedOwnerStores<'store> {
    store: &'store mut QualifiedSqliteStoreV1,
    timelines: BTreeMap<EntityId, TimelineId>,
}

impl<'store> QualifiedOwnerStores<'store> {
    /// The stores over `store`, with the Timeline of each subject.
    pub fn new(
        store: &'store mut QualifiedSqliteStoreV1,
        timelines: impl IntoIterator<Item = (EntityId, TimelineId)>,
    ) -> Self {
        Self {
            store,
            timelines: timelines.into_iter().collect(),
        }
    }

    fn timeline(&self, subject_id: EntityId) -> Result<TimelineId, OwnerError> {
        self.timelines.get(&subject_id).copied().ok_or(REGISTRY)
    }

    fn run<T>(
        &mut self,
        operation: impl FnOnce(&mut ProtectedStoreFileBindingV1<'_>) -> Result<T, CoreError>,
    ) -> Result<T, OwnerError> {
        self.store
            .guarded(operation)
            .ok()
            .and_then(Result::ok)
            .ok_or(REGISTRY)
    }
}

impl EnrollmentStore for QualifiedOwnerStores<'_> {
    fn registry_epoch_ceiling(
        &mut self,
        owner_id: &str,
        subject_id: EntityId,
    ) -> Result<u64, OwnerError> {
        self.timeline(subject_id).and_then(|timeline| {
            self.run(|binding| staging_epoch_ceiling(binding, owner_id, timeline))
        })
    }

    fn commit_staging_record(
        &mut self,
        owner_id: &str,
        epoch: u64,
    ) -> Result<SubjectStoreFileIdV1, OwnerError> {
        self.run(|binding| {
            commit_key_staging_record(binding, owner_id, epoch).map(|()| binding.store_file_id())
        })
    }

    fn register(&mut self, registration: &SubjectKeyRegistration) -> Result<(), OwnerError> {
        self.timeline(registration.subject_id).and_then(|timeline| {
            self.run(|binding| {
                register_staged_key(
                    binding,
                    &registration.owner_id,
                    registration.epoch,
                    timeline,
                    Hash::from_bytes(registration.root_material_digest),
                )
            })
        })
    }

    fn delete_staging_record(&mut self, owner_id: &str, epoch: u64) -> Result<(), OwnerError> {
        self.run(|binding| delete_key_staging_record(binding, owner_id, epoch))
    }
}

impl UnlockStore for QualifiedOwnerStores<'_> {
    fn registered_root_material_digest(
        &mut self,
        owner_id: &str,
        subject_id: EntityId,
        epoch: u64,
    ) -> Result<[u8; 32], OwnerError> {
        subject_owner_id(subject_id)
            .ok()
            .filter(|expected| expected.as_str() == owner_id)
            .ok_or(REGISTRY)
            .and_then(|_| self.run(|binding| registered_key_root_digest(binding, owner_id, epoch)))
            .map(|digest| *digest.as_bytes())
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;

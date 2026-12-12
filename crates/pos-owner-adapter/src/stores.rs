#![cfg(any(test, feature = "test-support"))]
//! The enrollment and unlock stores over the qualified owner store.
//!
//! [`QualifiedOwnerStores`] holds the owner root's qualified store and runs
//! each store step as one guarded transaction. The registry keys its B6
//! fence by Timeline while the adapter traits name the subject, so enrollment
//! reads the subject's root Timeline from the owner rows of the same guarded
//! transaction; a subject without exactly one root Timeline refuses, including
//! a subject that also owns an imported root, and unlock needs none. The root
//! that the epoch step resolved is held until registration, which resolves it
//! again and refuses unless it is the same Timeline.
//! Every store failure becomes the one registry refusal, because the adapter
//! cannot tell a definite refusal from an unknown commit.

use pos_core::{error::CoreError, EntityId, Hash, TimelineId};
use pos_crypto::subject_key::subject_owner_id;
use pos_crypto::subject_nonce_ledger::SubjectStoreFileIdV1;
use pos_owner_bridge::{OwnerError, OwnerErrorKind};
use pos_store::owner_store_binding::{ProtectedStoreFileBindingV1, QualifiedSqliteStoreV1};
use pos_store::sqlite::owner_store_adapters::{
    commit_key_staging_record, delete_key_staging_record, register_staged_key,
    registered_key_root_digest, staging_epoch_ceiling, subject_root_timeline,
};

use crate::enrollment::{EnrollmentStore, SubjectKeyRegistration};
use crate::unlock::UnlockStore;

const REGISTRY: OwnerError = OwnerError::new(OwnerErrorKind::Registry);
const ROOT_CHANGED: &str = "subject timeline changed during enrollment";

/// The [`EnrollmentStore`] and [`UnlockStore`] of the qualified owner store.
#[derive(Debug)]
pub struct QualifiedOwnerStores<'store> {
    store: &'store mut QualifiedSqliteStoreV1,
    enrolling_root: Option<TimelineId>,
}

impl<'store> QualifiedOwnerStores<'store> {
    /// The stores over `store`.
    pub const fn new(store: &'store mut QualifiedSqliteStoreV1) -> Self {
        Self {
            store,
            enrolling_root: None,
        }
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

/// `registry_epoch_ceiling` also records the root Timeline it resolved (or
/// forgets it when the lookup or the read refuses); `register` requires that
/// same root. Every call, including the discard of a failed attempt, replaces the record.
impl EnrollmentStore for QualifiedOwnerStores<'_> {
    fn registry_epoch_ceiling(
        &mut self,
        owner_id: &str,
        subject_id: EntityId,
    ) -> Result<u64, OwnerError> {
        let resolved = self.run(|binding| {
            subject_root_timeline(binding, subject_id).and_then(|timeline| {
                staging_epoch_ceiling(binding, owner_id, timeline)
                    .map(|ceiling| (timeline, ceiling))
            })
        });
        self.enrolling_root = resolved.as_ref().ok().map(|(timeline, _)| *timeline);
        resolved.map(|(_, ceiling)| ceiling)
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
        let expected = self.enrolling_root;
        self.run(|binding| {
            subject_root_timeline(binding, registration.subject_id).and_then(|timeline| {
                same_root(expected, timeline)?;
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

fn same_root(expected: Option<TimelineId>, found: TimelineId) -> Result<(), CoreError> {
    (expected == Some(found))
        .then_some(())
        .ok_or_else(|| CoreError::Storage(ROOT_CHANGED.to_owned()))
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

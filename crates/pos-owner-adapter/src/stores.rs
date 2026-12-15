#![cfg(any(test, feature = "test-support"))]
//! The enrollment and unlock stores over the qualified owner store.
//!
//! [`QualifiedOwnerStores`] holds the owner root's qualified store and runs
//! each store step as one guarded transaction. The registry keys its B6
//! fence by Timeline while the adapter traits name the subject, so enrollment
//! reads the subject's root Timeline from the owner rows of the same guarded
//! transaction; a subject without exactly one root Timeline refuses, including
//! a subject that also owns an imported root, and unlock needs none. The root
//! that the epoch step resolved is held until the staging record, which
//! records it, and until registration, which resolves it again and refuses
//! unless it is the same Timeline. That refusal comes before any write, so it
//! is reported as definite. Stores made by [`QualifiedOwnerStores::first_enrollment`]
//! also require, inside that same registration transaction, that the owner
//! holds no active, retained or pending key, and refuse the same way
//! otherwise. Every other store failure becomes the one registry
//! refusal, because the adapter cannot tell it from an unknown commit.

use pos_core::{error::CoreError, EntityId, Hash, TimelineId};
use pos_crypto::subject_key::subject_owner_id;
use pos_crypto::subject_nonce_ledger::SubjectStoreFileIdV1;
use pos_owner_bridge::{OwnerError, OwnerErrorKind};
use pos_store::owner_store_binding::{ProtectedStoreFileBindingV1, QualifiedSqliteStoreV1};
use pos_store::sqlite::owner_store_adapters::{
    commit_key_staging_record, delete_key_staging_record, register_staged_key,
    registered_key_root_digest, staged_epoch_ceiling, staging_epoch_ceiling,
    subject_holds_live_key, subject_root_timeline,
};

use crate::enrollment::{EnrollmentStore, RegistrationError, SubjectKeyRegistration};
use crate::unlock::UnlockStore;

const REGISTRY: OwnerError = OwnerError::new(OwnerErrorKind::Registry);
const ROOT_CHANGED: &str = "subject timeline changed during enrollment";

/// The [`EnrollmentStore`] and [`UnlockStore`] of the qualified owner store.
#[derive(Debug)]
pub struct QualifiedOwnerStores<'store> {
    store: &'store mut QualifiedSqliteStoreV1,
    enrolling_root: Option<TimelineId>,
    first_only: bool,
}

impl<'store> QualifiedOwnerStores<'store> {
    /// The stores over `store`.
    pub const fn new(store: &'store mut QualifiedSqliteStoreV1) -> Self {
        Self {
            store,
            enrolling_root: None,
            first_only: false,
        }
    }

    /// The stores over `store` for the first enrollment of a subject, whose
    /// registration refuses while the owner holds a live key.
    pub const fn first_enrollment(store: &'store mut QualifiedSqliteStoreV1) -> Self {
        Self {
            first_only: true,
            ..Self::new(store)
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
/// forgets it when the lookup or the read refuses); the staging record and
/// `register` require that same root. P5 reads the root from the attempt's own
/// staging record instead, so it works while the subject owns several roots.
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

    fn staged_epoch_ceiling(&mut self, owner_id: &str, epoch: u64) -> Result<u64, OwnerError> {
        self.run(|binding| staged_epoch_ceiling(binding, owner_id, epoch))
    }

    fn commit_staging_record(
        &mut self,
        owner_id: &str,
        subject_id: EntityId,
        epoch: u64,
    ) -> Result<SubjectStoreFileIdV1, OwnerError> {
        let expected = self.enrolling_root;
        self.run(|binding| stage_for_root(binding, (owner_id, subject_id, epoch), expected))
    }

    fn register(&mut self, registration: &SubjectKeyRegistration) -> Result<(), RegistrationError> {
        let (expected, first_only) = (self.enrolling_root, self.first_only);
        self.run(|binding| register_for_root(binding, registration, (expected, first_only)))
            .map_err(RegistrationError::Unconfirmed)
            .and_then(|registered| registered.ok_or(RegistrationError::Refused(REGISTRY)))
    }

    fn delete_staging_record(&mut self, owner_id: &str, epoch: u64) -> Result<(), OwnerError> {
        self.run(|binding| delete_key_staging_record(binding, owner_id, epoch))
    }
}

fn stage_for_root(
    binding: &mut ProtectedStoreFileBindingV1<'_>,
    (owner_id, subject_id, epoch): (&str, EntityId, u64),
    expected: Option<TimelineId>,
) -> Result<SubjectStoreFileIdV1, CoreError> {
    subject_root_timeline(binding, subject_id)
        .and_then(|root| same_root(expected, root).map(|()| root))
        .and_then(|root| commit_key_staging_record(binding, owner_id, epoch, root))
        .map(|()| binding.store_file_id())
}

/// `None` when the root cannot be resolved or is not the expected one, or when
/// a first enrollment finds a live key, before anything is written.
fn register_for_root(
    binding: &mut ProtectedStoreFileBindingV1<'_>,
    registration: &SubjectKeyRegistration,
    (expected, first_only): (Option<TimelineId>, bool),
) -> Result<Option<()>, CoreError> {
    subject_root_timeline(binding, registration.subject_id)
        .ok()
        .filter(|timeline| expected == Some(*timeline))
        .filter(|_| !first_only || holds_no_live_key(binding, &registration.owner_id))
        .map(|timeline| {
            register_staged_key(
                binding,
                &registration.owner_id,
                registration.epoch,
                timeline,
                Hash::from_bytes(registration.root_material_digest),
            )
        })
        .transpose()
}

fn holds_no_live_key(binding: &mut ProtectedStoreFileBindingV1<'_>, owner_id: &str) -> bool {
    matches!(subject_holds_live_key(binding, owner_id), Ok(false))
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

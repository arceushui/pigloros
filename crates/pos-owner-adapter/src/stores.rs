#![cfg(any(test, feature = "test-support"))]

use pos_core::{error::CoreError, EntityId, Hash, TimelineId};
use pos_crypto::subject_key::subject_owner_id;
use pos_crypto::subject_nonce_ledger::SubjectStoreFileIdV1;
use pos_owner_bridge::{OwnerError, OwnerErrorKind};
use pos_store::owner_store_binding::{ProtectedStoreFileBindingV1, QualifiedSqliteStoreV1};
use pos_store::sqlite::owner_store_adapters::{
    commit_key_staging_record, delete_key_staging_record, register_staged_key,
    registered_key_root_digest, staged_epoch_ceiling, staging_epoch_ceiling, subject_active_epoch,
    subject_holds_live_key, subject_root_timeline,
};

use crate::enrollment::{EnrollmentStore, RegistrationError, SubjectKeyRegistration};
use crate::unlock::UnlockStore;

const REGISTRY: OwnerError = OwnerError::new(OwnerErrorKind::Registry);
const ROOT_CHANGED: &str = "subject timeline changed during enrollment";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Enrollment {
    First,
    Rotation { active_epoch: u64 },
}

#[derive(Debug)]
pub struct QualifiedOwnerStores<'store> {
    store: &'store mut QualifiedSqliteStoreV1,
    enrolling_root: Option<TimelineId>,
    enrollment: Option<Enrollment>,
}

impl<'store> QualifiedOwnerStores<'store> {
    pub const fn new(store: &'store mut QualifiedSqliteStoreV1) -> Self {
        Self {
            store,
            enrolling_root: None,
            enrollment: None,
        }
    }

    pub const fn for_enrollment(
        store: &'store mut QualifiedSqliteStoreV1,
        enrollment: Enrollment,
    ) -> Self {
        Self {
            enrollment: Some(enrollment),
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
        let (expected, enrollment) = (self.enrolling_root, self.enrollment);
        self.run(|binding| register_for_root(binding, registration, (expected, enrollment)))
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

fn register_for_root(
    binding: &mut ProtectedStoreFileBindingV1<'_>,
    registration: &SubjectKeyRegistration,
    (expected, enrollment): (Option<TimelineId>, Option<Enrollment>),
) -> Result<Option<()>, CoreError> {
    subject_root_timeline(binding, registration.subject_id)
        .ok()
        .filter(|timeline| expected == Some(*timeline))
        .filter(|_| {
            enrollment
                .is_none_or(|required| standing_holds(binding, &registration.owner_id, required))
        })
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

fn standing_holds(
    binding: &mut ProtectedStoreFileBindingV1<'_>,
    owner_id: &str,
    required: Enrollment,
) -> bool {
    match required {
        Enrollment::First => matches!(subject_holds_live_key(binding, owner_id), Ok(false)),
        Enrollment::Rotation { active_epoch } => {
            subject_active_epoch(binding, owner_id).ok().flatten() == Some(active_epoch)
        }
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

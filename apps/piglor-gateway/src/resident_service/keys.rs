//! Person keys, and what the deletion log says of an erasure request.

use pos_core::fork_authentication::principal_digest_v1;
use pos_core::{
    local_erasure_id_v1, EntityId, ErasureReferenceV1, ErasureScopeV1, Hash,
    ResidentErasureClassV1, ResidentHolderV1, ResidentKeyAssignmentV1, ResidentKeyStateV1,
    ResidentRoleV1,
};
use pos_crypto::resident::key_file::ResidentDeletionV1;
use pos_resident_keys::ResidentKeyErrorV1;
use thiserror::Error;

use super::task::in_executor;
use super::ResidentKeysV1;
use crate::executor::erasure::LocalErasureRequestV1;
use crate::executor::StoreExecutor;
use crate::local_erasure_composition::LocalErasureTriggerV1;
use crate::Gateway;

/// Why a Gateway has no person key to give.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum ResidentPersonKeyErrorV1 {
    #[error("this Gateway holds no resident keys")]
    NoKeyFile,
    #[error("no person key can be given now; try again later")]
    Unavailable,
}

impl Gateway {
    /// The id of the key of this person's data.
    ///
    /// A person without one is assigned one now.
    ///
    /// # Errors
    /// Returns [`ResidentPersonKeyErrorV1::NoKeyFile`] without resident keys
    /// and [`ResidentPersonKeyErrorV1::Unavailable`] while no key can be
    /// given, such as while an earlier one of the person waits to be destroyed.
    pub async fn resident_person_key(
        &self,
        person: EntityId,
    ) -> Result<[u8; 16], ResidentPersonKeyErrorV1> {
        let keys = self
            .resident_keys()
            .ok_or(ResidentPersonKeyErrorV1::NoKeyFile)?;
        keys.person_key(&self.store, person)
            .await
            .ok_or(ResidentPersonKeyErrorV1::Unavailable)
    }

    /// Whether the deletion log has this request's erasure with another class,
    /// which a database older than the log can't know.
    pub(crate) fn logged_with_another_class(&self, request: &LocalErasureRequestV1) -> bool {
        self.resident_keys()
            .is_some_and(|keys| keys.logged_otherwise(request))
    }

    fn resident_keys(&self) -> Option<&ResidentKeysV1> {
        self.local_erasure_wake
            .get()
            .and_then(LocalErasureTriggerV1::resident_keys)
    }
}

impl ResidentKeysV1 {
    async fn person_key(&self, store: &StoreExecutor, person: EntityId) -> Option<[u8; 16]> {
        let active = in_executor(store, |rows| {
            rows.resident_keys(ResidentHolderV1::Gateway, ResidentKeyStateV1::Active)
        })
        .await?;
        let held = active.iter().find(|row| {
            matches!(row.assignment, ResidentKeyAssignmentV1::PersonData { person: of, .. } if of == person)
        });
        if let Some(row) = held {
            return self.hand_out(row.key_id);
        }
        self.assign(store, person).await
    }

    /// Assign a ready key, and hand it out only once the assignment has
    /// committed.
    async fn assign(&self, store: &StoreExecutor, person: EntityId) -> Option<[u8; 16]> {
        let highest = in_executor(store, |rows| rows.resident_highest_time()).await?;
        let (key_id, digest) = self.reserve()?;
        let assigned = in_executor(store, move |rows| {
            rows.assign_resident_person_key(key_id, person, digest, highest)
        })
        .await;
        if assigned.is_some() {
            return self.hand_out(key_id);
        }
        self.give_back_unless_stored(store, key_id).await;
        None
    }

    pub(super) fn reserve(&self) -> Option<([u8; 16], Hash)> {
        let mut running = self.lock();
        let key_id = running
            .holder
            .take_ready(ResidentRoleV1::PersonData)
            .ok()
            .flatten()?;
        running
            .holder
            .reserved_material_digest(key_id)
            .ok()
            .map(|digest| (key_id, digest))
    }

    /// Mark a key that has its row as handed out. A key that isn't reserved is
    /// marked already.
    fn hand_out(&self, key_id: [u8; 16]) -> Option<[u8; 16]> {
        let marked = self.lock().holder.mark_handed_out(key_id);
        self.wake.notify_one();
        matches!(marked, Ok(()) | Err(ResidentKeyErrorV1::UnknownKey)).then_some(key_id)
    }

    /// A key stays reserved unless the store surely holds no row for it.
    pub(super) async fn give_back_unless_stored(&self, store: &StoreExecutor, key_id: [u8; 16]) {
        let row = in_executor(store, move |rows| rows.resident_key(key_id)).await;
        if matches!(row, Some(None)) {
            self.lock().holder.give_back(key_id);
        }
    }

    fn logged_otherwise(&self, request: &LocalErasureRequestV1) -> bool {
        let class = match request.scope {
            ErasureScopeV1::ConsentedSharedData => ResidentErasureClassV1::ConsentedSharedData,
            _ => ResidentErasureClassV1::PrivateSubjectData,
        };
        // A request whose id can't be derived is refused by the host.
        let wanted = principal_digest_v1(&request.principal)
            .ok()
            .map(|digest| ErasureReferenceV1::from_digest(*digest.as_bytes()))
            .and_then(|principal| {
                local_erasure_id_v1(principal, request.actor, request.idempotency_key_digest).ok()
            });
        wanted.is_some_and(|wanted| {
            self.lock().holder.facts().log.iter().any(|fact| {
                matches!(
                    &fact.entry.deletion,
                    ResidentDeletionV1::Erasure { erasure_id, class: logged, .. }
                        if *erasure_id == wanted && *logged != class
                )
            })
        })
    }
}

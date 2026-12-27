//! Person keys, and what the deletion log says of an erasure request.

use std::sync::Arc;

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

    /// Whether the erasure of `request` has its receipt and its entry in the
    /// deletion log is held by a confirmed copy, or by the key file that
    /// stands in for one. None without resident keys.
    pub(crate) async fn deletion_final(&self, request: ErasureReferenceV1) -> Option<bool> {
        self.resident_keys()?;
        let stored = in_executor(&self.store, move |rows| {
            rows.resident_stored_erasure(request)
        })
        .await;
        // A store that can't answer leaves the deletion shown as not final.
        Some(
            stored
                .flatten()
                .is_some_and(|erasure| erasure.receipt && erasure.logged),
        )
    }

    /// Whether the deletion log has this request's erasure with another class,
    /// which a database older than the log can't know.
    pub(crate) async fn logged_with_another_class(&self, request: &LocalErasureRequestV1) -> bool {
        let Some(keys) = self.resident_keys() else {
            return false;
        };
        keys.logged_otherwise(request).await
    }

    fn resident_keys(&self) -> Option<&Arc<ResidentKeysV1>> {
        self.local_erasure_wake
            .get()
            .and_then(LocalErasureTriggerV1::resident_keys)
    }
}

impl ResidentKeysV1 {
    /// Run `step` on the key file away from the async threads, since a write of
    /// the file or of the status syncs. None if the step didn't finish.
    pub(super) async fn on_file<T: Send + 'static>(
        self: &Arc<Self>,
        step: impl FnOnce(&Self) -> T + Send + 'static,
    ) -> Option<T> {
        let keys = Arc::clone(self);
        tokio::task::spawn_blocking(move || step(&keys)).await.ok()
    }

    async fn person_key(
        self: &Arc<Self>,
        store: &StoreExecutor,
        person: EntityId,
    ) -> Option<[u8; 16]> {
        let active = in_executor(store, |rows| {
            rows.resident_keys(ResidentHolderV1::Gateway, ResidentKeyStateV1::Active)
        })
        .await?;
        let held = active.iter().find(|row| {
            matches!(row.assignment, ResidentKeyAssignmentV1::PersonData { person: of, .. } if of == person)
        });
        if let Some(row) = held {
            return self.hand_out(row.key_id).await;
        }
        self.assign(store, person).await
    }

    /// Assign a ready key, and hand it out only once the assignment has
    /// committed. No key is assigned while an erasure holds the person's
    /// subject.
    async fn assign(self: &Arc<Self>, store: &StoreExecutor, person: EntityId) -> Option<[u8; 16]> {
        let (key_id, digest) = self.on_file(Self::reserve).await.flatten()?;
        let assigned = store
            .run_on_host(move |host| {
                host.command_sender()
                    .and_then(|mut sender| {
                        sender.assign_resident_person_key(key_id, person, digest)
                    })
                    .is_ok()
            })
            .await;
        if matches!(assigned, Ok(Some(true))) {
            return self.hand_out(key_id).await;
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
    async fn hand_out(self: &Arc<Self>, key_id: [u8; 16]) -> Option<[u8; 16]> {
        let marked = self
            .on_file(move |keys| keys.lock().holder.mark_handed_out(key_id))
            .await;
        self.wake.notify_one();
        matches!(marked, Some(Ok(()) | Err(ResidentKeyErrorV1::UnknownKey))).then_some(key_id)
    }

    /// A key stays reserved unless the store surely holds no row for it.
    pub(super) async fn give_back_unless_stored(&self, store: &StoreExecutor, key_id: [u8; 16]) {
        let row = in_executor(store, move |rows| rows.resident_key(key_id)).await;
        if matches!(row, Some(None)) {
            self.lock().holder.give_back(key_id);
        }
    }

    async fn logged_otherwise(self: &Arc<Self>, request: &LocalErasureRequestV1) -> bool {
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
        let otherwise = self
            .on_file(move |keys| {
                wanted.is_some_and(|wanted| {
                    keys.lock().holder.log().iter().any(|entry| {
                        matches!(
                            &entry.deletion,
                            ResidentDeletionV1::Erasure { erasure_id, class: logged, .. }
                                if *erasure_id == wanted && *logged != class
                        )
                    })
                })
            })
            .await;
        // A log that can't be asked refuses the request.
        otherwise.unwrap_or(true)
    }
}

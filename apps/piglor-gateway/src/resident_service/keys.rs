//! Person keys, and what the deletion log says of an erasure request.

use std::collections::BTreeSet;
use std::sync::Arc;

use pos_core::fork_authentication::principal_digest_v1;
use pos_core::{
    local_erasure_id_v1, EntityId, ErasureReferenceV1, ErasureScopeV1, Hash,
    ResidentErasureClassV1, ResidentErasureIdentityV1, ResidentHolderV1, ResidentKeyAssignmentV1,
    ResidentKeyRowV1, ResidentKeyStateV1, ResidentRoleV1, ResidentStartFactsV1,
    ResidentStartQueryV1, WallTime,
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

    /// Whether the erasure of `request` has its receipt, has a deletion log
    /// entry that a confirmed copy, or the key file that stands in for one,
    /// has held, and has no entry that still waits for that. None without
    /// resident keys.
    pub(crate) async fn deletion_final(&self, request: ErasureReferenceV1) -> Option<bool> {
        let keys = self.resident_keys()?;
        let stored = in_executor(&self.store, move |rows| {
            rows.resident_stored_erasure(request)
        })
        .await;
        // A store or a key file that can't answer leaves the deletion shown as
        // not final. The store's note stays once it is made, so the log is
        // asked too.
        let noted = stored
            .flatten()
            .is_some_and(|erasure| erasure.receipt && erasure.logged);
        Some(noted && keys.no_entry_waits(request).await)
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

/// The id of the person's active key, none inside if they have none. None
/// outside while an erasure holds the person's subject, or if the host didn't
/// answer.
async fn active_person_key(store: &StoreExecutor, person: EntityId) -> Option<Option<[u8; 16]>> {
    store
        .run_on_host(move |host| {
            host.command_sender()
                .and_then(|mut sender| sender.active_resident_person_key(person))
                .ok()
        })
        .await
        .ok()
        .flatten()
        .flatten()
        .map(|found| found.map(|(key_id, _)| key_id))
}

/// Whether the key step of this erasure will take a person key with it, and
/// so write the erasure's log entry.
fn takes_a_key(rows: &[ResidentKeyRowV1], erasure: ResidentErasureIdentityV1) -> bool {
    erasure.class == ResidentErasureClassV1::PrivateSubjectData
        && rows.iter().any(|row| {
            row.state != ResidentKeyStateV1::Destroyed
                && matches!(
                    row.assignment,
                    ResidentKeyAssignmentV1::PersonData { person, .. } if person == erasure.person
                )
        })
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
        match active_person_key(store, person).await? {
            Some(key_id) => self.hand_out(key_id).await,
            None => self.assign_or_take(store, person).await,
        }
    }

    /// A key assigned to the person now, or else the one that a request
    /// running beside this one has assigned in the meantime.
    pub(super) async fn assign_or_take(
        self: &Arc<Self>,
        store: &StoreExecutor,
        person: EntityId,
    ) -> Option<[u8; 16]> {
        let assigned = self.assign(store, person).await;
        if assigned.is_some() {
            return assigned;
        }
        let key_id = active_person_key(store, person).await??;
        self.hand_out(key_id).await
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

    /// Write the log entry of each frozen erasure that has none and takes no
    /// person key with it. A store that doesn't answer is asked again at the
    /// next wake.
    pub(super) async fn log_keyless_erasures(self: &Arc<Self>, store: &StoreExecutor) {
        let query = ResidentStartQueryV1 {
            holder: ResidentHolderV1::Gateway,
            log_grants: Vec::new(),
            principal_grant: None,
        };
        let facts = in_executor(store, move |rows| rows.resident_start_facts(&query)).await;
        if let Some(facts) = facts {
            self.on_file(move |keys| keys.log_keyless(&facts)).await;
        }
    }

    /// An entry that the log has already, which waits for its copy, isn't
    /// written again. A log without room is tried again only after another
    /// write of the key file.
    pub(super) fn log_keyless(&self, facts: &ResidentStartFactsV1) {
        let mut running = self.lock();
        if running.log_full_at == Some(running.holder.writes()) {
            return;
        }
        let told: BTreeSet<ErasureReferenceV1> = running
            .holder
            .log()
            .iter()
            .filter_map(|entry| match entry.deletion {
                ResidentDeletionV1::Erasure { request_digest, .. } => Some(request_digest),
                _ => None,
            })
            .collect();
        let waiting: Vec<_> = facts
            .erasures
            .iter()
            .filter(|erasure| {
                !erasure.logged
                    && !told.contains(&erasure.identity.request)
                    && !takes_a_key(&facts.keys, erasure.identity)
            })
            .collect();
        if waiting.is_empty() {
            return;
        }
        self.remove_status();
        let now = WallTime::now();
        for erasure in waiting {
            let identity = erasure.identity;
            let deletion = ResidentDeletionV1::Erasure {
                person: identity.person,
                key_ids: Vec::new(),
                erasure_id: identity.erasure_id,
                request_digest: identity.request,
                class: identity.class,
            };
            match running
                .holder
                .destroy(deletion, erasure.time.unwrap_or(now), now)
            {
                Ok(note) => running.notes.extend(note),
                Err(error) => {
                    running.log_full_at = (error == ResidentKeyErrorV1::DeletionDoesNotFit)
                        .then(|| running.holder.writes());
                    return;
                }
            }
        }
    }

    /// Whether the deletion log has no entry of this request's erasure that
    /// still waits for a confirmed copy.
    async fn no_entry_waits(self: &Arc<Self>, request: ErasureReferenceV1) -> bool {
        let waits = self
            .on_file(move |keys| {
                keys.lock().holder.facts().log.iter().any(|fact| {
                    !fact.held
                        && matches!(
                            fact.entry.deletion,
                            ResidentDeletionV1::Erasure { request_digest, .. }
                                if request_digest == request
                        )
                })
            })
            .await;
        waits == Some(false)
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

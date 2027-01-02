//! The keys of what is said in a room and of what residents remember there,
//! the records sealed under them, and the end of those keys.
//!
//! No key leaves this module. A record is sealed or opened in the same host
//! command that reads the rows of its keys, so a key that is being destroyed
//! is used for nothing.

use std::sync::Arc;

use pos_core::{
    EntityId, ErasureReferenceV1, ResidentDestructionReasonV1, ResidentHolderV1,
    ResidentKeyAssignmentV1, ResidentKeyStateV1, ResidentKeyStoreErrorV1, ResidentRoleV1,
    ResidentStartFactsV1, ResidentStartQueryV1, WallTime,
};
use pos_crypto::resident::key_file::ResidentDeletionV1;
use pos_crypto::resident::record::{
    resident_record_keys_v1, OpenedResidentRecordV1, SealedResidentRecordV1,
};
use pos_crypto::resident::ResidentErrorV1;
use pos_resident_keys::ResidentKeyErrorV1;
use pos_runtime::ErasureExecutionHostV1;
use thiserror::Error;
use zeroize::Zeroizing;

use super::start::in_host_store;
use super::ResidentKeysV1;
use crate::executor::StoreExecutor;
use crate::local_erasure_composition::LocalErasureTriggerV1;
use crate::Gateway;

/// Why a record is not sealed or opened, or a key not yet destroyed.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum ResidentRoomKeyErrorV1 {
    #[error("these are not the keys of one record of this room")]
    Refused,
    #[error("no key can be used now; try again later")]
    Unavailable,
    #[error("a key of the record is being destroyed")]
    BeingDestroyed,
    #[error("a key of the record is destroyed")]
    Destroyed,
    #[error("the record doesn't open")]
    Damaged,
}

/// What ends keys of a room.
///
/// The end of a permission is not among them, since this service writes no log
/// entry for it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ResidentRoomKeyEndV1 {
    /// The whole retention of the room is over.
    Retention { room: EntityId },
    /// A frozen erasure takes these keys of its subject.
    Erasure {
        request: ErasureReferenceV1,
        keys: Vec<[u8; 16]>,
    },
}

impl Gateway {
    /// Seal a record under the keys that `keys` names, one for the room's
    /// speech or one for each person. A key that is lacking is assigned now.
    ///
    /// A Fork or a member of an ensemble has no key of its own, so its caller
    /// names the room that it was made from. Keys assigned with
    /// `kept_out_of_copy`, for a room without a backup, stay out of the copy.
    ///
    /// A caller that stores the record holds the authority commit fence until
    /// it has, so that no key ends in between.
    ///
    /// A memory's record is sealed with a drawn salt like any other, so a
    /// Replay doesn't make the same bytes. Nothing stores one this way.
    ///
    /// # Errors
    /// Returns [`ResidentRoomKeyErrorV1`] for keys that don't belong to one
    /// record, while a key can't be given or an erasure holds its subject, and
    /// for a key that is being destroyed or is gone with its room.
    pub async fn seal_resident_record(
        &self,
        keys: Vec<ResidentKeyAssignmentV1>,
        kept_out_of_copy: bool,
        record_type: u16,
        record_id: Vec<u8>,
        plaintext: Zeroizing<Vec<u8>>,
    ) -> Result<SealedResidentRecordV1, ResidentRoomKeyErrorV1> {
        on_rows(self.resident_rooms()?, &self.store, move |service, host| {
            let ids = service.record_keys(host, &keys, kept_out_of_copy)?;
            let sealed = service
                .lock()
                .holder
                .with_keys(&ids, |lent| lent.seal(record_type, &record_id, &plaintext));
            sealed
                .or(Err(ResidentRoomKeyErrorV1::Unavailable))
                .and_then(|sealed| sealed.or(Err(ResidentRoomKeyErrorV1::Refused)))
        })
        .await
    }

    /// Open a record of `room`.
    ///
    /// A caller that keeps what it reads holds the authority commit fence
    /// until it has dropped it.
    ///
    /// # Errors
    /// Returns [`ResidentRoomKeyErrorV1::Destroyed`] or
    /// [`ResidentRoomKeyErrorV1::BeingDestroyed`] for a record whose key is,
    /// [`ResidentRoomKeyErrorV1::Refused`] for a record of another room, type
    /// or id, and the other errors for a key or record that can't be read.
    pub async fn open_resident_record(
        &self,
        room: EntityId,
        record_type: u16,
        record_id: Vec<u8>,
        record: Vec<u8>,
    ) -> Result<OpenedResidentRecordV1, ResidentRoomKeyErrorV1> {
        on_rows(self.resident_rooms()?, &self.store, move |service, host| {
            let ids = usable_keys(host, room, &record)?;
            let opened = service
                .lock()
                .holder
                .with_keys(&ids, |lent| lent.open(&record, record_type, &record_id));
            opened
                .or(Err(ResidentRoomKeyErrorV1::Unavailable))
                .and_then(|opened| {
                    opened.map_err(|error| match error {
                        ResidentErrorV1::ContextMismatch => ResidentRoomKeyErrorV1::Refused,
                        _ => ResidentRoomKeyErrorV1::Damaged,
                    })
                })
        })
        .await
    }

    /// End keys of a room: their rows wait to be destroyed, the key file is
    /// written without them and with its log entry, and the rows are
    /// destroyed. The copy is replaced afterwards.
    ///
    /// It holds the authority commit fence in its exclusive form, so nothing
    /// that uses the keys is under way.
    ///
    /// # Errors
    /// Returns [`ResidentRoomKeyErrorV1::BeingDestroyed`] for a key that the
    /// key file can't delete yet, which is tried again while the Gateway
    /// serves, [`ResidentRoomKeyErrorV1::Refused`] for a key that the erasure
    /// doesn't cover, and [`ResidentRoomKeyErrorV1::Unavailable`] while the
    /// store doesn't answer.
    pub async fn end_resident_room_keys(
        &self,
        end: ResidentRoomKeyEndV1,
    ) -> Result<(), ResidentRoomKeyErrorV1> {
        let service = self.resident_rooms()?;
        let fence = self.exclusive_authority_fence().await;
        let ended = on_rows(service, &self.store, move |service, host| {
            service.end_keys(host, &end)
        })
        .await;
        drop(fence);
        ended
    }

    fn resident_rooms(&self) -> Result<Arc<ResidentKeysV1>, ResidentRoomKeyErrorV1> {
        self.local_erasure_wake
            .get()
            .and_then(LocalErasureTriggerV1::resident_keys)
            .cloned()
            .ok_or(ResidentRoomKeyErrorV1::Unavailable)
    }
}

/// Run `step` as one command on the host.
async fn on_rows<T: Send + 'static>(
    service: Arc<ResidentKeysV1>,
    store: &StoreExecutor,
    step: impl FnOnce(&ResidentKeysV1, &mut ErasureExecutionHostV1) -> Result<T, ResidentRoomKeyErrorV1>
        + Send
        + 'static,
) -> Result<T, ResidentRoomKeyErrorV1> {
    store
        .run_on_host(move |host| step(&service, host))
        .await
        .ok()
        .flatten()
        .unwrap_or(Err(ResidentRoomKeyErrorV1::Unavailable))
}

/// Whether the keys are of one record: the Gateway's, of one room and one
/// role, each named once, and one alone for the room's speech. Asked before
/// any key is assigned, so that a refused record leaves none behind.
fn of_one_record(keys: &[ResidentKeyAssignmentV1]) -> bool {
    keys.first().is_some_and(|first| {
        (first.role() != ResidentRoleV1::RoomSpeech || keys.len() == 1)
            && keys.iter().enumerate().all(|(at, key)| {
                key.holder() == ResidentHolderV1::Gateway
                    && key.role() != ResidentRoleV1::PersonData
                    && key.role() == first.role()
                    && key.room() == first.room()
                    && !keys[..at].contains(key)
            })
    })
}

/// The key ids of `record`, if every one of them is an active key of `room`.
/// A destroyed key is told ahead of one that is being destroyed.
fn usable_keys(
    host: &mut ErasureExecutionHostV1,
    room: EntityId,
    record: &[u8],
) -> Result<Vec<[u8; 16]>, ResidentRoomKeyErrorV1> {
    let (role, ids) = resident_record_keys_v1(record).or(Err(ResidentRoomKeyErrorV1::Damaged))?;
    let mut rows = Vec::with_capacity(ids.len());
    for &key_id in &ids {
        let row = in_host_store(host, |store| store.resident_key(key_id))
            .ok()
            .flatten()
            .ok_or(ResidentRoomKeyErrorV1::Unavailable)?;
        rows.push(row);
    }
    let in_state = |state| rows.iter().any(|row| row.state == state);
    if in_state(ResidentKeyStateV1::Destroyed) {
        Err(ResidentRoomKeyErrorV1::Destroyed)
    } else if in_state(ResidentKeyStateV1::DestructionPending) {
        Err(ResidentRoomKeyErrorV1::BeingDestroyed)
    } else if rows
        .iter()
        .all(|row| row.assignment.room() == Some(room) && row.assignment.role() == role)
    {
        Ok(ids)
    } else {
        Err(ResidentRoomKeyErrorV1::Refused)
    }
}

/// Make the row of one key wait to be destroyed, for `reason`.
fn begin(
    host: &mut ErasureExecutionHostV1,
    key_id: [u8; 16],
    reason: ResidentDestructionReasonV1,
) -> Result<(), ResidentRoomKeyErrorV1> {
    let begun = host.command_sender().and_then(|mut sender| {
        sender.with_resident_key_store(|rows| rows.begin_resident_key_destruction(key_id, reason))
    });
    match begun {
        Ok(Ok(())) => Ok(()),
        Err(_) | Ok(Err(ResidentKeyStoreErrorV1::Unavailable)) => {
            Err(ResidentRoomKeyErrorV1::Unavailable)
        }
        Ok(Err(_)) => Err(ResidentRoomKeyErrorV1::Refused),
    }
}

/// The log entry of the keys that wait for `reason`, and the time the store
/// recorded for it.
fn entry_of(
    reason: ResidentDestructionReasonV1,
    key_ids: &[[u8; 16]],
    facts: &ResidentStartFactsV1,
    now: WallTime,
) -> Option<(ResidentDeletionV1, WallTime)> {
    let key_ids = key_ids.to_vec();
    match reason {
        ResidentDestructionReasonV1::Erasure(request) => facts
            .erasures
            .iter()
            .find(|erasure| erasure.identity.request == request)
            .map(|erasure| {
                let deletion = ResidentDeletionV1::Erasure {
                    person: erasure.identity.person,
                    key_ids,
                    erasure_id: erasure.identity.erasure_id,
                    request_digest: request,
                    class: erasure.identity.class,
                };
                (deletion, erasure.time.unwrap_or(now))
            }),
        ResidentDestructionReasonV1::RetentionEnding(room) => facts
            .retentions
            .iter()
            .find(|ending| ending.room == room)
            .map(|ending| {
                let deletion = ResidentDeletionV1::RetentionEnded { room, key_ids };
                (deletion, ending.time)
            }),
        ResidentDestructionReasonV1::GrantEnding(_) | ResidentDestructionReasonV1::LogEntry(_) => {
            None
        }
    }
}

impl ResidentKeysV1 {
    /// The id of each key that `keys` names, assigned now if it is lacking.
    fn record_keys(
        &self,
        host: &mut ErasureExecutionHostV1,
        keys: &[ResidentKeyAssignmentV1],
        kept_out_of_copy: bool,
    ) -> Result<Vec<[u8; 16]>, ResidentRoomKeyErrorV1> {
        if !of_one_record(keys) {
            return Err(ResidentRoomKeyErrorV1::Refused);
        }
        keys.iter()
            .map(|&wanted| self.record_key(host, wanted, kept_out_of_copy))
            .collect()
    }

    /// The id of the key of `wanted`, marked as handed out. One command finds
    /// or assigns it, so two first uses leave one key.
    fn record_key(
        &self,
        host: &mut ErasureExecutionHostV1,
        wanted: ResidentKeyAssignmentV1,
        kept_out_of_copy: bool,
    ) -> Result<[u8; 16], ResidentRoomKeyErrorV1> {
        let found = host
            .command_sender()
            .and_then(|mut sender| sender.resident_room_key(wanted))
            .or(Err(ResidentRoomKeyErrorV1::Unavailable))?;
        let key_id = match found {
            Some(row) if row.state == ResidentKeyStateV1::Active => row.key_id,
            Some(_) => return Err(ResidentRoomKeyErrorV1::BeingDestroyed),
            None => self.new_record_key(host, wanted, kept_out_of_copy)?,
        };
        let marked = self.lock().holder.mark_handed_out(key_id);
        // A key that isn't reserved is marked already.
        match marked {
            Ok(()) | Err(ResidentKeyErrorV1::UnknownKey) => Ok(key_id),
            Err(_) => Err(ResidentRoomKeyErrorV1::Unavailable),
        }
    }

    /// Assign `wanted` a ready key, or one that is kept out of the copy.
    fn new_record_key(
        &self,
        host: &mut ErasureExecutionHostV1,
        wanted: ResidentKeyAssignmentV1,
        kept_out_of_copy: bool,
    ) -> Result<[u8; 16], ResidentRoomKeyErrorV1> {
        let role = wanted.role();
        let mut running = self.lock();
        let taken = if kept_out_of_copy {
            running.holder.make_kept_out_key(role).map(Some)
        } else {
            // Keys that are ready are given also while no more can be made.
            running.holder.make_keys().ok();
            running.holder.take_ready(role)
        };
        drop(running);
        let key_id = taken
            .ok()
            .flatten()
            .ok_or(ResidentRoomKeyErrorV1::Unavailable)?;
        let assigned = host.command_sender().and_then(|mut sender| {
            sender.assign_resident_room_key(key_id, wanted, kept_out_of_copy)
        });
        if assigned == Ok(Ok(())) {
            return Ok(key_id);
        }
        // The key stays reserved unless the store surely has no row of it.
        if matches!(
            in_host_store(host, |rows| rows.resident_key(key_id)),
            Ok(None)
        ) {
            self.lock().holder.give_back(key_id);
        }
        Err(match assigned {
            Ok(Err(ResidentKeyStoreErrorV1::RetentionEnded)) => ResidentRoomKeyErrorV1::Destroyed,
            _ => ResidentRoomKeyErrorV1::Unavailable,
        })
    }

    fn end_keys(
        &self,
        host: &mut ErasureExecutionHostV1,
        end: &ResidentRoomKeyEndV1,
    ) -> Result<(), ResidentRoomKeyErrorV1> {
        let (ids, begun) = match end {
            ResidentRoomKeyEndV1::Retention { room } => {
                let ending = in_host_store(host, |rows| rows.end_resident_room_retention(*room))
                    .or(Err(ResidentRoomKeyErrorV1::Unavailable))?;
                (ending.keys, Ok(()))
            }
            // A key that is refused doesn't keep the others: each one that
            // the erasure covers goes on to be destroyed.
            ResidentRoomKeyEndV1::Erasure { request, keys } => {
                let reason = ResidentDestructionReasonV1::Erasure(*request);
                let mut begun = Ok(());
                for &key_id in keys {
                    let next = begin(host, key_id, reason);
                    begun = begun.and(next);
                }
                (keys.clone(), begun)
            }
        };
        // Nothing keeps content under these keys. What comes to do so has to
        // flush it here, before a key goes.
        let settled = self.settle(host);
        self.wake.notify_one();
        settled.ok_or(ResidentRoomKeyErrorV1::Unavailable)?;
        begun?;
        // The provenance key of the room, if it has one, is the inference
        // service's to delete.
        for key_id in ids {
            let row = in_host_store(host, |rows| rows.resident_key(key_id))
                .or(Err(ResidentRoomKeyErrorV1::Unavailable))?;
            if row.is_some_and(|row| {
                row.assignment.holder() == ResidentHolderV1::Gateway
                    && row.state != ResidentKeyStateV1::Destroyed
            }) {
                return Err(ResidentRoomKeyErrorV1::BeingDestroyed);
            }
        }
        Ok(())
    }

    /// Finish the keys of rooms that wait to be destroyed, and log each frozen
    /// erasure that no key step will. None if the store didn't answer.
    pub(super) fn settle(&self, host: &mut ErasureExecutionHostV1) -> Option<()> {
        let query = ResidentStartQueryV1 {
            holder: ResidentHolderV1::Gateway,
            log_grants: Vec::new(),
            principal_grant: None,
        };
        let facts = in_host_store(host, |rows| rows.resident_start_facts(&query)).ok()?;
        let gone = self.delete_pending_keys(&facts);
        in_host_store(host, |rows| {
            gone.iter()
                .try_for_each(|key_id| rows.finish_resident_key_destruction(*key_id))
        })
        .ok()?;
        self.log_keyless(&facts);
        Some(())
    }

    /// Write the key file without the keys of rooms that wait to be
    /// destroyed, and answer those that are out of it.
    ///
    /// A person key is left to its erasure's command. A key that found no room
    /// in the log is tried again only after another write of the key file.
    pub(super) fn delete_pending_keys(&self, facts: &ResidentStartFactsV1) -> Vec<[u8; 16]> {
        let mut running = self.lock();
        let mut waiting: Vec<(ResidentDestructionReasonV1, Vec<[u8; 16]>)> = Vec::new();
        for row in &facts.keys {
            let pending = row.state == ResidentKeyStateV1::DestructionPending
                && row.assignment.role() != ResidentRoleV1::PersonData
                && !running.has_no_room(row.key_id);
            let Some(reason) = row.reason.filter(|_| pending) else {
                continue;
            };
            match waiting.iter_mut().find(|(of, _)| *of == reason) {
                Some((_, ids)) => ids.push(row.key_id),
                None => waiting.push((reason, vec![row.key_id])),
            }
        }
        let mut gone = Vec::new();
        if waiting.is_empty() {
            return gone;
        }
        self.remove_status();
        let now = WallTime::now();
        for (reason, ids) in waiting {
            if let Some((deletion, time)) = entry_of(reason, &ids, facts, now) {
                if running.delete(deletion, time, &ids, now) {
                    gone.extend(ids);
                }
            }
        }
        self.write_status(&running);
        drop(running);
        gone
    }
}

//! The start check and the log for starting again: what follows from what the
//! key file, the second place and the store say. Nothing here reads a file, a
//! store or a clock.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::num::NonZeroU64;

use pos_core::{
    EntityId, ErasureReferenceV1, Hash, ResidentDestructionReasonV1, ResidentEndCauseV1,
    ResidentEndedGrantV1, ResidentErasureClassV1, ResidentErasureIdentityV1, ResidentFileNoteV1,
    ResidentGrantRefV1, ResidentGrantStandingV1, ResidentHolderV1, ResidentKeyAssignmentV1,
    ResidentKeyRowV1, ResidentKeyStateV1, ResidentLogGrantV1, ResidentLoggedErasureV1,
    ResidentNotedFileV1, ResidentRepeatNoteV1, ResidentStartActionsV1, ResidentStartFactsV1,
    ResidentStartQueryV1, ResidentStoredErasureV1, ResidentWithdrawnV1, WallTime,
};
use pos_crypto::resident::key_file::{ResidentDeletionV1, ResidentLogEntryV1};
use thiserror::Error;

use crate::{
    erasure_request, grant_of, named_keys, record, ResidentFileActionsV1, ResidentFileFactsV1,
    ResidentPlaceAnswerV1,
};

/// What there is of a holder's key file.
#[derive(Debug)]
pub enum ResidentFileStateV1 {
    Missing,
    Unreadable,
    Read(ResidentFileFactsV1),
}

impl ResidentFileStateV1 {
    const fn facts(&self) -> Option<&ResidentFileFactsV1> {
        match self {
            Self::Read(facts) => Some(facts),
            Self::Missing | Self::Unreadable => None,
        }
    }
}

/// Why a start is refused. Nothing is changed then.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum ResidentStartRefusalV1 {
    #[error("the store lacks an erasure's time or the reason of a destruction")]
    ResidentStoreDamaged,
    #[error("the resident key file is lost or old")]
    KeyFileLostOrOld,
    #[error("the second place holds a copy that isn't ours to replace")]
    CopyNotOurs,
    #[error("the database is too old to know what to delete")]
    DatabaseTooOld,
    #[error("{0} handed-out resident keys have no row")]
    UnknownHandedOutKeys(usize),
    #[error("{0} active resident keys are lost")]
    KeysLost(usize),
}

/// A permission of the log that the Gateway revokes again.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct ResidentRevocationV1 {
    pub room: EntityId,
    pub person: EntityId,
    pub grant: ResidentGrantRefV1,
    pub grant_digest: Hash,
    pub cause: ResidentEndCauseV1,
}

/// A person key's row, which the Gateway changes with its key registry.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct ResidentRegistryActionV1 {
    pub key_id: [u8; 16],
    /// Recorded as lost, not only as destroyed.
    pub lost: bool,
}

/// What a start does, in three steps: [`Self::file`] is the holder's
/// `begin_start`; then the store applies [`Self::store`] and the Gateway the
/// rest; then the holder's `finish_start`.
pub struct ResidentStartPlanV1 {
    pub file: ResidentFileActionsV1,
    pub store: ResidentStartActionsV1,
    pub with_registry: Vec<ResidentRegistryActionV1>,
    pub revoke: Vec<ResidentRevocationV1>,
    /// The erasures noted to be repeated that the Local Principal record
    /// lets someone ask for.
    pub askable: Vec<ErasureReferenceV1>,
    /// The noted erasures that have been repeated: the store ends their notes.
    pub repeated: Vec<ErasureReferenceV1>,
}

impl ResidentStartPlanV1 {
    /// Leaves the rows of keys that `begin_start` kept, because their entry
    /// didn't fit the file.
    pub fn keep_rows(&mut self, kept: &[[u8; 16]]) {
        self.store.destroyed.retain(|id| !kept.contains(id));
        self.with_registry
            .retain(|action| !kept.contains(&action.key_id));
    }
}

impl fmt::Debug for ResidentRevocationV1 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ResidentRevocationV1")
            .field("cause", &self.cause)
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for ResidentRegistryActionV1 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ResidentRegistryActionV1")
            .field("lost", &self.lost)
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for ResidentStartPlanV1 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ResidentStartPlanV1")
            .field("file", &self.file)
            .field("destroyed", &self.store.destroyed.len())
            .field("lost", &self.store.lost.len())
            .field("with_registry", &self.with_registry.len())
            .field("revoke", &self.revoke.len())
            .finish_non_exhaustive()
    }
}

/// The grants that a log names, each once and with the time of its first
/// entry, in the order of the log.
fn log_grants<'a>(
    log: impl Iterator<Item = &'a ResidentLogEntryV1>,
) -> Vec<(ResidentRevocationV1, WallTime)> {
    let mut grants: Vec<(ResidentRevocationV1, WallTime)> = Vec::new();
    for entry in log {
        if let ResidentDeletionV1::PermissionEnded {
            room,
            person,
            grant_timeline,
            grant_event,
            grant_digest,
            cause,
            ..
        } = &entry.deletion
        {
            let grant = ResidentGrantRefV1 {
                timeline: *grant_timeline,
                event: *grant_event,
            };
            if grants.iter().all(|(known, _)| known.grant != grant) {
                let ended = ResidentRevocationV1 {
                    room: *room,
                    person: *person,
                    grant,
                    grant_digest: *grant_digest,
                    cause: *cause,
                };
                grants.push((ended, entry.time));
            }
        }
    }
    grants
}

/// What the store is asked before a start check.
#[must_use]
pub fn resident_start_query(
    holder: ResidentHolderV1,
    file: &ResidentFileStateV1,
    principal_grant: Option<Hash>,
) -> ResidentStartQueryV1 {
    let log = file.facts().into_iter().flat_map(|facts| &facts.log);
    ResidentStartQueryV1 {
        holder,
        log_grants: log_grants(log.map(|fact| &fact.entry))
            .into_iter()
            .map(|(ended, _)| ResidentLogGrantV1 {
                grant: ended.grant,
                digest: ended.grant_digest,
            })
            .collect(),
        principal_grant,
    }
}

/// The start check. `store` is the answer to [`resident_start_query`] for this
/// file, and `second_place` the answer of a look, or none without a backup.
///
/// Returns nothing to do for a holder that has no key file and whose store
/// notes none.
///
/// # Errors
/// Returns the first refusal that holds.
pub fn check_start(
    holder: ResidentHolderV1,
    file: &ResidentFileStateV1,
    second_place: Option<ResidentPlaceAnswerV1>,
    store: &ResidentStartFactsV1,
) -> Result<Option<ResidentStartPlanV1>, ResidentStartRefusalV1> {
    if matches!(file, ResidentFileStateV1::Missing) && store.files.is_empty() {
        return Ok(None);
    }
    let facts = file.facts();
    if damaged(facts, store) {
        return Err(ResidentStartRefusalV1::ResidentStoreDamaged);
    }
    let facts = facts.ok_or(ResidentStartRefusalV1::KeyFileLostOrOld)?;
    let check = Check::new(facts, store);
    check
        .refusal(second_place)
        .map_or_else(|| Ok(Some(check.plan(holder))), Err)
}

/// Whether a frozen erasure has no time in the store and in the log, or a key
/// that waits to be destroyed has no valid reason and the log doesn't name it.
fn damaged(facts: Option<&ResidentFileFactsV1>, store: &ResidentStartFactsV1) -> bool {
    let log = || facts.into_iter().flat_map(|facts| &facts.log);
    let logged: BTreeSet<ErasureReferenceV1> = log()
        .filter_map(|fact| erasure_request(&fact.entry.deletion))
        .collect();
    let named: BTreeSet<[u8; 16]> = log()
        .flat_map(|fact| named_keys(&fact.entry.deletion))
        .copied()
        .collect();
    let untimed = store
        .erasures
        .iter()
        .any(|erasure| erasure.time.is_none() && !logged.contains(&erasure.identity.request));
    let unexplained = store.keys.iter().any(|row| {
        row.state == ResidentKeyStateV1::DestructionPending
            && !has_reason(row, store)
            && !named.contains(&row.key_id)
    });
    untimed || unexplained
}

/// Whether the store holds the reason that a row records and it fits the key:
/// an erasure of the person's private data that froze after the key was asked
/// for, the end of the grant that the key serves or of its room's retention.
fn has_reason(row: &ResidentKeyRowV1, store: &ResidentStartFactsV1) -> bool {
    row.reason.is_some_and(|reason| match reason {
        ResidentDestructionReasonV1::Erasure(request) => store.erasures.iter().any(|erasure| {
            erasure.identity.request == request
                && erasure.identity.class == ResidentErasureClassV1::PrivateSubjectData
                && row.assignment.person() == Some(erasure.identity.person)
                && erasure.time > Some(row.highest_time_read)
        }),
        ResidentDestructionReasonV1::GrantEnding(grant) => store.ended_grants.iter().any(|ended| {
            ended.grant == grant && row.assignment.grant() == Some((grant, ended.grant_digest))
        }),
        ResidentDestructionReasonV1::RetentionEnding(room) => {
            row.assignment.room() == Some(room)
                && store.retentions.iter().any(|ending| ending.room == room)
        }
    })
}

/// What a start does with key rows.
#[derive(Default)]
struct RowActions {
    destroyed: Vec<[u8; 16]>,
    lost: Vec<[u8; 16]>,
    with_registry: Vec<ResidentRegistryActionV1>,
}

/// A key file and the store's facts, side by side.
struct Check<'a> {
    facts: &'a ResidentFileFactsV1,
    store: &'a ResidentStartFactsV1,
    rows: BTreeMap<[u8; 16], &'a ResidentKeyRowV1>,
    in_file: BTreeSet<[u8; 16]>,
    /// The keys that the file's log names.
    named: BTreeSet<[u8; 16]>,
}

impl<'a> Check<'a> {
    fn new(facts: &'a ResidentFileFactsV1, store: &'a ResidentStartFactsV1) -> Self {
        Self {
            facts,
            store,
            rows: store.keys.iter().map(|row| (row.key_id, row)).collect(),
            in_file: facts.keys.iter().map(|key| key.key_id).collect(),
            named: facts
                .log
                .iter()
                .flat_map(|fact| named_keys(&fact.entry.deletion))
                .copied()
                .collect(),
        }
    }

    /// Whether an active row has neither a key nor a log entry.
    fn missing(&self, row: &ResidentKeyRowV1) -> bool {
        row.state == ResidentKeyStateV1::Active
            && !self.in_file.contains(&row.key_id)
            && !self.named.contains(&row.key_id)
    }

    fn refusal(
        &self,
        second_place: Option<ResidentPlaceAnswerV1>,
    ) -> Option<ResidentStartRefusalV1> {
        let facts = self.facts;
        let files = &self.store.files;
        let under_this_id = |file: &&ResidentNotedFileV1| file.file_id == facts.file_id;
        let noted = files
            .iter()
            .filter(under_this_id)
            .filter_map(|file| file.number)
            .map(NonZeroU64::get)
            .max();
        let another_noted_last = files.iter().any(|file| under_this_id(&file))
            && files.first().is_some_and(|last| !under_this_id(&last))
            && !facts.just_restored;
        if noted.is_some_and(|number| number > facts.number) || another_noted_last {
            return Some(ResidentStartRefusalV1::KeyFileLostOrOld);
        }
        if second_place == Some(ResidentPlaceAnswerV1::NotOurs) {
            return Some(ResidentStartRefusalV1::CopyNotOurs);
        }
        if noted.unwrap_or(0) < facts.dropped_through {
            return Some(ResidentStartRefusalV1::DatabaseTooOld);
        }
        let unknown = facts
            .keys
            .iter()
            .filter(|key| key.handed_out && !self.rows.contains_key(&key.key_id))
            .count();
        if unknown > 0 {
            return Some(ResidentStartRefusalV1::UnknownHandedOutKeys(unknown));
        }
        // After a restore the keys of rooms without a backup are gone for good.
        let lost = self
            .store
            .keys
            .iter()
            .filter(|row| self.missing(row) && !(facts.just_restored && row.kept_out_of_copy))
            .count();
        (lost > 0).then_some(ResidentStartRefusalV1::KeysLost(lost))
    }

    /// The log with the entries that are missing added under the next number.
    fn completed_log(&self, holder: ResidentHolderV1) -> Vec<ResidentLogEntryV1> {
        let mut log: Vec<ResidentLogEntryV1> = self
            .facts
            .log
            .iter()
            .map(|fact| fact.entry.clone())
            .collect();
        let number = self.facts.number.saturating_add(1);
        let pending: Vec<&ResidentKeyRowV1> = self
            .store
            .keys
            .iter()
            .filter(|row| row.state == ResidentKeyStateV1::DestructionPending)
            .collect();
        if holder == ResidentHolderV1::Gateway {
            for erasure in &self.store.erasures {
                add_erasure(&mut log, erasure, &pending, number);
            }
            for ended in &self.store.ended_grants {
                add_ending(&mut log, ended, &self.store.keys, number);
            }
        }
        for retention in &self.store.retentions {
            let reason = ResidentDestructionReasonV1::RetentionEnding(retention.room);
            let key_ids = keys_for(&pending, reason);
            if !key_ids.is_empty() {
                let deletion = ResidentDeletionV1::RetentionEnded {
                    room: retention.room,
                    key_ids,
                };
                record(&mut log, deletion, retention.time, number);
            }
        }
        log
    }

    fn plan(&self, holder: ResidentHolderV1) -> ResidentStartPlanV1 {
        let log = self.completed_log(holder);
        let named: BTreeSet<[u8; 16]> = log
            .iter()
            .flat_map(|entry| named_keys(&entry.deletion))
            .copied()
            .collect();
        let rows = self.row_actions(&named);
        let (repeats, repeated) = if holder == ResidentHolderV1::Gateway {
            (self.repeats(), self.ended_repeats())
        } else {
            (Vec::new(), Vec::new())
        };
        let askable = repeats
            .iter()
            .filter(|note| self.store.principal_actors.contains(&note.identity.person))
            .map(|note| note.identity.request)
            .collect();
        let (revoke, withdrawn) = self.permissions(&log);
        let times = self.facts.log.iter().map(|fact| fact.entry.time);
        ResidentStartPlanV1 {
            file: self.file_actions(&log, &named),
            store: ResidentStartActionsV1 {
                holder,
                highest_time: times.max().unwrap_or(WallTime::from_micros(0)),
                destroyed: rows.destroyed,
                lost: rows.lost,
                withdrawn,
                repeats,
                file: self.file_note(),
            },
            with_registry: rows.with_registry,
            revoke,
            askable,
            repeated,
        }
    }

    /// The entries to write, the keys to destroy and those to mark. `log` is
    /// the completed one and `named` the keys that it names.
    fn file_actions(
        &self,
        log: &[ResidentLogEntryV1],
        named: &BTreeSet<[u8; 16]>,
    ) -> ResidentFileActionsV1 {
        let state = |id: &[u8; 16]| self.rows.get(id).map(|row| row.state);
        let added = log.iter().skip(self.facts.log.len());
        ResidentFileActionsV1 {
            log: added
                .map(|entry| (entry.deletion.clone(), entry.time))
                .collect(),
            destroy: self
                .facts
                .keys
                .iter()
                .map(|key| key.key_id)
                .filter(|id| named.contains(id) || state(id) == Some(ResidentKeyStateV1::Destroyed))
                .collect(),
            mark: self
                .facts
                .keys
                .iter()
                .filter(|key| !key.handed_out && !named.contains(&key.key_id))
                .map(|key| key.key_id)
                .filter(|id| state(id) == Some(ResidentKeyStateV1::Active))
                .collect(),
        }
    }

    /// Finishes the rows of named keys and records the missing ones as lost.
    fn row_actions(&self, named: &BTreeSet<[u8; 16]>) -> RowActions {
        let finished = self.store.keys.iter().filter(|row| {
            row.state != ResidentKeyStateV1::Destroyed && named.contains(&row.key_id)
        });
        let missing = self
            .store
            .keys
            .iter()
            .filter(|row| self.missing(row) && !named.contains(&row.key_id));
        let mut actions = RowActions::default();
        for (row, lost) in finished
            .map(|row| (row, false))
            .chain(missing.map(|row| (row, true)))
        {
            if matches!(row.assignment, ResidentKeyAssignmentV1::PersonData { .. }) {
                actions.with_registry.push(ResidentRegistryActionV1 {
                    key_id: row.key_id,
                    lost,
                });
            } else if lost {
                actions.lost.push(row.key_id);
            } else {
                actions.destroyed.push(row.key_id);
            }
        }
        actions
    }

    /// The permissions of the file's log to revoke again, and those to note as
    /// withdrawn. `log` is the completed one.
    fn permissions(
        &self,
        log: &[ResidentLogEntryV1],
    ) -> (Vec<ResidentRevocationV1>, Vec<ResidentWithdrawnV1>) {
        let entries = self.facts.log.iter().map(|fact| &fact.entry);
        let mut revoke = Vec::new();
        let mut withdrawn = Vec::new();
        for ((ended, time), standing) in log_grants(entries).into_iter().zip(&self.store.log_grants)
        {
            match standing {
                ResidentGrantStandingV1::Given => revoke.push(ended),
                ResidentGrantStandingV1::NotHeld
                    if ended.cause == ResidentEndCauseV1::Revoked
                        && !self.erased_after(log, ended.person, time)
                        && self
                            .store
                            .withdrawn
                            .iter()
                            .all(|note| note.grant != ended.grant) =>
                {
                    withdrawn.push(ResidentWithdrawnV1 {
                        room: ended.room,
                        person: ended.person,
                        grant: ended.grant,
                        grant_digest: ended.grant_digest,
                        time,
                    });
                }
                ResidentGrantStandingV1::NotHeld | ResidentGrantStandingV1::Ended => {}
            }
        }
        (revoke, withdrawn)
    }

    /// Whether a person has an erasure that came later than a time, by the
    /// log's time or the store's.
    fn erased_after(&self, log: &[ResidentLogEntryV1], person: EntityId, time: WallTime) -> bool {
        let in_log = log.iter().any(|entry| {
            entry.time > time
                && matches!(
                    &entry.deletion,
                    ResidentDeletionV1::Erasure { person: erased, .. } if *erased == person
                )
        });
        in_log
            || self
                .store
                .erasures
                .iter()
                .any(|erasure| erasure.identity.person == person && erasure.time > Some(time))
    }

    /// The erasures of the log that the store neither holds as frozen nor has
    /// noted to be repeated, and that no later one has repeated.
    fn repeats(&self) -> Vec<ResidentRepeatNoteV1> {
        let held = self.store.erasures.iter().map(|erasure| erasure.identity);
        let noted = self.store.repeats.iter().map(|repeat| repeat.note.identity);
        let mut known: BTreeSet<ErasureReferenceV1> =
            held.chain(noted).map(|identity| identity.request).collect();
        self.facts
            .log
            .iter()
            .filter_map(|fact| repeat_of(&fact.entry))
            .filter(|note| !self.repeated(note, None) && known.insert(note.identity.request))
            .collect()
    }

    /// The notes of erasures to be repeated that have been repeated, which a
    /// stop between a receipt and the end of a note can leave behind.
    fn ended_repeats(&self) -> Vec<ErasureReferenceV1> {
        let noted = self.store.repeats.iter();
        noted
            .filter(|repeat| self.repeated(&repeat.note, Some(&repeat.frozen_then)))
            .map(|repeat| repeat.note.identity.request)
            .collect()
    }

    /// Whether the store holds an erasure of the same person and class with its
    /// first receipt that it froze after the logged time, or that wasn't frozen
    /// when the note was written.
    fn repeated(
        &self,
        note: &ResidentRepeatNoteV1,
        frozen_then: Option<&[ErasureReferenceV1]>,
    ) -> bool {
        self.store.erasures.iter().any(|erasure| {
            let since = frozen_then.is_some_and(|then| !then.contains(&erasure.identity.request));
            erasure.identity.person == note.identity.person
                && erasure.identity.class == note.identity.class
                && erasure.receipt
                && (since || erasure.time > Some(note.time))
        })
    }

    /// The file and the number of its last confirmed copy, or until the first
    /// copy is begun its own, with what the store holds whose entries that
    /// copy holds.
    fn file_note(&self) -> ResidentFileNoteV1 {
        let number = if self.facts.stands_in {
            Some(self.facts.number)
        } else {
            self.facts.confirmed_number
        };
        let held: Vec<&ResidentLogEntryV1> = self
            .facts
            .log
            .iter()
            .filter(|fact| fact.held)
            .map(|fact| &fact.entry)
            .collect();
        let logged_erasures = self
            .store
            .erasures
            .iter()
            .filter_map(|erasure| {
                held.iter()
                    .find(|entry| {
                        erasure_request(&entry.deletion) == Some(erasure.identity.request)
                    })
                    .map(|entry| ResidentLoggedErasureV1 {
                        request: erasure.identity.request,
                        person: erasure.identity.person,
                        time: entry.time,
                    })
            })
            .collect();
        let logged_grants = self
            .store
            .ended_grants
            .iter()
            .map(|ended| ended.grant)
            .filter(|grant| {
                held.iter()
                    .any(|entry| grant_of(&entry.deletion) == Some(*grant))
            })
            .collect();
        ResidentFileNoteV1 {
            file: ResidentNotedFileV1 {
                file_id: self.facts.file_id,
                number: number.and_then(NonZeroU64::new),
            },
            logged_erasures,
            logged_grants,
        }
    }
}

/// The grant that the memory key of a row serves.
const fn served_grant(row: &ResidentKeyRowV1) -> Option<ResidentGrantRefV1> {
    match row.assignment {
        ResidentKeyAssignmentV1::Memory { grant, .. } => Some(grant),
        _ => None,
    }
}

/// The keys that wait to be destroyed for a reason.
fn keys_for(pending: &[&ResidentKeyRowV1], reason: ResidentDestructionReasonV1) -> Vec<[u8; 16]> {
    let rows = pending.iter().filter(|row| row.reason == Some(reason));
    rows.map(|row| row.key_id).collect()
}

/// Adds the entry of an ended grant, with the key that served it, or without a
/// key. A key that is destroyed for another reason is left to that one. A grant
/// noted as logged gets no entry without a key that isn't destroyed yet.
fn add_ending(
    log: &mut Vec<ResidentLogEntryV1>,
    ended: &ResidentEndedGrantV1,
    rows: &[ResidentKeyRowV1],
    number: u64,
) {
    let reason = Some(ResidentDestructionReasonV1::GrantEnding(ended.grant));
    let mut key_ids: Vec<Option<[u8; 16]>> = rows
        .iter()
        .filter(|row| served_grant(row) == Some(ended.grant))
        .filter(|row| row.reason.is_none() || row.reason == reason)
        .filter(|row| !ended.logged || row.state != ResidentKeyStateV1::Destroyed)
        .map(|row| Some(row.key_id))
        .collect();
    if key_ids.is_empty() && !ended.logged {
        key_ids.push(None);
    }
    for key_id in key_ids {
        let deletion = ResidentDeletionV1::PermissionEnded {
            room: ended.room,
            person: ended.person,
            key_id,
            grant_timeline: ended.grant.timeline,
            grant_event: ended.grant.event,
            grant_digest: ended.grant_digest,
            cause: ended.cause,
        };
        record(log, deletion, ended.time, number);
    }
}

/// Adds the entry of a frozen erasure, with the keys that are about to be
/// destroyed for it. One noted as logged gets no entry without such a key.
fn add_erasure(
    log: &mut Vec<ResidentLogEntryV1>,
    erasure: &ResidentStoredErasureV1,
    pending: &[&ResidentKeyRowV1],
    number: u64,
) {
    let identity = erasure.identity;
    let reason = ResidentDestructionReasonV1::Erasure(identity.request);
    let key_ids = keys_for(pending, reason);
    if erasure.logged && key_ids.is_empty() {
        return;
    }
    let deletion = ResidentDeletionV1::Erasure {
        person: identity.person,
        key_ids,
        erasure_id: identity.erasure_id,
        request_digest: identity.request,
        class: identity.class,
    };
    // A time that the store lacks is in the log, which wins over the store's.
    let time = erasure.time.unwrap_or_else(|| WallTime::from_micros(0));
    record(log, deletion, time, number);
}

/// The note that an erasure of the log has to be asked for again.
const fn repeat_of(entry: &ResidentLogEntryV1) -> Option<ResidentRepeatNoteV1> {
    match entry.deletion {
        ResidentDeletionV1::Erasure {
            person,
            erasure_id,
            request_digest,
            class,
            ..
        } => Some(ResidentRepeatNoteV1 {
            identity: ResidentErasureIdentityV1 {
                request: request_digest,
                erasure_id,
                person,
                class,
            },
            time: entry.time,
        }),
        ResidentDeletionV1::PermissionEnded { .. } | ResidentDeletionV1::RetentionEnded { .. } => {
            None
        }
    }
}

/// The log of a new file when a holder starts again: the old file's entries
/// and, for the Gateway's file, what the store holds that they don't. Every
/// entry is written under number 1 and keeps its time.
#[must_use]
pub fn log_for_new_file(
    holder: ResidentHolderV1,
    old: &[ResidentLogEntryV1],
    store: &ResidentStartFactsV1,
) -> Vec<ResidentLogEntryV1> {
    let mut log: Vec<ResidentLogEntryV1> = Vec::new();
    for entry in old {
        let entry = ResidentLogEntryV1 {
            number: 1,
            ..entry.clone()
        };
        if !log.contains(&entry) {
            log.push(entry);
        }
    }
    if holder != ResidentHolderV1::Gateway {
        return log;
    }
    for erasure in &store.erasures {
        // Without a time the old log has it, or the store is damaged.
        if let Some(time) = erasure.time {
            let identity = erasure.identity;
            let deletion = ResidentDeletionV1::Erasure {
                person: identity.person,
                key_ids: Vec::new(),
                erasure_id: identity.erasure_id,
                request_digest: identity.request,
                class: identity.class,
            };
            record(&mut log, deletion, time, 1);
        }
    }
    let revoked = store
        .ended_grants
        .iter()
        .filter(|ended| ended.cause == ResidentEndCauseV1::Revoked);
    for ended in revoked {
        // The new log has every one, noted as logged or not.
        let unlogged = ResidentEndedGrantV1 {
            logged: false,
            ..*ended
        };
        add_ending(&mut log, &unlogged, &store.keys, 1);
    }
    for note in &store.withdrawn {
        let deletion = ResidentDeletionV1::PermissionEnded {
            room: note.room,
            person: note.person,
            key_id: None,
            grant_timeline: note.grant.timeline,
            grant_event: note.grant.event,
            grant_digest: note.grant_digest,
            cause: ResidentEndCauseV1::Revoked,
        };
        record(&mut log, deletion, note.time, 1);
    }
    for repeat in &store.repeats {
        let identity = repeat.note.identity;
        let deletion = ResidentDeletionV1::Erasure {
            person: identity.person,
            key_ids: Vec::new(),
            erasure_id: identity.erasure_id,
            request_digest: identity.request,
            class: identity.class,
        };
        record(&mut log, deletion, repeat.note.time, 1);
    }
    log
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;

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
    ResidentNotedFileV1, ResidentPersonRecordStateV1, ResidentRepeatNoteV1, ResidentStartActionsV1,
    ResidentStartFactsV1, ResidentStartQueryV1, ResidentStoredErasureV1, ResidentWithdrawnV1,
    WallTime,
};
use pos_crypto::resident::authorization::resident_log_entry_authorization;
use pos_crypto::resident::key_file::{ResidentDeletionV1, ResidentLogEntryV1};
use thiserror::Error;

use crate::{
    erasure_request, grant_of, named_keys, noted_number, subject, GrowingLog,
    ResidentFileActionsV1, ResidentFileFactsV1, ResidentPlaceAnswerV1, Subject,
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
    #[error(
        "the store lacks an erasure's time or the reason of a destruction, \
         or a person key's row doesn't fit the key registry or the deletion log"
    )]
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
///
/// A lost key is recorded as lost. Another one with a
/// [`Self::log_entry`] begins its destruction with that digest, and every
/// other one is already pending. Its destruction is then finished.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct ResidentRegistryActionV1 {
    pub key_id: [u8; 16],
    /// Recorded as lost, not only as destroyed.
    pub lost: bool,
    /// The digest of the log entry that names a key whose row is active.
    pub log_entry: Option<Hash>,
}

/// What a start writes into the key file, and which file the check accepted.
///
/// It needs nothing else of the plan, so a holder in another process can make
/// it again from these fields. A holder whose file has another id or number
/// refuses it.
#[derive(Clone, Eq, PartialEq)]
pub struct ResidentFilePlanV1 {
    pub file_id: [u8; 16],
    pub number: u64,
    pub actions: ResidentFileActionsV1,
}

/// What a start does, in three steps.
///
/// The holder's `begin_start` takes the plan and writes [`Self::file`]; then
/// the store applies [`Self::store`] of the plan that it returns and the
/// Gateway the rest; then the holder's `finish_start`. A holder in another
/// process takes [`Self::file`] alone with its `begin_file_start`, and what is
/// then left to do is [`Self::without_kept_keys`].
pub struct ResidentStartPlanV1 {
    pub file: ResidentFilePlanV1,
    pub store: ResidentStartActionsV1,
    pub with_registry: Vec<ResidentRegistryActionV1>,
    pub revoke: Vec<ResidentRevocationV1>,
    /// The erasures still noted to be repeated, by this start or an earlier
    /// one, that the Local Principal record lets someone ask for.
    pub askable: Vec<ErasureReferenceV1>,
    /// The noted erasures that have been repeated: the store ends their notes.
    pub repeated: Vec<ErasureReferenceV1>,
}

impl ResidentStartPlanV1 {
    /// The plan without what it does to the rows of `kept`, the keys that stay
    /// in the key file because their log entries don't fit. Those rows stay
    /// `destruction-pending`.
    #[must_use]
    pub fn without_kept_keys(mut self, kept: &[[u8; 16]]) -> Self {
        let kept: BTreeSet<&[u8; 16]> = kept.iter().collect();
        self.store.destroyed.retain(|id| !kept.contains(id));
        self.with_registry
            .retain(|action| !kept.contains(&action.key_id));
        self
    }
}

/// The debug form shows the number and no id.
impl fmt::Debug for ResidentFilePlanV1 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ResidentFilePlanV1")
            .field("number", &self.number)
            .field("actions", &self.actions)
            .finish_non_exhaustive()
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
            .field("logged", &self.log_entry.is_some())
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
    let mut known = BTreeSet::new();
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
            if known.insert(grant) {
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

impl ResidentFileFactsV1 {
    /// Whether `store` is damaged for a holder whose file says `facts`, or
    /// has none that can be read.
    pub(crate) fn store_damaged(facts: Option<&Self>, store: &ResidentStartFactsV1) -> bool {
        damaged(facts, store)
    }
}

/// Whether the person key rows differ from the key registry, the log names an
/// active person key in no erasure's entry, a frozen erasure has no time in
/// the store and in the log, or a key that waits to be destroyed has no valid
/// reason and the log doesn't name it.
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
    // Only an erasure's entry names a person key.
    let misnamed = store.keys.iter().any(|row| {
        row.state == ResidentKeyStateV1::Active
            && matches!(row.assignment, ResidentKeyAssignmentV1::PersonData { .. })
            && named.contains(&row.key_id)
            && naming_digest(log().map(|fact| &fact.entry), row.key_id).is_none()
    });
    let reasons = Reasons::of(store);
    let unexplained = store.keys.iter().any(|row| {
        row.state == ResidentKeyStateV1::DestructionPending
            && !reasons.holds(row)
            && !named.contains(&row.key_id)
    });
    [misnamed, untimed, unexplained].contains(&true) || unregistered(store)
}

/// A person, an epoch and the state that a row or a registry record has.
type PersonKeyState = (Option<EntityId>, u64, ResidentKeyStateV1);

/// Whether a person key row has no registry record in its state, or a record
/// has no such row.
fn unregistered(store: &ResidentStartFactsV1) -> bool {
    let mut rows: Vec<PersonKeyState> = store
        .keys
        .iter()
        .filter_map(|row| match row.assignment {
            ResidentKeyAssignmentV1::PersonData { person, epoch } => {
                Some((Some(person), epoch, row.state))
            }
            _ => None,
        })
        .collect();
    let mut records: Vec<PersonKeyState> = store
        .person_records
        .iter()
        .map(|record| (record.person, record.epoch, record.state.key_state()))
        .collect();
    rows.sort_unstable();
    records.sort_unstable();
    rows != records
}

/// The reasons that a store holds, to look one up by.
struct Reasons<'a> {
    erasures: BTreeMap<ErasureReferenceV1, &'a ResidentStoredErasureV1>,
    ended: BTreeSet<(ResidentGrantRefV1, Hash)>,
    retired: BTreeSet<EntityId>,
    /// The person keys whose registry records are pending, and under what.
    pending: BTreeSet<(EntityId, u64, Hash)>,
}

impl<'a> Reasons<'a> {
    fn of(store: &'a ResidentStartFactsV1) -> Self {
        let erasures = store.erasures.iter();
        let ended = store.ended_grants.iter();
        Self {
            erasures: erasures
                .map(|erasure| (erasure.identity.request, erasure))
                .collect(),
            ended: ended
                .map(|ended| (ended.grant, ended.grant_digest))
                .collect(),
            retired: store.retentions.iter().map(|ending| ending.room).collect(),
            pending: store
                .person_records
                .iter()
                .filter_map(|record| match record.state {
                    ResidentPersonRecordStateV1::DestructionPending(authorization) => record
                        .person
                        .map(|person| (person, record.epoch, authorization)),
                    ResidentPersonRecordStateV1::Active
                    | ResidentPersonRecordStateV1::Destroyed => None,
                })
                .collect(),
        }
    }

    /// Whether the store holds the reason that a row records and it fits the
    /// key: an erasure of the person's private data that froze after the key
    /// was asked for, the end of the grant that the key serves or of its
    /// room's retention, or a log entry whose digest the key's pending
    /// registry record has.
    fn holds(&self, row: &ResidentKeyRowV1) -> bool {
        row.reason.is_some_and(|reason| match reason {
            ResidentDestructionReasonV1::Erasure(request) => {
                self.erasures.get(&request).is_some_and(|erasure| {
                    erasure.identity.class == ResidentErasureClassV1::PrivateSubjectData
                        && row.assignment.person() == Some(erasure.identity.person)
                        && erasure.time > Some(row.highest_time_read)
                })
            }
            ResidentDestructionReasonV1::GrantEnding(grant) => row
                .assignment
                .grant()
                .is_some_and(|served| served.0 == grant && self.ended.contains(&served)),
            ResidentDestructionReasonV1::RetentionEnding(room) => {
                row.assignment.room() == Some(room) && self.retired.contains(&room)
            }
            ResidentDestructionReasonV1::LogEntry(digest) => matches!(
                row.assignment,
                ResidentKeyAssignmentV1::PersonData { person, epoch }
                    if self.pending.contains(&(person, epoch, digest))
            ),
        })
    }
}

/// What a start does with key rows.
#[derive(Default)]
struct RowActions {
    destroyed: Vec<[u8; 16]>,
    lost: Vec<[u8; 16]>,
    with_registry: Vec<ResidentRegistryActionV1>,
}

/// The erasures of one person and class that have their first receipt.
#[derive(Default)]
struct Receipted {
    /// The highest time of one.
    latest: Option<WallTime>,
    requests: Vec<ErasureReferenceV1>,
}

fn receipted(erasures: &[ResidentStoredErasureV1]) -> BTreeMap<(EntityId, u8), Receipted> {
    let mut receipted: BTreeMap<(EntityId, u8), Receipted> = BTreeMap::new();
    for erasure in erasures.iter().filter(|erasure| erasure.receipt) {
        let identity = erasure.identity;
        let done = receipted
            .entry((identity.person, identity.class.code()))
            .or_default();
        done.latest = done.latest.max(erasure.time);
        done.requests.push(identity.request);
    }
    receipted
}

/// The digest of the first entry that names a key.
fn naming_digest<'a>(
    log: impl IntoIterator<Item = &'a ResidentLogEntryV1>,
    key_id: [u8; 16],
) -> Option<Hash> {
    log.into_iter()
        .filter(|entry| named_keys(&entry.deletion).contains(&key_id))
        .find_map(resident_log_entry_authorization)
}

/// The digest that an active person key, unless lost, begins its destruction with.
fn beginning_digest(
    log: &[ResidentLogEntryV1],
    row: &ResidentKeyRowV1,
    lost: bool,
) -> Option<Hash> {
    (row.state == ResidentKeyStateV1::Active && !lost)
        .then(|| naming_digest(log, row.key_id))
        .flatten()
}

/// A key file and the store's facts, side by side.
struct Check<'a> {
    facts: &'a ResidentFileFactsV1,
    store: &'a ResidentStartFactsV1,
    rows: BTreeMap<[u8; 16], &'a ResidentKeyRowV1>,
    in_file: BTreeSet<[u8; 16]>,
    /// The keys that the file's log names.
    named: BTreeSet<[u8; 16]>,
    receipted: BTreeMap<(EntityId, u8), Receipted>,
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
            receipted: receipted(&store.erasures),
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
        let under_this_id = |file: &ResidentNotedFileV1| file.file_id == facts.file_id;
        let noted = noted_number(files, facts.file_id);
        let another_noted_last = files.iter().any(under_this_id)
            && files.first().is_some_and(|last| !under_this_id(last))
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
        let facts = self.facts.log.iter();
        let mut log = GrowingLog::new(facts.map(|fact| fact.entry.clone()).collect());
        let number = self.facts.number.saturating_add(1);
        let mut erasing: BTreeMap<ErasureReferenceV1, Vec<[u8; 16]>> = BTreeMap::new();
        let mut retiring: BTreeMap<EntityId, Vec<[u8; 16]>> = BTreeMap::new();
        let pending = self
            .store
            .keys
            .iter()
            .filter(|row| row.state == ResidentKeyStateV1::DestructionPending);
        for row in pending {
            match row.reason {
                Some(ResidentDestructionReasonV1::Erasure(request)) => {
                    erasing.entry(request).or_default().push(row.key_id);
                }
                Some(ResidentDestructionReasonV1::RetentionEnding(room)) => {
                    retiring.entry(room).or_default().push(row.key_id);
                }
                Some(
                    ResidentDestructionReasonV1::GrantEnding(_)
                    | ResidentDestructionReasonV1::LogEntry(_),
                )
                | None => {}
            }
        }
        if holder == ResidentHolderV1::Gateway {
            for erasure in &self.store.erasures {
                let key_ids = erasing.remove(&erasure.identity.request);
                add_erasure(&mut log, erasure, key_ids.unwrap_or_default(), number);
            }
            let serving = rows_by_grant(&self.store.keys);
            for ended in &self.store.ended_grants {
                add_ending(&mut log, ended, &serving, number);
            }
        }
        for retention in &self.store.retentions {
            if let Some(key_ids) = retiring.remove(&retention.room) {
                let deletion = ResidentDeletionV1::RetentionEnded {
                    room: retention.room,
                    key_ids,
                };
                log.record(deletion, retention.time, number);
            }
        }
        log.entries
    }

    fn plan(&self, holder: ResidentHolderV1) -> ResidentStartPlanV1 {
        let log = self.completed_log(holder);
        let named: BTreeSet<[u8; 16]> = log
            .iter()
            .flat_map(|entry| named_keys(&entry.deletion))
            .copied()
            .collect();
        let rows = self.row_actions(&log, &named);
        let (repeats, repeated, askable) = if holder == ResidentHolderV1::Gateway {
            let repeats = self.repeats();
            let repeated = self.ended_repeats();
            let askable = self.askable(&repeats, &repeated);
            (repeats, repeated, askable)
        } else {
            (Vec::new(), Vec::new(), Vec::new())
        };
        let (revoke, withdrawn) = self.permissions(&log);
        let times = self.facts.log.iter().map(|fact| fact.entry.time);
        ResidentStartPlanV1 {
            file: ResidentFilePlanV1 {
                file_id: self.facts.file_id,
                number: self.facts.number,
                actions: self.file_actions(&log, &named, &rows.with_registry),
            },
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
    /// the completed one, `named` the keys that it names and `registered` the
    /// person keys that the Gateway destroys with its key registry.
    fn file_actions(
        &self,
        log: &[ResidentLogEntryV1],
        named: &BTreeSet<[u8; 16]>,
        registered: &[ResidentRegistryActionV1],
    ) -> ResidentFileActionsV1 {
        let registered: BTreeSet<[u8; 16]> =
            registered.iter().map(|action| action.key_id).collect();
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
                .filter(|id| {
                    named.contains(id)
                        || registered.contains(id)
                        || state(id) == Some(ResidentKeyStateV1::Destroyed)
                })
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
    /// A person key that is already pending is finished without being named.
    /// `log` is the completed one and `named` the keys that it names.
    fn row_actions(&self, log: &[ResidentLogEntryV1], named: &BTreeSet<[u8; 16]>) -> RowActions {
        let finished = self.store.keys.iter().filter(|row| match row.state {
            ResidentKeyStateV1::Active => named.contains(&row.key_id),
            ResidentKeyStateV1::DestructionPending => {
                named.contains(&row.key_id)
                    || matches!(row.assignment, ResidentKeyAssignmentV1::PersonData { .. })
            }
            ResidentKeyStateV1::Destroyed => false,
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
                    log_entry: beginning_digest(log, row, lost),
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
        let withdrawals = self.store.withdrawn.iter();
        let noted: BTreeSet<ResidentGrantRefV1> = withdrawals.map(|note| note.grant).collect();
        let erased = self.latest_erasures(log);
        let mut revoke = Vec::new();
        let mut withdrawn = Vec::new();
        for ((ended, time), standing) in log_grants(entries).into_iter().zip(&self.store.log_grants)
        {
            match standing {
                ResidentGrantStandingV1::Given => revoke.push(ended),
                ResidentGrantStandingV1::NotHeld
                    if ended.cause == ResidentEndCauseV1::Revoked
                        && erased
                            .get(&ended.person)
                            .is_none_or(|latest| *latest <= time)
                        && !noted.contains(&ended.grant) =>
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

    /// The time of each person's latest erasure, by the log's time or the
    /// store's.
    fn latest_erasures(&self, log: &[ResidentLogEntryV1]) -> BTreeMap<EntityId, WallTime> {
        let logged = log.iter().filter_map(|entry| match entry.deletion {
            ResidentDeletionV1::Erasure { person, .. } => Some((person, entry.time)),
            ResidentDeletionV1::PermissionEnded { .. }
            | ResidentDeletionV1::RetentionEnded { .. } => None,
        });
        let stored = self.store.erasures.iter().filter_map(|erasure| {
            let person = erasure.identity.person;
            erasure.time.map(|time| (person, time))
        });
        let mut latest = BTreeMap::new();
        for (person, time) in logged.chain(stored) {
            let known = latest.entry(person).or_insert(time);
            *known = time.max(*known);
        }
        latest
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
            .filter(|note| known.insert(note.identity.request) && !self.repeated(note, None))
            .collect()
    }

    /// The erasures whose notes stay after this start, those of `new`
    /// included, and whose person the Local Principal record names.
    fn askable(
        &self,
        new: &[ResidentRepeatNoteV1],
        ended: &[ErasureReferenceV1],
    ) -> Vec<ErasureReferenceV1> {
        let actors: BTreeSet<&EntityId> = self.store.principal_actors.iter().collect();
        let ended: BTreeSet<&ErasureReferenceV1> = ended.iter().collect();
        let noted = self.store.repeats.iter().map(|repeat| &repeat.note);
        noted
            .filter(|note| !ended.contains(&note.identity.request))
            .chain(new)
            .filter(|note| actors.contains(&note.identity.person))
            .map(|note| note.identity.request)
            .collect()
    }

    /// The notes of erasures to be repeated that have been repeated, which a
    /// stop between a receipt and the end of a note can leave behind.
    fn ended_repeats(&self) -> Vec<ErasureReferenceV1> {
        let noted = self.store.repeats.iter();
        noted
            .filter(|repeat| {
                let then = repeat.frozen_then.iter().copied().collect();
                self.repeated(&repeat.note, Some(&then))
            })
            .map(|repeat| repeat.note.identity.request)
            .collect()
    }

    /// Whether the store holds an erasure of the same person and class with its
    /// first receipt that it froze after the logged time, or that wasn't frozen
    /// when the note was written.
    fn repeated(
        &self,
        note: &ResidentRepeatNoteV1,
        frozen_then: Option<&BTreeSet<ErasureReferenceV1>>,
    ) -> bool {
        let identity = note.identity;
        self.receipted
            .get(&(identity.person, identity.class.code()))
            .is_some_and(|done| {
                done.latest > Some(note.time)
                    || frozen_then.is_some_and(|then| {
                        done.requests.iter().any(|request| !then.contains(request))
                    })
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
        let mut erasures: BTreeMap<ErasureReferenceV1, WallTime> = BTreeMap::new();
        let mut grants: BTreeSet<ResidentGrantRefV1> = BTreeSet::new();
        for fact in self.facts.log.iter().filter(|fact| fact.held) {
            if let Some(request) = erasure_request(&fact.entry.deletion) {
                erasures.entry(request).or_insert(fact.entry.time);
            }
            grants.extend(grant_of(&fact.entry.deletion));
        }
        let logged_erasures = self
            .store
            .erasures
            .iter()
            .filter_map(|erasure| {
                let identity = erasure.identity;
                erasures
                    .get(&identity.request)
                    .map(|&time| ResidentLoggedErasureV1 {
                        request: identity.request,
                        person: identity.person,
                        time,
                    })
            })
            .collect();
        let logged_grants = self
            .store
            .ended_grants
            .iter()
            .map(|ended| ended.grant)
            .filter(|grant| grants.contains(grant))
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

/// The rows of memory keys by the grant that they serve.
fn rows_by_grant(
    rows: &[ResidentKeyRowV1],
) -> BTreeMap<ResidentGrantRefV1, Vec<&ResidentKeyRowV1>> {
    let mut serving: BTreeMap<ResidentGrantRefV1, Vec<&ResidentKeyRowV1>> = BTreeMap::new();
    for row in rows {
        if let Some(grant) = served_grant(row) {
            serving.entry(grant).or_default().push(row);
        }
    }
    serving
}

/// Adds the entry of an ended grant, with the key that served it, or without a
/// key. A key that waits for another reason is left to that one, and one that
/// is destroyed without this ending as its reason, as a lost one is, isn't
/// named. A grant noted as logged gets no entry without a key that isn't
/// destroyed yet.
fn add_ending(
    log: &mut GrowingLog,
    ended: &ResidentEndedGrantV1,
    serving: &BTreeMap<ResidentGrantRefV1, Vec<&ResidentKeyRowV1>>,
    number: u64,
) {
    let reason = Some(ResidentDestructionReasonV1::GrantEnding(ended.grant));
    let mut key_ids: Vec<Option<[u8; 16]>> = serving
        .get(&ended.grant)
        .into_iter()
        .flatten()
        .filter(|row| {
            let destroyed = row.state == ResidentKeyStateV1::Destroyed;
            let fits = row.reason == reason || (row.reason.is_none() && !destroyed);
            fits && !(ended.logged && destroyed)
        })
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
        log.record(deletion, ended.time, number);
    }
}

/// Adds the entry of a frozen erasure, with the keys that are about to be
/// destroyed for it. One noted as logged gets no entry without such a key.
fn add_erasure(
    log: &mut GrowingLog,
    erasure: &ResidentStoredErasureV1,
    key_ids: Vec<[u8; 16]>,
    number: u64,
) {
    let identity = erasure.identity;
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
    log.record(deletion, time, number);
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
    // An entry is only compared with those of its subject that name its keys.
    let mut alike: BTreeMap<(Subject, Vec<[u8; 16]>), Vec<usize>> = BTreeMap::new();
    for entry in old {
        let entry = ResidentLogEntryV1 {
            number: 1,
            ..entry.clone()
        };
        let keys = named_keys(&entry.deletion).to_vec();
        let places = alike.entry((subject(&entry.deletion), keys)).or_default();
        if places.iter().all(|&at| log.get(at) != Some(&entry)) {
            places.push(log.len());
            log.push(entry);
        }
    }
    if holder != ResidentHolderV1::Gateway {
        return log;
    }
    let mut log = GrowingLog::new(log);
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
            log.record(deletion, time, 1);
        }
    }
    let revoked = store
        .ended_grants
        .iter()
        .filter(|ended| ended.cause == ResidentEndCauseV1::Revoked);
    let serving = rows_by_grant(&store.keys);
    for ended in revoked {
        // The new log has every one, noted as logged or not.
        let unlogged = ResidentEndedGrantV1 {
            logged: false,
            ..*ended
        };
        add_ending(&mut log, &unlogged, &serving, 1);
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
        log.record(deletion, note.time, 1);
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
        log.record(deletion, repeat.note.time, 1);
    }
    log.entries
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;

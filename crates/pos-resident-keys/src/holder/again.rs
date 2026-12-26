//! Starting again: a new key file under a new file id, which keeps what a
//! readable old one may keep.

use std::collections::BTreeSet;
use std::fmt;

use pos_core::{
    ResidentKeyAssignmentV1, ResidentKeyRowV1, ResidentKeyStateV1, ResidentStartFactsV1, WallTime,
};
use pos_crypto::resident::key_file::{
    ResidentFirstHeldV1, ResidentKeyEntryV1, ResidentKeyFileV1, ResidentLogEntryV1,
};
use pos_crypto::resident::keys::ResidentRecoveryPublicKeyV1;
use zeroize::Zeroizing;

use super::copies::begin_first_copy;
use super::{
    enter, files, new_content, read_file, Fill, Hook, Names, Phase, ResidentKeyConfigV1,
    ResidentKeyHolder, Result,
};
use crate::{
    log_for_new_file, named_keys, ResidentKeyErrorV1, ResidentRegistryActionV1,
    ResidentStartRefusalV1,
};

/// What the store must record after starting again.
///
/// These are the active rows whose keys the new file lacks. Record them before
/// the next start, which is refused otherwise. Starting again once more names
/// them again.
#[derive(Clone, Default, Eq, PartialEq)]
pub struct ResidentStartedAgainV1 {
    /// Keys to record as lost.
    pub lost: Vec<[u8; 16]>,
    /// Person keys, which the Gateway records with its key registry.
    pub with_registry: Vec<ResidentRegistryActionV1>,
}

impl fmt::Debug for ResidentStartedAgainV1 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ResidentStartedAgainV1")
            .field("lost", &self.lost.len())
            .field("with_registry", &self.with_registry.len())
            .finish()
    }
}

impl ResidentKeyHolder {
    /// Replaces this key file by one with a new file id and number 1. It keeps
    /// the keys that an active row assigns and the new log doesn't name, the
    /// file key, and the backup with its check code. With a backup the first
    /// copy is noted as begun, so no deletion is final before one is
    /// confirmed. The holder has to be started again.
    ///
    /// `store` is what the store knows for a start of this holder.
    ///
    /// # Errors
    /// Returns [`ResidentKeyErrorV1::Start`] while the database is too old to
    /// know what to delete, or lacks the row of a handed-out key, which
    /// [`Self::destroy_unknown`] ends. Also returns
    /// [`ResidentKeyErrorV1::Closed`], [`ResidentKeyErrorV1::Entropy`] and the
    /// errors of a write.
    pub fn start_again(
        &mut self,
        store: &ResidentStartFactsV1,
        now: WallTime,
    ) -> Result<ResidentStartedAgainV1> {
        self.not_closed()?;
        self.new_enough(store)?;
        let unknown = self.unknown_to(store).len();
        if unknown > 0 {
            return Err(ResidentStartRefusalV1::UnknownHandedOutKeys(unknown).into());
        }
        new_content(self.config.holder, None, self.fill).and_then(|mut next| {
            next.shared.check_code = self.content.shared.check_code;
            next.shared.keys.clone_from(&self.content.shared.keys);
            let host = &self.content.host;
            next.host.kept_out_keys.clone_from(&host.kept_out_keys);
            next.host.backup.clone_from(&host.backup);
            next.host.check_code_entered = host.check_code_entered;
            let old = self.content.shared.log.clone();
            self.write_again(next, &old, store, now)
        })
    }

    /// Starts again when the old key file is missing or can't be read: writes
    /// a new one under `file_key`, with a new backup if a public recovery key
    /// is given. It has no key, and the log has what the store holds.
    ///
    /// # Errors
    /// Returns [`ResidentKeyErrorV1::Exists`] for a file that `file_key`
    /// reads, which [`Self::start_again`] takes, [`ResidentKeyErrorV1::Busy`]
    /// while another process holds the lock,
    /// [`ResidentKeyErrorV1::Unreadable`] for a state directory or lock file
    /// that can't be used, [`ResidentKeyErrorV1::Entropy`] and the errors of a
    /// write.
    pub fn start_again_without_old_file(
        config: ResidentKeyConfigV1,
        file_key: Zeroizing<[u8; 32]>,
        recovery: Option<ResidentRecoveryPublicKeyV1>,
        store: &ResidentStartFactsV1,
        now: WallTime,
    ) -> Result<(Self, ResidentStartedAgainV1)> {
        Self::without_old_file_with(
            config,
            file_key,
            recovery,
            store,
            now,
            getrandom::fill,
            files::no_hook(),
        )
    }

    pub(super) fn without_old_file_with(
        config: ResidentKeyConfigV1,
        file_key: Zeroizing<[u8; 32]>,
        recovery: Option<ResidentRecoveryPublicKeyV1>,
        store: &ResidentStartFactsV1,
        now: WallTime,
        fill: Fill,
        hook: Hook,
    ) -> Result<(Self, ResidentStartedAgainV1)> {
        let (directory, lock) = enter(&config)?;
        let name = Names::of(config.holder).file;
        if read_file(&directory, name, &file_key, config.holder).is_ok() {
            return Err(ResidentKeyErrorV1::Exists);
        }
        new_content(config.holder, recovery, fill).and_then(|next| {
            let mut holder = Self::held(config, directory, lock, file_key, next.clone());
            holder.fill = fill;
            holder.hook = hook;
            holder
                .write_again(next, &[], store, now)
                .map(|started| (holder, started))
        })
    }

    /// Gives a new file its log and the keys that stay, and writes it.
    fn write_again(
        &mut self,
        mut next: ResidentKeyFileV1,
        old: &[ResidentLogEntryV1],
        store: &ResidentStartFactsV1,
        now: WallTime,
    ) -> Result<ResidentStartedAgainV1> {
        next.shared.log = log_for_new_file(self.config.holder, old, store);
        let started = keep_assigned(&mut next, &store.keys);
        let first = if next.host.backup.is_some() {
            begin_first_copy(&mut next).map(Some)
        } else {
            stand_in(&mut next, now);
            Ok(None)
        };
        first.and_then(|first| {
            self.persist(next).map(|()| {
                self.copies.new_file(first);
                self.reserved.clear();
                self.phase = Phase::Opened;
                started
            })
        })
    }
}

/// Keeps in a new file the keys that an active row assigns and its log doesn't
/// name, marked as handed out, and returns the active rows whose keys it lacks.
fn keep_assigned(
    next: &mut ResidentKeyFileV1,
    rows: &[ResidentKeyRowV1],
) -> ResidentStartedAgainV1 {
    let named: BTreeSet<[u8; 16]> = next
        .shared
        .log
        .iter()
        .flat_map(|entry| named_keys(&entry.deletion))
        .copied()
        .collect();
    let assigned: BTreeSet<[u8; 16]> = rows
        .iter()
        .filter(|row| row.state == ResidentKeyStateV1::Active && !named.contains(&row.key_id))
        .map(|row| row.key_id)
        .collect();
    let stays = |entry: &ResidentKeyEntryV1| assigned.contains(&entry.key.id());
    next.shared.keys.retain(stays);
    next.host.kept_out_keys.retain(stays);
    let there: BTreeSet<[u8; 16]> = next
        .shared
        .keys
        .iter()
        .chain(&next.host.kept_out_keys)
        .map(|entry| entry.key.id())
        .collect();
    next.host.handed_out = there.iter().copied().collect();
    let mut started = ResidentStartedAgainV1::default();
    let lacking = rows
        .iter()
        .filter(|row| assigned.contains(&row.key_id) && !there.contains(&row.key_id));
    for row in lacking {
        if matches!(row.assignment, ResidentKeyAssignmentV1::PersonData { .. }) {
            started.with_registry.push(ResidentRegistryActionV1 {
                key_id: row.key_id,
                lost: true,
            });
        } else {
            started.lost.push(row.key_id);
        }
    }
    started
}

/// Without a backup the file stands in for a confirmed copy, so its entries
/// are held from now.
fn stand_in(next: &mut ResidentKeyFileV1, now: WallTime) {
    if !next.shared.log.is_empty() {
        next.host.first_held.push(ResidentFirstHeldV1 {
            number: next.shared.number,
            time: now,
        });
    }
}

//! Starting again: a new key file under a new file id, which keeps what a
//! readable old one may keep.

use std::collections::BTreeSet;
use std::fmt;

use pos_core::{
    ResidentHolderV1, ResidentKeyAssignmentV1, ResidentKeyRowV1, ResidentKeyStateV1,
    ResidentStartFactsV1, WallTime,
};
use pos_crypto::resident::key_file::{
    ResidentFirstHeldV1, ResidentKeyEntryV1, ResidentKeyFileV1, ResidentLogEntryV1,
};
use pos_crypto::resident::keys::ResidentRecoveryPublicKeyV1;
use rustix::fd::OwnedFd;
use zeroize::Zeroizing;

use super::copies::{begin_first_copy, Sealed};
use super::standing::{standing, Standing};
use super::{
    enter, files, first_copy_fits, new_content, Fill, Hook, Phase, ResidentKeyConfigV1,
    ResidentKeyHolder, Result,
};
use crate::{
    log_for_new_file, named_keys, ResidentFileFactsV1, ResidentKeyErrorV1,
    ResidentRegistryActionV1, ResidentStartRefusalV1,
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

/// What a new key file is made from when the old one is missing or can't be
/// read.
#[derive(Clone, Copy)]
pub struct ResidentNewFileV1<'a> {
    /// The new file key, under which the key file is written.
    pub new_file_key: &'a [u8; 32],
    /// The file key that the host has now, if it has one that decrypts.
    pub present_file_key: Option<&'a [u8; 32]>,
    /// The public recovery key of a new backup.
    pub recovery: Option<ResidentRecoveryPublicKeyV1>,
}

impl ResidentNewFileV1<'_> {
    /// Fails for a key file that may not be replaced, and says whether one is
    /// there that neither file key opens.
    fn replaces_unreadable(&self, state: &OwnedFd, holder: ResidentHolderV1) -> Result<bool> {
        match standing(state, holder, self.new_file_key, self.present_file_key)? {
            Standing::Nothing => Ok(false),
            Standing::Unreadable => Ok(true),
            Standing::New(_) => Err(ResidentKeyErrorV1::KeyFileUnderNewKey),
            Standing::Present(_) => Err(ResidentKeyErrorV1::Exists),
        }
    }
}

impl ResidentKeyHolder {
    /// Replaces this key file by one with a new file id and number 1, and
    /// removes the record of a restore. It keeps
    /// the keys that an active row assigns and the new log doesn't name, the
    /// file key, and the backup with its check code. With a backup the first
    /// copy is noted as begun, so no deletion is final before one is
    /// confirmed. The holder has to be started again.
    ///
    /// `store` is what the store knows for a start of this holder, and
    /// `unknown_agreed` the number of handed-out keys without a row there that
    /// the operator has agreed to lose. They aren't in the new file. Fewer
    /// than agreed are taken too, so an interrupted run can be run again.
    ///
    /// # Errors
    /// Returns [`ResidentKeyErrorV1::Start`] for a damaged store, while the
    /// database is too old to know what to delete, or if more keys are without
    /// a row than were agreed to. Also returns
    /// [`ResidentKeyErrorV1::Closed`], [`ResidentKeyErrorV1::Entropy`],
    /// [`ResidentKeyErrorV1::DeletionDoesNotFit`] for a log that no key file
    /// can hold, with a backup one that leaves no room for the first confirmed
    /// copy, and the errors of a write.
    pub fn start_again(
        &mut self,
        store: &ResidentStartFactsV1,
        unknown_agreed: usize,
        now: WallTime,
    ) -> Result<ResidentStartedAgainV1> {
        self.not_closed()?;
        if ResidentFileFactsV1::store_damaged(Some(&self.facts()), store) {
            return Err(ResidentStartRefusalV1::ResidentStoreDamaged.into());
        }
        self.new_enough(store)?;
        let unknown = self.unknown_to(store).len();
        if unknown > unknown_agreed {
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

    /// Makes the checks of [`Self::start_again_without_old_file`], changes no
    /// file that holds anything, and says whether a key file that neither file
    /// key opens would be replaced. Ask this first, so that the operator can
    /// agree to losing any keys kept out of a copy, whose number isn't known.
    ///
    /// # Errors
    /// Returns the errors of [`Self::start_again_without_old_file`] other than
    /// those of entropy and of a write.
    pub fn check_start_again_without_old_file(
        config: &ResidentKeyConfigV1,
        given: &ResidentNewFileV1<'_>,
    ) -> Result<bool> {
        enter(config).and_then(|(state, _lock)| given.replaces_unreadable(&state, config.holder))
    }

    /// Starts again when the old key file is missing or can't be read: writes
    /// a new one under the new file key, with a new backup if a public
    /// recovery key is given. It has no key, and the log has what the store
    /// holds. Run [`Self::finish_earlier_run`] first.
    ///
    /// `replaces_unreadable` is what
    /// [`Self::check_start_again_without_old_file`] answered and the operator
    /// agreed to.
    ///
    /// # Errors
    /// Returns [`ResidentKeyErrorV1::Exists`] for a file that the present file
    /// key opens, which [`Self::start_again`] takes,
    /// [`ResidentKeyErrorV1::KeyFileUnderNewKey`] for one that an earlier run
    /// wrote, [`ResidentKeyErrorV1::KeyFileNotRead`],
    /// [`ResidentKeyErrorV1::KeyFileNotPrivate`] or
    /// [`ResidentKeyErrorV1::KeyFileTooLarge`] for one that may be healthy,
    /// [`ResidentKeyErrorV1::LossNotAgreed`] if the file that is there has
    /// changed since the check, [`ResidentKeyErrorV1::Start`] for a damaged
    /// store, [`ResidentKeyErrorV1::Busy`] while another process holds the
    /// lock, [`ResidentKeyErrorV1::Unreadable`] for a state directory or lock
    /// file that can't be used, [`ResidentKeyErrorV1::Entropy`],
    /// [`ResidentKeyErrorV1::DeletionDoesNotFit`] as [`Self::start_again`]
    /// answers it and the errors of a write.
    pub fn start_again_without_old_file(
        config: ResidentKeyConfigV1,
        given: &ResidentNewFileV1<'_>,
        replaces_unreadable: bool,
        store: &ResidentStartFactsV1,
        now: WallTime,
    ) -> Result<(Self, ResidentStartedAgainV1)> {
        let fill = getrandom::fill;
        let hook = files::no_hook();
        Self::without_old_file_with(config, given, replaces_unreadable, store, now, fill, hook)
    }

    pub(super) fn without_old_file_with(
        config: ResidentKeyConfigV1,
        given: &ResidentNewFileV1<'_>,
        agreed: bool,
        store: &ResidentStartFactsV1,
        now: WallTime,
        fill: Fill,
        hook: Hook,
    ) -> Result<(Self, ResidentStartedAgainV1)> {
        let (directory, lock) = enter(&config)?;
        if given.replaces_unreadable(&directory, config.holder)? != agreed {
            return Err(ResidentKeyErrorV1::LossNotAgreed);
        }
        if ResidentFileFactsV1::store_damaged(None, store) {
            return Err(ResidentStartRefusalV1::ResidentStoreDamaged.into());
        }
        new_content(config.holder, given.recovery, fill).and_then(|next| {
            let file_key = Zeroizing::new(*given.new_file_key);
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
        first_copy(&mut next, now).and_then(|first| {
            self.persist(next).map(|()| {
                // It tells of the old file, and counts as none if it stays.
                drop(files::remove(&self.directory, self.names.record));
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
                log_entry: None,
            });
        } else {
            started.lost.push(row.key_id);
        }
    }
    started
}

/// Seals the first copy of a new file with a backup, or lets one without a
/// backup stand in.
fn first_copy(next: &mut ResidentKeyFileV1, now: WallTime) -> Result<Option<Sealed>> {
    if next.host.backup.is_none() {
        stand_in(next, now);
        return Ok(None);
    }
    // Before the copy is sealed, which takes long for a file that long.
    if !first_copy_fits(next.encoded_len(), next.shared.keys.len()) {
        return Err(ResidentKeyErrorV1::DeletionDoesNotFit);
    }
    begin_first_copy(next).map(Some)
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

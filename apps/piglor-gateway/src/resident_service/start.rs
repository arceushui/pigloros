//! The start of a serving Gateway's resident keys: the refusals, the start
//! check and its three steps.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use pos_core::{
    ErasureReferenceV1, ResidentHolderV1, ResidentKeyStoreErrorV1, ResidentKeyStorePortV1,
    ResidentPersonDestructionV1, ResidentRepeatV1, WallTime,
};
use pos_crypto::resident::key_file::ResidentDeletionV1;
use pos_local_erasure_loader::local_principal::local_principal_grant_id;
use pos_resident_keys::{
    check_start, resident_start_query, ResidentFileStateV1, ResidentKeyConfigV1,
    ResidentKeyErrorV1, ResidentKeyHolder, ResidentPlaceAnswerV1, ResidentRegistryActionV1,
    ResidentStartLeftV1, ResidentStartPlanV1, ResidentStartRefusalV1,
};
use pos_runtime::ErasureExecutionHostV1;
use pos_store::sqlite::SqliteStore;
use thiserror::Error;
use zeroize::Zeroizing;

use super::{ResidentKeysV1, ResidentPathsV1, ResidentPlaceRunnerV1, RunningV1};
use crate::resident_keys::{served_file_key, ROLES};

/// How often, and after how long, a key file that another process holds is
/// tried again: ten seconds in all.
const BUSY_TRIES: u32 = 100;
const BUSY_PAUSE: Duration = Duration::from_millis(100);

/// Why a serving Gateway refuses to start.
///
/// No message names a person, a key or a path.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum ResidentServeErrorV1 {
    #[error("a host with resident keys serves only with --require-local-erasure")]
    ErasureRequired,
    #[error("the resident key credential is refused; the key script finds the cause")]
    Credential,
    #[error(
        "there is a resident key file, but the unit has no credential for it: check \
         LoadCredentialEncrypted and the credential file; if a restore was begun, run it again"
    )]
    NoCredential,
    #[error("{0}; {next}", next = next_step(.0))]
    Refused(ResidentStartRefusalV1),
    #[error(
        "the key file's log ends a permission, which this Gateway can't apply yet; \
         serve with the newer software that wrote it"
    )]
    PermissionEnded,
    #[error(transparent)]
    KeyFile(#[from] ResidentKeyErrorV1),
    #[error("the database step of the resident keys failed")]
    Store,
}

/// What the operator can do about a start that the check refuses.
const fn next_step(refusal: &ResidentStartRefusalV1) -> &'static str {
    match refusal {
        ResidentStartRefusalV1::ResidentStoreDamaged => {
            "use another database. If the deletion log names a person key wrongly, a restore, \
             or starting again after moving the key file away, can also help"
        }
        ResidentStartRefusalV1::KeyFileLostOrOld => {
            "restore it, or start again. If a restore was begun, run it again; if one is \
             refused over this file, move the file away first"
        }
        ResidentStartRefusalV1::CopyNotOurs => {
            "restore from that copy, or remove it from the second place"
        }
        ResidentStartRefusalV1::DatabaseTooOld => "use a newer database; nothing else clears this",
        ResidentStartRefusalV1::UnknownHandedOutKeys(_) => {
            "put the right database back, or confirm this one with confirm-database"
        }
        ResidentStartRefusalV1::KeysLost(_) => {
            "put the right key file or database back, restore, or start again"
        }
    }
}

/// Get a serve ready for resident keys, before anything is changed.
///
/// The status file of an earlier run is removed, and a serve without Local
/// erasure refuses a host that has resident keys.
///
/// # Errors
/// Returns [`ResidentServeErrorV1::ErasureRequired`] for a key file or a noted
/// one without Local erasure, and [`ResidentServeErrorV1::Store`] if the
/// database can't say whether it notes one.
pub fn prepare_resident_serve(
    paths: &ResidentPathsV1,
    database: Option<&str>,
    local_erasure: bool,
) -> Result<(), ResidentServeErrorV1> {
    fs::remove_file(&paths.status_file).ok();
    if local_erasure {
        return Ok(());
    }
    if key_config(paths.state_directory.clone(), Vec::new(), None).key_file_there() {
        return Err(ResidentServeErrorV1::ErasureRequired);
    }
    refuse_noted_files(database)
}

pub(super) fn refuse_noted_files(database: Option<&str>) -> Result<(), ResidentServeErrorV1> {
    database
        .map_or(Ok(false), notes_a_key_file)
        .and_then(|noted| {
            (!noted)
                .then_some(())
                .ok_or(ResidentServeErrorV1::ErasureRequired)
        })
}

/// Whether the database at `database` notes a key file. A database that can't
/// be read notes none, and is left for the host to refuse.
pub(crate) fn notes_a_key_file(database: &str) -> Result<bool, ResidentServeErrorV1> {
    Some(database)
        .filter(|path| Path::new(path).is_file())
        .and_then(|path| SqliteStore::open_read_only(path).ok())
        .map_or(Ok(false), |store| {
            store
                .resident_key_files(ResidentHolderV1::Gateway)
                .map(|files| !files.is_empty())
                .map_err(|_| ResidentServeErrorV1::Store)
        })
}

pub(super) fn key_config(
    state_directory: PathBuf,
    other_directories: Vec<PathBuf>,
    second_place: Option<PathBuf>,
) -> ResidentKeyConfigV1 {
    ResidentKeyConfigV1 {
        holder: ResidentHolderV1::Gateway,
        state_directory,
        roles: ROLES.to_vec(),
        second_place,
        other_directories,
    }
}

/// One step on the resident key rows of the host's store.
pub(crate) fn in_host_store<T>(
    host: &mut ErasureExecutionHostV1,
    mut step: impl FnMut(&mut dyn ResidentKeyStorePortV1) -> Result<T, ResidentKeyStoreErrorV1>,
) -> Result<T, ResidentServeErrorV1> {
    host.command_sender()
        .and_then(|mut sender| sender.with_resident_key_store(&mut step))
        .ok()
        .and_then(Result::ok)
        .ok_or(ResidentServeErrorV1::Store)
}

/// Open the key file, waiting while another process holds its lock.
pub(super) fn open_waiting(
    config: impl Fn() -> ResidentKeyConfigV1,
    file_key: &Zeroizing<[u8; 32]>,
    tries: u32,
) -> Result<ResidentKeyHolder, ResidentKeyErrorV1> {
    let open = || ResidentKeyHolder::open(config(), file_key.clone());
    for _ in 0..tries {
        match open() {
            Err(ResidentKeyErrorV1::Busy) => std::thread::sleep(BUSY_PAUSE),
            opened => return opened,
        }
    }
    open()
}

/// What there is of the key file, with its holder if it can be read. A file
/// that another process holds is tried `tries` more times.
pub(super) fn read_key_file(
    config: impl Fn() -> ResidentKeyConfigV1,
    credential_directory: &Path,
    tries: u32,
) -> Result<(Option<ResidentKeyHolder>, ResidentFileStateV1), ResidentServeErrorV1> {
    if !config().key_file_there() {
        return Ok((None, ResidentFileStateV1::Missing));
    }
    let file_key = served_file_key(credential_directory)
        .map_err(|_| ResidentServeErrorV1::Credential)?
        .ok_or(ResidentServeErrorV1::NoCredential)?;
    let opened = open_waiting(&config, &file_key, tries);
    match opened {
        Ok(holder) => {
            let state = ResidentFileStateV1::Read(holder.facts());
            Ok((Some(holder), state))
        }
        Err(ResidentKeyErrorV1::Busy) => Err(ResidentKeyErrorV1::Busy.into()),
        // With another file key, or damaged, the file can't be read.
        Err(_) => Ok((None, ResidentFileStateV1::Unreadable)),
    }
}

/// What the second place holds, for a key file with a backup. A place that
/// doesn't answer in time is away.
fn look(
    holder: &mut ResidentKeyHolder,
    place: ResidentPlaceRunnerV1,
) -> Result<ResidentPlaceAnswerV1, ResidentKeyErrorV1> {
    holder.begin_look(WallTime::now()).and_then(|job| {
        place
            .waited(move || job.run())
            .map_or(Ok(ResidentPlaceAnswerV1::Away), |look| {
                holder.take_look(&look).map(|()| look.answer())
            })
    })
}

/// Refuse a log that ends a permission, which can't be revoked again yet.
pub(super) fn refuse_permission_ends(
    file: &ResidentFileStateV1,
) -> Result<(), ResidentServeErrorV1> {
    let ends = matches!(file, ResidentFileStateV1::Read(facts) if facts
        .log
        .iter()
        .any(|fact| matches!(fact.entry.deletion, ResidentDeletionV1::PermissionEnded { .. })));
    (!ends)
        .then_some(())
        .ok_or(ResidentServeErrorV1::PermissionEnded)
}

/// Change the row of a person key and its key registry record.
pub(super) fn change_person_row(
    rows: &mut dyn ResidentKeyStorePortV1,
    action: &ResidentRegistryActionV1,
) -> Result<(), ResidentKeyStoreErrorV1> {
    if action.lost {
        return rows
            .record_resident_person_key_lost(action.key_id)
            .map(drop);
    }
    action
        .log_entry
        .map_or(Ok(()), |digest| {
            rows.begin_resident_person_key_destruction(
                action.key_id,
                ResidentPersonDestructionV1::LogEntry(digest),
            )
        })
        .and_then(|()| rows.finish_resident_person_key_destruction(action.key_id))
}

/// Where the resident keys of one serve are.
pub(crate) struct ResidentSourceV1 {
    pub(crate) paths: ResidentPathsV1,
    pub(crate) database: PathBuf,
    pub(crate) credential_directory: PathBuf,
    pub(crate) second_place: Option<PathBuf>,
    pub(crate) bundle_expiry: u64,
    pub(crate) place: ResidentPlaceRunnerV1,
}

/// A start that the check has passed and whose plan isn't applied yet.
pub(crate) struct CheckedStartV1 {
    holder: ResidentKeyHolder,
    plan: ResidentStartPlanV1,
    noted: Vec<ResidentRepeatV1>,
}

impl CheckedStartV1 {
    /// Apply the plan for a command that doesn't serve: the started key file,
    /// and whether an erasure that someone here can ask for still has to be
    /// repeated.
    pub(crate) fn apply(
        self,
        host: &mut ErasureExecutionHostV1,
    ) -> Result<(ResidentKeyHolder, bool), ResidentServeErrorV1> {
        apply_plan(host, self.holder, self.plan, &self.noted).map(|(running, record)| {
            announce(&mut io::stderr().lock(), record.map(record_line));
            let awaits_repeat = running.awaits_repeat();
            (running.holder, awaits_repeat)
        })
    }
}

impl ResidentSourceV1 {
    /// Whether anything stands under the key file's name.
    pub(crate) fn key_file_there(&self) -> bool {
        key_config(self.paths.state_directory.clone(), Vec::new(), None).key_file_there()
    }

    /// Read the key file, look at its second place and run the start check,
    /// which writes nothing. A key file that another process holds is tried
    /// `tries` more times. A host without a key file and with none noted has
    /// no resident keys.
    pub(crate) fn checked(
        &self,
        host: &mut ErasureExecutionHostV1,
        tries: u32,
    ) -> Result<Option<CheckedStartV1>, ResidentServeErrorV1> {
        let config = || {
            key_config(
                self.paths.state_directory.clone(),
                vec![self.database.clone()],
                self.second_place.clone(),
            )
        };
        let (mut holder, file) = read_key_file(config, &self.credential_directory, tries)?;
        let backup = matches!(&file, ResidentFileStateV1::Read(facts) if facts.backup);
        let answer = holder
            .as_mut()
            .filter(|_| backup)
            .map(|holder| look(holder, self.place))
            .transpose()?;
        let query = resident_start_query(
            ResidentHolderV1::Gateway,
            &file,
            Some(local_principal_grant_id()),
        );
        let facts = in_host_store(host, |rows| rows.resident_start_facts(&query))?;
        let checked = check_start(ResidentHolderV1::Gateway, &file, answer, &facts)
            .map_err(ResidentServeErrorV1::Refused)?;
        let Some((plan, holder)) = checked.zip(holder) else {
            return Ok(None);
        };
        refuse_permission_ends(&file)?;
        Ok(Some(CheckedStartV1 {
            holder,
            plan,
            noted: facts.repeats,
        }))
    }

    /// Run the start check and its plan on the bound host, then give the host
    /// its key file step. A host without a key file and with none noted has no
    /// resident keys.
    pub(crate) fn hold(
        self,
        host: &mut ErasureExecutionHostV1,
    ) -> Result<Option<Arc<ResidentKeysV1>>, ResidentServeErrorV1> {
        let Some(start) = self.checked(host, BUSY_TRIES)? else {
            return Ok(None);
        };
        let (running, record) = apply_plan(host, start.holder, start.plan, &start.noted)?;
        announce(&mut io::stderr().lock(), record.map(record_line));
        let keys = Arc::new(ResidentKeysV1::new(
            running,
            self.paths,
            self.bundle_expiry,
            self.place,
        ));
        host.bind_resident_key_file(keys.clone());
        keys.write_status(&keys.lock());
        Ok(Some(keys))
    }
}

/// The three steps of a start: the key file, the store and the key registry,
/// and the key file again.
fn apply_plan(
    host: &mut ErasureExecutionHostV1,
    mut holder: ResidentKeyHolder,
    plan: ResidentStartPlanV1,
    noted: &[ResidentRepeatV1],
) -> Result<(RunningV1, Option<ResidentKeyErrorV1>), ResidentServeErrorV1> {
    let (plan, left) = holder.begin_start(plan, WallTime::now())?;
    announce(&mut io::stderr().lock(), left_line(&left));
    in_host_store(host, |rows| rows.apply_resident_start(&plan.store))?;
    plan.with_registry
        .iter()
        .try_for_each(|action| in_host_store(host, |rows| change_person_row(rows, action)))?;
    plan.repeated.iter().try_for_each(|request| {
        in_host_store(host, |rows| rows.end_resident_erasure_to_repeat(*request))
    })?;
    let done = holder.finish_start()?;
    let repeats: BTreeSet<ErasureReferenceV1> = noted
        .iter()
        .map(|repeat| repeat.note.identity.request)
        .chain(plan.store.repeats.iter().map(|note| note.identity.request))
        .filter(|request| !plan.repeated.contains(request))
        .collect();
    let running = RunningV1 {
        file_id: holder.facts().file_id,
        holder,
        notes: Vec::new(),
        refused: BTreeMap::new(),
        repeats: repeats.into_iter().collect(),
        askable: plan.askable,
        erasures_refused: None,
    };
    Ok((running, done.record))
}

/// What to say of the deletions that a start couldn't log, if any.
pub(super) fn left_line(left: &ResidentStartLeftV1) -> Option<String> {
    (!left.entries.is_empty()).then(|| {
        format!(
            "piglor-gateway resident keys: the deletion log is full; {} deletions are not logged and {} keys stay",
            left.entries.len(),
            left.keys.len()
        )
    })
}

/// What to say of a record of a restore that couldn't get its name.
pub(super) fn record_line(error: ResidentKeyErrorV1) -> String {
    format!("piglor-gateway resident keys: {error}")
}

/// Write a line without a person, key or path to standard error.
pub(super) fn announce(out: &mut dyn Write, line: Option<String>) {
    if let Some(line) = line {
        drop(writeln!(out, "{line}"));
    }
}

//! `piglor-gateway provenance-keys`: what the commands of the inference service
//! need from the Gateway's database, which that service can't read.
//!
//! ```text
//! piglor-gateway provenance-keys switch-on-facts <database>
//! piglor-gateway provenance-keys facts <database>
//! piglor-gateway provenance-keys noted <database>
//! piglor-gateway provenance-keys record-lost <database> <lost-keys-file>
//! ```
//!
//! They need no credential, and both services have to be stopped. The first
//! two write a document for a command of the inference service, which the
//! script of the provenance keys hands over. No document holds a key.

use std::fs::File;
use std::io::{self, Read as _};
use std::num::NonZeroU64;
use std::path::{Path, PathBuf};

use pos_core::{
    ErasureInventoryPersistencePortV1 as _, ResidentHolderV1, ResidentKeyStateV1,
    ResidentKeyStorePortV1 as _, ResidentNotedFileV1, ResidentRoleV1, ResidentStartQueryV1,
};
use pos_crypto::resident::channel::{
    ResidentInferenceFactsV1, ResidentLostKeysV1, ResidentSwitchOnFactsV1,
    MAX_RESIDENT_CHANNEL_BYTES,
};
use pos_crypto::resident::text::{ResidentNotedTextV1, ResidentNotedV1};
use pos_crypto::resident::ResidentErrorV1;
use pos_store::sqlite::SqliteStore;
use thiserror::Error;

use super::stopped::open_database;
use super::{absolute, ResidentCommandErrorV1};

const INFERENCE: ResidentHolderV1 = ResidentHolderV1::Inference;

const USAGE: &str = "Usage: piglor-gateway provenance-keys <command>. Paths are absolute.
  switch-on-facts <database>
  facts <database>
  noted <database>
  record-lost <database> <lost-keys-file>";

/// Why a command was refused. No message holds an id.
#[derive(Debug, Error)]
pub enum ProvenanceCommandErrorV1 {
    #[error("{}", USAGE)]
    Usage,
    #[error(transparent)]
    Database(#[from] ResidentCommandErrorV1),
    #[error("Nothing was recorded: that isn't a list of lost provenance keys of this database. Run start-again of the provenance keys once more, which makes the list again.")]
    LostKeys,
    #[error("The lost provenance keys couldn't all be recorded. Check the database, then run start-again of the provenance keys once more, which names them again.")]
    NotRecorded,
}

type Result<T> = std::result::Result<T, ProvenanceCommandErrorV1>;

/// What a command asks of the database.
#[derive(Clone, Debug, Eq, PartialEq)]
enum QuestionV1 {
    SwitchOnFacts,
    Facts,
    Noted,
    /// Records the keys that this file names as lost.
    RecordLost(PathBuf),
}

/// One parsed command.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProvenanceCommandV1 {
    database: String,
    question: QuestionV1,
}

impl ProvenanceCommandV1 {
    /// Parses the arguments that follow `provenance-keys`.
    ///
    /// # Errors
    /// Returns [`ProvenanceCommandErrorV1::Usage`] for an unknown command, a
    /// wrong argument count and a path that is not absolute.
    pub fn parse(arguments: &[String]) -> Result<Self> {
        let words: Vec<&str> = arguments.iter().map(String::as_str).collect();
        let (database, question) = match *words.as_slice() {
            ["switch-on-facts", database] => (database, QuestionV1::SwitchOnFacts),
            ["facts", database] => (database, QuestionV1::Facts),
            ["noted", database] => (database, QuestionV1::Noted),
            ["record-lost", database, lost] if Path::new(lost).is_absolute() => {
                (database, QuestionV1::RecordLost(lost.into()))
            }
            _ => return Err(ProvenanceCommandErrorV1::Usage),
        };
        absolute(database)
            .map(|database| Self { database, question })
            .or(Err(ProvenanceCommandErrorV1::Usage))
    }

    /// Runs the command and returns what it writes to standard output.
    ///
    /// # Errors
    /// Returns a [`ProvenanceCommandErrorV1`] refusal.
    pub fn execute(&self) -> Result<Vec<u8>> {
        let (_lock, mut store) = open_database(&self.database)?;
        let answer = match &self.question {
            QuestionV1::SwitchOnFacts => switch_on_facts(&mut store),
            QuestionV1::Facts => facts(&store),
            QuestionV1::Noted => noted(&store),
            QuestionV1::RecordLost(path) => return record_lost(&mut store, path),
        };
        answer.ok_or_else(|| ResidentCommandErrorV1::Database.into())
    }
}

/// What the inference service's `switch-on` needs to know.
fn switch_on_facts(store: &mut SqliteStore) -> Option<Vec<u8>> {
    let files = store.resident_key_files(INFERENCE).ok();
    let active = store
        .resident_keys(INFERENCE, ResidentKeyStateV1::Active)
        .ok();
    let identity = store.erasure_store_identity().ok();
    files
        .zip(active)
        .zip(identity)
        .map(|((files, active), identity)| {
            ResidentSwitchOnFactsV1 {
                erasure_identity: identity.is_some(),
                file_noted: !files.is_empty(),
                active_row: !active.is_empty(),
            }
            .to_bytes()
        })
}

/// What the database knows for a start of the inference service's key file.
fn facts(store: &SqliteStore) -> Option<Vec<u8>> {
    let query = ResidentStartQueryV1 {
        holder: INFERENCE,
        log_grants: Vec::new(),
        principal_grant: None,
    };
    store
        .resident_start_facts(&query)
        .ok()
        .and_then(|facts| ResidentInferenceFactsV1::of(&facts).to_bytes().ok())
}

/// One text for each key file of the inference service that the database
/// notes, the last noted one first, for the operator to enter.
fn noted(store: &SqliteStore) -> Option<Vec<u8>> {
    store
        .resident_key_files(INFERENCE)
        .ok()
        .and_then(|files| noted_lines(&files).ok())
        .map(String::into_bytes)
}

fn noted_lines(files: &[ResidentNotedFileV1]) -> std::result::Result<String, ResidentErrorV1> {
    let nothing = files.is_empty().then_some(ResidentNotedV1::Nothing);
    let named = files.iter().enumerate().map(|(index, file)| {
        let file_id = file.file_id;
        // A file without a confirmed copy has no number, which the text
        // writes as zero.
        let number = file.number.map_or(0, NonZeroU64::get);
        if index == 0 {
            ResidentNotedV1::Last { file_id, number }
        } else {
            ResidentNotedV1::Earlier { file_id, number }
        }
    });
    nothing
        .into_iter()
        .chain(named)
        .map(|noted| {
            let holder = INFERENCE;
            ResidentNotedTextV1 { holder, noted }
                .to_text()
                .map(|text| format!("{text}\n"))
        })
        .collect()
}

/// Records the provenance keys that starting again found lost. Recording them
/// again changes nothing.
fn record_lost(store: &mut SqliteStore, path: &Path) -> Result<Vec<u8>> {
    let lost = read_lost(path)
        .ok()
        .and_then(|bytes| ResidentLostKeysV1::from_bytes(&bytes).ok())
        .ok_or(ProvenanceCommandErrorV1::LostKeys)?;
    // The list comes from another service, which may name no other key.
    let provenance = lost.key_ids.iter().all(|key_id| {
        let row = store.resident_key(*key_id).ok().flatten();
        row.is_some_and(|row| row.assignment.role() == ResidentRoleV1::Provenance)
    });
    if !provenance {
        return Err(ProvenanceCommandErrorV1::LostKeys);
    }
    lost.key_ids
        .iter()
        .try_for_each(|key_id| store.record_resident_key_lost(*key_id))
        .map(|()| {
            format!(
                "Recorded in the database as gone: {} provenance keys.\n",
                lost.key_ids.len()
            )
            .into_bytes()
        })
        .or(Err(ProvenanceCommandErrorV1::NotRecorded))
}

fn read_lost(path: &Path) -> io::Result<Vec<u8>> {
    // A longer file is cut short, and then is no list.
    let limit = MAX_RESIDENT_CHANNEL_BYTES as u64;
    let mut bytes = Vec::new();
    File::open(path)
        .and_then(|file| file.take(limit).read_to_end(&mut bytes))
        .map(|_| bytes)
}

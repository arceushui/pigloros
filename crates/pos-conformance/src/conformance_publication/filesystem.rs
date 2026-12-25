//! The filesystem adapter of the publication store, and the creation of a new store in it.
//!
//! Every entry is an immutable directory created atomically with its single file by the atomic
//! tree writer. Reads refuse a symbolic link or non-directory at every directory component
//! (`UnsafeEntry`). On Linux the file itself is opened without following a link or blocking and
//! must be a regular file: a link in the last component fails the open (`StoreRead`) and a
//! special file is `UnsafeEntry`; other targets open the file plainly.
//! Creation needs a Linux target, where the atomic writer is available; elsewhere the writer
//! refuses with `Unsupported`.
//!
//! A writer holds an exclusive operating-system lock on the `STORE` marker file and a second one
//! is refused with `StoreWriterBusy` without waiting. Its holder unlocks it when dropping it, and
//! it ends with its process. Readers take no lock. A new store needs none: nothing can open it
//! before the one atomic rename that publishes it, which never replaces an existing directory.
//!
//! Writers need a local file system: NFS refuses an exclusive lock on the read-only marker, so
//! every write there fails with `StoreRead`. Where file locks are mandatory, as on Windows, a
//! store cannot be opened while a writer holds the lock.

use super::checkpoint::{admit_history_signer, checkpoint_error, trust_content, Content};
use super::{
    admission, ConformanceHistoryAnchorV1, ConformancePublicationErrorV1,
    ConformancePublicationStorePortV1, ConformanceTrustBundleV1, CreateOutcomeV1,
    PublishedObjectKindV1, PublishedObjectV1, StoreEntryV1, StoreRecordKindV1,
    CONFORMANCE_PUBLICATION_STORE_MARKER_V1,
};
use crate::atomic_tree_publication::{
    publish_tree_v1, AtomicPublicationErrorV1, AtomicTreeParentV1, TreeFileV1,
};
use crate::{
    hex_digest, sign_history_checkpoint_v1, ConformanceGovernanceErrorV1,
    ConformanceHistoryCheckpointRequestV1, ConformanceHistoryCheckpointV1,
    ConformanceHistoryPredecessorV1, ConformanceHistoryRecordKindV1 as Kind,
    ConformanceTrustAdmissionV1, ConformanceTrustPolicyV1, HistorySignerV1,
};
use pos_core::KeyRegistrySigningPortV1;
use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fs::{self, TryLockError};
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Weak};

const MARKER_FILE: &str = "STORE";
const CATEGORY_FILE: &str = "CATEGORY";
const CHECKPOINTS: &str = "checkpoints";
const SEGMENT_FILE: &str = "history.chs1";
/// The atomic writer's staging name, which a crashed publication may leave behind.
const STAGING_PREFIX: &str = ".pigloros-conformance-staging-";
const PROJECT_STORE_ID: &str = "pigloros-conformance";

/// Every category directory of a store with the name its `CATEGORY` file holds, present from
/// the start.
const CATEGORIES: [(&str, &str); 28] = [
    ("objects/attestation", "attestation"),
    ("objects/subject", "subject"),
    ("objects/profile", "profile"),
    ("objects/fixture-bundle", "fixture-bundle"),
    ("objects/evaluator", "evaluator"),
    ("objects/evaluator-release", "evaluator-release"),
    ("objects/limitations", "limitations"),
    ("objects/trust-policy", "trust-policy"),
    ("objects/trust-snapshot", "trust-snapshot"),
    ("objects/build-provenance", "build-provenance"),
    (CHECKPOINTS, CHECKPOINTS),
    ("manifest", "manifest"),
    ("trust-revocation", "trust-revocation"),
    ("records/cwv1", "cwv1"),
    ("records/ccf1", "ccf1"),
    ("records/ccr1", "ccr1"),
    ("records/cia1", "cia1"),
    ("records/cwd1", "cwd1"),
    ("records/crt1", "crt1"),
    ("records/cpr1", "cpr1"),
    ("records/impact-segment", "impact-segment"),
    ("records/conflict-segment", "conflict-segment"),
    ("reports", "reports"),
    ("history", "history"),
    ("removals/1", "1"),
    ("removals/2", "2"),
    ("removals/6", "6"),
    ("removals/7", "7"),
];

/// Whose store a new one is.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConformanceStoreInstanceV1 {
    /// The project's publication store.
    Project,
    /// An owner's store on the owner's host, which cannot take a project store id.
    OwnerLocal,
}

/// What a new store is created from.
#[derive(Clone, Copy, Debug)]
pub struct ConformanceStoreInitV1<'a> {
    pub instance: ConformanceStoreInstanceV1,
    pub store_id: &'a str,
    pub store_nonce: [u8; 32],
    /// The trust the first checkpoint names, whose records are written with it.
    pub trust: ConformanceTrustBundleV1<'a>,
    pub valid_through: &'a str,
}

/// The writer lock of a filesystem publication store.
#[derive(Debug)]
pub struct FilesystemWriterLockV1 {
    marker: fs::File,
}

/// Unlocks before the file closes. A process forked while the lock is held keeps a copy of the
/// descriptor until it execs, and closing this one alone would leave the store locked until then.
impl Drop for FilesystemWriterLockV1 {
    fn drop(&mut self) {
        drop(self.marker.unlock());
    }
}

/// A publication store in a directory of the local filesystem.
#[derive(Debug)]
pub struct FilesystemPublicationStoreV1 {
    root: PathBuf,
    /// The writer lock while this handle holds it, so that its own writes reuse it.
    writer: Weak<FilesystemWriterLockV1>,
}

/// A clone is a separate writer: it does not share a held writer lock.
impl Clone for FilesystemPublicationStoreV1 {
    fn clone(&self) -> Self {
        Self {
            root: self.root.clone(),
            writer: Weak::new(),
        }
    }
}

impl FilesystemPublicationStoreV1 {
    /// Publish a new store at `root` with its first checkpoint, and return that checkpoint's
    /// anchor. The parent of `root` must be a directory owned by the publishing user that others
    /// cannot write to.
    ///
    /// # Errors
    /// Returns `StoreIdReserved` for an owner-local store with a project store id, a refused
    /// store id, trust bundle, history signer or validity window, `ObjectMissing` for a CTP1
    /// chain whose oldest policy names a predecessor, `TrustChainNotFromFirstEpoch` when it names
    /// none but is not epoch 1, or the refusal of the atomic writer, including
    /// `DestinationExists`. Nothing is written unless everything is.
    pub fn init_v1<R: KeyRegistrySigningPortV1>(
        root: &Path,
        input: &ConformanceStoreInitV1<'_>,
        signer: &mut HistorySignerV1<'_, R>,
    ) -> Result<ConformanceHistoryAnchorV1, ConformancePublicationErrorV1> {
        admit_new_store(input, signer).and_then(|admission| {
            first_checkpoint(input, &admission, signer)
                .and_then(|(anchor, entries)| publish_store(root, &entries).map(|()| anchor))
        })
    }

    /// Open the store at `root`.
    ///
    /// # Errors
    /// Returns `NotAStore` unless `root` is a real directory holding the store marker, and
    /// `StoreRead` when it cannot be inspected.
    pub fn open_v1(root: &Path) -> Result<Self, ConformancePublicationErrorV1> {
        let store = Self {
            root: root.to_path_buf(),
            writer: Weak::new(),
        };
        let marker = store.read_path(&[MARKER_FILE.to_owned()], 64)?;
        if marker.as_deref() == Some(CONFORMANCE_PUBLICATION_STORE_MARKER_V1) {
            Ok(store)
        } else {
            Err(ConformancePublicationErrorV1::NotAStore)
        }
    }

    /// The path components of the directory that holds `entry`'s file.
    fn directory(entry: &StoreEntryV1) -> Vec<String> {
        let (category, name, _) = entry_layout(entry);
        category
            .split('/')
            .map(str::to_owned)
            .chain([name])
            .collect()
    }

    fn file_name(entry: &StoreEntryV1) -> &'static str {
        entry_layout(entry).2
    }

    /// The entry directory below `root`, or `None` when a component does not exist. Every
    /// component must be a real directory, except the last one for `file`, which only has to
    /// exist and is checked when it is opened.
    fn resolve(
        &self,
        components: &[String],
        file: bool,
    ) -> Result<Option<PathBuf>, ConformancePublicationErrorV1> {
        let root = lstat(&self.root)?.ok_or(ConformancePublicationErrorV1::NotAStore)?;
        if !root.is_dir() {
            return Err(ConformancePublicationErrorV1::NotAStore);
        }
        let mut path = self.root.clone();
        for (position, component) in components.iter().enumerate() {
            path.push(component);
            let Some(metadata) = lstat(&path)? else {
                return Ok(None);
            };
            let last_file = file && position + 1 == components.len();
            if !last_file && !metadata.is_dir() {
                return Err(ConformancePublicationErrorV1::UnsafeEntry);
            }
        }
        Ok(Some(path))
    }

    /// The regular file at `components`, or `None` when it does not exist.
    fn open_path(
        &self,
        components: &[String],
    ) -> Result<Option<fs::File>, ConformancePublicationErrorV1> {
        let Some(path) = self.resolve(components, true)? else {
            return Ok(None);
        };
        let file = open_file(&path)?;
        if !file.metadata().map_err(io_error)?.is_file() {
            return Err(ConformancePublicationErrorV1::UnsafeEntry);
        }
        Ok(Some(file))
    }

    /// The directory at `components`, which `entry` needs to exist.
    fn existing(
        &self,
        components: &[String],
        entry: &StoreEntryV1,
    ) -> Result<PathBuf, ConformancePublicationErrorV1> {
        self.resolve(components, false)?
            .ok_or(ConformancePublicationErrorV1::ObjectMissing(*entry))
    }

    /// Delete the directory of `entry` by way of a staging name beside it.
    fn delete_entry(&self, entry: &StoreEntryV1) -> Result<(), ConformancePublicationErrorV1> {
        let components = Self::directory(entry);
        // The parent is resolved first: nothing below a linked directory is touched.
        let parent = self.existing(&components[..components.len() - 1], entry)?;
        let staging = parent.join(format!(".removing-{}", components.join("-")));
        clear_staging(&staging)?;
        let path = self.existing(&components, entry)?;
        fs::rename(&path, &staging).map_err(io_error)?;
        fs::remove_dir_all(&staging).map_err(io_error)
    }

    fn read_path(
        &self,
        components: &[String],
        max_bytes: usize,
    ) -> Result<Option<Vec<u8>>, ConformancePublicationErrorV1> {
        let Some(file) = self.open_path(components)? else {
            return Ok(None);
        };
        let mut bytes = Vec::new();
        file.take((max_bytes as u64).saturating_add(1))
            .read_to_end(&mut bytes)
            .map_err(io_error)?;
        if bytes.len() > max_bytes {
            Err(ConformancePublicationErrorV1::InputTooLarge)
        } else {
            Ok(Some(bytes))
        }
    }
}

impl ConformancePublicationStorePortV1 for FilesystemPublicationStoreV1 {
    type WriterLock = Arc<FilesystemWriterLockV1>;

    fn lock_writer(&mut self) -> Result<Self::WriterLock, ConformancePublicationErrorV1> {
        if let Some(held) = self.writer.upgrade() {
            return Ok(held);
        }
        let marker = self
            .open_path(&[MARKER_FILE.to_owned()])?
            .ok_or(ConformancePublicationErrorV1::NotAStore)?;
        marker.try_lock().map_err(lock_error)?;
        let lock = Arc::new(FilesystemWriterLockV1 { marker });
        self.writer = Arc::downgrade(&lock);
        Ok(lock)
    }

    fn read(
        &self,
        entry: &StoreEntryV1,
        max_bytes: usize,
    ) -> Result<Option<Vec<u8>>, ConformancePublicationErrorV1> {
        let mut components = Self::directory(entry);
        components.push(Self::file_name(entry).to_owned());
        self.read_path(&components, max_bytes)
    }

    fn create(
        &mut self,
        entry: &StoreEntryV1,
        bytes: &[u8],
    ) -> Result<CreateOutcomeV1, ConformancePublicationErrorV1> {
        let _writer = self.lock_writer()?;
        let components = Self::directory(entry);
        if let StoreEntryV1::History { record_digest, .. } = entry {
            let profile_absent = self.resolve(&components[..2], false)?.is_none();
            let profile = self.root.join(&components[0]).join(&components[1]);
            return publish_segment(&profile, record_digest, bytes, profile_absent);
        }
        let destination = components
            .iter()
            .fold(self.root.clone(), |path, component| path.join(component));
        publish_entry(&destination, Path::new(Self::file_name(entry)), bytes)
    }

    fn remove(&mut self, entry: &StoreEntryV1) -> Result<(), ConformancePublicationErrorV1> {
        if !is_removable(entry) {
            return Err(ConformancePublicationErrorV1::RemovalForbidden);
        }
        let _writer = self.lock_writer()?;
        self.delete_entry(entry)
    }

    fn checkpoint_sequences(&self) -> Result<Vec<u64>, ConformancePublicationErrorV1> {
        let Some(directory) = self.resolve(&[CHECKPOINTS.to_owned()], false)? else {
            return Ok(Vec::new());
        };
        let listed = fs::read_dir(directory)
            .and_then(|entries| {
                entries
                    .map(|entry| {
                        entry.and_then(|entry| {
                            entry.file_type().map(|kind| (entry.file_name(), kind))
                        })
                    })
                    .collect::<std::io::Result<Vec<_>>>()
            })
            .map_err(io_error)?;
        let mut sequences = Vec::new();
        for (name, file_type) in listed {
            sequences.extend(checkpoint_name(&name.to_string_lossy(), file_type)?);
        }
        sequences.sort_unstable();
        Ok(sequences)
    }
}

/// Check the store id, the trust bundle, the chain start and the history signer of a new store.
fn admit_new_store<'a, R: KeyRegistrySigningPortV1>(
    input: &ConformanceStoreInitV1<'a>,
    signer: &HistorySignerV1<'_, R>,
) -> Result<ConformanceTrustAdmissionV1<'a>, ConformancePublicationErrorV1> {
    check_store_id(input.instance, input.store_id)?;
    let admission = admission(&input.trust)?;
    check_chain_start(input.trust.policy_chain)?;
    admit_history_signer(&admission, input.trust.pins.trusted_utc_second, signer)?;
    Ok(admission)
}

/// The anchor of a new store's first checkpoint, and the entries the store starts with.
fn first_checkpoint<'a, R: KeyRegistrySigningPortV1>(
    input: &ConformanceStoreInitV1<'a>,
    admission: &ConformanceTrustAdmissionV1<'_>,
    signer: &mut HistorySignerV1<'_, R>,
) -> Result<(ConformanceHistoryAnchorV1, Vec<Content<'a>>), ConformancePublicationErrorV1> {
    let request = ConformanceHistoryCheckpointRequestV1 {
        predecessor: ConformanceHistoryPredecessorV1::Genesis {
            store_id: input.store_id,
            store_nonce: input.store_nonce,
        },
        manifest_root: None,
        offline_valid_through: input.valid_through,
    };
    let trusted_second = input.trust.pins.trusted_utc_second;
    let genesis = sign_history_checkpoint_v1(request, admission, trusted_second, signer)
        .map_err(checkpoint_error)?;
    let anchor = ConformanceHistoryAnchorV1::of(&genesis);
    let mut entries = trust_content(&input.trust, admission)?;
    entries.push((
        StoreEntryV1::Checkpoint(anchor.sequence),
        Cow::Owned(genesis.envelope().to_vec()),
    ));
    Ok((anchor, entries))
}

/// The category directory, entry directory name and file name that store `entry`.
fn entry_layout(entry: &StoreEntryV1) -> (String, String, &'static str) {
    match entry {
        StoreEntryV1::Object(object) => {
            let (directory, file) = object_names(object.kind);
            let category = format!("objects/{directory}");
            (category, hex_digest(&object.name), file)
        }
        StoreEntryV1::Record(kind, digest) => (
            format!("records/{}", store_record_directory(*kind)),
            hex_digest(digest),
            "record.cbor",
        ),
        StoreEntryV1::ReportIndex(digest) => {
            ("reports".to_owned(), hex_digest(digest), "index.cpi1")
        }
        StoreEntryV1::History {
            profile_digest,
            record_digest,
        } => (
            format!("history/{}", hex_digest(profile_digest)),
            hex_digest(record_digest),
            SEGMENT_FILE,
        ),
        StoreEntryV1::Checkpoint(sequence) => (
            CHECKPOINTS.to_owned(),
            sequence.to_string(),
            "checkpoint.json",
        ),
        StoreEntryV1::ManifestNode(digest) => {
            ("manifest".to_owned(), hex_digest(digest), "node.csn1")
        }
        StoreEntryV1::RevocationNode(digest) => (
            "trust-revocation".to_owned(),
            hex_digest(digest),
            "node.csn1",
        ),
        StoreEntryV1::Removal {
            artifact_kind,
            artifact_digest,
        } => (
            format!("removals/{}", artifact_kind.wire_code()),
            hex_digest(artifact_digest),
            "removal.crm1",
        ),
    }
}

/// Only report indexes and removable objects may be deleted.
const fn is_removable(entry: &StoreEntryV1) -> bool {
    match entry {
        StoreEntryV1::Object(object) => !matches!(
            object.kind,
            PublishedObjectKindV1::BuildProvenance
                | PublishedObjectKindV1::TrustPolicy
                | PublishedObjectKindV1::TrustSnapshot
        ),
        StoreEntryV1::ReportIndex(_) => true,
        StoreEntryV1::Record(..)
        | StoreEntryV1::History { .. }
        | StoreEntryV1::Checkpoint(_)
        | StoreEntryV1::ManifestNode(_)
        | StoreEntryV1::RevocationNode(_)
        | StoreEntryV1::Removal { .. } => false,
    }
}

/// Delete the staging directory a stopped removal left at `staging`.
fn clear_staging(staging: &Path) -> Result<(), ConformancePublicationErrorV1> {
    let Some(metadata) = lstat(staging)? else {
        return Ok(());
    };
    if !metadata.is_dir() {
        return Err(ConformancePublicationErrorV1::UnsafeEntry);
    }
    fs::remove_dir_all(staging).map_err(io_error)
}

/// Atomically create the directory `destination` holding `file`.
fn publish_entry(
    destination: &Path,
    file: &Path,
    bytes: &[u8],
) -> Result<CreateOutcomeV1, ConformancePublicationErrorV1> {
    let tree = [TreeFileV1 {
        relative_path: file,
        bytes,
    }];
    match AtomicTreeParentV1::open(destination).and_then(|parent| publish_tree_v1(parent, &tree)) {
        Ok(()) => Ok(CreateOutcomeV1::Created),
        Err(AtomicPublicationErrorV1::DestinationExists) => Ok(CreateOutcomeV1::AlreadyExists),
        Err(error) => Err(ConformancePublicationErrorV1::Writer(error)),
    }
}

/// Create a history segment below the directory `profile`, which is created together with its
/// first segment. A profile directory another writer created meanwhile is used as it is.
fn publish_segment(
    profile: &Path,
    record_digest: &[u8; 32],
    bytes: &[u8],
    profile_absent: bool,
) -> Result<CreateOutcomeV1, ConformancePublicationErrorV1> {
    let segment = PathBuf::from(hex_digest(record_digest));
    let file = Path::new(SEGMENT_FILE);
    if profile_absent {
        let created = publish_entry(profile, &segment.join(file), bytes)?;
        if created == CreateOutcomeV1::Created {
            return Ok(created);
        }
    }
    publish_entry(&profile.join(segment), file, bytes)
}

/// The sequence an entry of `checkpoints/` holds, or `None` for the category file and a staging
/// directory. Any other entry is refused rather than skipped.
fn checkpoint_name(
    name: &str,
    file_type: fs::FileType,
) -> Result<Option<u64>, ConformancePublicationErrorV1> {
    if name == CATEGORY_FILE && file_type.is_file() {
        return Ok(None);
    }
    if file_type.is_dir() {
        if is_staging_name(name) {
            return Ok(None);
        }
        let sequence = name
            .parse::<u64>()
            .ok()
            .filter(|sequence| *sequence > 0 && sequence.to_string() == name);
        if sequence.is_some() {
            return Ok(sequence);
        }
    }
    Err(ConformancePublicationErrorV1::HistoryCheckpointInvalid)
}

fn is_staging_name(name: &str) -> bool {
    name.strip_prefix(STAGING_PREFIX)
        .is_some_and(|suffix| crate::decode_hex_digest(suffix).is_some())
}

fn check_store_id(
    instance: ConformanceStoreInstanceV1,
    store_id: &str,
) -> Result<(), ConformancePublicationErrorV1> {
    if !ConformanceHistoryCheckpointV1::store_id_allowed(store_id) {
        return Err(ConformancePublicationErrorV1::Governance(
            ConformanceGovernanceErrorV1::FieldOutOfBounds,
        ));
    }
    let project = store_id.strip_prefix(PROJECT_STORE_ID);
    if instance == ConformanceStoreInstanceV1::OwnerLocal
        && project.is_some_and(|rest| rest.is_empty() || rest.starts_with('-'))
    {
        return Err(ConformancePublicationErrorV1::StoreIdReserved);
    }
    Ok(())
}

/// Refuse a CTP1 chain that does not start at its first policy, which names no predecessor and
/// is epoch 1: a new store would lack the earlier ones, and readers follow the stored policies
/// back to the first one. CTP1 validation requires only a nonzero epoch.
fn check_chain_start(chain: &[&[u8]]) -> Result<(), ConformancePublicationErrorV1> {
    chain
        .first()
        .and_then(|bytes| ConformanceTrustPolicyV1::from_canonical_cbor(bytes).ok())
        .map_or(Ok(()), |policy| match policy.previous_policy_digest {
            Some(name) => {
                let kind = PublishedObjectKindV1::TrustPolicy;
                Err(ConformancePublicationErrorV1::ObjectMissing(
                    StoreEntryV1::Object(PublishedObjectV1 { kind, name }),
                ))
            }
            None if policy.epoch == 1 => Ok(()),
            None => Err(ConformancePublicationErrorV1::TrustChainNotFromFirstEpoch),
        })
}

/// Publish the whole tree of a new store: the marker, every category and `entries`.
fn publish_store(
    root: &Path,
    entries: &[Content<'_>],
) -> Result<(), ConformancePublicationErrorV1> {
    let categories = CATEGORIES.map(|(category, name)| {
        (
            Path::new(category).join(CATEGORY_FILE),
            format!("{name}\n").into_bytes(),
        )
    });
    let placed: BTreeMap<PathBuf, &[u8]> = entries
        .iter()
        .map(|(entry, bytes)| {
            let mut path: PathBuf = FilesystemPublicationStoreV1::directory(entry)
                .into_iter()
                .collect();
            path.push(FilesystemPublicationStoreV1::file_name(entry));
            (path, bytes.as_ref())
        })
        .chain(
            categories
                .iter()
                .map(|(path, bytes)| (path.clone(), bytes.as_slice())),
        )
        .chain([(
            PathBuf::from(MARKER_FILE),
            CONFORMANCE_PUBLICATION_STORE_MARKER_V1,
        )])
        .collect();
    let files: Vec<TreeFileV1<'_>> = placed
        .iter()
        .map(|(path, bytes)| TreeFileV1 {
            relative_path: path,
            bytes,
        })
        .collect();
    AtomicTreeParentV1::open(root)
        .and_then(|parent| publish_tree_v1(parent, &files))
        .map_err(ConformancePublicationErrorV1::Writer)
}

/// The object directory and file name of a kind.
const fn object_names(kind: PublishedObjectKindV1) -> (&'static str, &'static str) {
    kind.names()
}

const fn store_record_directory(kind: StoreRecordKindV1) -> &'static str {
    match kind {
        StoreRecordKindV1::History(kind) => record_directory(kind),
        StoreRecordKindV1::ImpactSegment => "impact-segment",
        StoreRecordKindV1::ConflictSegment => "conflict-segment",
    }
}

const fn record_directory(kind: Kind) -> &'static str {
    match kind {
        Kind::Waiver => "cwv1",
        Kind::Conflict => "ccf1",
        Kind::Correction => "ccr1",
        Kind::ImpactAnalysis => "cia1",
        Kind::Withdrawal => "cwd1",
        Kind::Retention => "crt1",
        Kind::Promotion => "cpr1",
    }
}

/// The open flags that refuse a link in the last component and never block on a special file.
#[cfg(target_os = "linux")]
const READ_FLAGS: rustix::fs::OFlags = rustix::fs::OFlags::RDONLY
    .union(rustix::fs::OFlags::NOFOLLOW)
    .union(rustix::fs::OFlags::NONBLOCK)
    .union(rustix::fs::OFlags::CLOEXEC);

/// Open `path` read-only; on Linux without following a link or blocking on a special file.
fn open_file(path: &Path) -> Result<fs::File, ConformancePublicationErrorV1> {
    #[cfg(target_os = "linux")]
    {
        rustix::fs::open(path, READ_FLAGS, rustix::fs::Mode::empty())
            .map(fs::File::from)
            .map_err(io_error)
    }
    #[cfg(not(target_os = "linux"))]
    {
        fs::File::open(path).map_err(io_error)
    }
}

/// The metadata of `path` without following a link, or `None` when it does not exist.
fn lstat(path: &Path) -> Result<Option<fs::Metadata>, ConformancePublicationErrorV1> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => Ok(Some(metadata)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(io_error(error)),
    }
}

fn lock_error(error: TryLockError) -> ConformancePublicationErrorV1 {
    match error {
        TryLockError::WouldBlock => ConformancePublicationErrorV1::StoreWriterBusy,
        TryLockError::Error(error) => io_error(error),
    }
}

fn io_error<E>(_: E) -> ConformancePublicationErrorV1 {
    ConformancePublicationErrorV1::StoreRead
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::{
        lock_error, publish_segment, ConformancePublicationErrorV1,
        ConformancePublicationStorePortV1, CreateOutcomeV1, FilesystemPublicationStoreV1,
        TryLockError, MARKER_FILE,
    };
    use std::fs;
    use std::os::unix::fs::DirBuilderExt;
    use std::sync::Weak;

    #[test]
    fn a_dropped_lock_is_free_while_a_copy_of_its_descriptor_is_open() {
        let root =
            std::env::temp_dir().join(format!("pigloros-writer-lock-{}", std::process::id()));
        let mut directory = fs::DirBuilder::new();
        directory.mode(0o700);
        assert!(directory.create(&root).is_ok());
        assert!(fs::write(root.join(MARKER_FILE), []).is_ok());
        let mut store = FilesystemPublicationStoreV1 {
            root: root.clone(),
            writer: Weak::new(),
        };
        let held = store.lock_writer();
        // A process forked while the lock is held has such a copy until it execs.
        let copy = held.as_ref().ok().map(|lock| lock.marker.try_clone());
        assert!(copy.as_ref().is_some_and(Result::is_ok));
        drop(held);
        assert!(store.lock_writer().is_ok());
        drop(copy);
        assert!(fs::remove_dir_all(&root).is_ok());
    }

    #[test]
    fn only_a_held_lock_is_a_busy_writer() {
        assert_eq!(
            lock_error(TryLockError::WouldBlock),
            ConformancePublicationErrorV1::StoreWriterBusy
        );
        let failed = TryLockError::Error(std::io::Error::other("no locks"));
        assert_eq!(lock_error(failed), ConformancePublicationErrorV1::StoreRead);
    }

    #[test]
    fn a_profile_directory_created_meanwhile_takes_the_segment() {
        let root =
            std::env::temp_dir().join(format!("pigloros-segment-race-{}", std::process::id()));
        let mut directory = fs::DirBuilder::new();
        directory.mode(0o700);
        assert!(directory.create(&root).is_ok());
        let profile = root.join("profile");
        assert!(directory.create(&profile).is_ok());
        // The caller saw no profile directory, and one is there now.
        for expected in [CreateOutcomeV1::Created, CreateOutcomeV1::AlreadyExists] {
            assert_eq!(
                publish_segment(&profile, &[1; 32], b"segment", true),
                Ok(expected)
            );
        }
        assert!(fs::remove_dir_all(&root).is_ok());
    }
}

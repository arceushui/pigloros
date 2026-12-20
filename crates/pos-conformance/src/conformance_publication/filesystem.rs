//! The filesystem adapter of the publication store.
//!
//! Every entry is an immutable directory created atomically with its single file by the atomic
//! tree writer. Reads refuse a symbolic link or non-directory at every directory component
//! (`UnsafeEntry`). On Linux the file itself is opened without following a link or blocking and
//! must be a regular file: a link in the last component fails the open (`StoreRead`) and a
//! special file is `UnsafeEntry`; other targets open the file plainly.
//! Creation needs a Linux target, where the atomic writer is available; elsewhere the writer
//! refuses with `Unsupported`.

use super::{
    ConformancePublicationErrorV1, ConformancePublicationStorePortV1, CreateOutcomeV1,
    PublishedObjectKindV1, StoreEntryV1, CONFORMANCE_PUBLICATION_STORE_MARKER_V1,
};
use crate::atomic_tree_publication::{
    publish_tree_v1, AtomicPublicationErrorV1, AtomicTreeParentV1, TreeFileV1,
};
use crate::{hex_digest, ConformanceHistoryRecordKindV1 as Kind};
use std::fs;
use std::io::Read as _;
use std::path::{Path, PathBuf};

const MARKER_FILE: &str = "STORE";
const CATEGORY_FILE: &str = "CATEGORY";
const MAX_HISTORY_POSITION: u16 = 4096;

/// Every category directory of a store with the name its `CATEGORY` file holds, present from
/// the start.
const CATEGORIES: [(&str, &str); 22] = [
    ("objects/attestation", "attestation"),
    ("objects/subject", "subject"),
    ("objects/profile", "profile"),
    ("objects/fixture-bundle", "fixture-bundle"),
    ("objects/evaluator", "evaluator"),
    ("objects/evaluator-release", "evaluator-release"),
    ("objects/limitations", "limitations"),
    ("objects/trust-policy", "trust-policy"),
    ("objects/trust-snapshot", "trust-snapshot"),
    ("records/cwv1", "cwv1"),
    ("records/ccf1", "ccf1"),
    ("records/ccr1", "ccr1"),
    ("records/cia1", "cia1"),
    ("records/cwd1", "cwd1"),
    ("records/crt1", "crt1"),
    ("records/cpr1", "cpr1"),
    ("reports", "reports"),
    ("history", "history"),
    ("removals/1", "1"),
    ("removals/2", "2"),
    ("removals/6", "6"),
    ("removals/7", "7"),
];

/// A publication store in a directory of the local filesystem.
#[derive(Clone, Debug)]
pub struct FilesystemPublicationStoreV1 {
    root: PathBuf,
}

impl FilesystemPublicationStoreV1 {
    /// Publish a new empty store at `root`, whose parent must be a directory owned by the
    /// publishing user that others cannot write to.
    ///
    /// # Errors
    /// Returns the refusal of the atomic writer, including `DestinationExists`.
    pub fn init_v1(root: &Path) -> Result<Self, ConformancePublicationErrorV1> {
        let categories = CATEGORIES.map(|(category, name)| {
            (
                Path::new(category).join(CATEGORY_FILE),
                format!("{name}\n").into_bytes(),
            )
        });
        let mut files = vec![TreeFileV1 {
            relative_path: Path::new(MARKER_FILE),
            bytes: CONFORMANCE_PUBLICATION_STORE_MARKER_V1,
        }];
        files.extend(categories.iter().map(|(path, bytes)| TreeFileV1 {
            relative_path: path,
            bytes,
        }));
        AtomicTreeParentV1::open(root)
            .and_then(|parent| publish_tree_v1(parent, &files))
            .map_err(ConformancePublicationErrorV1::Writer)
            .map(|()| Self {
                root: root.to_path_buf(),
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
        let (category, name) = match entry {
            StoreEntryV1::Object(object) => {
                let (directory, _) = object_names(object.kind);
                (format!("objects/{directory}"), hex_digest(&object.name))
            }
            StoreEntryV1::Record(kind, digest) => (
                format!("records/{}", record_directory(*kind)),
                hex_digest(digest),
            ),
            StoreEntryV1::ReportIndex(digest) => ("reports".to_owned(), hex_digest(digest)),
            StoreEntryV1::History {
                profile_digest,
                position,
            } => (
                format!("history/{}", hex_digest(profile_digest)),
                position.to_string(),
            ),
            StoreEntryV1::Removal {
                artifact_kind,
                artifact_digest,
            } => (
                format!("removals/{}", artifact_kind.wire_code()),
                hex_digest(artifact_digest),
            ),
        };
        category
            .split('/')
            .map(str::to_owned)
            .chain([name])
            .collect()
    }

    const fn file_name(entry: &StoreEntryV1) -> &'static str {
        match entry {
            StoreEntryV1::Object(object) => object_names(object.kind).1,
            StoreEntryV1::Record(..) => "record.cbor",
            StoreEntryV1::ReportIndex(_) => "index.cpi1",
            StoreEntryV1::History { .. } => "history.chs1",
            StoreEntryV1::Removal { .. } => "removal.crm1",
        }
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

    fn read_path(
        &self,
        components: &[String],
        max_bytes: usize,
    ) -> Result<Option<Vec<u8>>, ConformancePublicationErrorV1> {
        let Some(path) = self.resolve(components, true)? else {
            return Ok(None);
        };
        let file = open_file(&path)?;
        if !file.metadata().map_err(io_error)?.is_file() {
            return Err(ConformancePublicationErrorV1::UnsafeEntry);
        }
        let mut bytes = Vec::new();
        file.take(max_bytes as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(io_error)?;
        if bytes.len() > max_bytes {
            Err(ConformancePublicationErrorV1::InputTooLarge)
        } else {
            Ok(Some(bytes))
        }
    }

    /// The names inside a directory, or none when it does not exist.
    fn list(&self, components: &[String]) -> Result<Vec<String>, ConformancePublicationErrorV1> {
        let Some(path) = self.resolve(components, false)? else {
            return Ok(Vec::new());
        };
        fs::read_dir(path)
            .map_err(io_error)?
            .map(entry_name)
            .collect()
    }
}

/// The file name of a directory entry.
fn entry_name(
    entry: std::io::Result<fs::DirEntry>,
) -> Result<String, ConformancePublicationErrorV1> {
    entry
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .map_err(io_error)
}

impl ConformancePublicationStorePortV1 for FilesystemPublicationStoreV1 {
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
        let mut components = Self::directory(entry);
        let mut file = PathBuf::from(Self::file_name(entry));
        if let StoreEntryV1::History { position, .. } = entry {
            let profile = &components[..2];
            if self.resolve(profile, false)?.is_none() {
                file = Path::new(&position.to_string()).join(file);
                components.truncate(2);
            }
        }
        let destination = components
            .iter()
            .fold(self.root.clone(), |path, component| path.join(component));
        let tree = [TreeFileV1 {
            relative_path: &file,
            bytes,
        }];
        match AtomicTreeParentV1::open(&destination)
            .and_then(|parent| publish_tree_v1(parent, &tree))
        {
            Ok(()) => Ok(CreateOutcomeV1::Created),
            Err(AtomicPublicationErrorV1::DestinationExists) => Ok(CreateOutcomeV1::AlreadyExists),
            Err(error) => Err(ConformancePublicationErrorV1::Writer(error)),
        }
    }

    fn remove(&mut self, entry: &StoreEntryV1) -> Result<(), ConformancePublicationErrorV1> {
        if !matches!(
            entry,
            StoreEntryV1::Object(_) | StoreEntryV1::ReportIndex(_)
        ) {
            return Err(ConformancePublicationErrorV1::RemovalForbidden);
        }
        let components = Self::directory(entry);
        let staging = self
            .root
            .join(components[..components.len() - 1].join("/"))
            .join(format!(".removing-{}", components.join("-")));
        if lstat(&staging)?.is_some() {
            fs::remove_dir_all(&staging).map_err(io_error)?;
        }
        let path = self
            .resolve(&components, false)?
            .ok_or(ConformancePublicationErrorV1::ObjectMissing(*entry))?;
        fs::rename(&path, &staging).map_err(io_error)?;
        fs::remove_dir_all(&staging).map_err(io_error)
    }

    fn report_digests(&self) -> Result<Vec<[u8; 32]>, ConformancePublicationErrorV1> {
        let mut digests: Vec<[u8; 32]> = self
            .list(&["reports".to_owned()])?
            .iter()
            .filter_map(|name| crate::decode_hex_digest(name))
            .collect();
        digests.sort_unstable();
        Ok(digests)
    }

    fn latest_history_position(
        &self,
        profile_digest: &[u8; 32],
    ) -> Result<Option<u16>, ConformancePublicationErrorV1> {
        Ok(self
            .list(&["history".to_owned(), hex_digest(profile_digest)])?
            .iter()
            .filter_map(|name| {
                name.parse::<u16>().ok().filter(|position| {
                    (1..=MAX_HISTORY_POSITION).contains(position) && position.to_string() == *name
                })
            })
            .max())
    }
}

/// The object directory and file name of a kind.
const fn object_names(kind: PublishedObjectKindV1) -> (&'static str, &'static str) {
    match kind {
        PublishedObjectKindV1::ReportAttestation => ("attestation", "envelope.json"),
        PublishedObjectKindV1::SubjectArtifact => ("subject", "subject.bin"),
        PublishedObjectKindV1::Profile => ("profile", "profile.cpf1"),
        PublishedObjectKindV1::FixtureBundle => ("fixture-bundle", "bundle.cfb1"),
        PublishedObjectKindV1::EvaluatorBinary => ("evaluator", "evaluator.bin"),
        PublishedObjectKindV1::EvaluatorRelease => ("evaluator-release", "release.json"),
        PublishedObjectKindV1::Limitations => ("limitations", "limitations.md"),
        PublishedObjectKindV1::TrustPolicy => ("trust-policy", "policy.ctp1"),
        PublishedObjectKindV1::TrustSnapshot => ("trust-snapshot", "snapshot.tps1"),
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

fn io_error<E>(_: E) -> ConformancePublicationErrorV1 {
    ConformancePublicationErrorV1::StoreRead
}

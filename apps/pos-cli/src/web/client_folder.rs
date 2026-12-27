//! The client folder: its manifest and the files it lists, checked and held in memory.

use std::{
    collections::{BTreeMap, BTreeSet},
    error::Error,
    fs,
    io::{self, Read as _},
    path::{Path, PathBuf},
};

use axum::body::Bytes;
use serde::{Deserialize, Serialize};

pub(crate) const MANIFEST_NAME: &str = "manifest.json";
const INDEX_NAME: &str = "index.html";
const FORMAT_VERSION: u32 = 1;
const MAX_MANIFEST_BYTES: u64 = 262_144;
pub(crate) const MAX_FILES: usize = 256;
pub(crate) const MAX_TOTAL_BYTES: u64 = 33_554_432;
/// Linux's `O_NONBLOCK` on x86-64 and `AArch64`: a FIFO opens without waiting for a writer.
#[cfg(target_os = "linux")]
const OPEN_WITHOUT_WAITING: i32 = 0o4000;
/// First path segments that never come from the client folder.
const RESERVED_SEGMENTS: [&str; 3] = ["v1", "health", "authoring"];

/// What `manifest.json` says about the client.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Manifest {
    format_version: u32,
    pub(crate) client_version: String,
    pub(crate) gateway_release: String,
    pub(crate) operations: Vec<String>,
    pub(crate) consents: Vec<ConsentTerms>,
    files: Vec<ListedFile>,
}

/// One consent, as a client needs it and as a setup document grants it.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ConsentTerms {
    pub(crate) purpose: String,
    pub(crate) data_categories: Vec<String>,
    #[serde(default)]
    pub(crate) export_permitted: bool,
    #[serde(default)]
    pub(crate) fork_permitted: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ListedFile {
    path: String,
    size: u64,
    blake3: String,
}

/// One checked file of the client.
pub(crate) struct ClientFile {
    pub(crate) content_type: &'static str,
    pub(crate) bytes: Bytes,
}

/// A client folder whose every file matched its manifest when it was read.
pub(crate) struct ClientFolder {
    pub(crate) manifest: Manifest,
    /// The BLAKE3 digest of `manifest.json`, in hex.
    pub(crate) digest: String,
    files: BTreeMap<String, ClientFile>,
}

impl ClientFolder {
    /// Read and check the folder at `root`.
    ///
    /// # Errors
    /// Refuses a missing, extra, changed or linked file, a manifest that is not valid and a
    /// folder without `index.html`.
    pub(crate) fn load(root: &Path) -> Result<Self, Box<dyn Error>> {
        let root = fs::symlink_metadata(root)
            .is_ok_and(|metadata| metadata.is_dir())
            .then(|| fs::canonicalize(root))
            .and_then(Result::ok)
            .ok_or_else(|| format!("{} is not a directory", root.display()))?;
        let (text, _) = read_plain_file(&root.join(MANIFEST_NAME), MAX_MANIFEST_BYTES)?;
        let manifest: Manifest = serde_json::from_slice(&text)
            .map_err(|error| format!("{MANIFEST_NAME} is not valid: {error}"))?;
        let listed = check_manifest(&manifest)?;
        refuse_unlisted(&root, "", &listed)?;
        let files = manifest
            .files
            .iter()
            .map(|file| read_listed(&root, file))
            .collect::<Result<_, _>>()?;
        Ok(Self {
            digest: blake3::hash(&text).to_hex().to_string(),
            manifest,
            files,
        })
    }

    /// The file served at the URL path `path`; `/` is the index.
    pub(crate) fn file(&self, path: &str) -> Option<&ClientFile> {
        let name = if path == "/" {
            INDEX_NAME
        } else {
            path.strip_prefix('/')?
        };
        self.files.get(name)
    }
}

/// Whether `segment` of a path means itself to every reader of the path.
pub(crate) fn plain_segment(segment: &str) -> bool {
    !matches!(segment, "" | "." | "..")
        && segment
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-._~".contains(&byte))
}

/// Whether a manifest may list `path`.
fn listable(path: &str) -> bool {
    let first = path.split('/').next().unwrap_or_default();
    path != MANIFEST_NAME
        && path.split('/').all(plain_segment)
        && !RESERVED_SEGMENTS
            .iter()
            .any(|reserved| first.eq_ignore_ascii_case(reserved))
}

/// Check what the manifest says by itself, and return the paths it lists.
fn check_manifest(manifest: &Manifest) -> Result<BTreeSet<&str>, Box<dyn Error>> {
    if manifest.format_version != FORMAT_VERSION {
        return Err(format!("{MANIFEST_NAME} has an unknown format_version").into());
    }
    if manifest
        .consents
        .iter()
        .any(|consent| consent.data_categories.is_empty())
    {
        return Err("a consent in the manifest names no data category".into());
    }
    if manifest.files.len() > MAX_FILES {
        return Err(format!("the manifest lists more than {MAX_FILES} files").into());
    }
    let mut listed = BTreeSet::new();
    for file in &manifest.files {
        if !listable(&file.path) {
            return Err(format!("the manifest may not list {:?}", file.path).into());
        }
        if !listed.insert(file.path.as_str()) {
            return Err(format!("the manifest lists {:?} twice", file.path).into());
        }
    }
    if !listed.contains(INDEX_NAME) {
        return Err(format!("the manifest lists no {INDEX_NAME}").into());
    }
    let total = manifest
        .files
        .iter()
        .fold(0_u64, |total, file| total.saturating_add(file.size));
    if total > MAX_TOTAL_BYTES {
        return Err(format!("the client is larger than {MAX_TOTAL_BYTES} bytes").into());
    }
    Ok(listed)
}

/// Refuse anything below `directory` that the manifest does not list, links included.
fn refuse_unlisted(
    directory: &Path,
    prefix: &str,
    listed: &BTreeSet<&str>,
) -> Result<(), Box<dyn Error>> {
    let entries = fs::read_dir(directory)
        .and_then(|entries| {
            entries
                .map(|entry| {
                    entry.and_then(|entry| {
                        entry
                            .file_type()
                            .map(|kind| (entry.file_name(), entry.path(), kind))
                    })
                })
                .collect::<io::Result<Vec<_>>>()
        })
        .map_err(|error| format!("{}: {error}", directory.display()))?;
    for (file_name, path, kind) in entries {
        let name = format!("{prefix}{}", file_name.to_string_lossy());
        if kind.is_dir() {
            let below = format!("{name}/");
            if !listed.iter().any(|path| path.starts_with(&below)) {
                return Err(format!("the folder {name:?} holds no listed file").into());
            }
            refuse_unlisted(&path, &below, listed)?;
        } else if name != MANIFEST_NAME && !listed.contains(name.as_str()) {
            return Err(format!("{name:?} is not listed in the manifest").into());
        } else if !kind.is_file() {
            return Err(format!("{name:?} is a link or a special file").into());
        }
    }
    Ok(())
}

/// `path` with every folder above its last part resolved, as [`read_plain_file`] takes it.
///
/// # Errors
/// Fails for a path without a last part or in a folder that cannot be resolved.
pub(crate) fn resolve_folder(path: &Path) -> io::Result<PathBuf> {
    let here = Path::new(".").join(path);
    here.parent()
        .zip(here.file_name())
        .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))
        .and_then(|(folder, name)| fs::canonicalize(folder).map(|folder| folder.join(name)))
}

/// Read the plain file at the resolved `path`, of at most `limit` bytes, with its metadata.
///
/// Every check is made on the one open file.
///
/// # Errors
/// Refuses a link at `path` or in a folder above it, a special or hard-linked file and a
/// larger file.
pub(crate) fn read_plain_file(
    path: &Path,
    limit: u64,
) -> Result<(Vec<u8>, fs::Metadata), Box<dyn Error>> {
    let shown = path.display();
    let failed = |error: io::Error| format!("{shown}: {error}");
    let (file, metadata) = open_once(path)
        .and_then(|file| file.metadata().map(|metadata| (file, metadata)))
        .map_err(failed)?;
    if !opened_at(&file, path) {
        return Err(format!("{shown} is a link or lies behind one").into());
    }
    if !metadata.is_file() {
        return Err(format!("{shown} is not a plain file").into());
    }
    #[cfg(unix)]
    if std::os::unix::fs::MetadataExt::nlink(&metadata) > 1 {
        return Err(format!("{shown} is a hard link").into());
    }
    let mut bytes = Vec::new();
    let read = file.take(limit.saturating_add(1)).read_to_end(&mut bytes);
    read.map_err(failed)
        .and_then(|length| {
            if u64::try_from(length).unwrap_or(u64::MAX) > limit {
                Err(format!("{shown} is larger than {limit} bytes"))
            } else {
                Ok((bytes, metadata))
            }
        })
        .map_err(Into::into)
}

/// Open `path` for reading without waiting for anything to write to it.
fn open_once(path: &Path) -> io::Result<fs::File> {
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(target_os = "linux")]
    std::os::unix::fs::OpenOptionsExt::custom_flags(&mut options, OPEN_WITHOUT_WAITING);
    options.open(path)
}

/// Whether the open `file` is the one at the resolved `path`, so that no link led to it.
fn opened_at(file: &fs::File, path: &Path) -> bool {
    #[cfg(target_os = "linux")]
    {
        let descriptor = std::os::fd::AsRawFd::as_raw_fd(file);
        fs::read_link(format!("/proc/self/fd/{descriptor}")).is_ok_and(|opened| opened == path)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = file;
        fs::symlink_metadata(path).is_ok_and(|metadata| metadata.is_file())
    }
}

fn read_listed(root: &Path, file: &ListedFile) -> Result<(String, ClientFile), Box<dyn Error>> {
    let (bytes, _) = read_plain_file(&root.join(&file.path), file.size)?;
    let complete = u64::try_from(bytes.len()).ok() == Some(file.size);
    if !complete || blake3::hash(&bytes).to_hex().as_str() != file.blake3 {
        return Err(format!("{:?} does not match the manifest", file.path).into());
    }
    let client_file = ClientFile {
        content_type: content_type(&file.path),
        bytes: Bytes::from(bytes),
    };
    Ok((file.path.clone(), client_file))
}

fn content_type(path: &str) -> &'static str {
    match path.rsplit_once('.').map(|(_, extension)| extension) {
        Some("html") => "text/html; charset=utf-8",
        Some("js" | "mjs") => "text/javascript; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("json") => "application/json",
        Some("wasm") => "application/wasm",
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("ico") => "image/x-icon",
        Some("woff2") => "font/woff2",
        Some("txt") => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}

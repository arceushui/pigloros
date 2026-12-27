//! The client folder: its manifest and the files it lists, checked and held in memory.

use std::{
    collections::{BTreeMap, BTreeSet},
    error::Error,
    fmt::Display,
    fs,
    io::{self, Read as _},
    path::{Path, PathBuf},
};

use axum::body::Bytes;
#[cfg(unix)]
use rustix::fs::{Mode, OFlags};
use serde::{Deserialize, Serialize};

pub(crate) const MANIFEST_NAME: &str = "manifest.json";
const INDEX_NAME: &str = "index.html";
const FORMAT_VERSION: u32 = 1;
const MAX_MANIFEST_BYTES: u64 = 262_144;
pub(crate) const MAX_FILES: usize = 256;
pub(crate) const MAX_TOTAL_BYTES: u64 = 33_554_432;
/// How a folder is opened: it has to be one, and not a link.
#[cfg(unix)]
const FOLDER_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);
/// How a file is opened: not through a link, and without waiting for a writer of a FIFO.
#[cfg(unix)]
const FILE_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::NOFOLLOW)
    .union(OFlags::NONBLOCK)
    .union(OFlags::CLOEXEC);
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
        // A trailing slash would make the system follow a link given as the folder; the
        // components drop it.
        let plain = root.components().collect::<PathBuf>();
        let folder = open_at(None, &plain, Kind::Folder).map_err(|error| {
            let root = root.display();
            format!("{root} is not a directory this server can read: {error}")
        })?;
        let (text, _) = read_open(
            open_below(&folder, MANIFEST_NAME),
            &MANIFEST_NAME,
            MAX_MANIFEST_BYTES,
        )?;
        let manifest: Manifest = serde_json::from_slice(&text)
            .map_err(|error| format!("{MANIFEST_NAME} is not valid: {error}"))?;
        let listed = check_manifest(&manifest)?;
        refuse_unlisted(&folder, "", &listed)?;
        let files = manifest
            .files
            .iter()
            .map(|file| read_listed(&folder, file))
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

/// What a name in the client folder is, if it is neither a link nor a special file.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Folder,
    File,
}

/// Open `name` in `folder`, or from the working directory, unless `name` itself is a link.
fn open_at(folder: Option<&fs::File>, name: &Path, kind: Kind) -> io::Result<fs::File> {
    #[cfg(unix)]
    {
        let flags = if kind == Kind::Folder {
            FOLDER_FLAGS
        } else {
            FILE_FLAGS
        };
        let from = folder.map_or(rustix::fs::CWD, rustix::fd::AsFd::as_fd);
        rustix::fs::openat(from, name, flags, Mode::empty())
            .map(fs::File::from)
            .map_err(io::Error::from)
    }
    #[cfg(not(unix))]
    {
        let _ = (folder, name, kind);
        Err(io::ErrorKind::Unsupported.into())
    }
}

/// Open the file at `path` below `folder`, one part at a time, so that no link is followed.
pub(crate) fn open_below(folder: &fs::File, path: &str) -> io::Result<fs::File> {
    match path.split_once('/') {
        Some((first, rest)) => open_at(Some(folder), Path::new(first), Kind::Folder)
            .and_then(|next| open_below(&next, rest)),
        None => open_at(Some(folder), Path::new(path), Kind::File),
    }
}

/// The names in `folder`, each with what it is.
fn entries(folder: &fs::File) -> io::Result<Vec<(String, Option<Kind>)>> {
    #[cfg(unix)]
    {
        use rustix::fs::{statat, AtFlags, Dir, FileType};

        Dir::read_from(folder)
            .and_then(|names| {
                names
                    .map(|entry| {
                        entry.and_then(|entry| {
                            let name = entry.file_name();
                            statat(folder, name, AtFlags::SYMLINK_NOFOLLOW).map(|status| {
                                let kind = match FileType::from_raw_mode(status.st_mode) {
                                    FileType::Directory => Some(Kind::Folder),
                                    FileType::RegularFile => Some(Kind::File),
                                    _ => None,
                                };
                                (name.to_string_lossy().into_owned(), kind)
                            })
                        })
                    })
                    .collect::<rustix::io::Result<Vec<_>>>()
            })
            .map_err(io::Error::from)
    }
    #[cfg(not(unix))]
    {
        let _ = folder;
        Err(io::ErrorKind::Unsupported.into())
    }
}

/// Refuse anything below `folder` that the manifest does not list, links included.
fn refuse_unlisted(
    folder: &fs::File,
    prefix: &str,
    listed: &BTreeSet<&str>,
) -> Result<(), Box<dyn Error>> {
    let found = entries(folder).map_err(|error| format!("./{prefix}: {error}"))?;
    for (entry, kind) in found {
        if matches!(entry.as_str(), "." | "..") {
            continue;
        }
        let name = format!("{prefix}{entry}");
        if kind == Some(Kind::Folder) {
            let below = format!("{name}/");
            if !listed.iter().any(|path| path.starts_with(&below)) {
                return Err(format!("the folder {name:?} holds no listed file").into());
            }
            let inner = open_at(Some(folder), Path::new(&entry), Kind::Folder)
                .map_err(|error| format!("{name}: {error}"))?;
            refuse_unlisted(&inner, &below, listed)?;
        } else if name != MANIFEST_NAME && !listed.contains(name.as_str()) {
            return Err(format!("{name:?} is not listed in the manifest").into());
        } else if kind != Some(Kind::File) {
            return Err(format!("{name:?} is a link or a special file").into());
        }
    }
    Ok(())
}

/// Read the plain file at `path`, of at most `limit` bytes, with its metadata. A link at
/// `path` is refused; the folders above it are not checked.
///
/// # Errors
/// Refuses a link, a special or hard-linked file and a larger file.
pub(crate) fn read_plain_file(
    path: &Path,
    limit: u64,
) -> Result<(Vec<u8>, fs::Metadata), Box<dyn Error>> {
    read_open(open_at(None, path, Kind::File), &path.display(), limit)
}

/// Read the opened file, checking everything on that one open file.
fn read_open(
    opened: io::Result<fs::File>,
    shown: &dyn Display,
    limit: u64,
) -> Result<(Vec<u8>, fs::Metadata), Box<dyn Error>> {
    let failed = |error: io::Error| format!("{shown}: {error}");
    let (file, metadata) = opened
        .and_then(|file| file.metadata().map(|metadata| (file, metadata)))
        .map_err(failed)?;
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

fn read_listed(
    folder: &fs::File,
    file: &ListedFile,
) -> Result<(String, ClientFile), Box<dyn Error>> {
    let (bytes, _) = read_open(open_below(folder, &file.path), &file.path, file.size)?;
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

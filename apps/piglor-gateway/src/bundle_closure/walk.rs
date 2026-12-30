//! The closure check over the Linux descriptor calls.

use std::{
    collections::BTreeSet,
    fs,
    io::{self, Read as _},
    os::unix::fs::MetadataExt as _,
    path::Path,
};

use rustix::fs::{openat, statat, AtFlags, Dir, FileType, Mode, OFlags, CWD};
use serde::{Deserialize, Serialize};

use super::{refused, BundleClosureErrorV1, VerifiedBundleClosureV1};
use crate::mode_profile::GatewayModeProfileIdV1;

const MANIFEST_NAME: &str = "manifest.json";
const FORMAT_VERSION: u64 = 1;
const MAX_MANIFEST_BYTES: usize = 1_048_576;
const MAX_FILES: usize = 2_048;
const MAX_TOTAL_BYTES: u64 = 268_435_456;
const MAX_PATH_BYTES: usize = 255;
/// How the bundle folder itself is opened: its own path may go through a link.
const ROOT_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::CLOEXEC);
/// How a folder below it is opened.
const FOLDER_FLAGS: OFlags = ROOT_FLAGS.union(OFlags::NOFOLLOW);
/// How a file below it is opened.
const FILE_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::NOFOLLOW)
    .union(OFlags::NONBLOCK)
    .union(OFlags::CLOEXEC);

/// The record of `manifest.json`; the fields are in the order of their keys.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ManifestV1 {
    bundle_version: String,
    files: Vec<ListedFileV1>,
    format_version: u64,
    mode_profile_id: String,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ListedFileV1 {
    blake3: String,
    path: String,
    size: u64,
}

/// The folder at `root` checked against its own manifest.
pub(super) fn verify(root: &Path) -> Result<VerifiedBundleClosureV1, BundleClosureErrorV1> {
    openat(CWD, root, ROOT_FLAGS, Mode::empty())
        .map_err(|_| refused(root.display().to_string(), "is not a folder that opens"))
        .and_then(|folder| {
            let folder = fs::File::from(folder);
            read_manifest(&folder).and_then(|(text, manifest)| {
                let listed = manifest
                    .files
                    .iter()
                    .map(|file| file.path.as_str())
                    .collect();
                refuse_unlisted(&folder, "", &listed)?;
                let member_digests = manifest
                    .files
                    .iter()
                    .map(|file| check_listed(&folder, file))
                    .collect::<Result<_, _>>()?;
                Ok(VerifiedBundleClosureV1 {
                    manifest_digest: *blake3::hash(&text).as_bytes(),
                    bundle_version: manifest.bundle_version,
                    member_digests,
                })
            })
        })
}

/// Open the file at `path` below `folder`, one part at a time.
fn open_below(folder: &fs::File, path: &str) -> io::Result<fs::File> {
    let open = |name: &str, flags| {
        openat(folder, name, flags, Mode::empty())
            .map(fs::File::from)
            .map_err(io::Error::from)
    };
    match path.split_once('/') {
        Some((first, rest)) => open(first, FOLDER_FLAGS).and_then(|next| open_below(&next, rest)),
        None => open(path, FILE_FLAGS),
    }
}

/// The open file at `path`: a regular file with one hard link.
fn open_member(folder: &fs::File, path: &str) -> Result<fs::File, BundleClosureErrorV1> {
    open_below(folder, path)
        .and_then(|file| file.metadata().map(|metadata| (file, metadata)))
        .map_err(|_| refused(path, "is missing or does not open without a link"))
        .and_then(|(file, metadata)| {
            if !metadata.is_file() {
                Err(refused(path, "is not a regular file"))
            } else if metadata.nlink() == 1 {
                Ok(file)
            } else {
                Err(refused(path, "has a second hard link"))
            }
        })
}

/// `manifest.json` of `folder`: its exact bytes and the record they hold.
fn read_manifest(folder: &fs::File) -> Result<(Vec<u8>, ManifestV1), BundleClosureErrorV1> {
    open_member(folder, MANIFEST_NAME)
        .and_then(manifest_bytes)
        .and_then(|text| parse_manifest(&text).map(|manifest| (text, manifest)))
}

/// The bytes of `manifest.json`, read no further than one byte past its limit.
fn manifest_bytes(file: fs::File) -> Result<Vec<u8>, BundleClosureErrorV1> {
    let mut text = Vec::new();
    file.take(MAX_MANIFEST_BYTES as u64 + 1)
        .read_to_end(&mut text)
        .map_err(|_| refused(MANIFEST_NAME, "cannot be read"))
        .map(|_| text)
}

/// The record of `text`, if it is a valid manifest in its one byte form.
fn parse_manifest(text: &[u8]) -> Result<ManifestV1, BundleClosureErrorV1> {
    let broken = |reason| refused(MANIFEST_NAME, reason);
    if text.len() > MAX_MANIFEST_BYTES {
        return Err(broken("is larger than 1 MiB"));
    }
    let manifest: ManifestV1 =
        serde_json::from_slice(text).map_err(|_| broken("is not a manifest record"))?;
    let canonical = serde_json::to_vec(&manifest)
        .map(|mut bytes| {
            bytes.push(b'\n');
            bytes
        })
        .is_ok_and(|bytes| bytes == text);
    if !canonical {
        return Err(broken("is not in its canonical byte form"));
    }
    check_manifest(&manifest).map_or(Ok(manifest), |reason| Err(broken(reason)))
}

/// The first rule that the values of `manifest` break.
fn check_manifest(manifest: &ManifestV1) -> Option<&'static str> {
    let ascending = manifest
        .files
        .windows(2)
        .all(|pair| pair[0].path < pair[1].path);
    let total = manifest
        .files
        .iter()
        .fold(0_u64, |total, file| total.saturating_add(file.size));
    [
        (
            manifest.format_version == FORMAT_VERSION,
            "has an unknown format_version",
        ),
        (
            manifest.mode_profile_id == GatewayModeProfileIdV1::AirGapped.as_str(),
            "does not name the Air-Gapped mode profile",
        ),
        (
            is_bundle_version(&manifest.bundle_version),
            "has an invalid bundle_version",
        ),
        (
            (1..=MAX_FILES).contains(&manifest.files.len()),
            "lists no file or more than 2048",
        ),
        (
            ascending,
            "does not list its paths in strictly ascending order",
        ),
        (
            manifest.files.iter().all(|file| is_listable(&file.path)),
            "lists a path it may not list",
        ),
        (
            manifest.files.iter().all(|file| is_digest(&file.blake3)),
            "lists a digest that is not 64 lower-case hex digits",
        ),
        (total <= MAX_TOTAL_BYTES, "lists more than 256 MiB"),
    ]
    .into_iter()
    .find_map(|(holds, reason)| (!holds).then_some(reason))
}

/// Three numbers of at most nine digits, without a leading zero.
fn is_bundle_version(version: &str) -> bool {
    let number = |part: &str| {
        (1..=9).contains(&part.len())
            && part.bytes().all(|byte| byte.is_ascii_digit())
            && (part == "0" || !part.starts_with('0'))
    };
    version.split('.').count() == 3 && version.split('.').all(number)
}

/// Whether a manifest may list `path`.
fn is_listable(path: &str) -> bool {
    let part = |part: &str| {
        !matches!(part, "" | "." | "..")
            && part
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
    };
    path.len() <= MAX_PATH_BYTES && path != MANIFEST_NAME && path.split('/').all(part)
}

fn is_digest(text: &str) -> bool {
    text.len() == 64
        && text
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

/// The names in `folder`, each with what it is.
fn entries(folder: &fs::File) -> io::Result<Vec<(String, FileType)>> {
    Dir::read_from(folder)
        .and_then(|names| {
            names
                .filter(|entry| {
                    !entry
                        .as_ref()
                        .is_ok_and(|entry| matches!(entry.file_name().to_bytes(), b"." | b".."))
                })
                .map(|entry| {
                    entry.and_then(|entry| {
                        let name = entry.file_name();
                        statat(folder, name, AtFlags::SYMLINK_NOFOLLOW).map(|status| {
                            (
                                name.to_string_lossy().into_owned(),
                                FileType::from_raw_mode(status.st_mode),
                            )
                        })
                    })
                })
                .collect::<rustix::io::Result<Vec<_>>>()
        })
        .map_err(io::Error::from)
}

/// Refuse anything below `folder`, whose paths start with `prefix`, that is
/// neither a listed file nor a folder of one.
fn refuse_unlisted(
    folder: &fs::File,
    prefix: &str,
    listed: &BTreeSet<&str>,
) -> Result<(), BundleClosureErrorV1> {
    let entries = entries(folder).map_err(|_| refused(prefix, "cannot be read"))?;
    for (name, kind) in entries {
        let path = format!("{prefix}{name}");
        let below = format!("{path}/");
        let holds_listed = listed
            .range(below.as_str()..)
            .next()
            .is_some_and(|first| first.starts_with(&below));
        match kind {
            FileType::RegularFile if path == MANIFEST_NAME || listed.contains(path.as_str()) => {}
            FileType::Directory if holds_listed => open_at_folder(folder, &name)
                .map_err(|_| refused(below.as_str(), "cannot be read"))
                .and_then(|next| refuse_unlisted(&next, &below, listed))?,
            FileType::RegularFile => return Err(refused(path, "is not listed")),
            FileType::Directory => return Err(refused(path, "is a folder without a listed file")),
            _ => return Err(refused(path, "is a link or a special file")),
        }
    }
    Ok(())
}

fn open_at_folder(folder: &fs::File, name: &str) -> io::Result<fs::File> {
    openat(folder, name, FOLDER_FLAGS, Mode::empty())
        .map(fs::File::from)
        .map_err(io::Error::from)
}

/// The digest of the listed `file`, read from one open file and no further
/// than one byte past its listed size.
fn check_listed(folder: &fs::File, file: &ListedFileV1) -> Result<[u8; 32], BundleClosureErrorV1> {
    let path = file.path.as_str();
    open_member(folder, path).and_then(|open| {
        let mut capped = open.take(file.size.saturating_add(1));
        let mut hasher = blake3::Hasher::new();
        let copied = io::copy(&mut capped, &mut hasher).ok();
        copied
            .filter(|read| *read == file.size)
            .ok_or_else(|| refused(path, "has another size than listed"))
            .and_then(|_| {
                let digest = hasher.finalize();
                if digest.to_hex().as_str() == file.blake3 {
                    Ok(*digest.as_bytes())
                } else {
                    Err(refused(path, "has another BLAKE3 than listed"))
                }
            })
    })
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;

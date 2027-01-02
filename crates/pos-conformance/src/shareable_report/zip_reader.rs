//! Hardened directory and `.zip` archive reader for `SRB1` shareable report bundles.
//!
//! Enforces closed path allowlists, symlink/FIFO defense, polyglot rejection,
//! and `<= 1024` entries / `<= 16 MiB` bounds.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Read as _;
#[cfg(target_os = "linux")]
use std::os::fd::OwnedFd;
use std::path::Path;

/// Maximum archive entries (`1016` evidence + `3` non-evidence + `5` dirs).
pub const MAX_SRB1_ARCHIVE_ENTRIES: usize = 1024;
/// Maximum compressed or decompressed bundle size (16 MiB).
pub const MAX_SRB1_BUNDLE_BYTES: usize = 16 * 1024 * 1024;
/// Maximum compressed or decompressed bundle size as `u64` (16 MiB).
pub const MAX_SRB1_BUNDLE_BYTES_U64: u64 = 16 * 1024 * 1024;

/// Loaded bundle tree normalized to root-relative paths.
#[derive(Debug, Clone)]
pub struct LoadedBundle {
    pub wrapper_dir: Option<String>,
    pub files: BTreeMap<String, Vec<u8>>,
    pub dirs: BTreeSet<String>,
}

/// Error returned when a bundle archive or directory violates safety bounds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchiveError {
    pub code: &'static str,
    pub detail: String,
}

impl ArchiveError {
    fn new(code: &'static str, detail: impl Into<String>) -> Self {
        Self {
            code,
            detail: detail.into(),
        }
    }
}

struct CdEntryHeader<'a> {
    name: &'a str,
    flags: u16,
    method: u16,
    crc: u32,
    comp_size: usize,
    lfh_off: usize,
    next_cd: usize,
}

struct RawZipEntry {
    name: String,
    is_dir: bool,
    data: Vec<u8>,
}

#[derive(Default)]
struct DirWalkState {
    files: BTreeMap<String, Vec<u8>>,
    dirs: BTreeSet<String>,
    seen_lower: BTreeSet<String>,
    total_bytes: usize,
    entry_count: usize,
}

/// Load a shareable report bundle from a local directory using non-following,
/// non-blocking regular-file opens.
///
/// # Errors
///
/// Returns [`ArchiveError`] if the root or any entry is a symlink, non-regular
/// file, unsafe path, case-insensitive collision, exceeds 1024 entries, or
/// exceeds 16 MiB.
pub fn load_bundle_dir(root: &Path) -> Result<LoadedBundle, ArchiveError> {
    #[cfg(target_os = "linux")]
    {
        use rustix::fs::{self as rustix_fs, Mode, OFlags, CWD};
        use rustix::io::Errno;

        let root_flags = OFlags::RDONLY
            .union(OFlags::NOFOLLOW)
            .union(OFlags::NONBLOCK)
            .union(OFlags::CLOEXEC)
            .union(OFlags::DIRECTORY);
        let root_fd =
            rustix_fs::openat(CWD, root, root_flags, Mode::empty()).map_err(|err| match err {
                Errno::LOOP | Errno::NOTDIR => ArchiveError::new(
                    "symlink-forbidden",
                    "bundle root must be a real directory (not a symlink)",
                ),
                other => ArchiveError::new(
                    "io-error",
                    format!("open failed for {}: {other}", root.display()),
                ),
            })?;

        let mut state = DirWalkState::default();
        walk_dir_fd(&root_fd, "", &mut state)?;
        Ok(LoadedBundle {
            wrapper_dir: None,
            files: state.files,
            dirs: state.dirs,
        })
    }
    #[cfg(not(target_os = "linux"))]
    {
        let root_meta = fs::symlink_metadata(root).map_err(|err| {
            ArchiveError::new(
                "io-error",
                format!("metadata failed for {}: {err}", root.display()),
            )
        })?;
        if root_meta.file_type().is_symlink() || !root_meta.is_dir() {
            return Err(ArchiveError::new(
                "symlink-forbidden",
                "bundle root must be a real directory (not a symlink)",
            ));
        }
        let mut state = DirWalkState::default();
        walk_dir_path(root, "", &mut state)?;
        Ok(LoadedBundle {
            wrapper_dir: None,
            files: state.files,
            dirs: state.dirs,
        })
    }
}

#[cfg(target_os = "linux")]
fn walk_dir_fd(
    dirfd: &OwnedFd,
    rel_prefix: &str,
    state: &mut DirWalkState,
) -> Result<(), ArchiveError> {
    let dir = rustix::fs::Dir::read_from(dirfd)
        .map_err(|err| ArchiveError::new("io-error", format!("read_dir failed: {err}")))?;
    for entry_res in dir {
        let entry = entry_res
            .map_err(|err| ArchiveError::new("io-error", format!("dir entry error: {err}")))?;
        process_dir_entry_fd(dirfd, &entry, rel_prefix, state)?;
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn process_dir_entry_fd(
    dirfd: &OwnedFd,
    entry: &rustix::fs::DirEntry,
    rel_prefix: &str,
    state: &mut DirWalkState,
) -> Result<(), ArchiveError> {
    use rustix::fs::{self as rustix_fs, FileType, Mode, OFlags};
    use rustix::io::Errno;

    let raw_name = entry.file_name();
    if raw_name.to_bytes() == b"." || raw_name.to_bytes() == b".." {
        return Ok(());
    }
    let name = std::str::from_utf8(raw_name.to_bytes())
        .map_err(|_| ArchiveError::new("invalid-path", "non-UTF-8 entry name in bundle"))?;
    let rel = if rel_prefix.is_empty() {
        name.to_string()
    } else {
        format!("{rel_prefix}/{name}")
    };
    validate_rel_path_syntax(&rel)?;
    state.entry_count += 1;
    if state.entry_count > MAX_SRB1_ARCHIVE_ENTRIES {
        return Err(ArchiveError::new(
            "archive-too-many-entries",
            "bundle exceeds 1024 entries",
        ));
    }

    let entry_flags = OFlags::RDONLY
        .union(OFlags::NOFOLLOW)
        .union(OFlags::NONBLOCK)
        .union(OFlags::CLOEXEC);
    let fd = rustix_fs::openat(dirfd, raw_name, entry_flags, Mode::empty()).map_err(
        |err| match err {
            Errno::LOOP => ArchiveError::new(
                "symlink-forbidden",
                format!("symlink forbidden in bundle: {rel}"),
            ),
            other => ArchiveError::new("io-error", format!("open {rel}: {other}")),
        },
    )?;
    let stat = rustix_fs::fstat(&fd)
        .map_err(|err| ArchiveError::new("io-error", format!("fstat {rel}: {err}")))?;
    match FileType::from_raw_mode(stat.st_mode) {
        FileType::Directory => {
            let dir_key = format!("{rel}/");
            if !state.seen_lower.insert(dir_key.to_ascii_lowercase()) {
                return Err(ArchiveError::new(
                    "case-collision",
                    format!("case-insensitive collision on {dir_key}"),
                ));
            }
            state.dirs.insert(dir_key);
            walk_dir_fd(&fd, &rel, state)
        }
        FileType::RegularFile => {
            if !state.seen_lower.insert(rel.to_ascii_lowercase()) {
                return Err(ArchiveError::new(
                    "case-collision",
                    format!("case-insensitive collision on {rel}"),
                ));
            }
            let remaining = MAX_SRB1_BUNDLE_BYTES.saturating_sub(state.total_bytes);
            let bytes = read_file_bounded(fs::File::from(fd), remaining)?;
            state.total_bytes = state.total_bytes.saturating_add(bytes.len());
            state.files.insert(rel, bytes);
            Ok(())
        }
        _ => Err(ArchiveError::new(
            "non-regular-entry",
            format!("not a regular file or directory: {rel}"),
        )),
    }
}

#[cfg(not(target_os = "linux"))]
fn walk_dir_path(
    current: &Path,
    rel_prefix: &str,
    state: &mut DirWalkState,
) -> Result<(), ArchiveError> {
    let read_dir = fs::read_dir(current).map_err(|err| {
        ArchiveError::new(
            "io-error",
            format!("cannot read directory {}: {err}", current.display()),
        )
    })?;
    for entry_res in read_dir {
        let entry = entry_res
            .map_err(|err| ArchiveError::new("io-error", format!("dir entry error: {err}")))?;
        let name = entry.file_name().into_string().map_err(|_| {
            ArchiveError::new("invalid-path", "non-UTF-8 entry name in bundle directory")
        })?;
        let rel = if rel_prefix.is_empty() {
            name
        } else {
            format!("{rel_prefix}/{name}")
        };
        validate_rel_path_syntax(&rel)?;
        state.entry_count += 1;
        if state.entry_count > MAX_SRB1_ARCHIVE_ENTRIES {
            return Err(ArchiveError::new(
                "archive-too-many-entries",
                "bundle exceeds 1024 entries",
            ));
        }
        let meta = fs::symlink_metadata(entry.path()).map_err(|err| {
            ArchiveError::new(
                "io-error",
                format!("metadata failed for {}: {err}", entry.path().display()),
            )
        })?;
        if meta.file_type().is_symlink() {
            return Err(ArchiveError::new(
                "symlink-forbidden",
                format!("symlink forbidden in bundle: {rel}"),
            ));
        }
        if meta.is_dir() {
            let dir_key = format!("{rel}/");
            if !state.seen_lower.insert(dir_key.to_ascii_lowercase()) {
                return Err(ArchiveError::new(
                    "case-collision",
                    format!("case-insensitive collision on {dir_key}"),
                ));
            }
            state.dirs.insert(dir_key);
            walk_dir_path(&entry.path(), &rel, state)?;
        } else if meta.is_file() {
            if !state.seen_lower.insert(rel.to_ascii_lowercase()) {
                return Err(ArchiveError::new(
                    "case-collision",
                    format!("case-insensitive collision on {rel}"),
                ));
            }
            let remaining = MAX_SRB1_BUNDLE_BYTES.saturating_sub(state.total_bytes);
            let file = fs::File::open(entry.path())
                .map_err(|err| ArchiveError::new("io-error", format!("open {rel}: {err}")))?;
            let bytes = read_file_bounded(file, remaining)?;
            state.total_bytes = state.total_bytes.saturating_add(bytes.len());
            state.files.insert(rel, bytes);
        } else {
            return Err(ArchiveError::new(
                "non-regular-entry",
                format!("not a regular file or directory: {rel}"),
            ));
        }
    }
    Ok(())
}

fn read_file_bounded(file: fs::File, limit: usize) -> Result<Vec<u8>, ArchiveError> {
    let mut buf = Vec::new();
    let max_u64 = u64::try_from(limit).unwrap_or(MAX_SRB1_BUNDLE_BYTES_U64);
    file.take(max_u64.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|err| ArchiveError::new("io-error", format!("read failed: {err}")))?;
    if buf.len() > limit {
        return Err(ArchiveError::new(
            "bundle-too-large",
            "bundle exceeds 16 MiB total bytes",
        ));
    }
    Ok(buf)
}

/// Load a shareable report bundle from a hardened Stored-ZIP archive buffer.
///
/// # Errors
///
/// Returns [`ArchiveError`] on leading polyglot bytes, trailing bytes after
/// EOCD, multi-disk archives, encrypted entries, non-Stored compression,
/// non-regular Unix modes, local-vs-central-directory mismatches, overlapping
/// headers, Info-ZIP `0x7075` mismatches, `> 1024` entries, or `> 16 MiB`.
pub fn load_bundle_zip(zip: &[u8]) -> Result<LoadedBundle, ArchiveError> {
    if zip.len() > MAX_SRB1_BUNDLE_BYTES {
        return Err(ArchiveError::new(
            "bundle-too-large",
            "zip archive exceeds 16 MiB",
        ));
    }
    if zip.len() < 22 || !zip.starts_with(&[0x50, 0x4b, 0x03, 0x04]) {
        return Err(ArchiveError::new(
            "invalid-zip",
            "zip must start at offset 0 with a Local File Header (no leading polyglot bytes)",
        ));
    }
    let eocd_off = zip.len() - 22;
    if &zip[eocd_off..eocd_off + 4] != b"PK\x05\x06"
        || read_u16(zip, eocd_off + 4) != 0
        || read_u16(zip, eocd_off + 6) != 0
        || read_u16(zip, eocd_off + 8) != read_u16(zip, eocd_off + 10)
        || read_u16(zip, eocd_off + 20) != 0
    {
        return Err(ArchiveError::new(
            "invalid-zip",
            "zip must end with single-disk 22-byte EOCD and zero comment/trailing bytes",
        ));
    }
    let cd_entries = usize::from(read_u16(zip, eocd_off + 10));
    if cd_entries > MAX_SRB1_ARCHIVE_ENTRIES {
        return Err(ArchiveError::new(
            "archive-too-many-entries",
            "zip exceeds 1024 entries",
        ));
    }
    let cd_size = usize::try_from(read_u32(zip, eocd_off + 12)).unwrap_or(usize::MAX);
    let cd_off = usize::try_from(read_u32(zip, eocd_off + 16)).unwrap_or(usize::MAX);
    if cd_off.checked_add(cd_size) != Some(eocd_off) {
        return Err(ArchiveError::new(
            "invalid-zip",
            "central directory bounds do not match EOCD",
        ));
    }

    let mut raw_entries: Vec<RawZipEntry> = Vec::with_capacity(cd_entries);
    let mut cursor = cd_off;
    let mut expected_lfh_off: usize = 0;
    let mut total_bytes: usize = 0;

    for _ in 0..cd_entries {
        let hdr = parse_cd_header(zip, cursor, eocd_off)?;
        let (data, data_end) = verify_lfh_and_extract(zip, &hdr, expected_lfh_off, cd_off)?;
        total_bytes = total_bytes.saturating_add(data.len());
        if total_bytes > MAX_SRB1_BUNDLE_BYTES {
            return Err(ArchiveError::new(
                "bundle-too-large",
                "decompressed zip exceeds 16 MiB",
            ));
        }
        raw_entries.push(RawZipEntry {
            name: hdr.name.to_string(),
            is_dir: hdr.name.ends_with('/'),
            data,
        });
        expected_lfh_off = data_end;
        cursor = hdr.next_cd;
    }
    if expected_lfh_off != cd_off || cursor != eocd_off {
        return Err(ArchiveError::new(
            "invalid-zip",
            "unreferenced gap bytes in Local File Headers or Central Directory",
        ));
    }
    normalize_zip_entries(raw_entries)
}

fn parse_cd_header(
    zip: &[u8],
    cursor: usize,
    eocd_off: usize,
) -> Result<CdEntryHeader<'_>, ArchiveError> {
    if cursor + 46 > eocd_off || &zip[cursor..cursor + 4] != b"PK\x01\x02" {
        return Err(ArchiveError::new(
            "invalid-zip",
            "malformed Central Directory File Header",
        ));
    }
    let flags = read_u16(zip, cursor + 8);
    let method = read_u16(zip, cursor + 10);
    if flags & 0x0001 != 0 {
        return Err(ArchiveError::new(
            "encrypted-zip-forbidden",
            "encrypted zip entries are forbidden",
        ));
    }
    if flags & 0x0008 != 0 {
        return Err(ArchiveError::new(
            "data-descriptor-forbidden",
            "zip Data Descriptor streaming flag is forbidden",
        ));
    }
    if method != 0 {
        return Err(ArchiveError::new(
            "unsupported-zip-method",
            format!("unsupported zip compression method {method} (only Stored=0 supported)"),
        ));
    }
    let crc = read_u32(zip, cursor + 16);
    let comp_size = usize::try_from(read_u32(zip, cursor + 20)).unwrap_or(usize::MAX);
    let uncomp_size = usize::try_from(read_u32(zip, cursor + 24)).unwrap_or(usize::MAX);
    if comp_size != uncomp_size {
        return Err(ArchiveError::new(
            "invalid-zip",
            "Stored zip entry compressed/uncompressed size mismatch",
        ));
    }
    let name_len = usize::from(read_u16(zip, cursor + 28));
    let extra_len = usize::from(read_u16(zip, cursor + 30));
    let cmt_len = usize::from(read_u16(zip, cursor + 32));
    let ext_attr = read_u32(zip, cursor + 38);
    let lfh_off = usize::try_from(read_u32(zip, cursor + 42)).unwrap_or(usize::MAX);
    let name_start = cursor + 46;
    let extra_start = name_start + name_len;
    let next_cd = extra_start + extra_len + cmt_len;
    if next_cd > eocd_off {
        return Err(ArchiveError::new(
            "invalid-zip",
            "central directory entry overflows archive",
        ));
    }
    let name = std::str::from_utf8(&zip[name_start..extra_start])
        .map_err(|_| ArchiveError::new("invalid-path", "non-UTF-8 zip entry path"))?;
    check_infozip_unicode_extra(&zip[extra_start..extra_start + extra_len], name)?;
    let is_dir = name.ends_with('/');
    if is_dir && comp_size > 0 {
        return Err(ArchiveError::new(
            "invalid-zip",
            format!("directory entry must not carry payload: {name}"),
        ));
    }
    let unix_mode = (ext_attr >> 16) & 0o170_000;
    if unix_mode != 0 && unix_mode != 0o100_000 && unix_mode != 0o040_000 {
        return Err(ArchiveError::new(
            "non-regular-entry",
            format!("disallowed Unix mode {unix_mode:#o} on {name}"),
        ));
    }
    if !is_dir && unix_mode == 0o040_000 {
        return Err(ArchiveError::new(
            "invalid-zip",
            format!("directory Unix mode without trailing slash on {name}"),
        ));
    }
    Ok(CdEntryHeader {
        name,
        flags,
        method,
        crc,
        comp_size,
        lfh_off,
        next_cd,
    })
}

fn verify_lfh_and_extract(
    zip: &[u8],
    hdr: &CdEntryHeader<'_>,
    expected_lfh_off: usize,
    cd_off: usize,
) -> Result<(Vec<u8>, usize), ArchiveError> {
    let name_len = hdr.name.len();
    let lfh_off = hdr.lfh_off;
    if lfh_off != expected_lfh_off
        || lfh_off + 30 > cd_off
        || &zip[lfh_off..lfh_off + 4] != b"PK\x03\x04"
    {
        return Err(ArchiveError::new(
            "overlapping-zip-headers",
            "local file header offset is non-contiguous, overlapping, or invalid",
        ));
    }
    if read_u16(zip, lfh_off + 6) != hdr.flags
        || read_u16(zip, lfh_off + 8) != hdr.method
        || read_u32(zip, lfh_off + 14) != hdr.crc
        || usize::try_from(read_u32(zip, lfh_off + 18)).unwrap_or(usize::MAX) != hdr.comp_size
        || usize::try_from(read_u32(zip, lfh_off + 22)).unwrap_or(usize::MAX) != hdr.comp_size
        || usize::from(read_u16(zip, lfh_off + 26)) != name_len
    {
        return Err(ArchiveError::new(
            "zip-header-mismatch",
            format!("local vs central directory mismatch on {}", hdr.name),
        ));
    }
    let lfh_extra_len = usize::from(read_u16(zip, lfh_off + 28));
    let lfh_name_start = lfh_off + 30;
    let lfh_extra_start = lfh_name_start + name_len;
    let data_start = lfh_extra_start + lfh_extra_len;
    let data_end = data_start.saturating_add(hdr.comp_size);
    if data_end > cd_off || &zip[lfh_name_start..lfh_extra_start] != hdr.name.as_bytes() {
        return Err(ArchiveError::new(
            "zip-header-mismatch",
            format!("local header filename or bounds mismatch on {}", hdr.name),
        ));
    }
    check_infozip_unicode_extra(&zip[lfh_extra_start..data_start], hdr.name)?;
    let data = &zip[data_start..data_end];
    if crc32_ieee(data) != hdr.crc {
        return Err(ArchiveError::new(
            "zip-crc-mismatch",
            format!("CRC-32 mismatch on {}", hdr.name),
        ));
    }
    Ok((data.to_vec(), data_end))
}

fn normalize_zip_entries(raw_entries: Vec<RawZipEntry>) -> Result<LoadedBundle, ArchiveError> {
    let wrapper: Option<String> = raw_entries.first().and_then(|entry| {
        let first_seg = entry.name.split('/').next()?;
        if first_seg.starts_with("piglor-report-") && entry.name.contains('/') {
            Some(format!("{first_seg}/"))
        } else {
            None
        }
    });
    let strip_prefix = wrapper.filter(|prefix| {
        validate_rel_path_syntax(prefix.trim_end_matches('/')).is_ok()
            && raw_entries
                .iter()
                .all(|e| e.name == *prefix || e.name.starts_with(prefix.as_str()))
    });

    let mut files = BTreeMap::new();
    let mut dirs = BTreeSet::new();
    let mut seen_lower = BTreeSet::new();
    let mut saw_wrapper_dir = false;
    for entry in raw_entries {
        let rel = strip_prefix
            .as_deref()
            .and_then(|prefix| entry.name.strip_prefix(prefix))
            .unwrap_or(entry.name.as_str());
        if rel.is_empty() {
            if saw_wrapper_dir {
                return Err(ArchiveError::new(
                    "case-collision",
                    format!("duplicate wrapper directory entry: {}", entry.name),
                ));
            }
            saw_wrapper_dir = true;
            continue;
        }
        let check_path = rel.trim_end_matches('/');
        validate_rel_path_syntax(check_path)?;
        if !seen_lower.insert(rel.to_ascii_lowercase()) {
            return Err(ArchiveError::new(
                "case-collision",
                format!("duplicate or case-colliding path: {rel}"),
            ));
        }
        if entry.is_dir {
            dirs.insert(rel.to_string());
        } else {
            files.insert(rel.to_string(), entry.data);
        }
    }
    Ok(LoadedBundle {
        wrapper_dir: strip_prefix,
        files,
        dirs,
    })
}

fn check_infozip_unicode_extra(extra: &[u8], expected_name: &str) -> Result<(), ArchiveError> {
    let mut pos = 0;
    while pos + 4 <= extra.len() {
        let tag = read_u16(extra, pos);
        let len = usize::from(read_u16(extra, pos + 2));
        if pos + 4 + len > extra.len() {
            return Err(ArchiveError::new(
                "invalid-zip",
                "truncated zip extra field",
            ));
        }
        if tag == 0x7075 {
            if len < 5 {
                return Err(ArchiveError::new(
                    "zip-unicode-mismatch",
                    "malformed Info-ZIP 0x7075 extra field",
                ));
            }
            let unicode_bytes = &extra[pos + 9..pos + 4 + len];
            if unicode_bytes != expected_name.as_bytes() {
                return Err(ArchiveError::new(
                    "zip-unicode-mismatch",
                    "Info-ZIP 0x7075 Unicode Path does not match header filename",
                ));
            }
        }
        pos += 4 + len;
    }
    Ok(())
}

pub(crate) fn validate_rel_path_syntax(path: &str) -> Result<(), ArchiveError> {
    if path.is_empty()
        || path.starts_with('/')
        || path.contains('\\')
        || path
            .split('/')
            .any(|seg| seg.is_empty() || seg == "." || seg == "..")
        || path.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err(ArchiveError::new(
            "invalid-path",
            format!("unsafe bundle path: {path}"),
        ));
    }
    Ok(())
}

const fn read_u16(buf: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([buf[off], buf[off + 1]])
}

const fn read_u32(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

pub(crate) fn crc32_ieee(bytes: &[u8]) -> u32 {
    let mut crc = 0xffff_ffff_u32;
    for &byte in bytes {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            if crc & 1 != 0 {
                crc = (crc >> 1) ^ 0xedb8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

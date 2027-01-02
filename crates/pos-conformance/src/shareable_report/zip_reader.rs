//! Hardened directory and `.zip` archive reader for `SRB1` shareable report
//! bundles, enforcing closed path allowlists, symlink/FIFO defense, polyglot
//! rejection, and `<= 1024` entries / `<= 16 MiB` bounds.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Read as _;
use std::path::Path;

/// Maximum archive entries (`1016` evidence + `3` non-evidence + `5` dirs).
pub const MAX_SRB1_ARCHIVE_ENTRIES: usize = 1024;
/// Maximum compressed or decompressed bundle size (16 MiB).
pub const MAX_SRB1_BUNDLE_BYTES: usize = 16 * 1024 * 1024;

/// Loaded bundle tree normalized to root-relative paths.
#[derive(Debug, Clone)]
pub struct LoadedBundle {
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

/// Load a shareable report bundle from a local directory using non-following,
/// non-blocking regular-file opens.
///
/// # Errors
///
/// Returns [`ArchiveError`] if the root or any entry is a symlink, non-regular
/// file, unsafe path, case-insensitive collision, exceeds 1024 entries, or
/// exceeds 16 MiB.
pub fn load_bundle_dir(root: &Path) -> Result<LoadedBundle, ArchiveError> {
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

    let mut files = BTreeMap::new();
    let mut dirs = BTreeSet::new();
    let mut seen_lower = BTreeSet::new();
    let mut total_bytes: usize = 0;
    let mut entry_count: usize = 0;

    walk_dir(
        root,
        "",
        &mut files,
        &mut dirs,
        &mut seen_lower,
        &mut total_bytes,
        &mut entry_count,
    )?;

    Ok(LoadedBundle { files, dirs })
}

fn walk_dir(
    current: &Path,
    rel_prefix: &str,
    files: &mut BTreeMap<String, Vec<u8>>,
    dirs: &mut BTreeSet<String>,
    seen_lower: &mut BTreeSet<String>,
    total_bytes: &mut usize,
    entry_count: &mut usize,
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
        *entry_count += 1;
        if *entry_count > MAX_SRB1_ARCHIVE_ENTRIES {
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
            if !seen_lower.insert(dir_key.to_ascii_lowercase()) {
                return Err(ArchiveError::new(
                    "case-collision",
                    format!("case-insensitive collision on {dir_key}"),
                ));
            }
            dirs.insert(dir_key);
            walk_dir(
                &entry.path(),
                &rel,
                files,
                dirs,
                seen_lower,
                total_bytes,
                entry_count,
            )?;
        } else {
            if !seen_lower.insert(rel.to_ascii_lowercase()) {
                return Err(ArchiveError::new(
                    "case-collision",
                    format!("case-insensitive collision on {rel}"),
                ));
            }
            let bytes = read_regular_file_bounded(&entry.path(), MAX_SRB1_BUNDLE_BYTES)?;
            *total_bytes = total_bytes.saturating_add(bytes.len());
            if *total_bytes > MAX_SRB1_BUNDLE_BYTES {
                return Err(ArchiveError::new(
                    "bundle-too-large",
                    "bundle exceeds 16 MiB total bytes",
                ));
            }
            files.insert(rel, bytes);
        }
    }
    Ok(())
}

fn read_regular_file_bounded(path: &Path, limit: usize) -> Result<Vec<u8>, ArchiveError> {
    #[cfg(unix)]
    let file = {
        use std::fs::OpenOptions;
        use std::os::unix::fs::OpenOptionsExt as _;

        let opened = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)
            .map_err(|err| {
                ArchiveError::new("io-error", format!("open {}: {err}", path.display()))
            })?;
        let meta = opened.metadata().map_err(|err| {
            ArchiveError::new("io-error", format!("fstat {}: {err}", path.display()))
        })?;
        if !meta.is_file() {
            return Err(ArchiveError::new(
                "non-regular-entry",
                format!("not a regular file: {}", path.display()),
            ));
        }
        opened
    };
    #[cfg(not(unix))]
    let file = fs::File::open(path)
        .map_err(|err| ArchiveError::new("io-error", format!("open {}: {err}", path.display())))?;

    let mut buf = Vec::new();
    let max_u64 = u64::try_from(limit).unwrap_or(u64::MAX);
    file.take(max_u64.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|err| ArchiveError::new("io-error", format!("read {}: {err}", path.display())))?;
    if buf.len() > limit {
        return Err(ArchiveError::new(
            "bundle-too-large",
            "file exceeds 16 MiB limit",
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
    let unix_mode = (ext_attr >> 16) & 0o170_000;
    if unix_mode != 0 && unix_mode != 0o100_000 && unix_mode != 0o040_000 {
        return Err(ArchiveError::new(
            "non-regular-entry",
            format!("disallowed Unix mode {unix_mode:#o} on {name}"),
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
    for entry in raw_entries {
        let rel = strip_prefix
            .as_deref()
            .and_then(|prefix| entry.name.strip_prefix(prefix))
            .unwrap_or(entry.name.as_str());
        if rel.is_empty() {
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
    Ok(LoadedBundle { files, dirs })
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

//! Directory bundle and zero-dependency Stored-ZIP archive writers for `SRB1`
//! shareable report bundles, enforcing closed path allowlists and size bounds.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use super::cbor::{encode_hex32, ReportError};
use super::redact::EXTERNAL_COPY_DISCLOSURE;

/// Maximum total archive entries (`1016` evidence + `3` non-evidence + `5` dirs).
pub(crate) const MAX_ARCHIVE_ENTRIES: usize = 1024;
/// Maximum total bundle byte size (16 MiB).
pub(crate) const MAX_BUNDLE_BYTES: usize = 16 * 1024 * 1024;

/// In-memory file ready to be written into a directory bundle or `.zip` archive.
#[derive(Debug, Clone)]
pub(crate) struct BundleFile {
    pub(crate) rel_path: String,
    pub(crate) bytes: Vec<u8>,
}

/// Out-of-closure verification guide (`VERIFY.txt`) content.
#[must_use]
pub(crate) fn build_verify_txt(
    bundle_id: &str,
    evidence_closure_digest: &[u8; 32],
    viewer_digest: Option<&[u8; 32]>,
) -> Vec<u8> {
    let ev_hex = encode_hex32(evidence_closure_digest);
    let viewer_line = viewer_digest.map_or_else(
        || "viewer_digest: null (viewer/report.html omitted)".to_string(),
        |d| format!("viewer_digest: {}", encode_hex32(d)),
    );
    let viewer_flag = viewer_digest.map_or_else(String::new, |d| {
        format!(" \\\n  --expected-viewer-digest {}", encode_hex32(d))
    });
    format!(
        "PiglorOS Shareable Fork Comparison Report (SRB1 v1)\n\
bundle_id: {bundle_id}\n\
evidence_closure_digest: {ev_hex}\n\
{viewer_line}\n\
\n\
External-copy notice: {EXTERNAL_COPY_DISCLOSURE}\n\
Share BOTH evidence_closure_digest and viewer_digest out-of-band with recipients.\n\
\n\
Verify offline (zero network or running Gateway required):\n\
  verify-conformance-bundle --shareable-report piglor-report-{bundle_id} \\\n\
  --expected-evidence-digest {ev_hex}{viewer_flag}\n"
    )
    .into_bytes()
}

/// Validate all bundle paths and total byte / entry bounds before writing.
pub(crate) fn validate_bundle_files(files: &[BundleFile]) -> Result<(), ReportError> {
    if files.len() + 5 > MAX_ARCHIVE_ENTRIES {
        return Err(ReportError::new(
            "archive-too-many-entries",
            format!("bundle exceeds {MAX_ARCHIVE_ENTRIES} archive entries"),
        ));
    }
    let mut total_bytes: usize = 0;
    let mut seen_lower: BTreeSet<String> = BTreeSet::new();
    for file in files {
        validate_rel_path(&file.rel_path)?;
        let lower = file.rel_path.to_ascii_lowercase();
        if !seen_lower.insert(lower) {
            return Err(ReportError::new(
                "duplicate-path",
                format!("case-insensitive duplicate bundle path: {}", file.rel_path),
            ));
        }
        total_bytes = total_bytes.saturating_add(file.bytes.len());
        if total_bytes > MAX_BUNDLE_BYTES {
            return Err(ReportError::new(
                "bundle-too-large",
                format!("bundle exceeds {MAX_BUNDLE_BYTES} bytes"),
            ));
        }
    }
    Ok(())
}

fn validate_rel_path(path: &str) -> Result<(), ReportError> {
    if path.is_empty()
        || path.starts_with('/')
        || path.contains('\\')
        || path.contains("..")
        || path.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err(ReportError::new(
            "invalid-bundle-path",
            format!("unsafe bundle path: {path}"),
        ));
    }
    let allowed = path == "bundle-index.cbor"
        || path == "VERIFY.txt"
        || path == "viewer/report.html"
        || path.starts_with("evidence/");
    if !allowed {
        return Err(ReportError::new(
            "disallowed-bundle-path",
            format!("path outside SRB1 allowlist: {path}"),
        ));
    }
    Ok(())
}

/// Write a validated `SRB1` bundle as a directory tree rooted at `target_dir`.
pub(crate) fn write_directory_bundle(
    target_dir: &Path,
    files: &[BundleFile],
) -> Result<(), ReportError> {
    validate_bundle_files(files)?;
    fs::create_dir_all(target_dir).map_err(|err| {
        ReportError::new(
            "io-error",
            format!("cannot create bundle dir {}: {err}", target_dir.display()),
        )
    })?;
    for file in files {
        let dest = target_dir.join(&file.rel_path);
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent).map_err(|err| {
                ReportError::new(
                    "io-error",
                    format!("cannot create parent dir {}: {err}", parent.display()),
                )
            })?;
        }
        fs::write(&dest, &file.bytes).map_err(|err| {
            ReportError::new(
                "io-error",
                format!("cannot write {}: {err}", dest.display()),
            )
        })?;
    }
    Ok(())
}

/// Write a validated `SRB1` bundle as a deterministic Stored-ZIP (method 0)
/// archive with a single `piglor-report-<bundle_id>/` wrapper directory,
/// zero leading/trailing polyglot bytes, regular Unix mode `0o100644`, and
/// matching local + central directory sizes.
pub(crate) fn write_stored_zip(
    zip_path: &Path,
    root_prefix: &str,
    files: &[BundleFile],
) -> Result<(), ReportError> {
    validate_bundle_files(files)?;
    let mut out = Vec::new();
    let mut central = Vec::new();
    let mut entry_count: u16 = 0;

    for file in files {
        let full_name = format!("{root_prefix}/{}", file.rel_path);
        let name_bytes = full_name.as_bytes();
        let crc = crc32_ieee(&file.bytes);
        let size = u32::try_from(file.bytes.len())
            .map_err(|_| ReportError::new("bundle-too-large", "entry exceeds 4 GiB"))?;
        let offset = u32::try_from(out.len())
            .map_err(|_| ReportError::new("bundle-too-large", "archive exceeds 4 GiB"))?;
        let name_len = u16::try_from(name_bytes.len())
            .map_err(|_| ReportError::new("invalid-bundle-path", "path name too long"))?;

        // Local File Header (method 0 = Stored, UTF-8 flag 0x0800).
        out.extend_from_slice(&0x0403_4b50_u32.to_le_bytes());
        out.extend_from_slice(&20_u16.to_le_bytes());
        out.extend_from_slice(&0x0800_u16.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&name_len.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out.extend_from_slice(name_bytes);
        out.extend_from_slice(&file.bytes);

        // Central Directory File Header (Unix creator = 3, regular file 0o100644).
        central.extend_from_slice(&0x0201_4b50_u32.to_le_bytes());
        central.extend_from_slice(&((3_u16 << 8) | 20).to_le_bytes());
        central.extend_from_slice(&20_u16.to_le_bytes());
        central.extend_from_slice(&0x0800_u16.to_le_bytes());
        central.extend_from_slice(&0_u16.to_le_bytes());
        central.extend_from_slice(&0_u16.to_le_bytes());
        central.extend_from_slice(&0_u16.to_le_bytes());
        central.extend_from_slice(&crc.to_le_bytes());
        central.extend_from_slice(&size.to_le_bytes());
        central.extend_from_slice(&size.to_le_bytes());
        central.extend_from_slice(&name_len.to_le_bytes());
        central.extend_from_slice(&0_u16.to_le_bytes());
        central.extend_from_slice(&0_u16.to_le_bytes());
        central.extend_from_slice(&0_u16.to_le_bytes());
        central.extend_from_slice(&0_u16.to_le_bytes());
        central.extend_from_slice(&(0o100_644_u32 << 16).to_le_bytes());
        central.extend_from_slice(&offset.to_le_bytes());
        central.extend_from_slice(name_bytes);
        entry_count = entry_count.saturating_add(1);
    }

    let cd_offset = u32::try_from(out.len())
        .map_err(|_| ReportError::new("bundle-too-large", "archive exceeds 4 GiB"))?;
    let cd_size = u32::try_from(central.len())
        .map_err(|_| ReportError::new("bundle-too-large", "central dir exceeds 4 GiB"))?;
    out.extend_from_slice(&central);

    // End of Central Directory record (zero trailing bytes).
    out.extend_from_slice(&0x0605_4b50_u32.to_le_bytes());
    out.extend_from_slice(&0_u16.to_le_bytes());
    out.extend_from_slice(&0_u16.to_le_bytes());
    out.extend_from_slice(&entry_count.to_le_bytes());
    out.extend_from_slice(&entry_count.to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0_u16.to_le_bytes());

    if out.len() > MAX_BUNDLE_BYTES {
        return Err(ReportError::new(
            "bundle-too-large",
            format!("zip archive exceeds {MAX_BUNDLE_BYTES} bytes"),
        ));
    }
    if let Some(parent) = zip_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|err| {
                ReportError::new(
                    "io-error",
                    format!("cannot create zip parent {}: {err}", parent.display()),
                )
            })?;
        }
    }
    fs::write(zip_path, &out).map_err(|err| {
        ReportError::new(
            "io-error",
            format!("cannot write zip {}: {err}", zip_path.display()),
        )
    })
}

fn crc32_ieee(bytes: &[u8]) -> u32 {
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

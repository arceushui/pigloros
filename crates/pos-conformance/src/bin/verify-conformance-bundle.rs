#![cfg_attr(all(coverage_nightly, test), feature(coverage_attribute))]

use pos_conformance::shareable_report::{
    verify_shareable_report_dir, verify_shareable_report_zip, CheckVerdict,
    ShareableReportVerifyOptions,
};
use pos_conformance::{
    verify_archive_release_filename, verify_release_tree_independently,
    MAX_CONFORMANCE_BUNDLE_BYTES_V1,
};
use std::env;
use std::error::Error;
use std::ffi::OsString;
use std::fs::File;
use std::io::{self, Read, Write as _};
use std::path::Path;

const INITIAL_READ_CAPACITY: u64 = 65_536;

fn main() -> Result<(), Box<dyn Error>> {
    run(env::args_os())
}

fn run(mut arguments: impl Iterator<Item = OsString>) -> Result<(), Box<dyn Error>> {
    let _program = arguments.next();
    let paths = arguments.collect::<Vec<_>>();
    if paths.is_empty() {
        return Err(
            "usage: verify-conformance-bundle <archive>... | --shareable-report <dir-or-zip> \
             [--expected-evidence-digest <hex>] [--expected-viewer-digest <hex>]"
                .into(),
        );
    }
    if paths[0] == "--shareable-report" {
        return run_shareable_report(&paths[1..]);
    }
    paths
        .iter()
        .map(|path| read_verified_archive(Path::new(path)))
        .collect::<Result<Vec<_>, _>>()
        .and_then(|archives| {
            let archive_refs = archives.iter().map(Vec::as_slice).collect::<Vec<_>>();
            verify_release_tree_independently(&archive_refs).map_err(Into::into)
        })
}

fn run_shareable_report(args: &[OsString]) -> Result<(), Box<dyn Error>> {
    let target = args
        .first()
        .ok_or("--shareable-report requires a directory or .zip path")?;
    let mut opts = ShareableReportVerifyOptions::default();
    let mut idx = 1;
    while idx < args.len() {
        match args[idx].to_str() {
            Some("--expected-evidence-digest") => {
                idx += 1;
                let hex = args
                    .get(idx)
                    .and_then(|v| v.to_str())
                    .ok_or("--expected-evidence-digest requires a 64-char hex digest")?;
                opts.expected_evidence_digest = Some(parse_hex32(hex)?);
            }
            Some("--expected-viewer-digest") => {
                idx += 1;
                let hex = args
                    .get(idx)
                    .and_then(|v| v.to_str())
                    .ok_or("--expected-viewer-digest requires a 64-char hex digest")?;
                opts.expected_viewer_digest = Some(parse_hex32(hex)?);
            }
            other => return Err(format!("unknown flag: {other:?}").into()),
        }
        idx += 1;
    }

    let path = Path::new(target);
    let meta = std::fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() {
        return Err("shareable report path cannot be a symlink".into());
    }
    let verdict = if meta.is_dir() {
        verify_shareable_report_dir(path, &opts)
    } else {
        let (file, len) = open_regular_file(path)?;
        let limit =
            u64::try_from(pos_conformance::shareable_report::zip_reader::MAX_SRB1_BUNDLE_BYTES)
                .unwrap_or(u64::MAX);
        let bytes = read_bounded(file, len, limit)?;
        verify_shareable_report_zip(&bytes, &opts)
    };
    writeln!(io::stdout(), "{}", serde_json::to_string_pretty(&verdict)?)?;
    if matches!(verdict.evidence_integrity, CheckVerdict::Fail { .. })
        || matches!(verdict.viewer_integrity, CheckVerdict::Fail { .. })
        || matches!(verdict.replay_verification, CheckVerdict::Fail { .. })
    {
        return Err("shareable report verification failed".into());
    }
    Ok(())
}

fn parse_hex32(hex: &str) -> Result<[u8; 32], Box<dyn Error>> {
    if hex.len() != 64 {
        return Err("expected 64-char hex BLAKE3 digest".into());
    }
    let mut out = [0_u8; 32];
    for (slot, pair) in out.iter_mut().zip(hex.as_bytes().chunks_exact(2)) {
        let hi = u8::from_str_radix(std::str::from_utf8(&pair[0..1])?, 16)?;
        let lo = u8::from_str_radix(std::str::from_utf8(&pair[1..2])?, 16)?;
        *slot = (hi << 4) | lo;
    }
    Ok(out)
}

fn read_verified_archive(path: &Path) -> Result<Vec<u8>, Box<dyn Error>> {
    let (file, declared_len) = open_regular_file(path)?;
    let bytes = read_bounded(file, declared_len, MAX_CONFORMANCE_BUNDLE_BYTES_V1)?;
    let filename = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or("conformance archive filename is not canonical UTF-8")?;
    verify_archive_release_filename(&bytes, filename)
        .map_err(Box::<dyn Error>::from)
        .map(|()| bytes)
}

fn open_regular_file(path: &Path) -> Result<(File, u64), Box<dyn Error>> {
    #[cfg(unix)]
    {
        use std::fs::OpenOptions;
        use std::os::unix::fs::OpenOptionsExt;

        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW)
            .open(path)?;
        let metadata = file.metadata()?;
        if !metadata.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "conformance bundle path is not a regular file",
            )
            .into());
        }
        Ok((file, metadata.len()))
    }

    #[cfg(not(unix))]
    {
        let _ = path;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "regular-file conformance verification is unsupported on this platform",
        )
        .into())
    }
}

fn read_bounded(
    reader: impl Read,
    declared_len: u64,
    limit: u64,
) -> Result<Vec<u8>, Box<dyn Error>> {
    if declared_len > limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "conformance bundle archive exceeds the public size limit",
        )
        .into());
    }
    let initial_capacity =
        usize::try_from(declared_len.min(INITIAL_READ_CAPACITY)).unwrap_or(usize::MAX);
    let mut bytes = Vec::with_capacity(initial_capacity);
    reader
        .take(limit.saturating_add(1))
        .read_to_end(&mut bytes)?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "conformance bundle archive exceeds the public size limit",
        )
        .into());
    }
    Ok(bytes)
}

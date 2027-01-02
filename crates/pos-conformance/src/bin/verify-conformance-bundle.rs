#![cfg_attr(all(coverage_nightly, test), feature(coverage_attribute))]

use pos_conformance::shareable_report::zip_reader::MAX_SRB1_BUNDLE_BYTES_U64;
use pos_conformance::shareable_report::{
    verify_shareable_report_dir, verify_shareable_report_zip, CheckVerdict,
    ShareableReportVerifyOptions,
};
use pos_conformance::{
    decode_hex_digest, verify_archive_release_filename, verify_release_tree_independently,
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
                opts.expected_evidence_digest = Some(parse_flag_digest(
                    args.get(idx),
                    "--expected-evidence-digest",
                )?);
            }
            Some("--expected-viewer-digest") => {
                idx += 1;
                opts.expected_viewer_digest = Some(parse_flag_digest(
                    args.get(idx),
                    "--expected-viewer-digest",
                )?);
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
        let bytes = read_bounded(file, len, MAX_SRB1_BUNDLE_BYTES_U64)?;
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

fn parse_flag_digest(arg: Option<&OsString>, flag: &str) -> Result<[u8; 32], Box<dyn Error>> {
    arg.and_then(|v| v.to_str())
        .and_then(decode_hex_digest)
        .ok_or_else(|| format!("{flag} requires a 64-char lowercase hex digest").into())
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

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::{parse_flag_digest, run};
    use ciborium::value::Value as CborValue;
    use std::ffi::OsString;
    use std::fs;
    use std::path::{Path, PathBuf};

    fn os(s: &str) -> OsString {
        OsString::from(s)
    }

    fn encode_cbor(val: &CborValue) -> Vec<u8> {
        let mut buf = Vec::new();
        assert!(ciborium::into_writer(val, &mut buf).is_ok());
        buf
    }

    fn hash_with_domain(domain: &[u8], parts: &[&[u8]]) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(domain);
        for part in parts {
            hasher.update(part);
        }
        *hasher.finalize().as_bytes()
    }

    fn write_minimal_srb1_dir(dir: &Path) {
        let mode_profiles = CborValue::Array(vec![CborValue::Array(vec![
            CborValue::Text("gateway-mode-local-v1".into()),
            CborValue::Bytes(vec![0xaa; 32]),
            CborValue::Integer(1.into()),
        ])]);
        let exec_profile = CborValue::Array(vec![
            CborValue::Integer(0.into()),
            CborValue::Text("not-installed".into()),
        ]);
        let preview_bytes = encode_cbor(&CborValue::Array(vec![
            CborValue::Text("SRP1".into()),
            CborValue::Integer(1.into()),
            CborValue::Bytes(vec![0; 16]),
            mode_profiles.clone(),
            exec_profile.clone(),
            CborValue::Integer(0.into()),
            CborValue::Integer(0.into()),
            CborValue::Bool(false),
            CborValue::Map(vec![]),
            CborValue::Map(vec![]),
            CborValue::Null,
        ]));
        let tl_rel = "evidence/timelines/00000000000000000000000000.cbor";
        let tl_bytes = encode_cbor(&CborValue::Array(vec![
            CborValue::Text("SRT1".into()),
            CborValue::Integer(1.into()),
            CborValue::Bytes(vec![0; 16]),
            CborValue::Integer(0.into()),
            CborValue::Array(vec![]),
        ]));
        let viewer_bytes = b"<!DOCTYPE html><html></html>";
        let viewer_digest =
            hash_with_domain(b"PiglorOS.ShareableReportViewer.v1\0", &[viewer_bytes]);
        let member_row = |rel: &str, bytes: &[u8]| {
            let digest = hash_with_domain(
                b"PiglorOS.ShareableReportMember.v1\0",
                &[rel.as_bytes(), b"\0", bytes],
            );
            let len = u64::try_from(bytes.len()).unwrap_or(0);
            CborValue::Array(vec![
                CborValue::Text(rel.into()),
                CborValue::Text("application/cbor".into()),
                CborValue::Integer(0.into()),
                CborValue::Bytes(digest.to_vec()),
                CborValue::Integer(len.into()),
            ])
        };
        let index_bytes = encode_cbor(&CborValue::Array(vec![
            CborValue::Text("SRB1".into()),
            CborValue::Integer(1.into()),
            CborValue::Bytes(vec![0; 16]),
            CborValue::Bytes(vec![0; 16]),
            mode_profiles,
            exec_profile,
            CborValue::Integer(0.into()),
            CborValue::Integer(0.into()),
            CborValue::Array(vec![CborValue::Array(vec![
                CborValue::Bytes(vec![0; 16]),
                CborValue::Integer(0.into()),
                CborValue::Integer(0.into()),
            ])]),
            CborValue::Array(vec![
                member_row("evidence/preview-closure.cbor", &preview_bytes),
                member_row(tl_rel, &tl_bytes),
            ]),
            CborValue::Array(vec![
                CborValue::Text("viewer/report.html".into()),
                CborValue::Bytes(viewer_digest.to_vec()),
                CborValue::Integer(u64::try_from(viewer_bytes.len()).unwrap_or(0).into()),
            ]),
        ]));
        assert!(fs::create_dir_all(dir.join("evidence/timelines")).is_ok());
        assert!(fs::create_dir_all(dir.join("viewer")).is_ok());
        assert!(fs::write(dir.join("bundle-index.cbor"), index_bytes).is_ok());
        assert!(fs::write(dir.join("evidence/preview-closure.cbor"), preview_bytes).is_ok());
        assert!(fs::write(dir.join(tl_rel), tl_bytes).is_ok());
        assert!(fs::write(dir.join("viewer/report.html"), viewer_bytes).is_ok());
    }

    #[test]
    fn shareable_report_cli_valid_dir_and_viewer_mismatch() {
        let base =
            std::env::temp_dir().join(format!("pos-verify-cli-srb1-valid-{}", std::process::id()));
        drop(fs::remove_dir_all(&base));
        write_minimal_srb1_dir(&base);

        // Valid SRB1 directory passes with exit-ok.
        assert!(run([
            os("bin"),
            os("--shareable-report"),
            base.as_os_str().to_os_string(),
        ]
        .into_iter())
        .is_ok());

        // Mismatched --expected-viewer-digest triggers viewer_integrity Fail.
        let wrong_hex = "0".repeat(64);
        assert!(run([
            os("bin"),
            os("--shareable-report"),
            base.as_os_str().to_os_string(),
            os("--expected-viewer-digest"),
            os(&wrong_hex),
        ]
        .into_iter())
        .is_err());

        drop(fs::remove_dir_all(&base));
    }

    #[test]
    fn shareable_report_cli_flags_and_error_paths() {
        // Missing target path.
        assert!(run([os("bin"), os("--shareable-report")].into_iter()).is_err());

        // parse_flag_digest accepts 64 lowercase hex chars and rejects bad input.
        let zero_hex = "0".repeat(64);
        assert_eq!(
            parse_flag_digest(Some(&os(&zero_hex)), "--f").ok(),
            Some([0; 32])
        );
        assert!(parse_flag_digest(None, "--f").is_err());
        assert!(parse_flag_digest(Some(&os("not-hex")), "--f").is_err());

        let base = std::env::temp_dir().join(format!("pos-verify-cli-srb1-{}", std::process::id()));
        drop(fs::remove_dir_all(&base));
        assert!(fs::create_dir_all(&base).is_ok());

        // Unknown flag rejected.
        assert!(run([
            os("bin"),
            os("--shareable-report"),
            base.as_os_str().to_os_string(),
            os("--unknown-flag"),
        ]
        .into_iter())
        .is_err());

        // Directory with missing bundle-index fails verification cleanly (covers dir branch + flags).
        assert!(run([
            os("bin"),
            os("--shareable-report"),
            base.as_os_str().to_os_string(),
            os("--expected-evidence-digest"),
            os(&zero_hex),
            os("--expected-viewer-digest"),
            os(&zero_hex),
        ]
        .into_iter())
        .is_err());

        // Regular file (.zip) fails verification cleanly (covers file branch).
        let zip_path: PathBuf = base.join("bad.zip");
        assert!(fs::write(&zip_path, b"not-a-zip").is_ok());
        assert!(run([
            os("bin"),
            os("--shareable-report"),
            zip_path.as_os_str().to_os_string(),
        ]
        .into_iter())
        .is_err());

        // Symlink target rejected.
        #[cfg(unix)]
        {
            let link_path = base.join("link.zip");
            assert!(std::os::unix::fs::symlink(&zip_path, &link_path).is_ok());
            assert!(run([
                os("bin"),
                os("--shareable-report"),
                link_path.as_os_str().to_os_string(),
            ]
            .into_iter())
            .is_err());
        }

        drop(fs::remove_dir_all(&base));
    }
}

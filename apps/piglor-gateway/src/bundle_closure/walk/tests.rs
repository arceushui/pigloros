use std::{
    io,
    os::unix::fs::{symlink, PermissionsExt as _},
    path::PathBuf,
};

use rustix::fs::{mknodat, FileType, Mode, CWD};
use tempfile::TempDir;

use super::*;

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// The listed files of the test closure, in the manifest's order.
const FILES: [(&str, &str); 3] = [
    ("LICENSES/a.txt", "licence"),
    ("contract/openapi.json", "{}\n"),
    ("sbom.cdx.json", "components"),
];
const NOT_OPENED: &str = "is missing or does not open without a link";
const LINK_OR_SPECIAL: &str = "is a link or a special file";

fn entry(path: &str, digest: &str, size: u64) -> String {
    format!(r#"{{"blake3":"{digest}","path":"{path}","size":{size}}}"#)
}

fn record(version: &str, files: &[String]) -> String {
    format!(
        "{{\"bundle_version\":\"{version}\",\"files\":[{}],\"format_version\":1,\
         \"mode_profile_id\":\"gateway-mode-air-gapped-v1\"}}\n",
        files.join(",")
    )
}

/// The manifest that lists exactly [`FILES`].
fn manifest() -> String {
    let files = FILES.map(|(path, text)| {
        let digest = blake3::hash(text.as_bytes()).to_hex();
        entry(path, &digest, text.len() as u64)
    });
    record("1.2.3", &files)
}

/// A scratch directory whose `closure` folder is a valid closure.
fn closure() -> io::Result<(TempDir, PathBuf)> {
    let directory = tempfile::tempdir()?;
    let root = directory.path().join("closure");
    for (path, text) in FILES.into_iter().chain([(MANIFEST_NAME, &*manifest())]) {
        let file = root.join(path);
        fs::create_dir_all(file.parent().unwrap_or(&root))?;
        fs::write(file, text)?;
    }
    Ok((directory, root))
}

#[test]
fn a_verified_closure_keeps_its_digests_and_its_version() -> TestResult {
    let (directory, root) = closure()?;
    let expected = VerifiedBundleClosureV1 {
        manifest_digest: *blake3::hash(manifest().as_bytes()).as_bytes(),
        bundle_version: "1.2.3".to_owned(),
        member_digests: FILES
            .iter()
            .map(|(_, text)| *blake3::hash(text.as_bytes()).as_bytes())
            .collect(),
    };
    assert_eq!(verify(&root), Ok(expected.clone()));
    // Only the folder's own path may go through a link.
    let linked = directory.path().join("linked");
    symlink(&root, &linked)?;
    assert_eq!(verify(&linked), Ok(expected));
    Ok(())
}

#[test]
fn a_path_that_is_no_folder_is_refused() -> TestResult {
    let (directory, root) = closure()?;
    for path in [root.join(MANIFEST_NAME), directory.path().join("absent")] {
        let name = path.display().to_string();
        assert_eq!(
            verify(&path),
            Err(refused(name, "is not a folder that opens"))
        );
    }
    Ok(())
}

/// Replace `path` by a named pipe, which nothing ever writes to.
fn pipe(path: &Path) -> io::Result<()> {
    fs::remove_file(path)?;
    mknodat(CWD, path, FileType::Fifo, Mode::RUSR | Mode::WUSR, 0).map_err(io::Error::from)
}

/// Move `path` out of the closure and leave a link to it.
fn link_out(root: &Path, path: &str) -> io::Result<()> {
    let outside = root.with_file_name("outside");
    fs::rename(root.join(path), &outside)?;
    symlink(outside, root.join(path))
}

fn mode(path: &Path, mode: u32) -> io::Result<()> {
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
}

type Change = fn(&Path) -> io::Result<()>;

#[test]
fn every_difference_from_the_manifest_names_the_file() -> TestResult {
    let cases: [(Change, &str, &str); 17] = [
        (
            |root| fs::remove_file(root.join(MANIFEST_NAME)),
            MANIFEST_NAME,
            NOT_OPENED,
        ),
        (
            |root| link_out(root, MANIFEST_NAME),
            MANIFEST_NAME,
            NOT_OPENED,
        ),
        (
            |root| pipe(&root.join(MANIFEST_NAME)),
            MANIFEST_NAME,
            "is not a regular file",
        ),
        (
            |root| fs::hard_link(root.join(MANIFEST_NAME), root.with_file_name("twin")),
            MANIFEST_NAME,
            "has a second hard link",
        ),
        (
            |root| fs::remove_file(root.join("sbom.cdx.json")),
            "sbom.cdx.json",
            NOT_OPENED,
        ),
        (
            |root| mode(&root.join("sbom.cdx.json"), 0o000),
            "sbom.cdx.json",
            NOT_OPENED,
        ),
        (
            |root| fs::hard_link(root.join("sbom.cdx.json"), root.with_file_name("twin")),
            "sbom.cdx.json",
            "has a second hard link",
        ),
        (
            |root| fs::write(root.join("sbom.cdx.json"), "components!"),
            "sbom.cdx.json",
            "has another size than listed",
        ),
        (
            |root| fs::write(root.join("sbom.cdx.json"), "component"),
            "sbom.cdx.json",
            "has another size than listed",
        ),
        (
            |root| fs::write(root.join("sbom.cdx.json"), "Components"),
            "sbom.cdx.json",
            "has another BLAKE3 than listed",
        ),
        (
            |root| fs::write(root.join("contract/extra"), ""),
            "contract/extra",
            "is not listed",
        ),
        (
            |root| fs::create_dir(root.join("contract/empty")),
            "contract/empty",
            "is a folder without a listed file",
        ),
        (
            |root| link_out(root, "sbom.cdx.json"),
            "sbom.cdx.json",
            LINK_OR_SPECIAL,
        ),
        (
            |root| link_out(root, "contract"),
            "contract",
            LINK_OR_SPECIAL,
        ),
        (
            |root| pipe(&root.join("sbom.cdx.json")),
            "sbom.cdx.json",
            LINK_OR_SPECIAL,
        ),
        // The folder does not open.
        (
            |root| mode(&root.join("contract"), 0o000),
            "contract/",
            "cannot be read",
        ),
        // The folder opens, but its names cannot be read.
        (
            |root| mode(&root.join("contract"), 0o400),
            "contract/",
            "cannot be read",
        ),
    ];
    for (change, path, reason) in cases {
        let (_directory, root) = closure()?;
        change(&root)?;
        assert_eq!(verify(&root), Err(refused(path, reason)));
        if root.join("contract").is_dir() {
            mode(&root.join("contract"), 0o700)?;
        }
    }
    Ok(())
}

#[test]
fn the_manifest_is_read_no_further_than_one_byte_past_its_limit() -> TestResult {
    for (length, reason) in [
        (MAX_MANIFEST_BYTES, "is not a manifest record"),
        (MAX_MANIFEST_BYTES + 1, "is larger than 1 MiB"),
        (MAX_MANIFEST_BYTES + 2, "is larger than 1 MiB"),
    ] {
        let (_directory, root) = closure()?;
        fs::write(root.join(MANIFEST_NAME), vec![b' '; length])?;
        assert_eq!(verify(&root), Err(refused(MANIFEST_NAME, reason)));
    }
    Ok(())
}

#[test]
fn a_manifest_that_cannot_be_read_says_so() -> TestResult {
    let (_directory, root) = closure()?;
    // A folder opens as a file, but reading it fails.
    let unreadable = fs::File::open(root)?;
    assert_eq!(
        manifest_bytes(unreadable),
        Err(refused(MANIFEST_NAME, "cannot be read"))
    );
    Ok(())
}

fn reason_of(text: &str) -> Option<&'static str> {
    parse_manifest(text.as_bytes())
        .err()
        .map(|error| error.reason)
}

/// A manifest that lists `paths`, each as an empty file.
fn listing(paths: &[&str]) -> String {
    let digest = "0".repeat(64);
    let files: Vec<_> = paths.iter().map(|path| entry(path, &digest, 0)).collect();
    record("1.0.0", &files)
}

#[test]
fn a_manifest_has_one_byte_form() {
    let valid = listing(&["a"]);
    assert_eq!(reason_of(&valid), None);
    let canonical = Some("is not in its canonical byte form");
    let unread = Some("is not a manifest record");
    for (from, to, reason) in [
        ("{\"bundle", "{ \"bundle", canonical),
        ("}\n", "}", canonical),
        ("}\n", "}\n\n", canonical),
        ("\"size\":0", "\"size\":0 ", canonical),
        ("\"path\":\"a\"", "\"path\":\"\\u0061\"", canonical),
        (
            "\"format_version\":1,\"mode_profile_id\":\"gateway-mode-air-gapped-v1\"",
            "\"mode_profile_id\":\"gateway-mode-air-gapped-v1\",\"format_version\":1",
            canonical,
        ),
        ("\"size\":0", "\"size\":0,\"size\":0", unread),
        ("\"size\":0", "\"size\":0,\"mode\":0", unread),
        ("\"size\":0", "\"size\":-1", unread),
        ("{\"bundle", "{\"extra\":1,\"bundle", unread),
        (
            "\"format_version\":1",
            "\"format_version\":2",
            Some("has an unknown format_version"),
        ),
        (
            "air-gapped-v1",
            "local-v1",
            Some("does not name the Air-Gapped mode profile"),
        ),
    ] {
        assert!(valid.contains(from), "{from}");
        assert_eq!(reason_of(&valid.replacen(from, to, 1)), reason, "{to}");
    }
}

#[test]
fn a_bundle_version_is_three_short_numbers() {
    let files = [entry("a", &"0".repeat(64), 0)];
    for version in ["0.0.0", "1.20.3", "999999999.0.0"] {
        assert_eq!(reason_of(&record(version, &files)), None, "{version}");
    }
    for version in [
        "",
        "1.0",
        "1.0.0.0",
        "1..0",
        "01.0.0",
        "1.00.0",
        "1.0.a",
        "1.0.0-rc1",
        "1000000000.0.0",
    ] {
        let reason = Some("has an invalid bundle_version");
        assert_eq!(reason_of(&record(version, &files)), reason, "{version}");
    }
}

#[test]
fn a_manifest_lists_between_one_and_2048_files_in_order() {
    let count = Some("lists no file or more than 2048");
    let names: Vec<_> = (0..=MAX_FILES)
        .map(|index| format!("f{index:05}"))
        .collect();
    let names: Vec<_> = names.iter().map(String::as_str).collect();
    assert_eq!(reason_of(&listing(&[])), count);
    assert_eq!(reason_of(&listing(&names[..MAX_FILES])), None);
    assert_eq!(reason_of(&listing(&names)), count);
    let order = Some("does not list its paths in strictly ascending order");
    assert_eq!(reason_of(&listing(&["b", "a"])), order);
    assert_eq!(reason_of(&listing(&["a", "a"])), order);
    // The order is that of the bytes.
    assert_eq!(reason_of(&listing(&["B", "a"])), None);
}

#[test]
fn a_manifest_lists_only_plain_paths() {
    let longest = "a".repeat(MAX_PATH_BYTES);
    for path in ["a", "A-z_0.9/..a/b..", "a/manifest.json", longest.as_str()] {
        assert_eq!(reason_of(&listing(&[path])), None, "{path}");
    }
    let too_long = "a".repeat(MAX_PATH_BYTES + 1);
    for path in [
        "",
        "/a",
        "a/",
        "a//b",
        ".",
        "a/./b",
        "..",
        "a/../b",
        "a~b",
        "a b",
        MANIFEST_NAME,
        too_long.as_str(),
    ] {
        let reason = Some("lists a path it may not list");
        assert_eq!(reason_of(&listing(&[path])), reason, "{path}");
    }
}

#[test]
fn a_manifest_lists_lower_case_digests_and_at_most_256_mib() {
    let digest = "af".repeat(32);
    let of = |digest: &str, sizes: [u64; 2]| {
        let files = [entry("a", digest, sizes[0]), entry("b", digest, sizes[1])];
        reason_of(&record("1.0.0", &files))
    };
    assert_eq!(of(&digest, [1, 2]), None);
    let bad = Some("lists a digest that is not 64 lower-case hex digits");
    for wrong in [
        digest.to_uppercase(),
        digest[1..].to_owned(),
        "ag".repeat(32),
    ] {
        assert_eq!(of(&wrong, [1, 2]), bad, "{wrong}");
    }
    let large = Some("lists more than 256 MiB");
    assert_eq!(of(&digest, [MAX_TOTAL_BYTES - 1, 1]), None);
    assert_eq!(of(&digest, [MAX_TOTAL_BYTES, 1]), large);
    assert_eq!(of(&digest, [u64::MAX, u64::MAX]), large);
}

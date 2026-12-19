#![cfg(target_os = "linux")]

//! Public-interface tests for the descriptor-relative atomic tree writer.

use pos_conformance::atomic_tree_publication::{
    publish_tree_v1, AtomicPublicationErrorV1, AtomicTreeParentV1, TreeFileV1,
};
use std::error::Error;
use std::ffi::OsStr;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{symlink, DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

type TestResult = Result<(), Box<dyn Error>>;

static SEQUENCE: AtomicUsize = AtomicUsize::new(0);

struct Sandbox {
    root: PathBuf,
}

impl Sandbox {
    fn new() -> Result<Self, Box<dyn Error>> {
        let root = std::env::temp_dir().join(format!(
            "pigloros-atomic-tree-{}-{}",
            std::process::id(),
            SEQUENCE.fetch_add(1, Ordering::Relaxed)
        ));
        fs::DirBuilder::new().mode(0o700).create(&root)?;
        Ok(Self { root })
    }

    fn destination(&self) -> PathBuf {
        self.root.join("out")
    }

    fn entries(&self) -> Result<Vec<String>, Box<dyn Error>> {
        let mut names = fs::read_dir(&self.root)?
            .map(|entry| entry.map(|entry| entry.file_name().to_string_lossy().into_owned()))
            .collect::<Result<Vec<_>, _>>()?;
        names.sort();
        Ok(names)
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        drop(fs::set_permissions(
            &self.root,
            fs::Permissions::from_mode(0o700),
        ));
        drop(fs::remove_dir_all(&self.root));
    }
}

fn file<'a>(relative_path: &'a str, bytes: &'a [u8]) -> TreeFileV1<'a> {
    TreeFileV1 {
        relative_path: Path::new(relative_path),
        bytes,
    }
}

fn publish(destination: &Path, files: &[TreeFileV1<'_>]) -> Result<(), AtomicPublicationErrorV1> {
    AtomicTreeParentV1::open(destination).and_then(|parent| publish_tree_v1(parent, files))
}

#[test]
fn a_nested_tree_is_published_and_reads_back() -> TestResult {
    let sandbox = Sandbox::new()?;
    publish(
        &sandbox.destination(),
        &[
            file("top.txt", b"top"),
            file("a/b/deep.bin", &[0, 1, 2, 255]),
            file("a/sibling.txt", b""),
        ],
    )?;
    let out = sandbox.destination();
    assert_eq!(fs::read(out.join("top.txt"))?, b"top");
    assert_eq!(fs::read(out.join("a/b/deep.bin"))?, [0, 1, 2, 255]);
    assert_eq!(fs::read(out.join("a/sibling.txt"))?, b"");
    assert_eq!(sandbox.entries()?, ["out"]);
    Ok(())
}

#[test]
fn an_empty_tree_publishes_an_empty_directory() -> TestResult {
    let sandbox = Sandbox::new()?;
    publish(&sandbox.destination(), &[])?;
    assert_eq!(fs::read_dir(sandbox.destination())?.count(), 0);
    assert_eq!(sandbox.entries()?, ["out"]);
    Ok(())
}

#[test]
fn a_symlinked_parent_is_refused() -> TestResult {
    let sandbox = Sandbox::new()?;
    let real = sandbox.root.join("real");
    fs::DirBuilder::new().mode(0o700).create(&real)?;
    let link = sandbox.root.join("link");
    symlink(&real, &link)?;
    let error = AtomicTreeParentV1::open(&link.join("out")).err();
    assert_eq!(error, Some(AtomicPublicationErrorV1::SymlinkDetected));
    assert_eq!(fs::read_dir(&real)?.count(), 0);
    Ok(())
}

#[test]
fn a_parent_that_is_missing_or_not_a_directory_is_untrusted() -> TestResult {
    let sandbox = Sandbox::new()?;
    let regular = sandbox.root.join("regular");
    fs::write(&regular, b"x")?;
    for parent in [sandbox.root.join("missing"), regular] {
        let error = AtomicTreeParentV1::open(&parent.join("out")).err();
        assert_eq!(error, Some(AtomicPublicationErrorV1::UntrustedDirectory));
    }
    Ok(())
}

#[test]
fn a_parent_writable_by_others_without_the_sticky_bit_is_untrusted() -> TestResult {
    let sandbox = Sandbox::new()?;
    fs::set_permissions(&sandbox.root, fs::Permissions::from_mode(0o770))?;
    let error = AtomicTreeParentV1::open(&sandbox.destination()).err();
    assert_eq!(error, Some(AtomicPublicationErrorV1::UntrustedDirectory));
    fs::set_permissions(&sandbox.root, fs::Permissions::from_mode(0o707))?;
    let error = AtomicTreeParentV1::open(&sandbox.destination()).err();
    assert_eq!(error, Some(AtomicPublicationErrorV1::UntrustedDirectory));
    assert_eq!(fs::read_dir(&sandbox.root)?.count(), 0);
    Ok(())
}

#[test]
fn a_sticky_parent_writable_by_others_is_trusted() -> TestResult {
    let sandbox = Sandbox::new()?;
    fs::set_permissions(&sandbox.root, fs::Permissions::from_mode(0o1777))?;
    publish(&sandbox.destination(), &[file("a.txt", b"a")])?;
    assert_eq!(fs::read(sandbox.destination().join("a.txt"))?, b"a");
    Ok(())
}

#[test]
fn a_parent_that_loses_its_trust_after_opening_is_refused_and_untouched() -> TestResult {
    let sandbox = Sandbox::new()?;
    let parent = AtomicTreeParentV1::open(&sandbox.destination())?;
    fs::set_permissions(&sandbox.root, fs::Permissions::from_mode(0o777))?;
    let error = publish_tree_v1(parent, &[file("a.txt", b"a")]).err();
    assert_eq!(error, Some(AtomicPublicationErrorV1::UntrustedDirectory));
    assert_eq!(fs::read_dir(&sandbox.root)?.count(), 0);
    Ok(())
}

#[test]
fn a_parent_the_owner_cannot_write_is_untrusted() -> TestResult {
    let sandbox = Sandbox::new()?;
    fs::set_permissions(&sandbox.root, fs::Permissions::from_mode(0o500))?;
    let error = AtomicTreeParentV1::open(&sandbox.destination()).err();
    assert_eq!(error, Some(AtomicPublicationErrorV1::UntrustedDirectory));
    Ok(())
}

#[test]
fn an_existing_destination_is_refused_and_left_untouched() -> TestResult {
    let sandbox = Sandbox::new()?;
    let out = sandbox.destination();
    fs::create_dir(&out)?;
    fs::write(out.join("keep.txt"), b"keep")?;
    let error = publish(&out, &[file("new.txt", b"new")]).err();
    assert_eq!(error, Some(AtomicPublicationErrorV1::DestinationExists));
    assert_eq!(fs::read(out.join("keep.txt"))?, b"keep");
    assert!(!out.join("new.txt").exists());
    assert_eq!(sandbox.entries()?, ["out"]);
    Ok(())
}

#[test]
fn a_destination_without_a_final_component_is_refused() {
    for destination in [
        Path::new("/"),
        Path::new(OsStr::from_bytes(b"/tmp/with\0nul")),
    ] {
        assert_eq!(
            AtomicTreeParentV1::open(destination).err(),
            Some(AtomicPublicationErrorV1::InvalidDestination)
        );
    }
}

#[test]
fn a_relative_path_without_plain_names_is_refused_before_staging() -> TestResult {
    let sandbox = Sandbox::new()?;
    for path in ["", "../escape", "a/../b", "/absolute", "./dot"] {
        let error = publish(
            &sandbox.destination(),
            &[file("ok.txt", b"ok"), file(path, b"x")],
        )
        .err();
        assert_eq!(
            error,
            Some(AtomicPublicationErrorV1::InvalidRelativePath),
            "{path:?}"
        );
        assert_eq!(sandbox.entries()?, Vec::<String>::new());
    }
    Ok(())
}

#[test]
fn a_failed_write_removes_the_staging_directory() -> TestResult {
    let sandbox = Sandbox::new()?;
    let cases: [&[TreeFileV1<'_>]; 3] = [
        &[file("dup.txt", b"one"), file("dup.txt", b"two")],
        &[file("a", b"file"), file("a/b", b"inside a file")],
        &[
            file("nested/dup.txt", b"one"),
            file("nested/dup.txt", b"two"),
        ],
    ];
    for files in cases {
        let error = publish(&sandbox.destination(), files).err();
        assert_eq!(error, Some(AtomicPublicationErrorV1::UntrustedDirectory));
        assert_eq!(sandbox.entries()?, Vec::<String>::new());
    }
    Ok(())
}

#[test]
fn a_name_the_kernel_rejects_is_unsupported_and_cleans_up() -> TestResult {
    let sandbox = Sandbox::new()?;
    let name = Path::new(OsStr::from_bytes(b"bad\0name"));
    let error = publish(
        &sandbox.destination(),
        &[
            file("fine.txt", b"fine"),
            TreeFileV1 {
                relative_path: name,
                bytes: b"x",
            },
        ],
    )
    .err();
    assert_eq!(error, Some(AtomicPublicationErrorV1::Unsupported));
    assert_eq!(sandbox.entries()?, Vec::<String>::new());
    Ok(())
}

#[test]
fn error_messages_are_stable() {
    let messages = [
        (
            AtomicPublicationErrorV1::DestinationExists,
            "destination already exists",
        ),
        (
            AtomicPublicationErrorV1::UntrustedDirectory,
            "untrusted output directory",
        ),
        (
            AtomicPublicationErrorV1::SymlinkDetected,
            "symbolic link detected in output path",
        ),
        (
            AtomicPublicationErrorV1::Unsupported,
            "atomic publication is unsupported",
        ),
        (
            AtomicPublicationErrorV1::DurabilitySyncFailed,
            "durability synchronization failed",
        ),
        (
            AtomicPublicationErrorV1::ContentMismatch,
            "staged content mismatch",
        ),
        (
            AtomicPublicationErrorV1::InvalidRelativePath,
            "invalid relative path",
        ),
        (
            AtomicPublicationErrorV1::InvalidDestination,
            "invalid destination",
        ),
    ];
    for (error, message) in messages {
        assert_eq!(error.to_string(), message);
    }
}

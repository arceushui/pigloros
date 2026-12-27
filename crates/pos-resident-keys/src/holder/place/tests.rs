//! Telling file systems apart, and the space for a copy.

use std::fs::{self as std_fs, Permissions};
use std::os::unix::fs::PermissionsExt as _;

use super::*;

type TestResult = std::result::Result<(), Box<dyn std::error::Error>>;

const EXT4_SUPER_MAGIC: FsWord = 0xEF53;

fn on(device: u64, kind: FsWord, source: &str) -> Option<FileSystem> {
    pool(kind, Some(source)).map(|pool| FileSystem { device, pool })
}

fn same(one: Option<FileSystem>, other: Option<FileSystem>) -> Option<bool> {
    one.zip(other).map(|(one, other)| one.same(&other))
}

#[test]
fn equal_device_numbers_are_one_file_system() {
    let ext4 = |device, source| on(device, EXT4_SUPER_MAGIC, source);
    assert_eq!(same(ext4(1, "a"), ext4(1, "b")), Some(true));
    assert_eq!(same(ext4(1, "a"), ext4(2, "a")), Some(false));
}

#[test]
fn btrfs_subvolumes_of_one_source_are_one_file_system() {
    let btrfs = |device, source| on(device, BTRFS_SUPER_MAGIC, source);
    assert_eq!(same(btrfs(1, "/dev/sda"), btrfs(2, "/dev/sda")), Some(true));
    assert_eq!(
        same(btrfs(1, "/dev/sda"), btrfs(2, "/dev/sdb")),
        Some(false)
    );
}

#[test]
fn zfs_datasets_of_one_pool_are_one_file_system() {
    let zfs = |device, source| on(device, ZFS_SUPER_MAGIC, source);
    assert_eq!(same(zfs(1, "tank/a"), zfs(2, "tank/b")), Some(true));
    assert_eq!(same(zfs(1, "tank"), zfs(2, "other")), Some(false));
    let btrfs = on(2, BTRFS_SUPER_MAGIC, "tank");
    assert_eq!(same(zfs(1, "tank"), btrfs), Some(false));
}

#[test]
fn a_pool_without_a_known_source_is_unknown() {
    assert_eq!(pool(BTRFS_SUPER_MAGIC, None), None);
    assert_eq!(pool(ZFS_SUPER_MAGIC, None), None);
    assert_eq!(pool(EXT4_SUPER_MAGIC, None), Some(Pool::Own));
}

#[test]
fn the_mount_table_names_the_source_of_a_mount_id() {
    let mount_source = |table, mount_id| mount_line(table, mount_id).map(|(_, source)| source);
    let table = "22 1 8:1 / / rw shared:1 - ext4 /dev/sda1 rw\n\
                 36 22 0:31 /@ /data rw,noatime - btrfs /dev/sdb rw\n\
                 a line without the separator";
    assert_eq!(mount_source(table, 36), Some("/dev/sdb"));
    assert_eq!(mount_source(table, 22), Some("/dev/sda1"));
    assert_eq!(mount_source(table, 3), None);
    assert_eq!(mount_line(table, 36), Some(("/data", "/dev/sdb")));
    assert_eq!(mount_line(table, 22), Some(("/", "/dev/sda1")));
}

#[test]
fn the_names_of_a_mount_are_told_without_the_tables_escapes() {
    let table = r"36 22 8:1 / /mnt/my\040disk\011a\012b rw - ext4 LABEL=my\040disk\134040 rw";
    assert_eq!(
        named_mount(table, 36),
        Some(ResidentPlaceMountV1 {
            source: "LABEL=my disk\\040".to_owned(),
            mount_point: "/mnt/my disk\ta\nb".to_owned(),
        })
    );
    assert_eq!(named_mount(table, 22), None);
}

#[test]
fn a_name_that_is_not_utf8_hides_no_other_mount() {
    let table = table_text(
        b"22 1 8:1 / /mnt/\xff rw - ext4 /dev/sda1 rw\n\
          36 22 0:31 / /data rw - btrfs /dev/sdb rw\n",
    );
    assert_eq!(mount_line(&table, 36), Some(("/data", "/dev/sdb")));
}

#[test]
fn a_directory_has_the_source_of_its_mount() -> TestResult {
    let directory = tempfile::tempdir()?;
    let open = files::open_directory(directory.path())?;
    let pooled = file_system(&open, BTRFS_SUPER_MAGIC).ok_or("unknown")?;
    assert!(matches!(&pooled.pool, Pool::Btrfs(source) if !source.is_empty()));
    let plain = typed(&open).ok_or("unknown")?;
    assert!(plain.same(&pooled));
    assert!(file_system_at(&directory.path().join("missing")).is_none());
    // The mount table names the source of the process file system.
    let processes = files::open_directory(Path::new("/proc"))?;
    assert_eq!(source_of(&processes).as_deref(), Some("proc"));
    Ok(())
}

#[test]
fn a_directory_that_cant_be_read_has_a_file_system() -> TestResult {
    let directory = tempfile::tempdir()?;
    let set_mode = |mode| std_fs::set_permissions(directory.path(), Permissions::from_mode(mode));
    let readable = file_system_at(directory.path());
    set_mode(0o000)?;
    let unreadable = file_system_at(directory.path());
    set_mode(0o700)?;
    assert_eq!(same(readable, unreadable), Some(true));
    Ok(())
}

#[test]
fn space_is_enough_from_the_wanted_bytes_on() {
    assert!(has_space(2, 4096, 8192));
    assert!(!has_space(2, 4096, 8193));
    assert!(has_space(u64::MAX, 4096, u64::MAX));
}

#[test]
fn a_place_that_cant_be_compared_is_shared() -> TestResult {
    let directory = tempfile::tempdir_in("/dev/shm")?;
    std_fs::set_permissions(directory.path(), Permissions::from_mode(0o700))?;
    let mut place = Place {
        path: directory.path().to_path_buf(),
        elsewhere: vec![PathBuf::from("/")],
        names: Names::of(pos_core::ResidentHolderV1::Gateway),
    };
    let open = place.open()?;
    assert!(place.usable(&open));
    place.elsewhere.push(directory.path().join("missing"));
    assert!(!place.usable(&open));
    Ok(())
}

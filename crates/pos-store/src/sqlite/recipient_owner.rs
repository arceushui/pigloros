//! Durable local ownership of role-4 recipient key material.

use std::{
    collections::BTreeSet,
    fs::File,
    io::{Read, Write},
    os::unix::ffi::OsStringExt,
    path::{Path, PathBuf},
};

use pos_core::{
    export_timeline_own, recipient_owner_id_from_grantee, ConsentAuthority, ConsentError,
    ConsentGate, EntityId, ErasureArtifactClassV1, ErasureProtectedOperationV1, EventStore,
    KeyDestructionRequestV1, KeyIdentityV1, KeyRegistrationV1, KeyRegistryErrorV1,
    KeyRegistryStateV1, KeyRoleV1, OwnerIdV1, RecipientKeyDescriptorV1, Seq, TimelineExport,
    TimelineId,
};
use pos_crypto::key_roles::key_material_digest;
use pos_crypto::recipient_export::{
    decrypt_timeline_export_v1, encrypt_timeline_export_v1, DecryptedTimelineExportV1,
    RecipientExportErrorV1, RecipientTimelineExportV1,
};
use pos_crypto::recipient_key::recipient_public_key_from_private_v1;
use rand::{
    rngs::{StdRng, SysRng},
    SeedableRng, TryRng,
};
use rusqlite::{Connection, OptionalExtension};
use rustix::fs::{
    fsync, openat2, renameat_with, statat, unlinkat, AtFlags, Mode, OFlags, RenameFlags,
    ResolveFlags,
};
use zeroize::Zeroizing;

use super::{
    finish_immediate_transaction, finish_transaction, immediate_begin_sql, parse_timeline_id,
    sqlite_load_key_registry, CoreError, PublishedRecipientExportV1,
    RecipientExportDecryptionErrorV1, RecipientExportPublicationErrorV1, RecipientExportRequestV1,
    SqliteRollbackOnDrop, SqliteStore,
};
#[cfg(feature = "test-support")]
use super::{RecipientExportPublicationTestArtifactsV1, RecipientExportPublicationTestFaultV1};

mod withdrawal;
pub use withdrawal::RecipientCustodyAttachErrorV1;

const RECIPIENT_REGISTRY_UNAVAILABLE: RecipientExportDecryptionErrorV1 =
    RecipientExportDecryptionErrorV1::Registry(KeyRegistryErrorV1::RegistryUnavailable);
/// Passed to the decryption port for an absent identity, or a destroyed one
/// whose record carries no digest. The port rejects both before comparing
/// fingerprints. A pending record keeps its digest, so it never reaches this.
const ABSENT_MATERIAL_DIGEST: pos_core::Hash = pos_core::Hash::from_bytes([0; 32]);

struct RecipientExportPlaintextStagingV1 {
    source: TimelineExport,
    scrubbed: bool,
}

impl RecipientExportPlaintextStagingV1 {
    fn new(source: TimelineExport) -> Result<Self, CoreError> {
        if !source.plaintext_staging_is_exclusively_owned() {
            return Err(CoreError::Storage(
                "recipient export plaintext staging has shared payload buffers".to_owned(),
            ));
        }
        Ok(Self {
            source,
            scrubbed: false,
        })
    }

    const fn source(&self) -> &TimelineExport {
        &self.source
    }

    fn zeroize(&mut self) -> Result<(), CoreError> {
        if self.scrubbed || self.source.zeroize_plaintext_staging() {
            self.scrubbed = true;
            Ok(())
        } else {
            Err(CoreError::Storage(
                "recipient export plaintext staging lost exclusive ownership".to_owned(),
            ))
        }
    }
}

impl Drop for RecipientExportPlaintextStagingV1 {
    fn drop(&mut self) {
        if !self.scrubbed {
            let _ = self.source.zeroize_plaintext_staging();
        }
    }
}

/// Require the envelope to name the expected export and the owner's recipient.
fn check_envelope_identity(
    envelope: &RecipientTimelineExportV1,
    expected_export_id: [u8; 16],
    expected_recipient: RecipientKeyDescriptorV1,
    owner: &RecipientKeyOwnerV1,
) -> Result<(), RecipientExportDecryptionErrorV1> {
    if envelope.header.export_id == expected_export_id
        && envelope.header.recipient == expected_recipient
        && expected_recipient.is_for_grantee(owner.grantee_id)
    {
        Ok(())
    } else {
        Err(RecipientExportDecryptionErrorV1::Export(
            RecipientExportErrorV1::IdentityMismatch,
        ))
    }
}

/// The registered material fingerprint, or the never-matching placeholder
/// that leaves absent and destroyed identities to the port's own denial.
fn registered_material_digest_or_absent_sentinel(
    registry: &KeyRegistryStateV1,
    identity: KeyIdentityV1,
) -> pos_core::Hash {
    registry
        .key_record(identity)
        .and_then(|record| record.private_material_digest)
        .unwrap_or(ABSENT_MATERIAL_DIGEST)
}

fn storage_error(error: impl std::fmt::Display) -> CoreError {
    CoreError::Storage(error.to_string())
}

fn recipient_rng_error(error: &std::io::Error) -> CoreError {
    CoreError::Storage(format!("recipient key RNG failed: {error}"))
}

#[cfg(test)]
thread_local! {
    static RECIPIENT_FSYNC_FAILURE: std::cell::Cell<Option<usize>> = const {
        std::cell::Cell::new(None)
    };
    static RECIPIENT_FSYNC_CALLS: std::cell::Cell<usize> = const {
        std::cell::Cell::new(0)
    };
    static RECIPIENT_UNLINK_FAILURE: std::cell::Cell<bool> = const {
        std::cell::Cell::new(false)
    };
    static RECIPIENT_OPEN_FAILURE: std::cell::Cell<bool> = const {
        std::cell::Cell::new(false)
    };
    static RECIPIENT_STAT_FAILURE: std::cell::Cell<bool> = const {
        std::cell::Cell::new(false)
    };
    static RECIPIENT_RANDOM_FAILURE: std::cell::Cell<bool> = const {
        std::cell::Cell::new(false)
    };
    static RECIPIENT_RANDOM_OVERRIDE: std::cell::RefCell<Option<Vec<u8>>> = const {
        std::cell::RefCell::new(None)
    };
    static RECIPIENT_READ_FAILURE: std::cell::Cell<bool> = const {
        std::cell::Cell::new(false)
    };
    static RECIPIENT_READ_PAUSE: std::cell::RefCell<Option<(
        std::sync::mpsc::Sender<()>,
        std::sync::mpsc::Receiver<()>,
    )>> = const {
        std::cell::RefCell::new(None)
    };
    static RECIPIENT_WRITE_FAILURE: std::cell::Cell<bool> = const {
        std::cell::Cell::new(false)
    };
    static RECIPIENT_FILE_OWNER_MISMATCH: std::cell::Cell<bool> = const {
        std::cell::Cell::new(false)
    };
    static RECIPIENT_OPEN_REPLACEMENT: std::cell::RefCell<Option<(PathBuf, PathBuf)>> = const {
        std::cell::RefCell::new(None)
    };
    static RECIPIENT_DURABILITY_SYNCHRONOUS_OVERRIDE: std::cell::Cell<Option<i64>> = const {
        std::cell::Cell::new(None)
    };
    static RECIPIENT_DURABILITY_SYNCHRONOUS_READ_FAILURE: std::cell::Cell<bool> = const {
        std::cell::Cell::new(false)
    };
}

#[cfg(feature = "test-support")]
thread_local! {
    static RECIPIENT_EXPORT_PUBLICATION_TEST_FAULT: std::cell::Cell<
        Option<RecipientExportPublicationTestFaultV1>,
    > = const { std::cell::Cell::new(None) };
    static RECIPIENT_EXPORT_PUBLICATION_TEST_NAMED_PLAINTEXT_OBSERVED: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
    static RECIPIENT_EXPORT_PUBLICATION_TEST_COMMIT_HOOK_INSTALLED: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
    static RECIPIENT_EXPORT_PUBLICATION_TEST_EXPORT_ID: std::cell::Cell<Option<[u8; 16]>> =
        const { std::cell::Cell::new(None) };
}

#[cfg(feature = "test-support")]
struct RecipientExportPublicationTestFencePause {
    entered: std::sync::mpsc::Sender<()>,
    release: std::sync::mpsc::Receiver<()>,
}

#[cfg(feature = "test-support")]
type RecipientExportPublicationTestFencePauses =
    Vec<(TimelineId, RecipientExportPublicationTestFencePause)>;

#[cfg(feature = "test-support")]
static RECIPIENT_EXPORT_PUBLICATION_TEST_FENCE_PAUSES: std::sync::Mutex<
    RecipientExportPublicationTestFencePauses,
> = std::sync::Mutex::new(Vec::new());

#[cfg(feature = "test-support")]
fn lock_recipient_export_publication_test_fence_pauses(
    pauses: &std::sync::Mutex<RecipientExportPublicationTestFencePauses>,
) -> Result<std::sync::MutexGuard<'_, RecipientExportPublicationTestFencePauses>, CoreError> {
    pauses
        .lock()
        .map_err(|_| CoreError::Storage("recipient export test pause is unavailable".to_owned()))
}

#[cfg(feature = "test-support")]
struct RecipientExportPublicationTestFaultGuard;

#[cfg(feature = "test-support")]
impl Drop for RecipientExportPublicationTestFaultGuard {
    fn drop(&mut self) {
        RECIPIENT_EXPORT_PUBLICATION_TEST_FAULT.with(|fault| fault.set(None));
        RECIPIENT_EXPORT_PUBLICATION_TEST_EXPORT_ID.with(|export_id| export_id.set(None));
    }
}

#[cfg(feature = "test-support")]
fn pause_recipient_export_publication_after_fences(timeline: TimelineId) -> Result<(), CoreError> {
    lock_recipient_export_publication_test_fence_pauses(
        &RECIPIENT_EXPORT_PUBLICATION_TEST_FENCE_PAUSES,
    )
    .and_then(|mut pauses| {
        let pause = pauses
            .iter()
            .position(|(configured, _)| *configured == timeline)
            .map(|index| pauses.swap_remove(index).1);
        pause.map_or(Ok(()), |pause| {
            pause
                .entered
                .send(())
                .map_err(|_| {
                    CoreError::Storage(
                        "recipient export test pause observer is unavailable".to_owned(),
                    )
                })
                .and_then(|()| {
                    pause.release.recv().map_err(|_| {
                        CoreError::Storage(
                            "recipient export test pause release is unavailable".to_owned(),
                        )
                    })
                })
        })
    })
}

#[cfg(feature = "test-support")]
fn take_recipient_export_publication_test_fault(
    expected: RecipientExportPublicationTestFaultV1,
) -> bool {
    RECIPIENT_EXPORT_PUBLICATION_TEST_FAULT.with(|fault| {
        if fault.get() == Some(expected) {
            fault.set(None);
            true
        } else {
            false
        }
    })
}

#[cfg(feature = "test-support")]
fn recipient_export_publication_test_sync_fault(
    fault: RecipientExportPublicationTestFaultV1,
) -> Result<(), CoreError> {
    if take_recipient_export_publication_test_fault(fault) {
        Err(CoreError::Storage(
            "injected recipient export sync failure".to_owned(),
        ))
    } else {
        Ok(())
    }
}

#[cfg(feature = "test-support")]
fn install_recipient_export_publication_test_commit_abort(
    connection: &mut Connection,
) -> Result<(), CoreError> {
    if !take_recipient_export_publication_test_fault(
        RecipientExportPublicationTestFaultV1::CatalogCommit,
    ) {
        return Ok(());
    }
    let abort_once = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
    let callback_abort_once = std::sync::Arc::clone(&abort_once);
    connection
        .commit_hook(Some(move || {
            callback_abort_once.swap(false, std::sync::atomic::Ordering::AcqRel)
        }))
        .map_err(storage_error)
        .map(|()| {
            RECIPIENT_EXPORT_PUBLICATION_TEST_COMMIT_HOOK_INSTALLED
                .with(|installed| installed.set(true));
        })
}

#[cfg(feature = "test-support")]
fn clear_recipient_export_publication_test_commit_hook(
    connection: &mut Connection,
) -> Result<(), CoreError> {
    let installed = RECIPIENT_EXPORT_PUBLICATION_TEST_COMMIT_HOOK_INSTALLED
        .with(|installed| installed.replace(false));
    if installed {
        connection
            .commit_hook::<fn() -> bool>(None)
            .map_err(storage_error)
    } else {
        Ok(())
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
fn recipient_fsync(fd: impl rustix::fd::AsFd) -> Result<(), rustix::io::Errno> {
    let fail = RECIPIENT_FSYNC_FAILURE.with(|failure| {
        RECIPIENT_FSYNC_CALLS.with(|calls| {
            let call = calls.get();
            calls.set(call + 1);
            failure.get() == Some(call)
        })
    });
    if fail {
        Err(rustix::io::Errno::IO)
    } else {
        fsync(fd)
    }
}

#[cfg(not(test))]
fn recipient_fsync(fd: impl rustix::fd::AsFd) -> Result<(), rustix::io::Errno> {
    fsync(fd)
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
fn recipient_random_bytes(bytes: &mut [u8]) -> std::io::Result<()> {
    if RECIPIENT_RANDOM_FAILURE.with(std::cell::Cell::get) {
        Err(std::io::Error::other("injected recipient RNG failure"))
    } else if let Some(override_bytes) =
        RECIPIENT_RANDOM_OVERRIDE.with(|override_bytes| override_bytes.borrow_mut().take())
    {
        if override_bytes.len() != bytes.len() {
            return Err(std::io::Error::other(
                "injected recipient RNG length mismatch",
            ));
        }
        bytes.copy_from_slice(&override_bytes);
        Ok(())
    } else {
        SysRng
            .try_fill_bytes(bytes)
            .map_err(|error| std::io::Error::other(error.to_string()))
    }
}

#[cfg(not(test))]
fn recipient_random_bytes(bytes: &mut [u8]) -> std::io::Result<()> {
    SysRng.try_fill_bytes(bytes).map_err(std::io::Error::other)
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
fn recipient_read_exact(file: &mut File, bytes: &mut [u8]) -> std::io::Result<()> {
    if RECIPIENT_READ_FAILURE.with(std::cell::Cell::get) {
        Err(std::io::Error::other("injected recipient read failure"))
    } else {
        RECIPIENT_READ_PAUSE
            .with(|pause| {
                pause
                    .borrow_mut()
                    .take()
                    .map_or(Ok(()), |(started, release)| {
                        started
                            .send(())
                            .map_err(|_| {
                                std::io::Error::other("recipient read pause was abandoned")
                            })
                            .and_then(|()| {
                                release.recv().map_err(|_| {
                                    std::io::Error::other("recipient read pause was abandoned")
                                })
                            })
                    })
            })
            .and_then(|()| file.read_exact(bytes))
    }
}

#[cfg(not(test))]
fn recipient_read_exact(file: &mut File, bytes: &mut [u8]) -> std::io::Result<()> {
    file.read_exact(bytes)
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
fn recipient_write_all(file: &mut File, bytes: &[u8]) -> std::io::Result<()> {
    #[cfg(feature = "test-support")]
    if take_recipient_export_publication_test_fault(
        RecipientExportPublicationTestFaultV1::StagingWrite,
    ) {
        return Err(std::io::Error::other(
            "injected recipient export staging write failure",
        ));
    }
    if RECIPIENT_WRITE_FAILURE.with(std::cell::Cell::get) {
        Err(std::io::Error::other("injected recipient write failure"))
    } else {
        file.write_all(bytes)
    }
}

#[cfg(not(test))]
fn recipient_write_all(file: &mut File, bytes: &[u8]) -> std::io::Result<()> {
    #[cfg(feature = "test-support")]
    if take_recipient_export_publication_test_fault(
        RecipientExportPublicationTestFaultV1::StagingWrite,
    ) {
        return Err(std::io::Error::other(
            "injected recipient export staging write failure",
        ));
    }
    file.write_all(bytes)
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
fn recipient_private_file_identity(metadata: &std::fs::Metadata) -> RecipientPrivateFileIdentityV1 {
    let mut identity = RecipientPrivateFileIdentityV1::from_metadata(metadata);
    if RECIPIENT_FILE_OWNER_MISMATCH.with(std::cell::Cell::get) {
        identity.uid[0] ^= 1;
    }
    identity
}

#[cfg(not(test))]
fn recipient_private_file_identity(metadata: &std::fs::Metadata) -> RecipientPrivateFileIdentityV1 {
    RecipientPrivateFileIdentityV1::from_metadata(metadata)
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
fn recipient_openat2(
    directory: impl rustix::fd::AsFd,
    path: impl rustix::path::Arg,
    flags: OFlags,
    mode: Mode,
    resolve: ResolveFlags,
) -> Result<rustix::fd::OwnedFd, rustix::io::Errno> {
    if RECIPIENT_OPEN_FAILURE.with(std::cell::Cell::get) {
        Err(rustix::io::Errno::IO)
    } else {
        let opened = openat2(directory, path, flags, mode, resolve)?;
        RECIPIENT_OPEN_REPLACEMENT.with(|replacement| {
            if let Some((directory, replacement)) = replacement.borrow_mut().take() {
                std::fs::rename(&directory, directory.with_extension("original"))
                    .map_err(|_| rustix::io::Errno::IO)?;
                std::fs::rename(replacement, directory).map_err(|_| rustix::io::Errno::IO)?;
            }
            Ok(opened)
        })
    }
}

#[cfg(not(test))]
fn recipient_openat2(
    directory: impl rustix::fd::AsFd,
    path: impl rustix::path::Arg,
    flags: OFlags,
    mode: Mode,
    resolve: ResolveFlags,
) -> Result<rustix::fd::OwnedFd, rustix::io::Errno> {
    openat2(directory, path, flags, mode, resolve)
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
fn recipient_unlinkat(
    directory: impl rustix::fd::AsFd,
    name: impl rustix::path::Arg,
    flags: AtFlags,
) -> Result<(), rustix::io::Errno> {
    if RECIPIENT_UNLINK_FAILURE.with(std::cell::Cell::get) {
        Err(rustix::io::Errno::IO)
    } else {
        unlinkat(directory, name, flags)
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
fn recipient_statat(
    directory: impl rustix::fd::AsFd,
    name: impl rustix::path::Arg,
    flags: AtFlags,
) -> Result<rustix::fs::Stat, rustix::io::Errno> {
    if RECIPIENT_STAT_FAILURE.with(std::cell::Cell::get) {
        Err(rustix::io::Errno::IO)
    } else {
        statat(directory, name, flags)
    }
}

#[cfg(not(test))]
fn recipient_statat(
    directory: impl rustix::fd::AsFd,
    name: impl rustix::path::Arg,
    flags: AtFlags,
) -> Result<rustix::fs::Stat, rustix::io::Errno> {
    statat(directory, name, flags)
}

#[cfg(not(test))]
fn recipient_unlinkat(
    directory: impl rustix::fd::AsFd,
    name: impl rustix::path::Arg,
    flags: AtFlags,
) -> Result<(), rustix::io::Errno> {
    unlinkat(directory, name, flags)
}

/// An owner-managed Linux directory for one consent grantee's role-4 keys.
#[derive(Debug)]
pub struct RecipientKeyOwnerV1 {
    directory: PathBuf,
    /// Retained descriptor for the private directory. Every material operation
    /// is relative to this descriptor, so a later pathname swap cannot redirect
    /// a read, deletion, or quarantine action.
    directory_file: File,
    grantee_id: EntityId,
    directory_uid: u32,
    directory_identity: RecipientPrivateDirectoryIdentityV1,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct RecipientPrivateDirectoryIdentityV1 {
    device: [u8; 8],
    inode: [u8; 8],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct RecipientPrivateFileIdentityV1 {
    device: [u8; 8],
    inode: [u8; 8],
    uid: [u8; 4],
}

struct StoredRecipientKeyInventoryV1 {
    descriptor: Vec<u8>,
    material_digest: Vec<u8>,
    private_path: Vec<u8>,
    file_device: Vec<u8>,
    file_inode: Vec<u8>,
    file_uid: Vec<u8>,
}

fn recipient_inventory_from_row(
    row: &rusqlite::Row<'_>,
) -> Result<StoredRecipientKeyInventoryV1, rusqlite::Error> {
    row.get(0).and_then(|descriptor| {
        row.get(1).and_then(|material_digest| {
            row.get(2).and_then(|private_path| {
                row.get(3).and_then(|file_device| {
                    row.get(4).and_then(|file_inode| {
                        row.get(5).map(|file_uid| StoredRecipientKeyInventoryV1 {
                            descriptor,
                            material_digest,
                            private_path,
                            file_device,
                            file_inode,
                            file_uid,
                        })
                    })
                })
            })
        })
    })
}

impl RecipientPrivateDirectoryIdentityV1 {
    fn from_metadata(metadata: &std::fs::Metadata) -> Self {
        use std::os::unix::fs::MetadataExt;

        Self {
            device: metadata.dev().to_be_bytes(),
            inode: metadata.ino().to_be_bytes(),
        }
    }
}

impl RecipientPrivateFileIdentityV1 {
    fn from_metadata(metadata: &std::fs::Metadata) -> Self {
        use std::os::unix::fs::MetadataExt;

        Self {
            device: metadata.dev().to_be_bytes(),
            inode: metadata.ino().to_be_bytes(),
            uid: metadata.uid().to_be_bytes(),
        }
    }

    fn from_inventory(inventory: &StoredRecipientKeyInventoryV1) -> Result<Self, CoreError> {
        inventory
            .file_device
            .as_slice()
            .try_into()
            .map_err(|_| CoreError::Storage("recipient key inventory device is invalid".to_owned()))
            .and_then(|device| {
                inventory
                    .file_inode
                    .as_slice()
                    .try_into()
                    .map_err(|_| {
                        CoreError::Storage("recipient key inventory inode is invalid".to_owned())
                    })
                    .and_then(|inode| {
                        inventory
                            .file_uid
                            .as_slice()
                            .try_into()
                            .map_err(|_| {
                                CoreError::Storage(
                                    "recipient key inventory owner is invalid".to_owned(),
                                )
                            })
                            .map(|uid| Self { device, inode, uid })
                    })
            })
    }
}

impl RecipientKeyOwnerV1 {
    /// Bind recipient custody to one existing private directory and grantee.
    ///
    /// # Errors
    ///
    /// Returns a storage error when the directory is unavailable or unsafe.
    pub fn open(directory: impl Into<PathBuf>, grantee_id: EntityId) -> Result<Self, CoreError> {
        use std::os::unix::fs::MetadataExt;

        let directory = directory.into();
        let metadata = std::fs::symlink_metadata(&directory).map_err(storage_error)?;
        if !metadata.is_dir() {
            return Err(CoreError::Storage(
                "recipient key directory is not a directory".to_owned(),
            ));
        }
        if metadata.mode() & 0o777 != 0o700 || metadata.file_type().is_symlink() {
            return Err(CoreError::Storage(
                "recipient key directory is not private".to_owned(),
            ));
        }
        recipient_openat2(
            rustix::fs::CWD,
            &directory,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(),
            ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS,
        )
        .map(File::from)
        .map_err(storage_error)
        .and_then(|directory_file| {
            directory_file
                .metadata()
                .map_err(storage_error)
                .and_then(|retained_metadata| {
                    if retained_metadata.uid() != metadata.uid()
                        || retained_metadata.ino() != metadata.ino()
                        || retained_metadata.dev() != metadata.dev()
                    {
                        return Err(CoreError::Storage(
                            "recipient key directory changed while opening".to_owned(),
                        ));
                    }
                    std::fs::symlink_metadata(&directory)
                        .map_err(storage_error)
                        .and_then(|current_metadata| {
                            if !current_metadata.is_dir()
                                || current_metadata.file_type().is_symlink()
                                || current_metadata.mode() & 0o777 != 0o700
                                || current_metadata.uid() != retained_metadata.uid()
                                || current_metadata.ino() != retained_metadata.ino()
                                || current_metadata.dev() != retained_metadata.dev()
                            {
                                return Err(CoreError::Storage(
                                    "recipient key directory changed while opening".to_owned(),
                                ));
                            }
                            Ok(Self {
                                directory,
                                directory_file,
                                grantee_id,
                                directory_uid: metadata.uid(),
                                directory_identity:
                                    RecipientPrivateDirectoryIdentityV1::from_metadata(
                                        &retained_metadata,
                                    ),
                            })
                        })
                })
        })
    }
}

impl SqliteStore {
    /// Stage and durably enroll a fresh role-4 recipient key.
    ///
    /// The private file and RKP1 descriptor are synced before the `SQLite`
    /// registry/inventory transaction makes the identity active. A failed
    /// transaction cannot activate the staged material.
    ///
    /// # Errors
    ///
    /// Returns a storage error if the custody directory is unsafe, entropy
    /// acquisition fails, material cannot be durably written, or the
    /// registry/inventory transaction cannot commit.
    pub fn enroll_recipient_key(
        &mut self,
        owner: &RecipientKeyOwnerV1,
    ) -> Result<RecipientKeyDescriptorV1, CoreError> {
        let owner_id = recipient_owner_id_from_grantee(owner.grantee_id).map_err(storage_error)?;
        self.conn
            .execute_batch(immediate_begin_sql())
            .map_err(storage_error)?;
        let result = (|| {
            validate_owner_directory(owner)?;
            ensure_recipient_custody_tables(&self.conn)?;
            claim_recipient_custody_directory(&self.conn, owner)?;
            let registry = self
                .load_key_registry()?
                .unwrap_or_else(KeyRegistryStateV1::new);
            let epoch = registry
                .highest_epoch(&owner_id, KeyRoleV1::ExportRecipientEncryption)
                .map_or(Ok(1), |highest| {
                    highest.checked_add(1).ok_or_else(|| {
                        CoreError::Storage("recipient key epoch overflow".to_owned())
                    })
                })?;
            let identity =
                KeyIdentityV1::from_parts(owner_id, KeyRoleV1::ExportRecipientEncryption, epoch);
            let mut ikm = Zeroizing::new([0_u8; 32]);
            recipient_random_bytes(&mut *ikm).map_err(|error| recipient_rng_error(&error))?;
            let (private_key, public_key) =
                pos_crypto::recipient_key::derive_recipient_keypair_v1(&ikm);
            let private_key = Zeroizing::new(private_key);
            let descriptor =
                RecipientKeyDescriptorV1::for_grantee(owner.grantee_id, epoch, public_key)
                    .map_err(storage_error)?;
            let private_path = recipient_private_path(&owner.directory, descriptor);
            let file_identity = write_private_key(owner, &private_path, &private_key)?;
            let material_digest = pos_crypto::key_roles::key_material_digest(&private_key);
            let mut next = registry;
            next.register_key(KeyRegistrationV1::new(identity, material_digest, None))
                .map_err(storage_error)?;
            self.conn.execute("INSERT INTO recipient_key_inventory_v1 (owner_id, epoch, descriptor, material_digest, private_path, file_device, file_inode, file_uid) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)", rusqlite::params![identity.owner_id.as_str(), i64::try_from(epoch).map_err(storage_error)?, descriptor.encode(), material_digest.as_bytes().as_slice(), private_path.as_os_str().as_encoded_bytes(), file_identity.device.as_slice(), file_identity.inode.as_slice(), file_identity.uid.as_slice()])
                .map_err(storage_error)?;
            self.save_key_registry_in_transaction(&next)?;
            Ok(descriptor)
        })();
        finish_immediate_transaction(&self.conn, result)
    }

    /// Reopen every registered recipient key that is still safe and complete.
    ///
    /// Missing, corrupt, or descriptor-mismatched material fails closed; this
    /// method never derives a replacement from public RKP1 data. Epochs pending
    /// destruction are skipped: they are never opened or returned, and they do
    /// not block recovery of live epochs.
    ///
    /// After validation, unregistered staged material is first quarantined
    /// under a durable `.orphan` name and then purged under the same writer
    /// reservation. One call removes at most 256 quarantined entries; any
    /// remainder is purged by a later recovery.
    ///
    /// # Errors
    ///
    /// Returns a storage error if the custody directory, registry, inventory,
    /// or private material is absent, unsafe, corrupt, or inconsistent.
    pub fn recover_recipient_keys(
        &self,
        owner: &RecipientKeyOwnerV1,
    ) -> Result<Vec<RecipientKeyDescriptorV1>, CoreError> {
        self.conn
            .execute_batch(immediate_begin_sql())
            .map_err(storage_error)?;
        let result = validate_owner_directory(owner)
            .and_then(|()| ensure_recipient_custody_tables(&self.conn))
            .and_then(|()| claim_recipient_custody_directory(&self.conn, owner))
            .and_then(|()| recipient_owner_id_from_grantee(owner.grantee_id).map_err(storage_error))
            .and_then(|owner_id| {
                self.load_key_registry().and_then(|registry| {
                    registry.map_or_else(
                        || {
                            quarantine_unregistered_owned_staged_material(owner).and_then(|()| {
                                Err(CoreError::Storage(
                                    "recipient registry is unavailable".to_owned(),
                                ))
                            })
                        },
                        |registry| {
                        self.conn
                            .prepare("SELECT descriptor, material_digest, private_path, file_device, file_inode, file_uid FROM recipient_key_inventory_v1 WHERE owner_id = ?1 ORDER BY epoch")
                            .map_err(storage_error)
                            .and_then(|mut statement| {
                                statement
                                    .query_map(
                                        rusqlite::params![owner_id.as_str()],
                                        recipient_inventory_from_row,
                                    )
                                    .map_err(storage_error)
                                    .and_then(|rows| {
                                        rows.collect::<Result<Vec<_>, _>>()
                                            .map_err(storage_error)
                                    })
                            })
                            .and_then(|inventories| {
                                validate_recipient_key_inventory(
                                    owner,
                                    &owner_id,
                                    &registry,
                                    &inventories,
                                )
                                .and_then(|descriptors| {
                                    quarantine_unregistered_staged_material(owner, &inventories)
                                        .and_then(|()| purge_quarantined_material(owner))
                                        .map(|()| descriptors)
                                })
                            })
                        },
                    )
                })
            });
        finish_immediate_transaction(&self.conn, result)
    }

    /// Decrypt one TRX1 export with a retained, live recipient epoch.
    ///
    /// The envelope syntax, suite, expected export ID, and exact recorded RKP1
    /// descriptor are checked before any registry access. The decryption-only
    /// registry port then admits the exact owner, role 4, and epoch under the
    /// `SQLite` writer reservation, which stays held while the bound private
    /// file is read and HPKE runs; rotation or destruction therefore either
    /// precedes and denies this call or follows it. An older epoch may decrypt
    /// after rotation, but this never authorizes encryption. The private file
    /// must match the registered material fingerprint and derive the
    /// descriptor's public key. The transaction never commits; any first-use
    /// custody table or directory-claim writes are rolled back.
    ///
    /// ADR-098's "missing live key reports unavailable" is read as missing
    /// material for a registered identity: an identity the registry never
    /// registered is a denial ([`KeyRegistryErrorV1::NotFound`]), while a held
    /// writer lock or an unreadable registry is
    /// [`KeyRegistryErrorV1::RegistryUnavailable`].
    ///
    /// # Errors
    ///
    /// Returns [`RecipientExportDecryptionErrorV1::Export`] for an invalid,
    /// mismatched, or unauthenticated envelope;
    /// [`RecipientExportDecryptionErrorV1::Registry`] when the registry is
    /// locked or unavailable, or the identity is unregistered, pending
    /// destruction, destroyed, or bound to another public key; and
    /// [`RecipientExportDecryptionErrorV1::MaterialUnavailable`] when the
    /// registered private material is missing, unsafe, or corrupt.
    pub fn decrypt_recipient_export(
        &self,
        owner: &RecipientKeyOwnerV1,
        encoded: &[u8],
        expected_export_id: [u8; 16],
        expected_recipient: RecipientKeyDescriptorV1,
    ) -> Result<DecryptedTimelineExportV1, RecipientExportDecryptionErrorV1> {
        // A read-only handle reserves the writer through its separate writable
        // connection, exactly as the generic decryption-only port does.
        let connection = self
            .writer_reservation_connection
            .as_ref()
            .unwrap_or(&self.conn);
        // This decode is a pre-check before any registry or private-key access,
        // as ADR-098 requires; HPKE decodes again inside the #430 codec API.
        RecipientTimelineExportV1::decode(encoded)
            .map_err(RecipientExportDecryptionErrorV1::Export)
            .and_then(|envelope| {
                check_envelope_identity(&envelope, expected_export_id, expected_recipient, owner)
            })
            .and_then(|()| {
                connection
                    .execute_batch(immediate_begin_sql())
                    .map_err(|_| RECIPIENT_REGISTRY_UNAVAILABLE)
            })
            .and_then(|()| {
                let _rollback = SqliteRollbackOnDrop(connection);
                // A load failure and an absent registry both deliberately
                // report the registry unavailable.
                let mut registry = sqlite_load_key_registry(connection)
                    .ok()
                    .flatten()
                    .ok_or(RECIPIENT_REGISTRY_UNAVAILABLE)?;
                let identity = expected_recipient.identity();
                let registered_digest =
                    registered_material_digest_or_absent_sentinel(&registry, identity);
                registry
                    .with_decryption_authorization(identity, registered_digest, || {
                        Self::decrypt_with_registered_material(
                            connection,
                            owner,
                            registered_digest,
                            encoded,
                            expected_export_id,
                            expected_recipient,
                        )
                    })
                    .map_err(RecipientExportDecryptionErrorV1::Registry)
                    .flatten()
            })
    }

    /// Open the bound private file and decrypt inside the held authorization.
    ///
    /// Any custody, inventory, file-binding, or fingerprint failure leaves the
    /// key unavailable. Registered material that derives another public key
    /// than the presented RKP1 descriptor is an encryption-key mismatch.
    fn decrypt_with_registered_material(
        connection: &Connection,
        owner: &RecipientKeyOwnerV1,
        registered_digest: pos_core::Hash,
        encoded: &[u8],
        expected_export_id: [u8; 16],
        expected_recipient: RecipientKeyDescriptorV1,
    ) -> Result<DecryptedTimelineExportV1, RecipientExportDecryptionErrorV1> {
        ensure_recipient_custody_tables(connection)
            .and_then(|()| claim_recipient_custody_directory(connection, owner))
            .and_then(|()| {
                Self::recipient_inventory_path(connection, owner, expected_recipient.identity())
            })
            .and_then(
                |(stored_descriptor, path, file_identity, inventory_digest)| {
                    if inventory_digest == registered_digest {
                        read_bound_private_key(owner, &path, file_identity)
                            .map(|material| (stored_descriptor, material))
                    } else {
                        Err(CoreError::Storage(
                            "recipient key inventory does not match the registered material"
                                .to_owned(),
                        ))
                    }
                },
            )
            .ok()
            .filter(|(_, material)| key_material_digest(material) == registered_digest)
            .ok_or(RecipientExportDecryptionErrorV1::MaterialUnavailable)
            .and_then(|(stored_descriptor, material)| {
                if recipient_public_key_from_private_v1(&material)
                    == expected_recipient.public_key()
                {
                    // Preserve a forged input descriptor's registry denial:
                    // only material that does match it can expose corrupt
                    // locally recorded RKP1 metadata as unavailable.
                    if stored_descriptor == expected_recipient {
                        decrypt_timeline_export_v1(
                            encoded,
                            expected_export_id,
                            expected_recipient,
                            &material,
                        )
                        .map_err(RecipientExportDecryptionErrorV1::Export)
                    } else {
                        Err(RecipientExportDecryptionErrorV1::MaterialUnavailable)
                    }
                } else {
                    Err(RecipientExportDecryptionErrorV1::Registry(
                        KeyRegistryErrorV1::EncryptionKeyMismatch,
                    ))
                }
            })
    }

    fn gateway_authority_is_serving(&self, authority: &ConsentAuthority) -> bool {
        authority
            .serving_append_permit()
            .is_ok_and(|permit| self.consent_permits.gateway() == Some(permit))
    }

    /// Publish one consent-authorized Timeline snapshot as a durable TRX1 object.
    ///
    /// The concrete [`ConsentAuthority`] lock is held first, followed by the
    /// erasure export fence, the `SQLite` writer reservation, and then the
    /// active role-4 registry authorization. The ciphertext is staged and
    /// synced in the owner-bound private directory before a catalog row makes
    /// it visible to readers.
    ///
    /// # Errors
    ///
    /// Returns a closed consent, erasure, registry, crypto, or storage error.
    /// A failed publication does not add a catalog row. Its non-serving
    /// pending record lets a later recovery call remove only the exact
    /// interrupted object names.
    pub fn publish_recipient_export(
        &mut self,
        authority: &ConsentAuthority,
        owner: &RecipientKeyOwnerV1,
        request: &RecipientExportRequestV1<'_>,
    ) -> Result<PublishedRecipientExportV1, RecipientExportPublicationErrorV1> {
        #[cfg(feature = "test-support")]
        let _test_fault_guard = RecipientExportPublicationTestFaultGuard;
        if !self.gateway_authority_is_serving(authority) {
            return Err(RecipientExportPublicationErrorV1::Consent(
                ConsentError::NoConsent,
            ));
        }
        if request.token.timeline_id() != request.timeline_id {
            return Err(RecipientExportPublicationErrorV1::Consent(
                ConsentError::NoConsent,
            ));
        }
        if !request.token.export_permitted() {
            return Err(RecipientExportPublicationErrorV1::Consent(
                ConsentError::ExportNotPermitted,
            ));
        }
        if request.token.grantee_id() != owner.grantee_id
            || !request.recipient.is_for_grantee(owner.grantee_id)
        {
            return Err(RecipientExportPublicationErrorV1::RecipientMismatch);
        }
        request
            .evaluation
            .require_authoritative_use(ErasureArtifactClassV1::Export, request.artifact_digest)
            .map_err(|_| RecipientExportPublicationErrorV1::ArtifactUnavailable)?;

        // This is metadata only. The held writer reservation below rechecks
        // it before reading source events, and the concrete consent fence
        // validates the token at this exact expected logical head.
        let expected_logical_head =
            Self::logical_head_unchecked_on(&self.conn, request.timeline_id)?;
        let gate = self.validated_erasure_gate()?;
        #[cfg(feature = "test-support")]
        self.apply_recipient_export_publication_test_race(request.timeline_id)?;
        // SQLite disallows changing this connection-local setting inside a
        // transaction, so establish the ADR-098 durability floor before the
        // writer reservation is taken.
        let previous_synchronous = ensure_recipient_export_durability(&self.conn)?;
        let mut result = Err(RecipientExportPublicationErrorV1::Store(
            CoreError::Storage("recipient export consent fence did not execute".to_owned()),
        ));
        let mut under_consent_fence = || {
            result = gate
                .with_fence_value(
                    request.timeline_id,
                    ErasureProtectedOperationV1::Export,
                    || {
                        self.publish_recipient_export_under_fences(
                            authority,
                            owner,
                            request,
                            expected_logical_head,
                        )
                    },
                )
                .map_err(pos_core::store::erasure_containment_error)
                .map_err(RecipientExportPublicationErrorV1::Store)
                .and_then(|publication| publication);
        };
        let result = ConsentGate::with_token_fence(
            authority,
            request.timeline_id,
            request.token,
            expected_logical_head.as_u64(),
            request.now_secs,
            &mut under_consent_fence,
        )
        .map_err(RecipientExportPublicationErrorV1::Consent)
        .and(result);
        finish_recipient_export_durability(&self.conn, previous_synchronous, result)
    }

    #[cfg(feature = "test-support")]
    fn apply_recipient_export_publication_test_race(
        &mut self,
        timeline: TimelineId,
    ) -> Result<(), CoreError> {
        if take_recipient_export_publication_test_fault(
            RecipientExportPublicationTestFaultV1::SourceHeadChanged,
        ) {
            self.append(
                timeline,
                &[pos_core::EventDraft::new(
                    EntityId::new(),
                    pos_core::Kind::new("recipient.export.test-source-change.v1"),
                    pos_core::CanonicalBytes::from_static(b"recipient-export-test-source-change"),
                )],
            )?;
        }
        Ok(())
    }

    /// The L6 consent fence of a publication, inside the open transaction. A
    /// refusal quarantines a leased authority.
    #[cfg(any(test, feature = "test-support"))]
    fn require_export_consent_fence(
        &self,
        authority: &ConsentAuthority,
    ) -> Result<(), RecipientExportPublicationErrorV1> {
        super::consent_authority_fence::require_consent_in_open_transaction(self, authority)
            .map_err(|refused| {
                RecipientExportPublicationErrorV1::Store(CoreError::ConsentAuthority(refused))
            })
    }

    /// No lease exists in this build, so there is no generation to read: a
    /// leased authority is refused and quarantined, and an unshared one meets
    /// the same serving and bound-permit checks as with the fence.
    #[cfg(not(any(test, feature = "test-support")))]
    fn require_export_consent_fence(
        &self,
        authority: &ConsentAuthority,
    ) -> Result<(), RecipientExportPublicationErrorV1> {
        authority
            .serving_append_permit()
            .and_then(|permit| {
                let bound = self.consent_permits.gateway();
                if authority.origin().generation().is_none()
                    && bound.is_none_or(|bound| bound == permit)
                {
                    return Ok(());
                }
                authority.quarantine(pos_core::ConsentQuarantineCauseV1::Unknown);
                Err(pos_core::ConsentAuthorityErrorV1::LeaseFenced)
            })
            .map_err(|refused| {
                RecipientExportPublicationErrorV1::Store(CoreError::ConsentAuthority(refused))
            })
    }

    fn publish_recipient_export_under_fences(
        &mut self,
        authority: &ConsentAuthority,
        owner: &RecipientKeyOwnerV1,
        request: &RecipientExportRequestV1<'_>,
        expected_logical_head: Seq,
    ) -> Result<PublishedRecipientExportV1, RecipientExportPublicationErrorV1> {
        #[cfg(feature = "test-support")]
        pause_recipient_export_publication_after_fences(request.timeline_id)?;
        self.recover_recipient_exports_under_writer(authority, owner)?;
        let export_id = self.reserve_recipient_export_id(authority, owner)?;
        self.conn
            .execute_batch(immediate_begin_sql())
            .map_err(storage_error)?;
        // The fence comes first, so the generation is read in the transaction
        // that records the publication.
        let (mut registry, identity, registered_digest, logical_head) =
            match self.require_export_consent_fence(authority).and_then(|()| {
                self.pre_authorize_recipient_export_publication(
                    owner,
                    request,
                    export_id,
                    expected_logical_head,
                )
            }) {
                Ok(value) => value,
                Err(error) => return finish_recipient_export_transaction(&self.conn, Err(error)),
            };
        let result =
            match registry.with_encryption_authorization(identity, registered_digest, || {
                // The registry authorization includes the commit itself. The
                // SQLite writer reservation prevents a concurrent rotation or
                // destruction from changing the active role-4 identity between
                // this check and the catalog visibility marker.
                let result = self.publish_recipient_export_with_registered_material(
                    owner,
                    request,
                    registered_digest,
                    export_id,
                    logical_head,
                );
                finish_recipient_export_transaction(&self.conn, result)
            }) {
                Ok(publication) => publication,
                Err(error) => finish_recipient_export_transaction(
                    &self.conn,
                    Err(RecipientExportPublicationErrorV1::Registry(error)),
                ),
            };
        #[cfg(feature = "test-support")]
        let result = clear_recipient_export_publication_test_commit_hook(&mut self.conn)
            .map_err(RecipientExportPublicationErrorV1::Store)
            .and(result);
        result
    }

    fn pre_authorize_recipient_export_publication(
        &self,
        owner: &RecipientKeyOwnerV1,
        request: &RecipientExportRequestV1<'_>,
        export_id: [u8; 16],
        expected_logical_head: Seq,
    ) -> Result<
        (KeyRegistryStateV1, KeyIdentityV1, pos_core::Hash, Seq),
        RecipientExportPublicationErrorV1,
    > {
        // The caller's gate check ran before the writer lock was held.
        self.validate_erasure_inventory_data_version()
            .and_then(|()| validate_owner_directory(owner))
            .map_err(RecipientExportPublicationErrorV1::Store)
            .and_then(|()| {
                ensure_recipient_custody_tables(&self.conn)
                    .map_err(RecipientExportPublicationErrorV1::Store)
            })
            .and_then(|()| {
                claim_recipient_custody_directory(&self.conn, owner)
                    .map_err(RecipientExportPublicationErrorV1::Store)
            })
            .and_then(|()| {
                ensure_recipient_export_catalog(&self.conn)
                    .map_err(RecipientExportPublicationErrorV1::Store)
            })
            .and_then(|()| {
                recipient_export_pending_belongs_to(&self.conn, owner, export_id)
                    .map_err(RecipientExportPublicationErrorV1::Store)
                    .and_then(|reservation_belongs_to_owner| {
                        if reservation_belongs_to_owner {
                            Self::logical_head_unchecked_on(&self.conn, request.timeline_id)
                                .map_err(RecipientExportPublicationErrorV1::Store)
                                .and_then(|logical_head| {
                                    if logical_head == expected_logical_head {
                                        Self::timeline_owner_in_transaction(
                                            &self.conn,
                                            request.timeline_id,
                                        )
                                        .map_err(RecipientExportPublicationErrorV1::Store)
                                        .and_then(|timeline_owner| {
                                            if timeline_owner == Some(request.token.subject_id()) {
                                                self.load_key_registry()
                                                    .map_err(
                                                        RecipientExportPublicationErrorV1::Store,
                                                    )
                                                    .and_then(|registry| {
                                                        registry.ok_or(
                                                            RecipientExportPublicationErrorV1::Registry(
                                                                KeyRegistryErrorV1::RegistryUnavailable,
                                                            ),
                                                        )
                                                    })
                                                    .map(|registry| {
                                                        let identity = request.recipient.identity();
                                                        let registered_digest =
                                                            registered_material_digest_or_absent_sentinel(
                                                                &registry, identity,
                                                            );
                                                        (
                                                            registry,
                                                            identity,
                                                            registered_digest,
                                                            logical_head,
                                                        )
                                                    })
                                            } else {
                                                Err(RecipientExportPublicationErrorV1::Consent(
                                                    ConsentError::NoConsent,
                                                ))
                                            }
                                        })
                                    } else {
                                        Err(RecipientExportPublicationErrorV1::SourceChanged)
                                    }
                                })
                        } else {
                            Err(RecipientExportPublicationErrorV1::Store(CoreError::Storage(
                                "recipient export reservation is unavailable".to_owned(),
                            )))
                        }
                    })
            })
    }

    fn publish_recipient_export_with_registered_material(
        &mut self,
        owner: &RecipientKeyOwnerV1,
        request: &RecipientExportRequestV1<'_>,
        registered_digest: pos_core::Hash,
        export_id: [u8; 16],
        logical_head: Seq,
    ) -> Result<PublishedRecipientExportV1, RecipientExportPublicationErrorV1> {
        let recipient = request.recipient;
        let (stored_descriptor, private_path, file_identity, inventory_digest) =
            Self::recipient_inventory_path(&self.conn, owner, recipient.identity())
                .map_err(|_| RecipientExportPublicationErrorV1::MaterialUnavailable)?;
        if stored_descriptor != recipient || inventory_digest != registered_digest {
            return Err(RecipientExportPublicationErrorV1::MaterialUnavailable);
        }
        let material = read_bound_private_key(owner, &private_path, file_identity)
            .map_err(|_| RecipientExportPublicationErrorV1::MaterialUnavailable)?;
        if key_material_digest(&material) != registered_digest {
            return Err(RecipientExportPublicationErrorV1::MaterialUnavailable);
        }
        if recipient_public_key_from_private_v1(&material) != recipient.public_key() {
            return Err(RecipientExportPublicationErrorV1::Registry(
                KeyRegistryErrorV1::EncryptionKeyMismatch,
            ));
        }

        let source = export_timeline_own(
            self,
            request.timeline_id,
            request.artifact_digest,
            request.evaluation,
        )?;
        RecipientExportPlaintextStagingV1::new(source)
            .map_err(RecipientExportPublicationErrorV1::Store)
            .and_then(|mut source| {
                let timeline_id = source.source().timeline.id();
                let local_head = source.source().timeline.head;
                let mut seed = Zeroizing::new([0_u8; 32]);
                recipient_random_bytes(&mut *seed).map_err(|error| {
                    RecipientExportPublicationErrorV1::Store(recipient_rng_error(&error))
                })?;
                let mut rng = StdRng::from_seed(*seed);
                encrypt_timeline_export_v1(source.source(), recipient, export_id, &mut rng)
                    .map_err(RecipientExportPublicationErrorV1::Export)
                    .and_then(|encrypted| {
                        let encoded = encrypted.encode();
                        source
                            .zeroize()
                            .map_err(RecipientExportPublicationErrorV1::Store)
                            .and_then(|()| {
                                // `usize` is no wider than `u64` on supported Rust targets.
                                let ciphertext_length = encoded.len() as u64;
                                let ciphertext_digest =
                                    pos_core::Hash::from_bytes(*blake3::hash(&encoded).as_bytes());
                                write_recipient_export_ciphertext(owner, export_id, &encoded)?;
                                let publication = PublishedRecipientExportV1 {
                                    export_id,
                                    recipient,
                                    timeline_id,
                                    local_head,
                                    logical_head,
                                    ciphertext_length,
                                    ciphertext_digest,
                                };
                                record_recipient_export_catalog(&self.conn, owner, &publication)?;
                                remove_recipient_export_pending(&self.conn, export_id)?;
                                #[cfg(feature = "test-support")]
                                let publication =
                                    install_recipient_export_publication_test_commit_abort(
                                        &mut self.conn,
                                    )
                                    .map_err(RecipientExportPublicationErrorV1::Store)
                                    .map(|()| publication);
                                #[cfg(not(feature = "test-support"))]
                                let publication = Ok(publication);
                                publication
                            })
                    })
            })
    }

    fn reserve_recipient_export_id(
        &self,
        authority: &ConsentAuthority,
        owner: &RecipientKeyOwnerV1,
    ) -> Result<[u8; 16], RecipientExportPublicationErrorV1> {
        self.conn
            .execute_batch(immediate_begin_sql())
            .map_err(storage_error)?;
        let result = (|| -> Result<[u8; 16], RecipientExportPublicationErrorV1> {
            self.require_export_consent_fence(authority)?;
            self.validate_erasure_inventory_data_version()?;
            validate_owner_directory(owner)?;
            ensure_recipient_custody_tables(&self.conn)?;
            claim_recipient_custody_directory(&self.conn, owner)?;
            ensure_recipient_export_catalog(&self.conn)?;
            fresh_recipient_export_id().and_then(|export_id| {
                recipient_export_catalog_contains(&self.conn, export_id)
                    .and_then(|catalog_contains| {
                        recipient_export_withdrawal_contains(&self.conn, export_id)
                            .map(|withdrawal_contains| catalog_contains || withdrawal_contains)
                    })
                    .map_err(RecipientExportPublicationErrorV1::Store)
                    .and_then(|catalog_contains| {
                        recipient_export_pending_contains(&self.conn, export_id)
                            .map_err(RecipientExportPublicationErrorV1::Store)
                            .and_then(|pending_contains| {
                                if catalog_contains || pending_contains {
                                    Err(RecipientExportPublicationErrorV1::IdentifierCollision)
                                } else {
                                    record_recipient_export_pending(&self.conn, owner, export_id)
                                        .map_err(RecipientExportPublicationErrorV1::Store)
                                        .map(|()| export_id)
                                }
                            })
                    })
            })
        })();
        finish_recipient_export_transaction(&self.conn, result)
    }

    fn recover_recipient_exports_under_writer(
        &self,
        authority: &ConsentAuthority,
        owner: &RecipientKeyOwnerV1,
    ) -> Result<(), RecipientExportPublicationErrorV1> {
        self.conn
            .execute_batch(immediate_begin_sql())
            .map_err(storage_error)?;
        let result =
            (|| -> Result<RecipientExportRecoveryProgressV1, RecipientExportPublicationErrorV1> {
                self.require_export_consent_fence(authority)?;
                self.validate_erasure_inventory_data_version()?;
                validate_owner_directory(owner)?;
                ensure_recipient_custody_tables(&self.conn)?;
                claim_recipient_custody_directory(&self.conn, owner)?;
                ensure_recipient_export_catalog(&self.conn)?;
                reconcile_recipient_export_objects(&self.conn, owner)
                    .map_err(RecipientExportPublicationErrorV1::Store)
            })();
        match finish_recipient_export_transaction(&self.conn, result)? {
            RecipientExportRecoveryProgressV1::Complete => Ok(()),
            RecipientExportRecoveryProgressV1::Incomplete => {
                Err(RecipientExportPublicationErrorV1::RecoveryIncomplete)
            }
        }
    }

    /// Read one catalog-visible ciphertext object and verify every immutable binding.
    ///
    /// This returns only the encrypted TRX1 bytes. It never decrypts or imports
    /// the candidate Timeline into the local event store.
    ///
    /// The ciphertext is read inside the erasure `Read` fence on the catalog
    /// row's source Timeline (ADR-138 §8), so a publication whose Timeline an
    /// erasure request has access-frozen is no longer served.
    ///
    /// The catalog lookup and owner validation run before the fence because
    /// the row names the Timeline to fence. That is safe: the fence validates
    /// the erasure gate and the inventory data version at entry and again
    /// after the read, and inside the fence the envelope header's Timeline,
    /// recipient, export ID and head are checked against that same row, so a
    /// row that no longer matches the object fails closed as unavailable.
    ///
    /// # Errors
    ///
    /// Returns [`RecipientExportPublicationErrorV1::ArtifactUnavailable`] for
    /// an absent, malformed, or digest-mismatched catalog object, and for a
    /// publication whose source Timeline is access-frozen or that an ADR-138
    /// recipient-export withdrawal has retracted. Any other erasure
    /// containment failure is [`RecipientExportPublicationErrorV1::Store`].
    pub fn read_recipient_export(
        &self,
        owner: &RecipientKeyOwnerV1,
        export_id: [u8; 16],
    ) -> Result<Vec<u8>, RecipientExportPublicationErrorV1> {
        validate_owner_directory(owner)?;
        let expected = unwithdrawn_recipient_export(&self.conn, export_id)?
            .validate_for(owner)
            .ok_or(RecipientExportPublicationErrorV1::ArtifactUnavailable)?;
        self.with_erasure_read_fence(
            expected.timeline_id,
            ErasureProtectedOperationV1::Read,
            |_| Ok(read_verified_recipient_export(owner, export_id, &expected)),
        )
        .map_err(refuse_access_frozen_recipient_export)
        .flatten()
    }

    /// Recover one bounded batch of pending staging and final ciphertext files.
    ///
    /// Recovery never scans the directory, creates catalog entries, or
    /// reconstructs an export. The `SQLite` catalog remains the only visibility
    /// marker.
    ///
    /// Recovery removes files, so it runs under `authority` like the other
    /// export transactions: a leased authority whose generation the store no
    /// longer holds removes nothing and is quarantined.
    ///
    /// # Errors
    ///
    /// Returns a closed error if the durable directory or catalog cannot be
    /// inspected under the `SQLite` writer reservation, or if the consent
    /// fence refuses `authority`. Returns
    /// [`RecipientExportPublicationErrorV1::RecoveryIncomplete`] after committing
    /// a bounded batch when another pass is required.
    pub fn recover_recipient_exports(
        &mut self,
        authority: &ConsentAuthority,
        owner: &RecipientKeyOwnerV1,
    ) -> Result<(), RecipientExportPublicationErrorV1> {
        let previous_synchronous = ensure_recipient_export_durability(&self.conn)?;
        let result = self.recover_recipient_exports_under_writer(authority, owner);
        finish_recipient_export_durability(&self.conn, previous_synchronous, result)
    }

    /// Fix the next acceptance-test publication identifier.
    ///
    /// This exists only behind the nondefault test-support feature so an
    /// external test can inspect the exact interrupted object identity.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::Storage`] for a zero identifier or when another
    /// test identifier is already configured on this thread.
    #[cfg(feature = "test-support")]
    #[doc(hidden)]
    pub fn set_recipient_export_publication_test_export_id(
        &self,
        export_id: [u8; 16],
    ) -> Result<(), CoreError> {
        if export_id == [0; 16] {
            return Err(CoreError::Storage(
                "recipient export test ID must be nonzero".to_owned(),
            ));
        }
        RECIPIENT_EXPORT_PUBLICATION_TEST_EXPORT_ID.with(|configured| {
            if configured.get().is_some() {
                return Err(CoreError::Storage(
                    "recipient export test ID is already configured".to_owned(),
                ));
            }
            configured.set(Some(export_id));
            Ok(())
        })
    }

    /// Pause the next test publication for one Timeline after its fences hold.
    ///
    /// This exists only behind the nondefault test-support feature so an
    /// external test can prove that neither competing lifecycle operation
    /// can pass its real fence before catalog publication linearizes.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::Storage`] when another pause is already configured
    /// or test synchronization is unavailable.
    #[cfg(feature = "test-support")]
    #[doc(hidden)]
    pub fn pause_recipient_export_publication_after_fences_for_test(
        &self,
        timeline: TimelineId,
        entered: std::sync::mpsc::Sender<()>,
        release: std::sync::mpsc::Receiver<()>,
    ) -> Result<(), CoreError> {
        lock_recipient_export_publication_test_fence_pauses(
            &RECIPIENT_EXPORT_PUBLICATION_TEST_FENCE_PAUSES,
        )
        .and_then(|mut pauses| {
            if pauses.iter().any(|(configured, _)| *configured == timeline) {
                return Err(CoreError::Storage(
                    "recipient export test pause is already configured".to_owned(),
                ));
            }
            pauses.push((
                timeline,
                RecipientExportPublicationTestFencePause { entered, release },
            ));
            Ok(())
        })
    }

    /// Inject one narrow recipient-export boundary failure for an acceptance
    /// test. The fault is consumed by the normal publication path.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::Storage`] when another test fault is already
    /// configured on this thread.
    #[cfg(feature = "test-support")]
    #[doc(hidden)]
    pub fn inject_recipient_export_publication_test_fault(
        &self,
        fault: RecipientExportPublicationTestFaultV1,
    ) -> Result<(), CoreError> {
        RECIPIENT_EXPORT_PUBLICATION_TEST_FAULT.with(|configured| {
            if configured.get().is_some() {
                return Err(CoreError::Storage(
                    "recipient export test fault is already configured".to_owned(),
                ));
            }
            configured.set(Some(fault));
            RECIPIENT_EXPORT_PUBLICATION_TEST_NAMED_PLAINTEXT_OBSERVED
                .with(|observed| observed.set(false));
            Ok(())
        })
    }

    /// Inspect only the exact opaque object names derived from one test export
    /// identifier. This never accepts a filesystem path or scans a directory.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::Storage`] when the owner directory cannot be
    /// validated or either exact object name cannot be inspected.
    #[cfg(feature = "test-support")]
    #[doc(hidden)]
    pub fn inspect_recipient_export_publication_test_artifacts(
        &self,
        owner: &RecipientKeyOwnerV1,
        export_id: [u8; 16],
    ) -> Result<RecipientExportPublicationTestArtifactsV1, CoreError> {
        validate_owner_directory(owner).and_then(|()| {
            let named_plaintext_observed =
                RECIPIENT_EXPORT_PUBLICATION_TEST_NAMED_PLAINTEXT_OBSERVED
                    .with(|observed| observed.replace(false));
            recipient_export_test_object_exists(owner, &recipient_export_staging_name(export_id))
                .and_then(|staging_ciphertext_exists| {
                    recipient_export_test_object_exists(
                        owner,
                        &recipient_export_final_name(export_id),
                    )
                    .map(|final_ciphertext_exists| {
                        RecipientExportPublicationTestArtifactsV1 {
                            staging_ciphertext_exists,
                            final_ciphertext_exists,
                            named_plaintext_observed,
                        }
                    })
                })
        })
    }

    /// Mark one recipient epoch pending, durably remove its owned key file,
    /// then commit the irreversible registry tombstone.
    ///
    /// Destruction means durable deletion of the inventory-bound file: the
    /// exact bound name is unlinked relative to the retained private directory
    /// descriptor and the directory is synced before the receipt commits.
    /// Accepted ADR-098 says the adapter "durably deletes the owned file with
    /// a receipt bound to its original path and file identity"; it does
    /// not require overwriting the 32 key bytes, which journaling,
    /// copy-on-write, and flash-translation storage would not guarantee to
    /// erase anyway. Process copies are zeroized when dropped.
    ///
    /// Retrying a pending destruction resumes it. If an earlier attempt already
    /// unlinked the exact bound name but stopped before committing, the retry
    /// syncs the directory and commits the receipt from the stored inventory
    /// path and file identity instead of leaving the epoch pending forever.
    ///
    /// A destruction receipt therefore attests that the inventory-bound name
    /// is durably absent after an authorized destruction request. The name may
    /// already have been absent before this call (for example, unlinked by an
    /// interrupted earlier attempt); the receipt does not claim that this call
    /// performed the unlink.
    ///
    /// # Errors
    ///
    /// Returns a storage error if the requested identity is unavailable, its
    /// material cannot be safely removed, or a durable custody transition
    /// cannot commit.
    pub fn destroy_recipient_key(
        &mut self,
        owner: &RecipientKeyOwnerV1,
        epoch: u64,
        authorization_digest: pos_core::Hash,
    ) -> Result<(), CoreError> {
        let begun = recipient_owner_id_from_grantee(owner.grantee_id)
            .map_err(storage_error)
            .and_then(|owner_id| {
                let identity = KeyIdentityV1::from_parts(
                    owner_id,
                    KeyRoleV1::ExportRecipientEncryption,
                    epoch,
                );
                self.conn
                    .execute_batch(immediate_begin_sql())
                    .map_err(storage_error)
                    .and_then(|()| ensure_recipient_custody_tables(&self.conn))
                    .and_then(|()| claim_recipient_custody_directory(&self.conn, owner))
                    .and_then(|()| self.load_key_registry())
                    .and_then(|registry| {
                        registry.ok_or_else(|| {
                            CoreError::Storage("recipient registry is unavailable".to_owned())
                        })
                    })
                    .and_then(|mut registry| {
                        let record = registry.key_record(identity).ok_or_else(|| {
                            CoreError::Storage("recipient identity is unavailable".to_owned())
                        })?;
                        let digest = record.private_material_digest.ok_or_else(|| {
                            CoreError::Storage("recipient identity is already destroyed".to_owned())
                        })?;
                        let request =
                            KeyDestructionRequestV1::new(identity, digest, authorization_digest);
                        registry
                            .begin_key_destruction(request)
                            .map_err(storage_error)
                            .and_then(|outcome| {
                                if matches!(
                                    outcome,
                                    pos_core::KeyDestructionBeginOutcomeV1::Started
                                ) {
                                    self.save_key_registry_in_transaction(&registry)
                                        .map(|()| (request, outcome))
                                } else {
                                    Ok((request, outcome))
                                }
                            })
                    })
            });
        let (request, _) = finish_immediate_transaction(&self.conn, begun)?;
        self.finish_recipient_key_destruction(owner, request)
    }

    /// Resume the exact pending request under the `SQLite` writer reservation.
    ///
    /// The receipt row and registry tombstone commit together only after the
    /// directory-relative unlink and directory sync. If a process stopped after
    /// unlinking but before that commit, the exact inventory-bound name is
    /// absent; the retry re-syncs the directory and records the receipt from
    /// the inventory row's stored path and file identity. The pending epoch is
    /// never reactivated.
    fn finish_recipient_key_destruction(
        &self,
        owner: &RecipientKeyOwnerV1,
        request: KeyDestructionRequestV1,
    ) -> Result<(), CoreError> {
        let result = self
            .conn
            .execute_batch(immediate_begin_sql())
            .map_err(storage_error)
            .and_then(|()| ensure_recipient_custody_tables(&self.conn))
            .and_then(|()| claim_recipient_custody_directory(&self.conn, owner))
            .and_then(|()| self.load_key_registry())
            .and_then(|registry| {
                registry.ok_or_else(|| {
                    CoreError::Storage("recipient registry is unavailable".to_owned())
                })
            })
            .and_then(|mut registry| {
                if registry.tombstone(request.identity).is_some() {
                    return Ok(());
                }
                if !registry
                    .pending_destruction_requests()
                    .any(|pending| pending == request)
                {
                    return Err(CoreError::Storage(
                        "recipient destruction request is no longer pending".to_owned(),
                    ));
                }
                let (_, path, bound_file, inventory_digest) =
                    Self::recipient_inventory_path(&self.conn, owner, request.identity)?;
                if inventory_digest != request.expected_material_digest {
                    return Err(CoreError::Storage(
                        "recipient inventory material differs from pending destruction".to_owned(),
                    ));
                }
                delete_bound_private_key(owner, &path, bound_file, inventory_digest)?;
                let receipt = pos_core::deletion_receipt(&request);
                record_recipient_destruction_receipt(
                    &self.conn, request, &path, bound_file, receipt,
                )?;
                registry
                    .complete_key_destruction(request, receipt)
                    .map_err(storage_error)
                    .and_then(|_| {
                        i64::try_from(request.identity.epoch)
                            .map_err(storage_error)
                            .and_then(|epoch| {
                                self.conn.execute(
                    "DELETE FROM recipient_key_inventory_v1 WHERE owner_id = ?1 AND epoch = ?2",
                    rusqlite::params![
                        request.identity.owner_id.as_str(),
                        epoch
                    ],
                ).map_err(storage_error)
                            })
                    })
                    .and_then(|removed| {
                        if removed != 1 {
                            return Err(CoreError::Storage(
                                "recipient key inventory changed during destruction".to_owned(),
                            ));
                        }
                        self.save_key_registry_in_transaction(&registry)
                    })
            });
        finish_immediate_transaction(&self.conn, result)
    }

    fn recipient_inventory_path(
        connection: &Connection,
        owner: &RecipientKeyOwnerV1,
        identity: KeyIdentityV1,
    ) -> Result<
        (
            RecipientKeyDescriptorV1,
            PathBuf,
            RecipientPrivateFileIdentityV1,
            pos_core::Hash,
        ),
        CoreError,
    > {
        use std::os::unix::ffi::OsStringExt;

        i64::try_from(identity.epoch)
            .map_err(storage_error)
            .and_then(|epoch| {
                connection.query_row(
                "SELECT descriptor, material_digest, private_path, file_device, file_inode, file_uid FROM recipient_key_inventory_v1 WHERE owner_id = ?1 AND epoch = ?2",
                rusqlite::params![
                    identity.owner_id.as_str(),
                    epoch
                ],
                recipient_inventory_from_row,
            )
                .map_err(storage_error)
            })
            .and_then(|inventory| {
                RecipientKeyDescriptorV1::decode(&inventory.descriptor)
                    .map_err(storage_error)
                    .and_then(|descriptor| {
                        if descriptor.identity() != identity
                            || !descriptor.is_for_grantee(owner.grantee_id)
                        {
                            return Err(CoreError::Storage(
                                "recipient key inventory identity is invalid".to_owned(),
                            ));
                        }
                        // The writer-reserved directory claim validates the descriptor-derived
                        // filename before this identity-specific inventory lookup.
                        let path = PathBuf::from(std::ffi::OsString::from_vec(
                            inventory.private_path.clone(),
                        ));
                        inventory
                            .material_digest
                            .as_slice()
                            .try_into()
                            .map_err(|_| {
                                CoreError::Storage(
                                    "recipient key inventory material digest is invalid".to_owned(),
                                )
                            })
                            .and_then(|material_digest| {
                                RecipientPrivateFileIdentityV1::from_inventory(&inventory).map(
                                    |file_identity| {
                                        (
                                            descriptor,
                                            path,
                                            file_identity,
                                            pos_core::Hash::from_bytes(material_digest),
                                        )
                                    },
                                )
                            })
                    })
            })
    }
}

const RECIPIENT_EXPORT_PREFIX: &[u8] = b"recipient-export-";
const RECIPIENT_EXPORT_FINAL_SUFFIX: &[u8] = b".trx1";
const RECIPIENT_EXPORT_STAGING_SUFFIX: &[u8] = b".trx1.staging";
const MAX_RECIPIENT_EXPORT_RECOVERY_PER_PASS: usize = 256;
const MAX_RECIPIENT_EXPORT_CIPHERTEXT_BYTES: u64 = (1_u64 << 30) + (2 * 1024 * 1024);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RecipientExportRecoveryProgressV1 {
    Complete,
    Incomplete,
}

struct StoredRecipientExportV1 {
    owner_id: String,
    recipient_epoch: i64,
    recipient_descriptor: Vec<u8>,
    timeline_id: String,
    local_head: i64,
    logical_head: i64,
    ciphertext_length: i64,
    ciphertext_digest: Vec<u8>,
}

struct ValidatedRecipientExportCatalogV1 {
    recipient: RecipientKeyDescriptorV1,
    timeline_id: TimelineId,
    local_head: Seq,
    ciphertext_length: u64,
    ciphertext_digest: pos_core::Hash,
}

impl StoredRecipientExportV1 {
    fn validate_for(
        self,
        owner: &RecipientKeyOwnerV1,
    ) -> Option<ValidatedRecipientExportCatalogV1> {
        recipient_owner_id_from_grantee(owner.grantee_id)
            .ok()
            .and_then(|expected_owner| {
                let recipient =
                    RecipientKeyDescriptorV1::decode(&self.recipient_descriptor).ok()?;
                let recipient_epoch = u64::try_from(self.recipient_epoch).ok()?;
                let local_head = Seq::from_u64(u64::try_from(self.local_head).ok()?);
                let _logical_head = Seq::from_u64(u64::try_from(self.logical_head).ok()?);
                let ciphertext_length = u64::try_from(self.ciphertext_length).ok()?;
                if ciphertext_length > MAX_RECIPIENT_EXPORT_CIPHERTEXT_BYTES {
                    return None;
                }
                let ciphertext_digest: [u8; 32] = self.ciphertext_digest.try_into().ok()?;
                if self.owner_id != expected_owner.as_str()
                    || recipient.identity().owner_id != expected_owner
                    || recipient.identity().epoch != recipient_epoch
                    || !recipient.is_for_grantee(owner.grantee_id)
                {
                    return None;
                }
                Some(ValidatedRecipientExportCatalogV1 {
                    recipient,
                    timeline_id: parse_timeline_id(&self.timeline_id).ok()?,
                    local_head,
                    ciphertext_length,
                    ciphertext_digest: pos_core::Hash::from_bytes(ciphertext_digest),
                })
            })
    }
}

fn current_sqlite_synchronous_level(connection: &Connection) -> Result<i64, CoreError> {
    connection
        .query_row("PRAGMA synchronous", [], |row| row.get(0))
        .map_err(storage_error)
}

fn recipient_export_synchronous_level(connection: &Connection) -> Result<i64, CoreError> {
    #[cfg(test)]
    if let Some(synchronous) = RECIPIENT_DURABILITY_SYNCHRONOUS_OVERRIDE.with(std::cell::Cell::take)
    {
        return Ok(synchronous);
    }
    #[cfg(test)]
    if RECIPIENT_DURABILITY_SYNCHRONOUS_READ_FAILURE.with(std::cell::Cell::get) {
        return Err(CoreError::Storage(
            "injected recipient export synchronous read failure".to_owned(),
        ));
    }
    current_sqlite_synchronous_level(connection)
}

fn restore_recipient_export_synchronous_level(
    connection: &Connection,
    previous_synchronous: i64,
) -> Result<(), CoreError> {
    connection
        .pragma_update(None, "synchronous", previous_synchronous)
        .map_err(storage_error)
}

fn ensure_recipient_export_durability(connection: &Connection) -> Result<i64, CoreError> {
    let journal_mode: String = connection
        .query_row("PRAGMA journal_mode", [], |row| row.get(0))
        .map_err(storage_error)?;
    if !journal_mode.eq_ignore_ascii_case("wal") {
        return Err(CoreError::Storage(
            "recipient export publication requires SQLite WAL".to_owned(),
        ));
    }
    let previous_synchronous = current_sqlite_synchronous_level(connection)?;
    connection
        .execute_batch("PRAGMA synchronous=FULL")
        .map_err(storage_error)?;
    match recipient_export_synchronous_level(connection) {
        Ok(synchronous) if synchronous >= 2 => Ok(previous_synchronous),
        Ok(_) => {
            restore_recipient_export_synchronous_level(connection, previous_synchronous)?;
            Err(CoreError::Storage(
                "recipient export publication requires SQLite synchronous=FULL".to_owned(),
            ))
        }
        Err(error) => {
            restore_recipient_export_synchronous_level(connection, previous_synchronous)?;
            Err(error)
        }
    }
}

fn finish_recipient_export_durability<T>(
    connection: &Connection,
    previous_synchronous: i64,
    result: Result<T, RecipientExportPublicationErrorV1>,
) -> Result<T, RecipientExportPublicationErrorV1> {
    // The transaction outcome is already conclusive. A best-effort setting
    // restoration failure leaves the safer FULL mode enabled and must not
    // reclassify a committed publication as failed.
    drop(restore_recipient_export_synchronous_level(
        connection,
        previous_synchronous,
    ));
    result
}

fn finish_recipient_export_transaction<T>(
    connection: &Connection,
    result: Result<T, RecipientExportPublicationErrorV1>,
) -> Result<T, RecipientExportPublicationErrorV1> {
    finish_transaction(
        connection,
        result,
        |commit_error, rollback_error| {
            RecipientExportPublicationErrorV1::Store(rollback_error.map_or_else(
                || CoreError::Storage(format!("transaction commit failed: {commit_error}")),
                |rollback_error| {
                    CoreError::StorageOutcomeUnknown(format!(
                        "transaction commit failed: {commit_error}; rollback failed: {rollback_error}"
                    ))
                },
            ))
        },
        |error, rollback_error| {
            RecipientExportPublicationErrorV1::Store(CoreError::StorageOutcomeUnknown(format!(
                "{error}; rollback failed: {rollback_error}"
            )))
        },
    )
}

fn ensure_recipient_export_catalog(connection: &Connection) -> Result<(), CoreError> {
    connection
        .execute_batch(
            "CREATE TABLE IF NOT EXISTS recipient_export_catalog_v1 (
                export_id BLOB NOT NULL PRIMARY KEY CHECK (length(export_id) = 16),
                owner_id TEXT NOT NULL,
                recipient_epoch INTEGER NOT NULL CHECK (recipient_epoch > 0),
                recipient_descriptor BLOB NOT NULL,
                timeline_id TEXT NOT NULL,
                local_head INTEGER NOT NULL CHECK (local_head >= 0),
                logical_head INTEGER NOT NULL CHECK (logical_head >= 0),
                ciphertext_length INTEGER NOT NULL CHECK (ciphertext_length >= 0),
                ciphertext_digest BLOB NOT NULL CHECK (length(ciphertext_digest) = 32)
            );
            CREATE TABLE IF NOT EXISTS recipient_export_pending_v1 (
                export_id BLOB NOT NULL PRIMARY KEY CHECK (length(export_id) = 16),
                owner_id TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS recipient_export_pending_owner_v1
                ON recipient_export_pending_v1 (owner_id, export_id);
            CREATE INDEX IF NOT EXISTS recipient_export_catalog_timeline_v1
                ON recipient_export_catalog_v1 (timeline_id, export_id);
            CREATE TABLE IF NOT EXISTS recipient_export_withdrawals_v1 (
                export_id BLOB NOT NULL PRIMARY KEY CHECK (length(export_id) = 16),
                target BLOB NOT NULL UNIQUE CHECK (length(target) = 32),
                owner_id TEXT NOT NULL,
                timeline_id TEXT NOT NULL,
                ciphertext_length INTEGER NOT NULL CHECK (ciphertext_length >= 0),
                ciphertext_digest BLOB NOT NULL CHECK (length(ciphertext_digest) = 32),
                directory_identity BLOB NULL
                    CHECK (directory_identity IS NULL OR length(directory_identity) = 16),
                final_identity BLOB NULL
                    CHECK (final_identity IS NULL OR length(final_identity) = 20),
                staging_identity BLOB NULL
                    CHECK (staging_identity IS NULL OR length(staging_identity) = 20),
                capture_status INTEGER NOT NULL CHECK (capture_status IN (0, 1, 2, 3)),
                objects_deleted INTEGER NOT NULL CHECK (objects_deleted IN (0, 1)),
                disposition BLOB NULL CHECK (disposition IS NULL OR length(disposition) = 32),
                committed_elo1 BLOB NULL
                    CHECK (committed_elo1 IS NULL OR length(committed_elo1) = 32)
            );",
        )
        .map_err(storage_error)
}

/// The catalog row of `export_id`, unless it is absent or an ADR-138
/// recipient-export withdrawal has retracted it.
fn unwithdrawn_recipient_export(
    connection: &Connection,
    export_id: [u8; 16],
) -> Result<StoredRecipientExportV1, RecipientExportPublicationErrorV1> {
    let stored = load_recipient_export_catalog(connection, export_id)?
        .ok_or(RecipientExportPublicationErrorV1::ArtifactUnavailable)?;
    if recipient_export_withdrawal_contains(connection, export_id)? {
        return Err(RecipientExportPublicationErrorV1::ArtifactUnavailable);
    }
    Ok(stored)
}

/// Whether an ADR-138 withdrawal row names `export_id`; such an identity is
/// never served nor reserved again. The table is created with the catalog.
fn recipient_export_withdrawal_contains(
    connection: &Connection,
    export_id: [u8; 16],
) -> Result<bool, CoreError> {
    connection
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM recipient_export_withdrawals_v1 WHERE export_id = ?1)",
            rusqlite::params![export_id.as_slice()],
            |row| row.get(0),
        )
        .map_err(storage_error)
}

fn record_recipient_export_catalog(
    connection: &Connection,
    owner: &RecipientKeyOwnerV1,
    publication: &PublishedRecipientExportV1,
) -> Result<(), CoreError> {
    recipient_owner_id_from_grantee(owner.grantee_id)
        .map_err(storage_error)
        .and_then(|owner_id| {
            let epoch =
                i64::try_from(publication.recipient.identity().epoch).map_err(storage_error)?;
            let local_head =
                i64::try_from(publication.local_head.as_u64()).map_err(storage_error)?;
            let logical_head =
                i64::try_from(publication.logical_head.as_u64()).map_err(storage_error)?;
            let ciphertext_length =
                i64::try_from(publication.ciphertext_length).map_err(storage_error)?;
            connection
                .execute(
                    "INSERT INTO recipient_export_catalog_v1
                     (export_id, owner_id, recipient_epoch, recipient_descriptor, timeline_id,
                      local_head, logical_head, ciphertext_length, ciphertext_digest)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                    rusqlite::params![
                        publication.export_id.as_slice(),
                        owner_id.as_str(),
                        epoch,
                        publication.recipient.encode(),
                        publication.timeline_id.to_string(),
                        local_head,
                        logical_head,
                        ciphertext_length,
                        publication.ciphertext_digest.as_bytes().as_slice(),
                    ],
                )
                .map(|_| ())
                .map_err(storage_error)
        })
}

fn recipient_export_catalog_exists(connection: &Connection) -> Result<bool, CoreError> {
    connection
        .query_row(
            "SELECT EXISTS(
                SELECT 1 FROM sqlite_schema
                WHERE type = 'table' AND name = 'recipient_export_catalog_v1'
            )",
            [],
            |row| row.get(0),
        )
        .map_err(storage_error)
}

fn load_recipient_export_catalog(
    connection: &Connection,
    export_id: [u8; 16],
) -> Result<Option<StoredRecipientExportV1>, CoreError> {
    if !recipient_export_catalog_exists(connection)? {
        return Ok(None);
    }
    connection
        .query_row(
            "SELECT owner_id, recipient_epoch, recipient_descriptor, timeline_id,
                    local_head, logical_head, ciphertext_length, ciphertext_digest
             FROM recipient_export_catalog_v1 WHERE export_id = ?1",
            rusqlite::params![export_id.as_slice()],
            |row| {
                Ok(StoredRecipientExportV1 {
                    owner_id: row.get(0)?,
                    recipient_epoch: row.get(1)?,
                    recipient_descriptor: row.get(2)?,
                    timeline_id: row.get(3)?,
                    local_head: row.get(4)?,
                    logical_head: row.get(5)?,
                    ciphertext_length: row.get(6)?,
                    ciphertext_digest: row.get(7)?,
                })
            },
        )
        .optional()
        .map_err(storage_error)
}

fn recipient_export_catalog_contains(
    connection: &Connection,
    export_id: [u8; 16],
) -> Result<bool, CoreError> {
    connection
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM recipient_export_catalog_v1 WHERE export_id = ?1)",
            rusqlite::params![export_id.as_slice()],
            |row| row.get(0),
        )
        .map_err(storage_error)
}

fn recipient_export_pending_contains(
    connection: &Connection,
    export_id: [u8; 16],
) -> Result<bool, CoreError> {
    connection
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM recipient_export_pending_v1 WHERE export_id = ?1)",
            rusqlite::params![export_id.as_slice()],
            |row| row.get(0),
        )
        .map_err(storage_error)
}

fn recipient_export_pending_belongs_to(
    connection: &Connection,
    owner: &RecipientKeyOwnerV1,
    export_id: [u8; 16],
) -> Result<bool, CoreError> {
    recipient_owner_id_from_grantee(owner.grantee_id)
        .map_err(storage_error)
        .and_then(|owner_id| {
            connection
                .query_row(
                    "SELECT EXISTS(
                        SELECT 1 FROM recipient_export_pending_v1
                        WHERE export_id = ?1 AND owner_id = ?2
                    )",
                    rusqlite::params![export_id.as_slice(), owner_id.as_str()],
                    |row| row.get(0),
                )
                .map_err(storage_error)
        })
}

fn record_recipient_export_pending(
    connection: &Connection,
    owner: &RecipientKeyOwnerV1,
    export_id: [u8; 16],
) -> Result<(), CoreError> {
    recipient_owner_id_from_grantee(owner.grantee_id)
        .map_err(storage_error)
        .and_then(|owner_id| {
            connection
                .execute(
                    "INSERT INTO recipient_export_pending_v1 (export_id, owner_id) VALUES (?1, ?2)",
                    rusqlite::params![export_id.as_slice(), owner_id.as_str()],
                )
                .map(|_| ())
                .map_err(storage_error)
        })
}

fn remove_recipient_export_pending(
    connection: &Connection,
    export_id: [u8; 16],
) -> Result<(), CoreError> {
    let removed = connection
        .execute(
            "DELETE FROM recipient_export_pending_v1 WHERE export_id = ?1",
            rusqlite::params![export_id.as_slice()],
        )
        .map_err(storage_error)?;
    if removed == 1 {
        Ok(())
    } else {
        Err(CoreError::Storage(
            "recipient export reservation is unavailable".to_owned(),
        ))
    }
}

fn load_recipient_export_pending(
    connection: &Connection,
    owner: &RecipientKeyOwnerV1,
) -> Result<(Vec<[u8; 16]>, bool), CoreError> {
    recipient_owner_id_from_grantee(owner.grantee_id)
        .map_err(storage_error)
        .and_then(|owner_id| {
            i64::try_from(MAX_RECIPIENT_EXPORT_RECOVERY_PER_PASS.saturating_add(1))
                .map_err(storage_error)
                .and_then(|limit| {
                    let mut statement = connection
                        .prepare(
                            "SELECT export_id FROM recipient_export_pending_v1
                             WHERE owner_id = ?1 ORDER BY export_id LIMIT ?2",
                        )
                        .map_err(storage_error)?;
                    let rows = statement
                        .query_map(rusqlite::params![owner_id.as_str(), limit], |row| {
                            row.get::<_, Vec<u8>>(0)
                        })
                        .map_err(storage_error)?;
                    let mut export_ids = Vec::new();
                    for row in rows {
                        let export_id: [u8; 16] =
                            row.map_err(storage_error)?.try_into().map_err(|_| {
                                CoreError::Storage(
                                    "recipient export reservation is invalid".to_owned(),
                                )
                            })?;
                        export_ids.push(export_id);
                    }
                    let incomplete = export_ids.len() > MAX_RECIPIENT_EXPORT_RECOVERY_PER_PASS;
                    if incomplete {
                        let _ = export_ids.pop();
                    }
                    Ok((export_ids, incomplete))
                })
        })
}

fn fresh_recipient_export_id() -> Result<[u8; 16], RecipientExportPublicationErrorV1> {
    #[cfg(feature = "test-support")]
    let configured_export_id =
        RECIPIENT_EXPORT_PUBLICATION_TEST_EXPORT_ID.with(std::cell::Cell::take);
    #[cfg(not(feature = "test-support"))]
    let configured_export_id = None;

    let export_id = configured_export_id.map_or_else(
        || {
            let mut export_id = [0_u8; 16];
            recipient_random_bytes(&mut export_id)
                .map_err(|error| {
                    RecipientExportPublicationErrorV1::Store(recipient_rng_error(&error))
                })
                .map(|()| export_id)
        },
        Ok,
    )?;
    if export_id == [0; 16] {
        return Err(RecipientExportPublicationErrorV1::Export(
            RecipientExportErrorV1::FieldOutOfBounds,
        ));
    }
    Ok(export_id)
}

fn recipient_export_name(export_id: [u8; 16], suffix: &[u8]) -> Vec<u8> {
    let mut name =
        Vec::with_capacity(RECIPIENT_EXPORT_PREFIX.len() + (export_id.len() * 2) + suffix.len());
    name.extend_from_slice(RECIPIENT_EXPORT_PREFIX);
    for byte in export_id {
        name.push(b"0123456789abcdef"[usize::from(byte >> 4)]);
        name.push(b"0123456789abcdef"[usize::from(byte & 0x0f)]);
    }
    name.extend_from_slice(suffix);
    name
}

fn recipient_export_final_name(export_id: [u8; 16]) -> Vec<u8> {
    recipient_export_name(export_id, RECIPIENT_EXPORT_FINAL_SUFFIX)
}

fn recipient_export_staging_name(export_id: [u8; 16]) -> Vec<u8> {
    recipient_export_name(export_id, RECIPIENT_EXPORT_STAGING_SUFFIX)
}

#[cfg(feature = "test-support")]
fn recipient_export_test_object_exists(
    owner: &RecipientKeyOwnerV1,
    name: &[u8],
) -> Result<bool, CoreError> {
    match recipient_statat(&owner.directory_file, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(_) => Ok(true),
        Err(error) if error == rustix::io::Errno::NOENT => Ok(false),
        Err(error) => Err(storage_error(error)),
    }
}

fn validate_recipient_export_file(
    metadata: &std::fs::Metadata,
    owner: &RecipientKeyOwnerV1,
    expected_length: u64,
) -> Result<(), CoreError> {
    use std::os::unix::fs::MetadataExt;

    if !metadata.is_file()
        || metadata.nlink() != 1
        || metadata.mode() & 0o777 != 0o600
        || metadata.uid() != owner.directory_uid
        || metadata.len() != expected_length
    {
        return Err(CoreError::Storage(
            "recipient export object is not a private single-link file".to_owned(),
        ));
    }
    Ok(())
}

fn verify_recipient_export_entry(
    owner: &RecipientKeyOwnerV1,
    name: &[u8],
    expected_length: u64,
) -> Result<(), CoreError> {
    recipient_statat(&owner.directory_file, name, AtFlags::SYMLINK_NOFOLLOW)
        .map_err(storage_error)
        .and_then(|metadata| {
            if (metadata.st_mode & libc::S_IFMT) != libc::S_IFREG
                || metadata.st_nlink != 1
                || metadata.st_mode & 0o777 != 0o600
                || metadata.st_uid != owner.directory_uid
                || u64::try_from(metadata.st_size).ok() != Some(expected_length)
            {
                return Err(CoreError::Storage(
                    "recipient export object is not a private single-link file".to_owned(),
                ));
            }
            Ok(())
        })
}

fn write_recipient_export_ciphertext(
    owner: &RecipientKeyOwnerV1,
    export_id: [u8; 16],
    encoded: &[u8],
) -> Result<(), CoreError> {
    // `usize` is no wider than `u64` on supported Rust targets.
    let expected_length = encoded.len() as u64;
    validate_owner_directory(owner)?;
    let staging = recipient_export_staging_name(export_id);
    let final_name = recipient_export_final_name(export_id);
    #[cfg(feature = "test-support")]
    RECIPIENT_EXPORT_PUBLICATION_TEST_NAMED_PLAINTEXT_OBSERVED.with(|observed| {
        observed.set(observed.get() | RecipientTimelineExportV1::decode(encoded).is_err());
    });
    recipient_openat2(
        &owner.directory_file,
        staging.as_slice(),
        OFlags::WRONLY
            | OFlags::CREATE
            | OFlags::EXCL
            | OFlags::CLOEXEC
            | OFlags::NONBLOCK
            | OFlags::NOFOLLOW,
        Mode::from_raw_mode(0o600),
        ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS,
    )
    .map(File::from)
    .map_err(storage_error)
    .and_then(|mut file| {
        file.metadata().map_err(storage_error).and_then(|metadata| {
            validate_recipient_export_file(&metadata, owner, 0)
                .and_then(|()| recipient_write_all(&mut file, encoded).map_err(storage_error))
                .and_then(|()| {
                    #[cfg(feature = "test-support")]
                    recipient_export_publication_test_sync_fault(
                        RecipientExportPublicationTestFaultV1::FileSync,
                    )?;
                    recipient_fsync(&file).map_err(storage_error)
                })
                .and_then(|()| file.metadata().map_err(storage_error))
                .and_then(|metadata| {
                    validate_recipient_export_file(&metadata, owner, expected_length)
                })
                .and_then(|()| {
                    verify_recipient_export_entry(owner, staging.as_slice(), expected_length)
                })
                .and_then(|()| {
                    renameat_with(
                        &owner.directory_file,
                        staging.as_slice(),
                        &owner.directory_file,
                        final_name.as_slice(),
                        RenameFlags::NOREPLACE,
                    )
                    .map_err(storage_error)
                })
                .and_then(|()| {
                    #[cfg(feature = "test-support")]
                    recipient_export_publication_test_sync_fault(
                        RecipientExportPublicationTestFaultV1::DirectorySync,
                    )?;
                    recipient_fsync(&owner.directory_file).map_err(storage_error)
                })
                .and_then(|()| {
                    verify_recipient_export_entry(owner, final_name.as_slice(), expected_length)
                })
        })
    })
}

/// Read one catalog-bound ciphertext object and verify every immutable binding.
fn read_verified_recipient_export(
    owner: &RecipientKeyOwnerV1,
    export_id: [u8; 16],
    expected: &ValidatedRecipientExportCatalogV1,
) -> Result<Vec<u8>, RecipientExportPublicationErrorV1> {
    let encoded = read_recipient_export_ciphertext(owner, export_id, expected.ciphertext_length)
        .map_err(|_| RecipientExportPublicationErrorV1::ArtifactUnavailable)?;
    if pos_core::Hash::from_bytes(*blake3::hash(&encoded).as_bytes()) != expected.ciphertext_digest
    {
        return Err(RecipientExportPublicationErrorV1::ArtifactUnavailable);
    }
    let envelope = RecipientTimelineExportV1::decode(&encoded)
        .map_err(|_| RecipientExportPublicationErrorV1::ArtifactUnavailable)?;
    if envelope.header.export_id != export_id
        || envelope.header.recipient != expected.recipient
        || envelope.header.timeline_id != expected.timeline_id
        || envelope.header.local_head != expected.local_head
    {
        return Err(RecipientExportPublicationErrorV1::ArtifactUnavailable);
    }
    Ok(encoded)
}

/// Refuse an access-frozen publication as unavailable (ADR-138 §8); every
/// other containment or store failure stays a closed store error.
fn refuse_access_frozen_recipient_export(error: CoreError) -> RecipientExportPublicationErrorV1 {
    match error {
        CoreError::ErasureAccessFrozen => RecipientExportPublicationErrorV1::ArtifactUnavailable,
        other => RecipientExportPublicationErrorV1::Store(other),
    }
}

fn read_recipient_export_ciphertext(
    owner: &RecipientKeyOwnerV1,
    export_id: [u8; 16],
    expected_length: u64,
) -> Result<Vec<u8>, CoreError> {
    if expected_length > MAX_RECIPIENT_EXPORT_CIPHERTEXT_BYTES {
        return Err(CoreError::Storage(
            "recipient export object exceeds the TRX1 bound".to_owned(),
        ));
    }
    usize::try_from(expected_length)
        .map_err(storage_error)
        .and_then(|capacity| {
            validate_owner_directory(owner).and_then(|()| {
                let name = recipient_export_final_name(export_id);
                recipient_openat2(
                    &owner.directory_file,
                    name.as_slice(),
                    OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK | OFlags::NOFOLLOW,
                    Mode::empty(),
                    ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS,
                )
                .map(File::from)
                .map_err(storage_error)
                .and_then(|mut file| {
                    file.metadata().map_err(storage_error).and_then(|metadata| {
                        validate_recipient_export_file(&metadata, owner, expected_length).and_then(
                            |()| {
                                let mut encoded = vec![0_u8; capacity];
                                recipient_read_exact(&mut file, &mut encoded)
                                    .map_err(storage_error)
                                    .and_then(|()| {
                                        verify_recipient_export_entry(
                                            owner,
                                            name.as_slice(),
                                            expected_length,
                                        )
                                    })
                                    .map(|()| encoded)
                            },
                        )
                    })
                })
            })
        })
}

const fn is_safe_recipient_export_entry(
    owner: &RecipientKeyOwnerV1,
    metadata: &rustix::fs::Stat,
) -> bool {
    (metadata.st_mode & libc::S_IFMT) == libc::S_IFREG
        && metadata.st_nlink == 1
        && metadata.st_mode & 0o777 == 0o600
        && metadata.st_uid == owner.directory_uid
}

fn remove_pending_recipient_export_object(
    owner: &RecipientKeyOwnerV1,
    name: &[u8],
) -> Result<bool, CoreError> {
    match recipient_statat(&owner.directory_file, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(metadata) => {
            if !is_safe_recipient_export_entry(owner, &metadata) {
                return Err(CoreError::Storage(
                    "recipient export recovery found an unsafe object".to_owned(),
                ));
            }
            recipient_unlinkat(&owner.directory_file, name, AtFlags::empty())
                .map_err(storage_error)?;
            Ok(true)
        }
        Err(error) if error == rustix::io::Errno::NOENT => Ok(false),
        Err(error) => Err(storage_error(error)),
    }
}

fn reconcile_recipient_export_objects(
    connection: &Connection,
    owner: &RecipientKeyOwnerV1,
) -> Result<RecipientExportRecoveryProgressV1, CoreError> {
    let (export_ids, incomplete) = load_recipient_export_pending(connection, owner)?;
    let mut changed_directory = false;
    for export_id in export_ids {
        if recipient_export_catalog_contains(connection, export_id)? {
            remove_recipient_export_pending(connection, export_id)?;
            continue;
        }
        let staging = recipient_export_staging_name(export_id);
        let final_name = recipient_export_final_name(export_id);
        changed_directory |= remove_pending_recipient_export_object(owner, staging.as_slice())?;
        changed_directory |= remove_pending_recipient_export_object(owner, final_name.as_slice())?;
        remove_recipient_export_pending(connection, export_id)?;
    }
    if changed_directory {
        recipient_fsync(&owner.directory_file).map_err(storage_error)?;
    }
    Ok(if incomplete {
        RecipientExportRecoveryProgressV1::Incomplete
    } else {
        RecipientExportRecoveryProgressV1::Complete
    })
}

fn validate_recipient_key_inventory(
    owner: &RecipientKeyOwnerV1,
    owner_id: &OwnerIdV1,
    registry: &KeyRegistryStateV1,
    inventories: &[StoredRecipientKeyInventoryV1],
) -> Result<Vec<RecipientKeyDescriptorV1>, CoreError> {
    let expected_identities = registry
        .key_records()
        .filter(|record| {
            record.identity.owner_id == *owner_id
                && record.identity.role == KeyRoleV1::ExportRecipientEncryption
                && record.private_material_digest.is_some()
        })
        .map(|record| record.identity)
        .collect::<BTreeSet<_>>();
    let pending_identities = registry
        .pending_destruction_requests()
        .map(|pending| pending.identity)
        .collect::<BTreeSet<_>>();
    let mut inventory_identities = BTreeSet::new();
    let mut descriptors = Vec::new();
    for inventory in inventories {
        let descriptor =
            RecipientKeyDescriptorV1::decode(&inventory.descriptor).map_err(storage_error)?;
        if !descriptor.is_for_grantee(owner.grantee_id) || inventory.material_digest.len() != 32 {
            return Err(CoreError::Storage(
                "recipient key inventory is invalid".to_owned(),
            ));
        }
        let mut inventory_digest = [0_u8; 32];
        inventory_digest.copy_from_slice(&inventory.material_digest);
        let inventory_digest = pos_core::Hash::from_bytes(inventory_digest);
        let identity = descriptor.identity();
        if !inventory_identities.insert(identity) {
            return Err(CoreError::Storage(
                "recipient key inventory repeats an identity".to_owned(),
            ));
        }
        if registry.key_record(identity).is_none_or(|record| {
            record.private_material_digest != Some(inventory_digest)
                || registry.tombstone(identity).is_some()
        }) {
            return Err(CoreError::Storage(
                "recipient key inventory is not an exact live registry identity".to_owned(),
            ));
        }
        // A pending destruction stays unavailable without blocking live
        // epochs: its material is neither opened nor returned.
        if pending_identities.contains(&identity) {
            continue;
        }
        // The writer-reserved directory claim has already validated this
        // descriptor-derived filename for every inventory row.
        let path = PathBuf::from(std::ffi::OsString::from_vec(inventory.private_path.clone()));
        let file_identity = RecipientPrivateFileIdentityV1::from_inventory(inventory)?;
        let material = read_bound_private_key(owner, &path, file_identity)?;
        if pos_crypto::key_roles::key_material_digest(&material).as_bytes()
            != inventory.material_digest.as_slice()
        {
            return Err(CoreError::Storage(
                "recipient private key digest differs from inventory".to_owned(),
            ));
        }
        if pos_crypto::recipient_key::recipient_public_key_from_private_v1(&material)
            != descriptor.public_key()
        {
            return Err(CoreError::Storage(
                "recipient private key does not match descriptor public key".to_owned(),
            ));
        }
        descriptors.push(descriptor);
    }
    if inventory_identities != expected_identities {
        return Err(CoreError::Storage(
            "recipient key inventory does not cover live registry identities".to_owned(),
        ));
    }
    Ok(descriptors)
}

fn recipient_private_path(directory: &Path, descriptor: RecipientKeyDescriptorV1) -> PathBuf {
    let mut name = format!("recipient-{}-", descriptor.identity().epoch);
    for byte in descriptor.fingerprint().as_bytes() {
        name.push(char::from(b"0123456789abcdef"[usize::from(byte >> 4)]));
        name.push(char::from(b"0123456789abcdef"[usize::from(byte & 0x0f)]));
    }
    name.push_str(".key");
    directory.join(name)
}

fn is_expected_recipient_private_path(
    path: &Path,
    descriptor: RecipientKeyDescriptorV1,
) -> Result<bool, CoreError> {
    let expected = recipient_private_path(Path::new("."), descriptor);
    bound_name(path)
        .and_then(|name| bound_name(&expected).map(|expected_name| name == expected_name))
}

fn ensure_recipient_custody_tables(connection: &rusqlite::Connection) -> Result<(), CoreError> {
    connection
        .execute_batch(
            "CREATE TABLE IF NOT EXISTS recipient_key_inventory_v1 (
                owner_id TEXT NOT NULL,
                epoch INTEGER NOT NULL,
                descriptor BLOB NOT NULL,
                material_digest BLOB NOT NULL,
                private_path BLOB NOT NULL,
                file_device BLOB NOT NULL CHECK (length(file_device) = 8),
                file_inode BLOB NOT NULL CHECK (length(file_inode) = 8),
                file_uid BLOB NOT NULL CHECK (length(file_uid) = 4),
                PRIMARY KEY(owner_id, epoch)
            );
            CREATE TABLE IF NOT EXISTS recipient_custody_directory_claims_v1 (
                directory_device BLOB NOT NULL CHECK (length(directory_device) = 8),
                directory_inode BLOB NOT NULL CHECK (length(directory_inode) = 8),
                grantee_id TEXT NOT NULL,
                PRIMARY KEY(directory_device, directory_inode)
            );
            CREATE TABLE IF NOT EXISTS recipient_key_destruction_receipts_v1 (
                owner_id TEXT NOT NULL,
                epoch INTEGER NOT NULL,
                request_receipt BLOB NOT NULL CHECK (length(request_receipt) = 32),
                deletion_receipt BLOB NOT NULL CHECK (length(deletion_receipt) = 32),
                private_path BLOB NOT NULL,
                file_device BLOB NOT NULL CHECK (length(file_device) = 8),
                file_inode BLOB NOT NULL CHECK (length(file_inode) = 8),
                file_uid BLOB NOT NULL CHECK (length(file_uid) = 4),
                PRIMARY KEY(owner_id, epoch)
            );",
        )
        .map_err(storage_error)
}

fn claim_recipient_custody_directory(
    connection: &rusqlite::Connection,
    owner: &RecipientKeyOwnerV1,
) -> Result<(), CoreError> {
    let grantee_id = owner.grantee_id.to_string();
    let claimed_grantee = connection
        .query_row(
            "SELECT grantee_id FROM recipient_custody_directory_claims_v1
             WHERE directory_device = ?1 AND directory_inode = ?2",
            rusqlite::params![
                owner.directory_identity.device.as_slice(),
                owner.directory_identity.inode.as_slice(),
            ],
            |row| row.get::<_, String>(0),
        )
        .optional()
        .map_err(storage_error)?;
    if let Some(claimed_grantee) = claimed_grantee {
        if claimed_grantee == grantee_id {
            return validate_directory_inventory_grantees(connection, owner);
        }
        return Err(CoreError::Storage(
            "recipient key directory is already claimed by another grantee".to_owned(),
        ));
    }

    validate_directory_inventory_grantees(connection, owner)?;
    connection
        .execute(
            "INSERT INTO recipient_custody_directory_claims_v1
             (directory_device, directory_inode, grantee_id) VALUES (?1, ?2, ?3)",
            rusqlite::params![
                owner.directory_identity.device.as_slice(),
                owner.directory_identity.inode.as_slice(),
                grantee_id,
            ],
        )
        .map(|_| ())
        .map_err(storage_error)
}

fn validate_directory_inventory_grantees(
    connection: &rusqlite::Connection,
    owner: &RecipientKeyOwnerV1,
) -> Result<(), CoreError> {
    use std::os::unix::ffi::OsStringExt;

    connection
        .prepare(
            "SELECT descriptor, material_digest, private_path, file_device, file_inode, file_uid
             FROM recipient_key_inventory_v1",
        )
        .map_err(storage_error)
        .and_then(|mut statement| {
            statement
                .query_map([], recipient_inventory_from_row)
                .map_err(storage_error)
                .and_then(|rows| rows.collect::<Result<Vec<_>, _>>().map_err(storage_error))
        })
        .and_then(|inventories| {
            for inventory in inventories {
                let descriptor = RecipientKeyDescriptorV1::decode(&inventory.descriptor)
                    .map_err(storage_error)?;
                let path =
                    PathBuf::from(std::ffi::OsString::from_vec(inventory.private_path.clone()));
                if !is_expected_recipient_private_path(&path, descriptor)? {
                    return Err(CoreError::Storage(
                        "recipient key inventory path does not match descriptor".to_owned(),
                    ));
                }
                let file_identity = RecipientPrivateFileIdentityV1::from_inventory(&inventory)?;
                let name = bound_name(&path)?;
                let is_path_alias_here = path.parent().is_some_and(|parent| {
                    std::fs::symlink_metadata(parent).is_ok_and(|metadata| {
                        metadata.is_dir()
                            && !metadata.file_type().is_symlink()
                            && RecipientPrivateDirectoryIdentityV1::from_metadata(&metadata)
                                == owner.directory_identity
                    })
                });
                let entry =
                    recipient_statat(&owner.directory_file, name, AtFlags::SYMLINK_NOFOLLOW);
                let is_bound_here = match entry {
                    Ok(metadata) => {
                        let matches_inventory = metadata.st_dev.to_be_bytes()
                            == file_identity.device
                            && metadata.st_ino.to_be_bytes() == file_identity.inode
                            && metadata.st_uid.to_be_bytes() == file_identity.uid;
                        if is_path_alias_here && !matches_inventory {
                            return Err(CoreError::Storage(
                                "recipient directory conflicts with registered inventory"
                                    .to_owned(),
                            ));
                        }
                        matches_inventory
                    }
                    Err(rustix::io::Errno::NOENT) => false,
                    Err(error) => return Err(CoreError::Storage(error.to_string())),
                };
                if (is_bound_here || is_path_alias_here)
                    && !descriptor.is_for_grantee(owner.grantee_id)
                {
                    return Err(CoreError::Storage(
                        "recipient directory inventory belongs to another grantee".to_owned(),
                    ));
                }
            }
            Ok(())
        })
}

fn record_recipient_destruction_receipt(
    connection: &rusqlite::Connection,
    request: KeyDestructionRequestV1,
    path: &Path,
    identity: RecipientPrivateFileIdentityV1,
    receipt: pos_core::Hash,
) -> Result<(), CoreError> {
    let request_receipt = pos_core::deletion_receipt(&request);
    i64::try_from(request.identity.epoch)
        .map_err(storage_error)
        .and_then(|epoch| {
            connection
                .execute(
            "INSERT INTO recipient_key_destruction_receipts_v1
             (owner_id, epoch, request_receipt, deletion_receipt, private_path, file_device, file_inode, file_uid)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            rusqlite::params![
                request.identity.owner_id.as_str(),
                epoch,
                request_receipt.as_bytes().as_slice(),
                receipt.as_bytes().as_slice(),
                path.as_os_str().as_encoded_bytes(),
                identity.device.as_slice(),
                identity.inode.as_slice(),
                identity.uid.as_slice(),
            ],
                )
                .map(|_| ())
                .map_err(storage_error)
        })
}

fn quarantine_unregistered_staged_material(
    owner: &RecipientKeyOwnerV1,
    inventory: &[StoredRecipientKeyInventoryV1],
) -> Result<(), CoreError> {
    use std::os::unix::ffi::OsStrExt;

    let registered_names = inventory
        .iter()
        .filter_map(|entry| Path::new(std::ffi::OsStr::from_bytes(&entry.private_path)).file_name())
        .map(std::ffi::OsStr::as_encoded_bytes)
        .map(<[u8]>::to_vec)
        .collect::<BTreeSet<_>>();
    rustix::fs::Dir::read_from(&owner.directory_file)
        .map_err(storage_error)
        .and_then(|mut directory| {
            std::iter::from_fn(|| directory.read()).try_for_each(|entry| {
                entry.map_err(storage_error).and_then(|entry| {
                    let name = entry.file_name();
                    let bytes = name.to_bytes();
                    if !bytes.starts_with(b"recipient-")
                        || !bytes.ends_with(b".key")
                        || registered_names.contains(bytes)
                    {
                        Ok(())
                    } else {
                        quarantine_staged_entry(owner, name)
                    }
                })
            })
        })
}

/// Upper bound on quarantined entries one writer-serialized recovery removes,
/// so a directory flooded with orphans cannot hold the writer reservation for
/// an unbounded time. Remaining entries are purged by later recoveries.
const MAX_QUARANTINE_PURGE_PER_RECOVERY: usize = 256;

fn is_quarantined_recipient_name(name: &[u8]) -> bool {
    name.starts_with(b".recipient-") && name.ends_with(b".key.orphan")
}

/// Delete quarantined unregistered private material.
///
/// Quarantine only renames material that no durable inventory row names, so
/// a `.recipient-*.key.orphan` entry is never registered custody. Names are
/// collected before unlinking so directory iteration is not mutated in place.
/// Only regular files are purged: quarantine never produces any other entry
/// type, so a matching directory, symlink, or special file is left in place
/// rather than failing recovery or consuming the per-recovery purge budget.
fn purge_quarantined_material(owner: &RecipientKeyOwnerV1) -> Result<(), CoreError> {
    rustix::fs::Dir::read_from(&owner.directory_file)
        .map_err(storage_error)
        .and_then(|mut directory| {
            std::iter::from_fn(|| directory.read())
                .filter_map(|entry| {
                    entry
                        .and_then(|entry| quarantined_regular_file_name(owner, &entry))
                        .transpose()
                })
                .take(MAX_QUARANTINE_PURGE_PER_RECOVERY)
                .collect::<Result<Vec<_>, _>>()
                .map_err(storage_error)
        })
        .and_then(|names| {
            names.iter().try_for_each(|name| {
                recipient_unlinkat(&owner.directory_file, name.as_c_str(), AtFlags::empty())
                    .map_err(storage_error)
            })
        })
        .and_then(|()| recipient_fsync(&owner.directory_file).map_err(storage_error))
}

fn quarantined_regular_file_name(
    owner: &RecipientKeyOwnerV1,
    entry: &rustix::fs::DirEntry,
) -> Result<Option<std::ffi::CString>, rustix::io::Errno> {
    let name = entry.file_name();
    if !is_quarantined_recipient_name(name.to_bytes()) {
        return Ok(None);
    }
    recipient_statat(&owner.directory_file, name, AtFlags::SYMLINK_NOFOLLOW).map(|metadata| {
        ((metadata.st_mode & libc::S_IFMT) == libc::S_IFREG).then(|| name.to_owned())
    })
}

fn quarantine_unregistered_owned_staged_material(
    owner: &RecipientKeyOwnerV1,
) -> Result<(), CoreError> {
    use std::os::unix::ffi::OsStrExt;

    rustix::fs::Dir::read_from(&owner.directory_file)
        .map_err(storage_error)
        .and_then(|mut directory| {
            std::iter::from_fn(|| directory.read()).try_for_each(|entry| {
                entry.map_err(storage_error).and_then(|entry| {
                    let name = entry.file_name();
                    let path = Path::new(std::ffi::OsStr::from_bytes(name.to_bytes()));
                    staged_recipient_epoch(path.as_os_str()).map_or_else(
                        || Ok(()),
                        |epoch| {
                            read_unregistered_staged_private_key(owner, path).and_then(|material| {
                                let public_key =
                                    pos_crypto::recipient_key::recipient_public_key_from_private_v1(
                                        &material,
                                    );
                                RecipientKeyDescriptorV1::for_grantee(
                                    owner.grantee_id,
                                    epoch,
                                    public_key,
                                )
                                .map_err(storage_error)
                                .and_then(|descriptor| {
                                    bound_name(&recipient_private_path(
                                        &owner.directory,
                                        descriptor,
                                    ))
                                    .and_then(|expected| {
                                        if expected == path {
                                            quarantine_staged_entry(owner, name)
                                        } else {
                                            Ok(())
                                        }
                                    })
                                })
                            })
                        },
                    )
                })
            })
        })
}

fn staged_recipient_epoch(name: &std::ffi::OsStr) -> Option<u64> {
    let name = name.to_str()?;
    let epoch = name
        .strip_prefix("recipient-")?
        .strip_suffix(".key")?
        .split_once('-')?
        .0;
    let epoch = epoch.parse().ok()?;
    (epoch != 0).then_some(epoch)
}

fn read_unregistered_staged_private_key(
    owner: &RecipientKeyOwnerV1,
    name: &Path,
) -> Result<Zeroizing<[u8; 32]>, CoreError> {
    validate_owner_directory(owner).and_then(|()| {
        recipient_openat2(
            &owner.directory_file,
            name,
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK | OFlags::NOFOLLOW,
            Mode::empty(),
            ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS,
        )
        .map(File::from)
        .map_err(storage_error)
        .and_then(|mut file| {
            file.metadata().map_err(storage_error).and_then(|metadata| {
                let identity = recipient_private_file_identity(&metadata);
                if identity.uid != owner.directory_uid.to_be_bytes() {
                    return Err(CoreError::Storage(
                        "recipient private file owner differs from private directory owner"
                            .to_owned(),
                    ));
                }
                validate_private_file(&metadata, identity).and_then(|()| {
                    let mut material = Zeroizing::new([0_u8; 32]);
                    recipient_read_exact(&mut file, &mut *material)
                        .map_err(storage_error)
                        .and_then(|()| verify_bound_entry(owner, name, identity).map(|()| material))
                })
            })
        })
    })
}

fn quarantine_staged_entry(
    owner: &RecipientKeyOwnerV1,
    name: &std::ffi::CStr,
) -> Result<(), CoreError> {
    let bytes = name.to_bytes();
    let mut quarantine = Vec::with_capacity(bytes.len() + 8);
    quarantine.extend_from_slice(b".");
    quarantine.extend_from_slice(bytes);
    quarantine.extend_from_slice(b".orphan");
    std::ffi::CString::new(quarantine)
        .map_err(storage_error)
        .and_then(|quarantine| {
            renameat_with(
                &owner.directory_file,
                name,
                &owner.directory_file,
                quarantine.as_c_str(),
                RenameFlags::NOREPLACE,
            )
            .map_err(storage_error)
        })
        .and_then(|()| recipient_fsync(&owner.directory_file).map_err(storage_error))
}

fn validate_owner_directory(owner: &RecipientKeyOwnerV1) -> Result<(), CoreError> {
    use std::os::unix::fs::MetadataExt;

    owner
        .directory_file
        .metadata()
        .map_err(storage_error)
        .and_then(|metadata| {
            if !metadata.is_dir()
                || metadata.mode() & 0o777 != 0o700
                || metadata.uid() != owner.directory_uid
                || RecipientPrivateDirectoryIdentityV1::from_metadata(&metadata)
                    != owner.directory_identity
            {
                return Err(CoreError::Storage(
                    "recipient key directory is no longer private and owner-bound".to_owned(),
                ));
            }
            Ok(())
        })
}

fn bound_name(path: &Path) -> Result<&Path, CoreError> {
    let Some(name) = path.file_name() else {
        return Err(CoreError::Storage(
            "recipient private key path has no file name".to_owned(),
        ));
    };
    Ok(Path::new(name))
}

fn validate_private_file(
    metadata: &std::fs::Metadata,
    expected: RecipientPrivateFileIdentityV1,
) -> Result<(), CoreError> {
    use std::os::unix::fs::MetadataExt;

    if !metadata.is_file()
        || metadata.nlink() != 1
        || metadata.mode() & 0o777 != 0o600
        || metadata.len() != 32
        || RecipientPrivateFileIdentityV1::from_metadata(metadata) != expected
    {
        return Err(CoreError::Storage(
            "recipient private file is not the bound private single-link file".to_owned(),
        ));
    }
    Ok(())
}

fn verify_bound_entry(
    owner: &RecipientKeyOwnerV1,
    name: &Path,
    expected: RecipientPrivateFileIdentityV1,
) -> Result<(), CoreError> {
    recipient_statat(&owner.directory_file, name, AtFlags::SYMLINK_NOFOLLOW)
        .map_err(storage_error)
        .and_then(|metadata| {
            if (metadata.st_mode & libc::S_IFMT) != libc::S_IFREG
                || metadata.st_nlink != 1
                || metadata.st_mode & 0o777 != 0o600
                || metadata.st_size != 32
                || metadata.st_dev.to_be_bytes() != expected.device
                || metadata.st_ino.to_be_bytes() != expected.inode
                || metadata.st_uid.to_be_bytes() != expected.uid
            {
                return Err(CoreError::Storage(
                    "recipient private file is not the bound private single-link file".to_owned(),
                ));
            }
            Ok(())
        })
}

fn read_bound_private_key(
    owner: &RecipientKeyOwnerV1,
    path: &Path,
    expected: RecipientPrivateFileIdentityV1,
) -> Result<Zeroizing<[u8; 32]>, CoreError> {
    validate_owner_directory(owner).and_then(|()| {
        bound_name(path).and_then(|name| {
            recipient_openat2(
                &owner.directory_file,
                name,
                OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK | OFlags::NOFOLLOW,
                Mode::empty(),
                ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS,
            )
            .map(File::from)
            .map_err(storage_error)
            .and_then(|mut file| {
                file.metadata().map_err(storage_error).and_then(|metadata| {
                    validate_private_file(&metadata, expected).and_then(|()| {
                        let mut material = Zeroizing::new([0_u8; 32]);
                        recipient_read_exact(&mut file, &mut *material)
                            .map_err(storage_error)
                            .and_then(|()| {
                                verify_bound_entry(owner, name, expected).map(|()| material)
                            })
                    })
                })
            })
        })
    })
}

/// Durably remove the inventory-bound private file for a pending destruction.
///
/// A previous attempt may have unlinked the exact inventory-bound name and then
/// stopped before its receipt/registry commit. When that name is now absent
/// under the writer reservation, the directory is synced again so the earlier
/// unlink is durable, and the caller records the receipt from the stored
/// inventory path and file identity. No material digest is re-derived for an
/// absent file; the pending request already binds the registered digest.
///
/// The resulting receipt attests only that the inventory-bound name is absent
/// after an authorized destruction request, not that this call unlinked it.
fn delete_bound_private_key(
    owner: &RecipientKeyOwnerV1,
    path: &Path,
    expected: RecipientPrivateFileIdentityV1,
    material_digest: pos_core::Hash,
) -> Result<(), CoreError> {
    validate_owner_directory(owner).and_then(|()| {
        bound_name(path).and_then(|name| {
            match recipient_statat(&owner.directory_file, name, AtFlags::SYMLINK_NOFOLLOW) {
                Err(rustix::io::Errno::NOENT) => {
                    recipient_fsync(&owner.directory_file).map_err(storage_error)
                }
                _ => unlink_present_private_key(owner, name, expected, material_digest),
            }
        })
    })
}

fn unlink_present_private_key(
    owner: &RecipientKeyOwnerV1,
    name: &Path,
    expected: RecipientPrivateFileIdentityV1,
    material_digest: pos_core::Hash,
) -> Result<(), CoreError> {
    recipient_openat2(
        &owner.directory_file,
        name,
        OFlags::RDWR | OFlags::CLOEXEC | OFlags::NONBLOCK | OFlags::NOFOLLOW,
        Mode::empty(),
        ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS,
    )
    .map(File::from)
    .map_err(storage_error)
    .and_then(|mut file| {
        file.metadata().map_err(storage_error).and_then(|metadata| {
            validate_private_file(&metadata, expected).and_then(|()| {
                let mut material = Zeroizing::new([0_u8; 32]);
                recipient_read_exact(&mut file, &mut *material)
                    .map_err(storage_error)
                    .map(|()| material)
                    .and_then(|material| {
                        if pos_crypto::key_roles::key_material_digest(&material) != material_digest
                        {
                            return Err(CoreError::Storage(
                                "recipient private key digest differs from pending destruction"
                                    .to_owned(),
                            ));
                        }
                        recipient_fsync(&file)
                            .map_err(storage_error)
                            .and_then(|()| {
                                verify_bound_entry(owner, name, expected).and_then(|()| {
                                    recipient_unlinkat(
                                        &owner.directory_file,
                                        name,
                                        AtFlags::empty(),
                                    )
                                    .map_err(storage_error)
                                    .and_then(|()| {
                                        recipient_fsync(&owner.directory_file)
                                            .map_err(storage_error)
                                    })
                                })
                            })
                    })
            })
        })
    })
}

fn write_private_key(
    owner: &RecipientKeyOwnerV1,
    path: &Path,
    private_key: &[u8; 32],
) -> Result<RecipientPrivateFileIdentityV1, CoreError> {
    validate_owner_directory(owner).and_then(|()| {
        bound_name(path).and_then(|name| {
            recipient_openat2(
                &owner.directory_file,
                name,
                OFlags::WRONLY
                    | OFlags::CREATE
                    | OFlags::EXCL
                    | OFlags::CLOEXEC
                    | OFlags::NONBLOCK
                    | OFlags::NOFOLLOW,
                Mode::from_raw_mode(0o600),
                ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS,
            )
            .map(File::from)
            .map_err(storage_error)
            .and_then(|mut file| {
                file.metadata().map_err(storage_error).and_then(|metadata| {
                    let identity = recipient_private_file_identity(&metadata);
                    if identity.uid != owner.directory_uid.to_be_bytes() {
                        return Err(CoreError::Storage(
                            "recipient private file owner differs from private directory owner"
                                .to_owned(),
                        ));
                    }
                    recipient_write_all(&mut file, private_key)
                        .map_err(storage_error)
                        .and_then(|()| recipient_fsync(&file).map_err(storage_error))
                        .and_then(|()| file.metadata().map_err(storage_error))
                        .and_then(|metadata| validate_private_file(&metadata, identity))
                        .and_then(|()| {
                            recipient_fsync(&owner.directory_file).map_err(storage_error)
                        })
                        .and_then(|()| verify_bound_entry(owner, name, identity))
                        .map(|()| identity)
                })
            })
        })
    })
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::{
        os::unix::fs::PermissionsExt,
        sync::{mpsc, Arc},
        time::Duration,
    };

    use crate::sqlite::blocked_write_test_support::{commit_at_next_write, UNRELATED_CHANGE};
    use pos_core::{
        ArtifactClaimInputV1, ArtifactDataClassV1, ArtifactOptionalityV1, ArtifactStateV1,
        ArtifactTransitionRuleV1, CanonicalBytes, ConsentAuthority, ConsentAuthorityErrorV1,
        ConsentAuthorityOriginV1, ConsentCapabilityToken, ConsentGrantPolicyV1,
        ConsentLeaseGenerationV1, ErasureArtifactClassV1, ErasureContainmentGateV1,
        ErasureReferenceV1, ErasureReplayClaimV1, Event, EventDraft, EventId, Hash, Kind,
        RegisteredArtifactV1, ReplayClaimEvaluationV1, ReplayClaimEvaluatorV1, SchemaVersion, Seq,
        Timeline, TimelineExport, TimelineId, TimelineMeta, TimelineMode, WallTime,
    };
    use pos_crypto::recipient_export::encrypt_timeline_export_v1;
    use rand::{rngs::StdRng, SeedableRng};
    use rusqlite::limits::Limit;
    use ulid::Ulid;

    use super::*;

    pub(super) type RecipientTestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

    const TEST_RECIPIENT_EXPORT_DIGEST: ErasureReferenceV1 =
        ErasureReferenceV1::from_digest([241; 32]);

    pub(super) struct RecipientPublicationFixture {
        pub(super) _temporary: tempfile::TempDir,
        pub(super) store: SqliteStore,
        pub(super) owner: RecipientKeyOwnerV1,
        pub(super) authority: ConsentAuthority,
        pub(super) token: ConsentCapabilityToken,
        pub(super) timeline: TimelineId,
        pub(super) descriptor: RecipientKeyDescriptorV1,
        pub(super) evaluation: ReplayClaimEvaluationV1,
    }

    fn owner_fixture() -> Result<(tempfile::TempDir, SqliteStore, RecipientKeyOwnerV1), CoreError> {
        let temporary =
            tempfile::tempdir().map_err(|error| CoreError::Storage(error.to_string()))?;
        let directory = temporary.path().join("recipient-private");
        std::fs::create_dir(&directory).map_err(|error| CoreError::Storage(error.to_string()))?;
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700))
            .map_err(|error| CoreError::Storage(error.to_string()))?;
        let store = SqliteStore::open(
            temporary
                .path()
                .join("recipient.sqlite")
                .to_str()
                .ok_or_else(|| CoreError::Storage("database path is not UTF-8".to_owned()))?,
        )?;
        let owner = RecipientKeyOwnerV1::open(directory, EntityId::new())?;
        Ok((temporary, store, owner))
    }

    fn recipient_publication_evaluation() -> RecipientTestResult<ReplayClaimEvaluationV1> {
        ReplayClaimEvaluatorV1::evaluate(
            ErasureReplayClaimV1::Exact,
            &[ArtifactClaimInputV1 {
                registration: RegisteredArtifactV1::new(
                    ErasureArtifactClassV1::Export,
                    TEST_RECIPIENT_EXPORT_DIGEST,
                    ArtifactDataClassV1::StructuralAuditMetadata,
                    None,
                    ErasureReferenceV1::from_digest([242; 32]),
                    ArtifactOptionalityV1::Required,
                    ArtifactTransitionRuleV1::PreserveExact,
                ),
                current_claim: ErasureReplayClaimV1::Exact,
                state: ArtifactStateV1::Retained,
            }],
        )
        .map_err(|error| error.to_string().into())
    }

    pub(super) fn recipient_publication_fixture() -> RecipientTestResult<RecipientPublicationFixture>
    {
        recipient_publication_fixture_of(ConsentAuthorityOriginV1::Unshared)
    }

    fn recipient_publication_fixture_of(
        origin: ConsentAuthorityOriginV1,
    ) -> RecipientTestResult<RecipientPublicationFixture> {
        let (temporary, mut store, owner) = owner_fixture()?;
        store.bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open()))?;
        let subject = EntityId::new();
        let timeline = store.create_timeline_with_meta(TimelineMeta::root_owned(
            "recipient-publication",
            subject,
        ))?;
        store.append(
            timeline.id(),
            &[EventDraft::new(
                EntityId::new(),
                Kind::new("recipient.publication.coverage.v1"),
                CanonicalBytes::from_static(b"recipient-publication"),
            )],
        )?;
        let authority = ConsentAuthority::new(origin);
        store.bind_consent_authority(authority.serving_append_permit()?)?;
        let token = authority.record_grant_on_timeline(
            timeline.id(),
            &ConsentGrantPolicyV1 {
                subject_id: subject,
                grantee_id: owner.grantee_id,
                purpose_digest: [0; 32],
                modalities: pos_core::MODALITY_EXPORT,
                min_geo_resolution: 0,
                fork_permitted: false,
                export_permitted: true,
                retention_days: 1,
                expiry_secs: 0,
                grant_seq: 1,
            },
        );
        let descriptor = store.enroll_recipient_key(&owner)?;
        Ok(RecipientPublicationFixture {
            _temporary: temporary,
            store,
            owner,
            authority,
            token,
            timeline: timeline.id(),
            descriptor,
            evaluation: recipient_publication_evaluation()?,
        })
    }

    pub(super) const fn recipient_publication_request<'a>(
        timeline: TimelineId,
        recipient: RecipientKeyDescriptorV1,
        evaluation: &'a ReplayClaimEvaluationV1,
        token: &'a ConsentCapabilityToken,
    ) -> RecipientExportRequestV1<'a> {
        RecipientExportRequestV1 {
            timeline_id: timeline,
            recipient,
            artifact_digest: TEST_RECIPIENT_EXPORT_DIGEST,
            evaluation,
            token,
            now_secs: 1,
        }
    }

    fn recipient_test_publication(
        fixture: &RecipientPublicationFixture,
        export_id: [u8; 16],
    ) -> PublishedRecipientExportV1 {
        PublishedRecipientExportV1 {
            export_id,
            recipient: fixture.descriptor,
            timeline_id: fixture.timeline,
            local_head: Seq::from_u64(1),
            logical_head: Seq::from_u64(1),
            ciphertext_length: 0,
            ciphertext_digest: Hash::from_bytes([0; 32]),
        }
    }

    const TEST_EXPORT_ID: [u8; 16] = [7; 16];

    fn encrypted_export(descriptor: RecipientKeyDescriptorV1) -> Result<Vec<u8>, CoreError> {
        let payload = b"recipient export".to_vec();
        let payload_hash = Hash::from_bytes(*blake3::hash(&payload).as_bytes());
        let export = TimelineExport {
            timeline: Timeline {
                meta: TimelineMeta {
                    id: TimelineId::from_ulid(Ulid::from(3_u128)),
                    mode: TimelineMode::Live,
                    name: None,
                    owner: Some(EntityId::from_ulid(Ulid::from(4_u128))),
                    fork_point: None,
                },
                head: Seq::from_u64(1),
            },
            events: vec![Event {
                id: EventId::from_ulid(Ulid::from(101_u128)),
                entity: EntityId::from_ulid(Ulid::from(200_u128)),
                event_type: Kind::new("test.event"),
                payload: CanonicalBytes::from_vec(payload),
                wall_time: WallTime::from_micros(1),
                seq: Seq::from_u64(1),
                causation_id: None,
                correlation_id: None,
                schema_version: SchemaVersion::V1,
                signature: None,
                signature_identity: None,
                origin: None,
                payload_hash,
            }],
            parent_fork_hash: None,
        };
        let mut rng = StdRng::from_seed([1; 32]);
        encrypt_timeline_export_v1(&export, descriptor, TEST_EXPORT_ID, &mut rng)
            .map(|encrypted| encrypted.encode())
            .map_err(storage_error)
    }

    fn plaintext_staging_export(payload: CanonicalBytes) -> TimelineExport {
        let payload_hash = Hash::from_bytes(*blake3::hash(payload.as_slice()).as_bytes());
        TimelineExport {
            timeline: Timeline {
                meta: TimelineMeta {
                    id: TimelineId::from_ulid(Ulid::from(31_u128)),
                    mode: TimelineMode::Live,
                    name: Some("recipient plaintext staging".to_owned()),
                    owner: Some(EntityId::from_ulid(Ulid::from(32_u128))),
                    fork_point: None,
                },
                head: Seq::from_u64(1),
            },
            events: vec![Event {
                id: EventId::from_ulid(Ulid::from(33_u128)),
                entity: EntityId::from_ulid(Ulid::from(34_u128)),
                event_type: Kind::new("recipient.plaintext.staging"),
                payload,
                wall_time: WallTime::from_micros(1),
                seq: Seq::from_u64(1),
                causation_id: None,
                correlation_id: None,
                schema_version: SchemaVersion::V1,
                signature: None,
                signature_identity: None,
                origin: None,
                payload_hash,
            }],
            parent_fork_hash: None,
        }
    }

    fn pause_on_next_recipient_read(started: mpsc::Sender<()>, release: mpsc::Receiver<()>) {
        RECIPIENT_READ_PAUSE.with(|pause| {
            assert!(pause.replace(Some((started, release))).is_none());
        });
    }

    fn fail_fsync_at(call: usize) {
        RECIPIENT_FSYNC_CALLS.with(|calls| calls.set(0));
        RECIPIENT_FSYNC_FAILURE.with(|failure| failure.set(Some(call)));
    }

    fn clear_fsync_fault() {
        RECIPIENT_FSYNC_FAILURE.with(|failure| failure.set(None));
        RECIPIENT_FSYNC_CALLS.with(|calls| calls.set(0));
    }

    fn set_unlink_failure(enabled: bool) {
        RECIPIENT_UNLINK_FAILURE.with(|failure| failure.set(enabled));
    }

    fn set_open_failure(enabled: bool) {
        RECIPIENT_OPEN_FAILURE.with(|failure| failure.set(enabled));
    }

    fn set_stat_failure(enabled: bool) {
        RECIPIENT_STAT_FAILURE.with(|failure| failure.set(enabled));
    }

    fn set_random_failure(enabled: bool) {
        RECIPIENT_RANDOM_FAILURE.with(|failure| failure.set(enabled));
    }

    fn set_recipient_export_synchronous_read_failure(enabled: bool) {
        RECIPIENT_DURABILITY_SYNCHRONOUS_READ_FAILURE.with(|failure| failure.set(enabled));
    }

    #[derive(Clone, Copy)]
    enum DeniedRecipientExportPragma {
        JournalMode,
        SynchronousRead,
        SynchronousWrite,
    }

    fn deny_recipient_export_pragma(
        connection: &mut Connection,
        denied: DeniedRecipientExportPragma,
    ) -> RecipientTestResult {
        use rusqlite::hooks::{AuthAction, AuthContext, Authorization};

        connection.authorizer(Some(move |context: AuthContext<'_>| {
            let deny = match context.action {
                AuthAction::Pragma { pragma_name, .. }
                    if pragma_name.eq_ignore_ascii_case("journal_mode") =>
                {
                    matches!(denied, DeniedRecipientExportPragma::JournalMode)
                }
                AuthAction::Pragma {
                    pragma_name,
                    pragma_value,
                } if pragma_name.eq_ignore_ascii_case("synchronous") => matches!(
                    (denied, pragma_value),
                    (DeniedRecipientExportPragma::SynchronousRead, None)
                        | (DeniedRecipientExportPragma::SynchronousWrite, Some(_))
                ),
                _ => false,
            };
            if deny {
                Authorization::Deny
            } else {
                Authorization::Allow
            }
        }))?;
        Ok(())
    }

    fn deny_second_recipient_export_synchronous_write(
        connection: &mut Connection,
    ) -> RecipientTestResult {
        use rusqlite::hooks::{AuthAction, AuthContext, Authorization};

        let writes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let restore_writes = Arc::clone(&writes);
        connection.authorizer(Some(move |context: AuthContext<'_>| {
            if matches!(
                context.action,
                AuthAction::Pragma {
                    pragma_name,
                    pragma_value: Some(_),
                } if pragma_name.eq_ignore_ascii_case("synchronous")
            ) && restore_writes.fetch_add(1, std::sync::atomic::Ordering::SeqCst) > 0
            {
                Authorization::Deny
            } else {
                Authorization::Allow
            }
        }))?;
        Ok(())
    }

    fn clear_recipient_export_authorizer(connection: &mut Connection) -> RecipientTestResult {
        use rusqlite::hooks::{AuthContext, Authorization};

        connection.authorizer(None::<fn(AuthContext<'_>) -> Authorization>)?;
        Ok(())
    }

    #[derive(Clone, Copy)]
    enum RecipientExportSqlAction {
        CreateTable(&'static str),
        Delete(&'static str),
        Insert(&'static str),
        Read(&'static str),
        Select,
    }

    #[derive(Clone, Copy, Eq, PartialEq)]
    enum RecipientExportSqlOperation {
        CreateTable,
        Delete,
        Insert,
        Read,
    }

    impl RecipientExportSqlAction {
        const fn operation(self) -> Option<RecipientExportSqlOperation> {
            match self {
                Self::CreateTable(_) => Some(RecipientExportSqlOperation::CreateTable),
                Self::Delete(_) => Some(RecipientExportSqlOperation::Delete),
                Self::Insert(_) => Some(RecipientExportSqlOperation::Insert),
                Self::Read(_) => Some(RecipientExportSqlOperation::Read),
                Self::Select => None,
            }
        }

        const fn table(self) -> Option<&'static str> {
            match self {
                Self::CreateTable(table)
                | Self::Delete(table)
                | Self::Insert(table)
                | Self::Read(table) => Some(table),
                Self::Select => None,
            }
        }
    }

    fn deny_recipient_export_sql_action(
        connection: &mut Connection,
        action: RecipientExportSqlAction,
    ) -> RecipientTestResult {
        use rusqlite::hooks::{AuthAction, AuthContext, Authorization};

        connection.authorizer(Some(move |context: AuthContext<'_>| {
            let observed = match context.action {
                AuthAction::CreateTable { table_name } => {
                    Some((RecipientExportSqlOperation::CreateTable, table_name))
                }
                AuthAction::Delete { table_name } => {
                    Some((RecipientExportSqlOperation::Delete, table_name))
                }
                AuthAction::Insert { table_name } => {
                    Some((RecipientExportSqlOperation::Insert, table_name))
                }
                AuthAction::Read { table_name, .. } => {
                    Some((RecipientExportSqlOperation::Read, table_name))
                }
                _ => None,
            };
            let denied = (matches!(action, RecipientExportSqlAction::Select)
                && matches!(context.action, AuthAction::Select))
                || observed.is_some_and(|(operation, table)| {
                    action.operation() == Some(operation) && action.table() == Some(table)
                });
            if denied {
                Authorization::Deny
            } else {
                Authorization::Allow
            }
        }))?;
        Ok(())
    }

    fn deny_nth_recipient_export_begin(
        connection: &mut Connection,
        denied_begin: usize,
    ) -> RecipientTestResult {
        use rusqlite::hooks::{AuthAction, AuthContext, Authorization, TransactionOperation};

        let begins = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let observed_begins = Arc::clone(&begins);
        connection.authorizer(Some(move |context: AuthContext<'_>| {
            if matches!(
                context.action,
                AuthAction::Transaction {
                    operation: TransactionOperation::Begin
                }
            ) && observed_begins.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1
                == denied_begin
            {
                Authorization::Deny
            } else {
                Authorization::Allow
            }
        }))?;
        Ok(())
    }

    fn override_next_recipient_random_bytes(bytes: Vec<u8>) {
        RECIPIENT_RANDOM_OVERRIDE.with(|override_bytes| {
            assert!(override_bytes.replace(Some(bytes)).is_none());
        });
    }

    fn set_read_failure(enabled: bool) {
        RECIPIENT_READ_FAILURE.with(|failure| failure.set(enabled));
    }

    fn set_write_failure(enabled: bool) {
        RECIPIENT_WRITE_FAILURE.with(|failure| failure.set(enabled));
    }

    fn set_file_owner_mismatch(enabled: bool) {
        RECIPIENT_FILE_OWNER_MISMATCH.with(|mismatch| mismatch.set(enabled));
    }

    fn set_begin_failure(enabled: bool) {
        super::super::FAIL_BEGIN_IMMEDIATE.with(|failure| failure.set(enabled));
    }

    fn replace_directory_after_open(directory: PathBuf, replacement: PathBuf) {
        RECIPIENT_OPEN_REPLACEMENT.with(|fault| fault.replace(Some((directory, replacement))));
    }

    #[test]
    fn recipient_export_plaintext_staging_requires_owned_payloads_and_scrubs_source(
    ) -> RecipientTestResult {
        let shared_payload = CanonicalBytes::from_vec(b"shared plaintext".to_vec());
        let retained_payload = shared_payload.clone();
        let mut shared_export = plaintext_staging_export(shared_payload);
        assert!(!shared_export.plaintext_staging_is_exclusively_owned());
        assert!(!shared_export.zeroize_plaintext_staging());
        assert_eq!(retained_payload.as_slice(), b"shared plaintext");
        assert!(RecipientExportPlaintextStagingV1::new(shared_export).is_err());

        let mut lost_ownership = RecipientExportPlaintextStagingV1::new(plaintext_staging_export(
            CanonicalBytes::from_vec(b"lost ownership".to_vec()),
        ))?;
        let retained_lost_ownership = lost_ownership.source.events[0].payload.clone();
        assert!(matches!(
            lost_ownership.zeroize(),
            Err(CoreError::Storage(message)) if message.contains("lost exclusive ownership")
        ));
        assert_eq!(retained_lost_ownership.as_slice(), b"lost ownership");

        let unique_export =
            plaintext_staging_export(CanonicalBytes::from_vec(b"owned plaintext".to_vec()));
        let mut staging = RecipientExportPlaintextStagingV1::new(unique_export)?;
        staging.zeroize()?;
        assert_eq!(staging.source().timeline.meta.name.as_deref(), Some(""));
        assert_eq!(staging.source().events[0].event_type.as_str(), "");
        assert!(staging.source().events[0]
            .payload
            .as_slice()
            .iter()
            .all(|byte| *byte == 0));
        staging.zeroize()?;

        let dropped_staging = RecipientExportPlaintextStagingV1::new(plaintext_staging_export(
            CanonicalBytes::from_vec(b"drop plaintext".to_vec()),
        ))?;
        drop(dropped_staging);
        Ok(())
    }

    #[test]
    fn recipient_export_durability_requires_wal_and_full_synchronous_mode() -> RecipientTestResult {
        let fixture = recipient_publication_fixture()?;
        fixture
            .store
            .conn
            .execute_batch("PRAGMA journal_mode=DELETE")?;
        assert!(matches!(
            ensure_recipient_export_durability(&fixture.store.conn),
            Err(CoreError::Storage(message)) if message.contains("requires SQLite WAL")
        ));

        let fixture = recipient_publication_fixture()?;
        fixture
            .store
            .conn
            .execute_batch("PRAGMA synchronous=NORMAL")?;
        let expected_synchronous = current_sqlite_synchronous_level(&fixture.store.conn)?;
        RECIPIENT_DURABILITY_SYNCHRONOUS_OVERRIDE.with(|override_value| {
            override_value.set(Some(1));
        });
        assert!(matches!(
            ensure_recipient_export_durability(&fixture.store.conn),
            Err(CoreError::Storage(message)) if message.contains("synchronous=FULL")
        ));
        assert_eq!(
            current_sqlite_synchronous_level(&fixture.store.conn)?,
            expected_synchronous
        );
        set_recipient_export_synchronous_read_failure(true);
        let synchronous_read_failure = ensure_recipient_export_durability(&fixture.store.conn);
        set_recipient_export_synchronous_read_failure(false);
        assert!(matches!(
            synchronous_read_failure,
            Err(CoreError::Storage(message))
                if message.contains("injected recipient export synchronous read failure")
        ));
        assert_eq!(
            current_sqlite_synchronous_level(&fixture.store.conn)?,
            expected_synchronous
        );
        let previous_synchronous = ensure_recipient_export_durability(&fixture.store.conn)?;
        assert!(current_sqlite_synchronous_level(&fixture.store.conn)? >= 2);
        restore_recipient_export_synchronous_level(&fixture.store.conn, previous_synchronous)?;
        assert_eq!(
            current_sqlite_synchronous_level(&fixture.store.conn)?,
            expected_synchronous
        );
        Ok(())
    }

    #[test]
    fn recipient_export_durability_rejects_unavailable_pragmas() -> RecipientTestResult {
        for denied in [
            DeniedRecipientExportPragma::JournalMode,
            DeniedRecipientExportPragma::SynchronousRead,
            DeniedRecipientExportPragma::SynchronousWrite,
        ] {
            let mut fixture = recipient_publication_fixture()?;
            deny_recipient_export_pragma(&mut fixture.store.conn, denied)?;
            let result = ensure_recipient_export_durability(&fixture.store.conn);
            clear_recipient_export_authorizer(&mut fixture.store.conn)?;
            assert!(result.is_err());
        }
        Ok(())
    }

    #[test]
    fn recipient_export_durability_rejects_failed_restoration() -> RecipientTestResult {
        let mut fixture = recipient_publication_fixture()?;
        fixture
            .store
            .conn
            .execute_batch("PRAGMA synchronous=NORMAL")?;
        deny_second_recipient_export_synchronous_write(&mut fixture.store.conn)?;
        RECIPIENT_DURABILITY_SYNCHRONOUS_OVERRIDE.with(|override_value| {
            override_value.set(Some(1));
        });
        let restore_after_low_level = ensure_recipient_export_durability(&fixture.store.conn);
        RECIPIENT_DURABILITY_SYNCHRONOUS_OVERRIDE.with(|override_value| {
            override_value.set(None);
        });
        clear_recipient_export_authorizer(&mut fixture.store.conn)?;
        assert!(restore_after_low_level.is_err());

        let mut fixture = recipient_publication_fixture()?;
        fixture
            .store
            .conn
            .execute_batch("PRAGMA synchronous=NORMAL")?;
        deny_second_recipient_export_synchronous_write(&mut fixture.store.conn)?;
        set_recipient_export_synchronous_read_failure(true);
        let restore_after_read_failure = ensure_recipient_export_durability(&fixture.store.conn);
        set_recipient_export_synchronous_read_failure(false);
        clear_recipient_export_authorizer(&mut fixture.store.conn)?;
        assert!(restore_after_read_failure.is_err());
        Ok(())
    }

    #[test]
    fn recipient_export_operations_restore_connection_synchronous_mode() -> RecipientTestResult {
        let mut fixture = recipient_publication_fixture()?;
        fixture
            .store
            .conn
            .execute_batch("PRAGMA synchronous=NORMAL")?;
        let expected_synchronous = current_sqlite_synchronous_level(&fixture.store.conn)?;
        let request = recipient_publication_request(
            fixture.timeline,
            fixture.descriptor,
            &fixture.evaluation,
            &fixture.token,
        );

        fixture
            .store
            .publish_recipient_export(&fixture.authority, &fixture.owner, &request)?;
        assert_eq!(
            current_sqlite_synchronous_level(&fixture.store.conn)?,
            expected_synchronous
        );

        set_random_failure(true);
        let failed_publication =
            fixture
                .store
                .publish_recipient_export(&fixture.authority, &fixture.owner, &request);
        set_random_failure(false);
        assert!(failed_publication.is_err());
        assert_eq!(
            current_sqlite_synchronous_level(&fixture.store.conn)?,
            expected_synchronous
        );

        set_begin_failure(true);
        let failed_recovery = fixture
            .store
            .recover_recipient_exports(&fixture.authority, &fixture.owner);
        set_begin_failure(false);
        assert!(failed_recovery.is_err());
        assert_eq!(
            current_sqlite_synchronous_level(&fixture.store.conn)?,
            expected_synchronous
        );

        fixture
            .store
            .recover_recipient_exports(&fixture.authority, &fixture.owner)?;
        assert_eq!(
            current_sqlite_synchronous_level(&fixture.store.conn)?,
            expected_synchronous
        );
        Ok(())
    }

    #[test]
    fn fresh_recipient_export_id_rejects_zero_bytes() {
        override_next_recipient_random_bytes(vec![0; 16]);
        assert!(matches!(
            fresh_recipient_export_id(),
            Err(RecipientExportPublicationErrorV1::Export(
                RecipientExportErrorV1::FieldOutOfBounds
            ))
        ));
    }

    #[test]
    fn recipient_custody_sync_failures_leave_enrollment_and_destruction_unfinalized(
    ) -> Result<(), CoreError> {
        for failure in [0, 1] {
            let (_temporary, mut store, owner) = owner_fixture()?;
            fail_fsync_at(failure);
            assert!(store.enroll_recipient_key(&owner).is_err());
            clear_fsync_fault();
            assert!(store.load_key_registry()?.is_none());
            assert!(store.recover_recipient_keys(&owner).is_err());
            let names = std::fs::read_dir(&owner.directory)
                .map_err(|error| CoreError::Storage(error.to_string()))?
                .collect::<Result<Vec<_>, _>>()
                .map_err(|error| CoreError::Storage(error.to_string()))?
                .into_iter()
                .map(|entry| entry.file_name().to_string_lossy().into_owned())
                .collect::<Vec<_>>();
            assert!(!names.iter().any(|name| {
                std::path::Path::new(name).extension() == Some(std::ffi::OsStr::new("key"))
            }));
            assert!(names.iter().any(|name| name.ends_with(".orphan")));
        }

        for failure in [0, 1] {
            let (_temporary, mut store, owner) = owner_fixture()?;
            let descriptor = store.enroll_recipient_key(&owner)?;
            let authorization = pos_core::Hash::from_bytes([47; 32]);
            fail_fsync_at(failure);
            assert!(store
                .destroy_recipient_key(&owner, descriptor.identity().epoch, authorization)
                .is_err());
            clear_fsync_fault();
            let registry = store
                .load_key_registry()?
                .ok_or_else(|| CoreError::Storage("recipient registry is absent".to_owned()))?;
            assert!(registry.tombstone(descriptor.identity()).is_none());
            // Failure 0 leaves the bound file in place; failure 1 has already
            // unlinked it. Either retry resumes and finalizes the destruction.
            store.destroy_recipient_key(&owner, descriptor.identity().epoch, authorization)?;
            let registry = store
                .load_key_registry()?
                .ok_or_else(|| CoreError::Storage("recipient registry is absent".to_owned()))?;
            assert!(registry.tombstone(descriptor.identity()).is_some());
        }
        Ok(())
    }

    #[test]
    fn recipient_custody_open_failures_preserve_closed_lifecycle() -> Result<(), CoreError> {
        let temporary =
            tempfile::tempdir().map_err(|error| CoreError::Storage(error.to_string()))?;
        let directory = temporary.path().join("recipient-private");
        std::fs::create_dir(&directory).map_err(|error| CoreError::Storage(error.to_string()))?;
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700))
            .map_err(|error| CoreError::Storage(error.to_string()))?;
        set_open_failure(true);
        assert!(RecipientKeyOwnerV1::open(&directory, EntityId::new()).is_err());
        set_open_failure(false);

        let (_temporary, mut store, owner) = owner_fixture()?;
        set_open_failure(true);
        assert!(store.enroll_recipient_key(&owner).is_err());
        set_open_failure(false);
        assert!(store.load_key_registry()?.is_none());

        let descriptor = store.enroll_recipient_key(&owner)?;
        set_open_failure(true);
        assert!(store.recover_recipient_keys(&owner).is_err());
        assert!(store
            .destroy_recipient_key(
                &owner,
                descriptor.identity().epoch,
                pos_core::Hash::from_bytes([50; 32]),
            )
            .is_err());
        set_open_failure(false);
        let registry = store
            .load_key_registry()?
            .ok_or_else(|| CoreError::Storage("recipient registry is absent".to_owned()))?;
        assert!(registry.tombstone(descriptor.identity()).is_none());
        Ok(())
    }

    #[test]
    fn recipient_custody_unlink_failure_leaves_destruction_pending() -> Result<(), CoreError> {
        let (_temporary, mut store, owner) = owner_fixture()?;
        let descriptor = store.enroll_recipient_key(&owner)?;
        let authorization = pos_core::Hash::from_bytes([48; 32]);
        set_unlink_failure(true);
        assert!(store
            .destroy_recipient_key(&owner, descriptor.identity().epoch, authorization)
            .is_err());
        set_unlink_failure(false);
        let registry = store
            .load_key_registry()?
            .ok_or_else(|| CoreError::Storage("recipient registry is absent".to_owned()))?;
        assert!(registry.tombstone(descriptor.identity()).is_none());
        assert!(registry
            .pending_destruction_requests()
            .any(|request| request.identity == descriptor.identity()));
        Ok(())
    }
    #[test]
    fn recipient_custody_rejects_a_directory_replaced_during_owner_open() -> Result<(), CoreError> {
        let temporary =
            tempfile::tempdir().map_err(|error| CoreError::Storage(error.to_string()))?;
        let directory = temporary.path().join("recipient-private");
        let replacement = temporary.path().join("replacement-private");
        std::fs::create_dir(&directory).map_err(|error| CoreError::Storage(error.to_string()))?;
        std::fs::create_dir(&replacement).map_err(|error| CoreError::Storage(error.to_string()))?;
        for path in [&directory, &replacement] {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
                .map_err(|error| CoreError::Storage(error.to_string()))?;
        }
        replace_directory_after_open(directory.clone(), replacement);

        assert!(RecipientKeyOwnerV1::open(&directory, EntityId::new()).is_err());
        Ok(())
    }

    #[test]
    fn recipient_custody_rejects_epoch_overflow_without_registering_material(
    ) -> Result<(), CoreError> {
        let (_temporary, mut store, owner) = owner_fixture()?;
        let owner_id = recipient_owner_id_from_grantee(owner.grantee_id)
            .map_err(|error| CoreError::Storage(error.to_string()))?;
        let identity =
            KeyIdentityV1::from_parts(owner_id, KeyRoleV1::ExportRecipientEncryption, u64::MAX);
        let mut registry = KeyRegistryStateV1::new();
        registry
            .register_key(KeyRegistrationV1::new(
                identity,
                pos_core::Hash::from_bytes([1; 32]),
                None,
            ))
            .map_err(|error| CoreError::Storage(error.to_string()))?;
        store.save_key_registry(&registry)?;

        assert!(store.enroll_recipient_key(&owner).is_err());
        assert_eq!(store.load_key_registry()?, Some(registry));
        Ok(())
    }

    #[test]
    fn recipient_custody_rejects_injected_directory_inventory_stat_fault() -> Result<(), CoreError>
    {
        let (_temporary, store, owner) = owner_fixture()?;
        let mut store = store;
        store.enroll_recipient_key(&owner)?;
        set_stat_failure(true);
        assert!(store.recover_recipient_keys(&owner).is_err());
        set_stat_failure(false);
        Ok(())
    }

    #[test]
    fn recipient_custody_injected_entropy_and_material_io_failures_remain_closed(
    ) -> Result<(), CoreError> {
        {
            let (_temporary, mut store, owner) = owner_fixture()?;
            set_random_failure(true);
            assert!(store.enroll_recipient_key(&owner).is_err());
            set_random_failure(false);
            assert!(store.load_key_registry()?.is_none());
        }

        {
            let (_temporary, mut store, owner) = owner_fixture()?;
            set_write_failure(true);
            assert!(store.enroll_recipient_key(&owner).is_err());
            set_write_failure(false);
            assert!(store.load_key_registry()?.is_none());
        }

        {
            let (_temporary, mut store, owner) = owner_fixture()?;
            set_file_owner_mismatch(true);
            assert!(store.enroll_recipient_key(&owner).is_err());
            set_file_owner_mismatch(false);
            assert!(store.load_key_registry()?.is_none());
        }

        let (_temporary, mut store, owner) = owner_fixture()?;
        let descriptor = store.enroll_recipient_key(&owner)?;
        set_read_failure(true);
        assert!(store.recover_recipient_keys(&owner).is_err());
        assert!(store
            .destroy_recipient_key(
                &owner,
                descriptor.identity().epoch,
                pos_core::Hash::from_bytes([51; 32]),
            )
            .is_err());
        set_read_failure(false);
        let registry = store
            .load_key_registry()?
            .ok_or_else(|| CoreError::Storage("recipient registry is absent".to_owned()))?;
        assert!(registry.tombstone(descriptor.identity()).is_none());
        assert!(registry
            .pending_destruction_requests()
            .any(|request| request.identity == descriptor.identity()));
        Ok(())
    }

    #[test]
    fn recipient_custody_begin_failures_leave_each_lifecycle_step_closed() -> Result<(), CoreError>
    {
        {
            let (_temporary, mut store, owner) = owner_fixture()?;
            set_begin_failure(true);
            assert!(store.enroll_recipient_key(&owner).is_err());
            set_begin_failure(false);
            assert!(store.load_key_registry()?.is_none());
        }

        {
            let (_temporary, mut store, owner) = owner_fixture()?;
            let descriptor = store.enroll_recipient_key(&owner)?;
            set_begin_failure(true);
            assert!(store.recover_recipient_keys(&owner).is_err());
            set_begin_failure(false);
            assert_eq!(store.recover_recipient_keys(&owner)?, vec![descriptor]);
        }

        {
            let (_temporary, mut store, owner) = owner_fixture()?;
            let descriptor = store.enroll_recipient_key(&owner)?;
            set_begin_failure(true);
            assert!(store
                .destroy_recipient_key(
                    &owner,
                    descriptor.identity().epoch,
                    pos_core::Hash::from_bytes([53; 32]),
                )
                .is_err());
            set_begin_failure(false);
            let registry = store
                .load_key_registry()?
                .ok_or_else(|| CoreError::Storage("recipient registry is absent".to_owned()))?;
            assert!(registry.tombstone(descriptor.identity()).is_none());
            assert!(registry
                .key_record(descriptor.identity())
                .and_then(|record| record.private_material_digest)
                .is_some());
        }

        let (_temporary, mut store, owner) = owner_fixture()?;
        let descriptor = store.enroll_recipient_key(&owner)?;
        let registry = store
            .load_key_registry()?
            .ok_or_else(|| CoreError::Storage("recipient registry is absent".to_owned()))?;
        let digest = registry
            .key_record(descriptor.identity())
            .and_then(|record| record.private_material_digest)
            .ok_or_else(|| CoreError::Storage("recipient material is absent".to_owned()))?;
        let request = KeyDestructionRequestV1::new(
            descriptor.identity(),
            digest,
            pos_core::Hash::from_bytes([54; 32]),
        );
        store.begin_key_registry_destruction(request)?;
        set_begin_failure(true);
        assert!(store
            .finish_recipient_key_destruction(&owner, request)
            .is_err());
        set_begin_failure(false);
        let registry = store
            .load_key_registry()?
            .ok_or_else(|| CoreError::Storage("recipient registry is absent".to_owned()))?;
        assert!(registry.tombstone(descriptor.identity()).is_none());
        assert!(registry
            .pending_destruction_requests()
            .any(|pending| pending == request));
        Ok(())
    }

    #[test]
    fn recipient_custody_rejects_unavailable_or_unpending_finish_requests() -> Result<(), CoreError>
    {
        let (_temporary, store, owner) = owner_fixture()?;
        let identity = KeyIdentityV1::from_parts(
            recipient_owner_id_from_grantee(owner.grantee_id)
                .map_err(|error| CoreError::Storage(error.to_string()))?,
            KeyRoleV1::ExportRecipientEncryption,
            1,
        );
        let unavailable = KeyDestructionRequestV1::new(
            identity,
            pos_core::Hash::from_bytes([2; 32]),
            pos_core::Hash::from_bytes([3; 32]),
        );
        assert!(store
            .finish_recipient_key_destruction(&owner, unavailable)
            .is_err());

        let mut store = store;
        let descriptor = store.enroll_recipient_key(&owner)?;
        let registry = store
            .load_key_registry()?
            .ok_or_else(|| CoreError::Storage("recipient registry is absent".to_owned()))?;
        let digest = registry
            .key_record(descriptor.identity())
            .and_then(|record| record.private_material_digest)
            .ok_or_else(|| CoreError::Storage("recipient material is absent".to_owned()))?;
        let unpending = KeyDestructionRequestV1::new(
            descriptor.identity(),
            digest,
            pos_core::Hash::from_bytes([4; 32]),
        );
        assert!(store
            .finish_recipient_key_destruction(&owner, unpending)
            .is_err());
        Ok(())
    }

    #[test]
    fn recipient_custody_retries_an_already_receipted_destruction() -> Result<(), CoreError> {
        let (_temporary, mut store, owner) = owner_fixture()?;
        let descriptor = store.enroll_recipient_key(&owner)?;
        let authorization = pos_core::Hash::from_bytes([52; 32]);
        let registry = store
            .load_key_registry()?
            .ok_or_else(|| CoreError::Storage("recipient registry is absent".to_owned()))?;
        let digest = registry
            .key_record(descriptor.identity())
            .and_then(|record| record.private_material_digest)
            .ok_or_else(|| CoreError::Storage("recipient material is absent".to_owned()))?;
        let request = KeyDestructionRequestV1::new(descriptor.identity(), digest, authorization);
        store.destroy_recipient_key(&owner, descriptor.identity().epoch, authorization)?;
        store.finish_recipient_key_destruction(&owner, request)
    }

    #[test]
    fn recipient_custody_rejects_inventory_identity_and_post_open_binding_mismatches(
    ) -> Result<(), CoreError> {
        let (temporary, mut store, owner) = owner_fixture()?;
        let descriptor = store.enroll_recipient_key(&owner)?;
        let connection = rusqlite::Connection::open(temporary.path().join("recipient.sqlite"))
            .map_err(|error| CoreError::Storage(error.to_string()))?;
        let foreign = RecipientKeyDescriptorV1::for_grantee(
            EntityId::new(),
            descriptor.identity().epoch,
            descriptor.public_key(),
        )
        .map_err(|error| CoreError::Storage(error.to_string()))?;
        connection
            .execute(
                "UPDATE recipient_key_inventory_v1 SET descriptor = ?1",
                [foreign.encode()],
            )
            .map_err(|error| CoreError::Storage(error.to_string()))?;
        assert!(
            SqliteStore::recipient_inventory_path(&store.conn, &owner, descriptor.identity())
                .is_err()
        );

        connection
            .execute(
                "UPDATE recipient_key_inventory_v1 SET descriptor = ?1",
                [descriptor.encode()],
            )
            .map_err(|error| CoreError::Storage(error.to_string()))?;
        let path = recipient_private_path(&owner.directory, descriptor);
        let name = bound_name(&path)?;
        let metadata =
            std::fs::metadata(&path).map_err(|error| CoreError::Storage(error.to_string()))?;
        let mut wrong = RecipientPrivateFileIdentityV1::from_metadata(&metadata);
        wrong.inode[0] ^= 1;
        assert!(verify_bound_entry(&owner, name, wrong).is_err());
        Ok(())
    }

    #[test]
    fn recipient_decryption_absent_digest_sentinel_never_authorizes_material(
    ) -> Result<(), CoreError> {
        let (_temporary, mut store, owner) = owner_fixture()?;
        let descriptor = store.enroll_recipient_key(&owner)?;
        let mut registry = store
            .load_key_registry()?
            .ok_or_else(|| CoreError::Storage("recipient registry is absent".to_owned()))?;
        let registered =
            registered_material_digest_or_absent_sentinel(&registry, descriptor.identity());
        assert_ne!(registered, ABSENT_MATERIAL_DIGEST);
        assert_ne!(key_material_digest(&[0; 32]), ABSENT_MATERIAL_DIGEST);
        let public_key = descriptor.public_key();
        let absent = RecipientKeyDescriptorV1::for_grantee(owner.grantee_id, 2, public_key)
            .map_err(|error| CoreError::Storage(error.to_string()))?
            .identity();
        assert_eq!(
            registered_material_digest_or_absent_sentinel(&registry, absent),
            ABSENT_MATERIAL_DIGEST
        );
        let called = std::cell::Cell::new(false);
        let mark = || called.set(true);
        assert_eq!(
            registry.with_decryption_authorization(absent, ABSENT_MATERIAL_DIGEST, mark),
            Err(KeyRegistryErrorV1::NotFound)
        );
        assert_eq!(
            registry.with_decryption_authorization(
                descriptor.identity(),
                ABSENT_MATERIAL_DIGEST,
                mark,
            ),
            Err(KeyRegistryErrorV1::EncryptionKeyMismatch)
        );
        assert!(!called.get());
        Ok(())
    }

    #[test]
    fn recipient_decryption_holds_writer_reservation_through_private_material_use(
    ) -> Result<(), CoreError> {
        let (temporary, mut writer, owner) = owner_fixture()?;
        let descriptor = writer.enroll_recipient_key(&owner)?;
        let encoded = encrypted_export(descriptor)?;
        let digest = writer
            .load_key_registry()?
            .and_then(|registry| {
                registry
                    .key_record(descriptor.identity())
                    .and_then(|record| record.private_material_digest)
            })
            .ok_or_else(|| CoreError::Storage("recipient material is absent".to_owned()))?;
        let database = temporary.path().join("recipient.sqlite");
        let database_path = database
            .to_str()
            .ok_or_else(|| CoreError::Storage("database path is not UTF-8".to_owned()))?
            .to_owned();
        let directory = owner.directory.clone();
        let grantee = owner.grantee_id;
        drop(writer);

        let decrypting_store = SqliteStore::open(&database_path)?;
        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        std::thread::scope(|scope| {
            let decryption = scope.spawn(move || {
                pause_on_next_recipient_read(entered_tx, release_rx);
                decrypting_store.decrypt_recipient_export(
                    &owner,
                    &encoded,
                    TEST_EXPORT_ID,
                    descriptor,
                )
            });
            let entered = entered_rx.recv_timeout(Duration::from_secs(5));
            if entered.is_err() {
                assert!(
                    release_tx.send(()).is_ok(),
                    "decryption read must be released"
                );
            }
            assert!(
                entered.is_ok(),
                "decryption did not reach the private-key read"
            );

            let blocked =
                Connection::open(&database)
                    .map_err(storage_error)
                    .and_then(|connection| {
                        connection
                            .busy_timeout(Duration::ZERO)
                            .map_err(storage_error)
                            .and_then(|()| {
                                connection
                                    .execute_batch(immediate_begin_sql())
                                    .map_err(storage_error)
                            })
                    });
            assert!(
                blocked.is_err_and(|error| error.to_string().contains("database is locked")),
                "the direct decrypt must retain SQLite's writer reservation through key use"
            );
            assert!(
                release_tx.send(()).is_ok(),
                "decryption read must be released"
            );
            assert!(
                decryption.join().is_ok_and(|result| result.is_ok()),
                "the direct decrypt must succeed before a competing destruction"
            );
        });

        let request =
            KeyDestructionRequestV1::new(descriptor.identity(), digest, Hash::from_bytes([78; 32]));
        let mut mutator = SqliteStore::open(&database_path)?;
        mutator.begin_key_registry_destruction(request)?;
        let verifier = SqliteStore::open(&database_path)?;
        let owner = RecipientKeyOwnerV1::open(directory, grantee)?;
        assert_eq!(
            verifier
                .decrypt_recipient_export(
                    &owner,
                    &encrypted_export(descriptor)?,
                    TEST_EXPORT_ID,
                    descriptor
                )
                .err(),
            Some(RecipientExportDecryptionErrorV1::Registry(
                KeyRegistryErrorV1::DestructionPending
            ))
        );
        Ok(())
    }

    /// A fixture whose authority is leased at generation `held`, over a store
    /// that records generation one.
    fn leased_publication_fixture(held: u64) -> RecipientTestResult<RecipientPublicationFixture> {
        let held = ConsentLeaseGenerationV1::new(held).ok_or("zero generation")?;
        let fixture = recipient_publication_fixture_of(ConsentAuthorityOriginV1::Leased(held))?;
        fixture.store.plant_consent_lease_generation_for_test(1)?;
        Ok(fixture)
    }

    fn publish_of(
        fixture: &mut RecipientPublicationFixture,
    ) -> Result<PublishedRecipientExportV1, RecipientExportPublicationErrorV1> {
        let request = recipient_publication_request(
            fixture.timeline,
            fixture.descriptor,
            &fixture.evaluation,
            &fixture.token,
        );
        fixture
            .store
            .publish_recipient_export(&fixture.authority, &fixture.owner, &request)
    }

    /// The rows written so far and the schema objects that exist.
    fn write_marks(connection: &rusqlite::Connection) -> rusqlite::Result<(i64, i64)> {
        connection.query_row(
            "SELECT total_changes(), (SELECT COUNT(*) FROM sqlite_master)",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
    }

    const fn is_lease_fenced<T>(result: &Result<T, RecipientExportPublicationErrorV1>) -> bool {
        matches!(
            result,
            Err(RecipientExportPublicationErrorV1::Store(
                CoreError::ConsentAuthority(ConsentAuthorityErrorV1::LeaseFenced)
            ))
        )
    }

    #[test]
    fn a_leased_authority_of_the_stored_generation_publishes() -> RecipientTestResult {
        let mut fixture = leased_publication_fixture(1)?;
        publish_of(&mut fixture)?;
        Ok(())
    }

    #[test]
    fn a_stale_generation_is_refused_before_any_write() -> RecipientTestResult {
        let mut fixture = leased_publication_fixture(2)?;
        let before = write_marks(&fixture.store.conn)?;

        assert!(is_lease_fenced(&publish_of(&mut fixture)));

        assert_eq!(write_marks(&fixture.store.conn)?, before);
        assert!(fixture.authority.require_serving().is_err());
        Ok(())
    }

    #[test]
    fn a_generation_of_another_store_is_refused_before_any_write() -> RecipientTestResult {
        let mut fixture = leased_publication_fixture(1)?;
        // Same number, but the row now holds another lease's instance.
        fixture
            .store
            .conn
            .execute_batch("UPDATE gateway_consent_lease SET lease_instance = randomblob(16)")?;
        let before = write_marks(&fixture.store.conn)?;

        assert!(is_lease_fenced(&publish_of(&mut fixture)));

        assert_eq!(write_marks(&fixture.store.conn)?, before);
        assert!(fixture.authority.require_serving().is_err());
        Ok(())
    }

    /// A leased fixture with one reservation left behind by an interrupted
    /// publication.
    fn interrupted_publication_fixture() -> RecipientTestResult<RecipientPublicationFixture> {
        let mut fixture = leased_publication_fixture(1)?;
        publish_of(&mut fixture)?;
        fixture
            .store
            .reserve_recipient_export_id(&fixture.authority, &fixture.owner)?;
        Ok(fixture)
    }

    fn pending_exports(connection: &rusqlite::Connection) -> rusqlite::Result<i64> {
        connection.query_row(
            "SELECT COUNT(*) FROM recipient_export_pending_v1",
            [],
            |row| row.get(0),
        )
    }

    #[test]
    fn a_generation_superseded_before_recovery_removes_nothing() -> RecipientTestResult {
        let mut fixture = interrupted_publication_fixture()?;
        // The next lease commits before this process recovers.
        fixture
            .store
            .conn
            .execute_batch("UPDATE gateway_consent_lease SET generation = 2")?;

        assert!(is_lease_fenced(&publish_of(&mut fixture)));

        assert_eq!(pending_exports(&fixture.store.conn)?, 1);
        assert!(fixture.authority.require_serving().is_err());
        Ok(())
    }

    #[test]
    fn a_public_recovery_under_a_superseded_generation_removes_nothing() -> RecipientTestResult {
        let mut fixture = interrupted_publication_fixture()?;
        fixture
            .store
            .conn
            .execute_batch("UPDATE gateway_consent_lease SET generation = 2")?;

        assert!(is_lease_fenced(
            &fixture
                .store
                .recover_recipient_exports(&fixture.authority, &fixture.owner)
        ));

        assert_eq!(pending_exports(&fixture.store.conn)?, 1);
        assert!(fixture.authority.require_serving().is_err());
        Ok(())
    }

    #[test]
    fn a_generation_superseded_before_the_reservation_reserves_nothing() -> RecipientTestResult {
        let mut fixture = interrupted_publication_fixture()?;
        // The next lease commits between the recovery and the reservation.
        fixture.store.conn.execute_batch(
            "CREATE TEMP TRIGGER supersede AFTER DELETE ON recipient_export_pending_v1
             BEGIN UPDATE gateway_consent_lease SET generation = 2; END",
        )?;

        assert!(is_lease_fenced(&publish_of(&mut fixture)));

        assert_eq!(pending_exports(&fixture.store.conn)?, 0);
        assert!(fixture.authority.require_serving().is_err());
        Ok(())
    }

    #[test]
    fn a_generation_superseded_before_the_publication_transaction_is_refused() -> RecipientTestResult
    {
        let mut fixture = leased_publication_fixture(1)?;
        publish_of(&mut fixture)?;
        // The next lease commits between the reservation and the publication.
        fixture.store.conn.execute_batch(
            "CREATE TEMP TRIGGER supersede AFTER INSERT ON recipient_export_pending_v1
             BEGIN UPDATE gateway_consent_lease SET generation = 2; END",
        )?;

        assert!(is_lease_fenced(&publish_of(&mut fixture)));

        let published: i64 = fixture.store.conn.query_row(
            "SELECT COUNT(*) FROM recipient_export_catalog_v1",
            [],
            |row| row.get(0),
        )?;
        assert_eq!(published, 1);
        assert!(fixture.authority.require_serving().is_err());
        Ok(())
    }

    #[test]
    fn recipient_publication_is_refused_after_a_second_writers_commit() -> RecipientTestResult {
        let mut fixture = recipient_publication_fixture()?;
        let path = fixture.store.conn.path().ok_or("unnamed store")?.to_owned();
        let request = recipient_publication_request(
            fixture.timeline,
            fixture.descriptor,
            &fixture.evaluation,
            &fixture.token,
        );
        commit_at_next_write(&mut fixture.store, &path, UNRELATED_CHANGE)?;

        let published =
            fixture
                .store
                .publish_recipient_export(&fixture.authority, &fixture.owner, &request);

        assert!(matches!(
            published,
            Err(RecipientExportPublicationErrorV1::Store(
                CoreError::ErasureContainmentUnavailable
            ))
        ));
        assert_eq!(recipient_export_table_count(&fixture.store.conn)?, 0);
        Ok(())
    }

    /// The export catalog and pending tables, which the first export write creates.
    fn recipient_export_table_count(connection: &rusqlite::Connection) -> rusqlite::Result<i64> {
        connection.query_row(
            "SELECT COUNT(*) FROM sqlite_master
             WHERE name IN ('recipient_export_catalog_v1', 'recipient_export_pending_v1')",
            [],
            |row| row.get(0),
        )
    }

    #[test]
    fn recipient_export_reservation_is_refused_after_a_second_writers_commit() -> RecipientTestResult
    {
        let mut fixture = recipient_publication_fixture()?;
        let path = fixture.store.conn.path().ok_or("unnamed store")?.to_owned();
        commit_at_next_write(&mut fixture.store, &path, UNRELATED_CHANGE)?;

        let reserved = fixture
            .store
            .reserve_recipient_export_id(&fixture.authority, &fixture.owner);

        assert!(matches!(
            reserved,
            Err(RecipientExportPublicationErrorV1::Store(
                CoreError::ErasureContainmentUnavailable
            ))
        ));
        assert_eq!(recipient_export_table_count(&fixture.store.conn)?, 0);
        Ok(())
    }

    #[test]
    fn recipient_export_pre_authorization_is_refused_with_a_stale_inventory() -> RecipientTestResult
    {
        let fixture = recipient_publication_fixture()?;
        let path = fixture.store.conn.path().ok_or("unnamed store")?.to_owned();
        let request = recipient_publication_request(
            fixture.timeline,
            fixture.descriptor,
            &fixture.evaluation,
            &fixture.token,
        );
        rusqlite::Connection::open(path)?.execute_batch(UNRELATED_CHANGE)?;
        fixture.store.conn.execute_batch("BEGIN IMMEDIATE")?;

        let authorized = fixture.store.pre_authorize_recipient_export_publication(
            &fixture.owner,
            &request,
            TEST_EXPORT_ID,
            Seq::from_u64(1),
        );

        assert!(matches!(
            authorized,
            Err(RecipientExportPublicationErrorV1::Store(
                CoreError::ErasureContainmentUnavailable
            ))
        ));
        fixture.store.conn.execute_batch("ROLLBACK")?;
        Ok(())
    }

    #[test]
    fn recipient_publication_rolls_back_stale_source_and_rejects_unknown_artifact(
    ) -> RecipientTestResult {
        let mut fixture = recipient_publication_fixture()?;
        let request = recipient_publication_request(
            fixture.timeline,
            fixture.descriptor,
            &fixture.evaluation,
            &fixture.token,
        );
        assert!(matches!(
            fixture.store.publish_recipient_export_under_fences(
                &fixture.authority,
                &fixture.owner,
                &request,
                Seq::ZERO,
            ),
            Err(RecipientExportPublicationErrorV1::SourceChanged)
        ));

        let unsupported_artifact = RecipientExportRequestV1 {
            timeline_id: request.timeline_id,
            recipient: request.recipient,
            artifact_digest: ErasureReferenceV1::from_digest([243; 32]),
            evaluation: request.evaluation,
            token: request.token,
            now_secs: request.now_secs,
        };
        assert!(matches!(
            fixture.store.publish_recipient_export(
                &fixture.authority,
                &fixture.owner,
                &unsupported_artifact,
            ),
            Err(RecipientExportPublicationErrorV1::ArtifactUnavailable)
        ));

        let publication =
            fixture
                .store
                .publish_recipient_export(&fixture.authority, &fixture.owner, &request)?;
        assert!(!fixture
            .store
            .read_recipient_export(&fixture.owner, publication.export_id)?
            .is_empty());
        Ok(())
    }

    #[test]
    fn recipient_publication_faults_leave_no_catalog_visible_object() -> RecipientTestResult {
        for failure in [0_usize, 1] {
            let mut fixture = recipient_publication_fixture()?;
            let export_id = [u8::try_from(failure + 1)?; 16];
            override_next_recipient_random_bytes(export_id.to_vec());
            let request = recipient_publication_request(
                fixture.timeline,
                fixture.descriptor,
                &fixture.evaluation,
                &fixture.token,
            );
            fail_fsync_at(failure);
            assert!(fixture
                .store
                .publish_recipient_export(&fixture.authority, &fixture.owner, &request)
                .is_err());
            clear_fsync_fault();
            fixture
                .store
                .recover_recipient_exports(&fixture.authority, &fixture.owner)?;
            assert!(matches!(
                fixture
                    .store
                    .read_recipient_export(&fixture.owner, export_id),
                Err(RecipientExportPublicationErrorV1::ArtifactUnavailable)
            ));
        }

        for fault in [
            set_open_failure as fn(bool),
            set_read_failure,
            set_stat_failure,
            set_write_failure,
        ] {
            let mut fixture = recipient_publication_fixture()?;
            let request = recipient_publication_request(
                fixture.timeline,
                fixture.descriptor,
                &fixture.evaluation,
                &fixture.token,
            );
            fault(true);
            assert!(fixture
                .store
                .publish_recipient_export(&fixture.authority, &fixture.owner, &request)
                .is_err());
            fault(false);
            fixture
                .store
                .recover_recipient_exports(&fixture.authority, &fixture.owner)?;
            let entries = std::fs::read_dir(&fixture.owner.directory)?
                .collect::<Result<Vec<_>, _>>()?
                .into_iter()
                .map(|entry| entry.file_name().to_string_lossy().into_owned())
                .collect::<Vec<_>>();
            assert!(!entries
                .iter()
                .any(|name| name.starts_with("recipient-export-")));
        }

        let mut fixture = recipient_publication_fixture()?;
        let request = recipient_publication_request(
            fixture.timeline,
            fixture.descriptor,
            &fixture.evaluation,
            &fixture.token,
        );
        set_random_failure(true);
        assert!(fixture
            .store
            .publish_recipient_export(&fixture.authority, &fixture.owner, &request)
            .is_err());
        set_random_failure(false);
        fixture
            .store
            .recover_recipient_exports(&fixture.authority, &fixture.owner)?;
        assert!(matches!(
            fixture
                .store
                .read_recipient_export(&fixture.owner, [255; 16]),
            Err(RecipientExportPublicationErrorV1::ArtifactUnavailable)
        ));
        Ok(())
    }

    #[test]
    fn recipient_publication_pre_authorization_rejects_wrong_owner_and_missing_registry(
    ) -> RecipientTestResult {
        let mut fixture = recipient_publication_fixture()?;
        let expected_logical_head =
            SqliteStore::logical_head_unchecked_on(&fixture.store.conn, fixture.timeline)?;
        let wrong_owner_token = fixture.authority.record_grant_on_timeline(
            fixture.timeline,
            &ConsentGrantPolicyV1 {
                subject_id: EntityId::new(),
                grantee_id: fixture.owner.grantee_id,
                purpose_digest: [0; 32],
                modalities: pos_core::MODALITY_EXPORT,
                min_geo_resolution: 0,
                fork_permitted: false,
                export_permitted: true,
                retention_days: 1,
                expiry_secs: 0,
                grant_seq: 2,
            },
        );
        let wrong_owner_request = recipient_publication_request(
            fixture.timeline,
            fixture.descriptor,
            &fixture.evaluation,
            &wrong_owner_token,
        );
        assert!(matches!(
            fixture.store.publish_recipient_export_under_fences(
                &fixture.authority,
                &fixture.owner,
                &wrong_owner_request,
                expected_logical_head,
            ),
            Err(RecipientExportPublicationErrorV1::Consent(
                ConsentError::NoConsent
            ))
        ));

        let request = recipient_publication_request(
            fixture.timeline,
            fixture.descriptor,
            &fixture.evaluation,
            &fixture.token,
        );
        fixture
            .store
            .conn
            .execute("DELETE FROM key_registry WHERE singleton = 1", [])?;
        assert!(matches!(
            fixture.store.publish_recipient_export_under_fences(
                &fixture.authority,
                &fixture.owner,
                &request,
                expected_logical_head,
            ),
            Err(RecipientExportPublicationErrorV1::Registry(
                KeyRegistryErrorV1::RegistryUnavailable
            ))
        ));
        Ok(())
    }

    #[test]
    fn recipient_publication_rejects_identifier_collisions_without_replacing_ciphertext(
    ) -> RecipientTestResult {
        let mut fixture = recipient_publication_fixture()?;
        let export_id = [31; 16];
        override_next_recipient_random_bytes(export_id.to_vec());
        let request = recipient_publication_request(
            fixture.timeline,
            fixture.descriptor,
            &fixture.evaluation,
            &fixture.token,
        );
        let publication =
            fixture
                .store
                .publish_recipient_export(&fixture.authority, &fixture.owner, &request)?;
        assert_eq!(publication.export_id, export_id);
        let original = fixture
            .store
            .read_recipient_export(&fixture.owner, export_id)?;

        override_next_recipient_random_bytes(export_id.to_vec());
        let error = fixture
            .store
            .publish_recipient_export(&fixture.authority, &fixture.owner, &request)
            .err()
            .ok_or("recipient export ID collision unexpectedly succeeded")?;
        assert!(matches!(
            error,
            RecipientExportPublicationErrorV1::IdentifierCollision
        ));
        assert_eq!(
            fixture
                .store
                .read_recipient_export(&fixture.owner, export_id)?,
            original
        );
        Ok(())
    }

    #[test]
    fn recipient_publication_reader_rejects_each_invalid_catalog_binding() -> RecipientTestResult {
        for mutation in [
            "UPDATE recipient_export_catalog_v1 SET owner_id = 'wrong-owner'",
            "UPDATE recipient_export_catalog_v1 SET recipient_epoch = 2",
            "UPDATE recipient_export_catalog_v1 SET recipient_descriptor = X'00'",
            "UPDATE recipient_export_catalog_v1 SET timeline_id = 'not-a-timeline'",
            "PRAGMA ignore_check_constraints = ON;
             UPDATE recipient_export_catalog_v1 SET local_head = -1;
             PRAGMA ignore_check_constraints = OFF",
            "PRAGMA ignore_check_constraints = ON;
             UPDATE recipient_export_catalog_v1 SET logical_head = -1;
             PRAGMA ignore_check_constraints = OFF",
            "UPDATE recipient_export_catalog_v1 SET ciphertext_length = 1075838977",
            "PRAGMA ignore_check_constraints = ON;
             UPDATE recipient_export_catalog_v1 SET ciphertext_digest = X'00';
             PRAGMA ignore_check_constraints = OFF",
        ] {
            let mut fixture = recipient_publication_fixture()?;
            let request = recipient_publication_request(
                fixture.timeline,
                fixture.descriptor,
                &fixture.evaluation,
                &fixture.token,
            );
            let publication = fixture.store.publish_recipient_export(
                &fixture.authority,
                &fixture.owner,
                &request,
            )?;
            fixture.store.conn.execute_batch(mutation)?;
            assert!(matches!(
                fixture
                    .store
                    .read_recipient_export(&fixture.owner, publication.export_id),
                Err(RecipientExportPublicationErrorV1::ArtifactUnavailable)
            ));
        }
        Ok(())
    }

    #[test]
    fn recipient_publication_reader_rejects_a_tampered_ciphertext() -> RecipientTestResult {
        let mut fixture = recipient_publication_fixture()?;
        let request = recipient_publication_request(
            fixture.timeline,
            fixture.descriptor,
            &fixture.evaluation,
            &fixture.token,
        );
        let publication =
            fixture
                .store
                .publish_recipient_export(&fixture.authority, &fixture.owner, &request)?;
        let name = recipient_export_final_name(publication.export_id);
        let path = fixture.owner.directory.join(
            std::str::from_utf8(&name).map_err(|error| CoreError::Storage(error.to_string()))?,
        );
        let mut encoded =
            std::fs::read(&path).map_err(|error| CoreError::Storage(error.to_string()))?;
        let first = encoded
            .first_mut()
            .ok_or_else(|| CoreError::Storage("recipient ciphertext is empty".to_owned()))?;
        *first ^= 1;
        std::fs::write(path, encoded).map_err(|error| CoreError::Storage(error.to_string()))?;
        assert!(matches!(
            fixture
                .store
                .read_recipient_export(&fixture.owner, publication.export_id),
            Err(RecipientExportPublicationErrorV1::ArtifactUnavailable)
        ));
        Ok(())
    }

    #[test]
    fn recipient_publication_reader_rejects_catalog_matched_invalid_envelopes(
    ) -> RecipientTestResult {
        for invalid_envelope in [false, true] {
            let mut fixture = recipient_publication_fixture()?;
            let request = recipient_publication_request(
                fixture.timeline,
                fixture.descriptor,
                &fixture.evaluation,
                &fixture.token,
            );
            let publication = fixture.store.publish_recipient_export(
                &fixture.authority,
                &fixture.owner,
                &request,
            )?;
            let replacement = if invalid_envelope {
                encrypted_export(fixture.descriptor)?
            } else {
                vec![0]
            };
            let replacement_digest = Hash::from_bytes(*blake3::hash(&replacement).as_bytes());
            let replacement_length = i64::try_from(replacement.len())?;
            fixture.store.conn.execute(
                "UPDATE recipient_export_catalog_v1
                 SET ciphertext_length = ?1, ciphertext_digest = ?2
                 WHERE export_id = ?3",
                rusqlite::params![
                    replacement_length,
                    replacement_digest.as_bytes().as_slice(),
                    publication.export_id.as_slice(),
                ],
            )?;
            let name = recipient_export_final_name(publication.export_id);
            let path = fixture.owner.directory.join(
                std::str::from_utf8(&name)
                    .map_err(|error| CoreError::Storage(error.to_string()))?,
            );
            std::fs::write(path, replacement)
                .map_err(|error| CoreError::Storage(error.to_string()))?;
            assert!(matches!(
                fixture
                    .store
                    .read_recipient_export(&fixture.owner, publication.export_id),
                Err(RecipientExportPublicationErrorV1::ArtifactUnavailable)
            ));
        }
        Ok(())
    }

    #[test]
    fn recipient_publication_pending_journal_recovers_only_recorded_objects() -> RecipientTestResult
    {
        let export_id = [32; 16];
        let final_name = recipient_export_final_name(export_id);
        let staging_name = recipient_export_staging_name(export_id);
        assert_ne!(final_name, staging_name);

        let mut fixture = recipient_publication_fixture()?;
        override_next_recipient_random_bytes(export_id.to_vec());
        let request = recipient_publication_request(
            fixture.timeline,
            fixture.descriptor,
            &fixture.evaluation,
            &fixture.token,
        );
        let publication =
            fixture
                .store
                .publish_recipient_export(&fixture.authority, &fixture.owner, &request)?;
        let encoded = fixture
            .store
            .read_recipient_export(&fixture.owner, publication.export_id)?;
        let orphan_name = recipient_export_final_name([33; 16]);
        let orphan = fixture.owner.directory.join(
            std::str::from_utf8(&orphan_name)
                .map_err(|error| CoreError::Storage(error.to_string()))?,
        );
        std::fs::write(&orphan, b"orphan")?;
        std::fs::set_permissions(&orphan, std::fs::Permissions::from_mode(0o600))?;
        record_recipient_export_pending(&fixture.store.conn, &fixture.owner, [33; 16])?;

        let untracked_name = recipient_export_final_name([34; 16]);
        let untracked = fixture.owner.directory.join(
            std::str::from_utf8(&untracked_name)
                .map_err(|error| CoreError::Storage(error.to_string()))?,
        );
        std::fs::write(&untracked, b"untracked")?;
        std::fs::set_permissions(&untracked, std::fs::Permissions::from_mode(0o600))?;

        fixture
            .store
            .recover_recipient_exports(&fixture.authority, &fixture.owner)?;
        assert!(!orphan.exists());
        assert!(untracked.exists());
        assert_eq!(
            fixture
                .store
                .read_recipient_export(&fixture.owner, publication.export_id)?,
            encoded
        );

        for index in 0..=MAX_RECIPIENT_EXPORT_RECOVERY_PER_PASS {
            let mut pending = [0; 16];
            pending[..8].copy_from_slice(&u64::try_from(index + 1)?.to_be_bytes());
            pending[15] = 44;
            record_recipient_export_pending(&fixture.store.conn, &fixture.owner, pending)?;
        }
        assert!(matches!(
            fixture
                .store
                .recover_recipient_exports(&fixture.authority, &fixture.owner),
            Err(RecipientExportPublicationErrorV1::RecoveryIncomplete)
        ));
        fixture
            .store
            .recover_recipient_exports(&fixture.authority, &fixture.owner)?;
        assert!(untracked.exists());
        Ok(())
    }

    #[test]
    fn recipient_export_transaction_failures_preserve_closed_outcomes() -> RecipientTestResult {
        let autocommit = Connection::open_in_memory()?;
        assert!(matches!(
            finish_recipient_export_transaction::<()>(
                &autocommit,
                Err(RecipientExportPublicationErrorV1::ArtifactUnavailable),
            ),
            Err(RecipientExportPublicationErrorV1::Store(
                CoreError::StorageOutcomeUnknown(_)
            ))
        ));
        assert!(matches!(
            finish_recipient_export_transaction(&autocommit, Ok(())),
            Err(RecipientExportPublicationErrorV1::Store(
                CoreError::StorageOutcomeUnknown(_)
            ))
        ));

        let deferred_constraint = Connection::open_in_memory()?;
        deferred_constraint.execute_batch(
            "PRAGMA foreign_keys = ON;
             CREATE TABLE parent (id INTEGER PRIMARY KEY);
             CREATE TABLE child (
                 parent_id INTEGER REFERENCES parent(id) DEFERRABLE INITIALLY DEFERRED
             );
             BEGIN IMMEDIATE;
             INSERT INTO child (parent_id) VALUES (1);",
        )?;
        assert!(matches!(
            finish_recipient_export_transaction(&deferred_constraint, Ok(())),
            Err(RecipientExportPublicationErrorV1::Store(CoreError::Storage(message)))
                if message.contains("transaction commit failed")
        ));
        Ok(())
    }

    #[test]
    fn recipient_export_catalog_and_pending_decoders_reject_corrupt_storage() -> RecipientTestResult
    {
        let fixture = recipient_publication_fixture()?;
        let epoch = i64::try_from(fixture.descriptor.identity().epoch)?;
        let owner_id = recipient_owner_id_from_grantee(fixture.owner.grantee_id)?;
        let owner_id_text = owner_id.as_str().to_owned();
        let stored = |recipient_epoch, local_head, logical_head, ciphertext_length| {
            StoredRecipientExportV1 {
                owner_id: owner_id_text.clone(),
                recipient_epoch,
                recipient_descriptor: fixture.descriptor.encode(),
                timeline_id: fixture.timeline.to_string(),
                local_head,
                logical_head,
                ciphertext_length,
                ciphertext_digest: vec![0; 32],
            }
        };
        assert!(stored(-1, 1, 1, 1).validate_for(&fixture.owner).is_none());
        assert!(stored(epoch, -1, 1, 1)
            .validate_for(&fixture.owner)
            .is_none());
        assert!(stored(epoch, 1, -1, 1)
            .validate_for(&fixture.owner)
            .is_none());
        assert!(stored(epoch, 1, 1, -1)
            .validate_for(&fixture.owner)
            .is_none());
        assert!(stored(
            epoch,
            1,
            1,
            i64::try_from(MAX_RECIPIENT_EXPORT_CIPHERTEXT_BYTES)? + 1
        )
        .validate_for(&fixture.owner)
        .is_none());

        let empty = Connection::open_in_memory()?;
        assert!(remove_recipient_export_pending(&empty, [1; 16]).is_err());
        assert!(load_recipient_export_pending(&empty, &fixture.owner).is_err());

        ensure_recipient_export_catalog(&fixture.store.conn)?;
        fixture
            .store
            .conn
            .execute_batch("PRAGMA ignore_check_constraints = ON")?;
        fixture.store.conn.execute(
            "INSERT INTO recipient_export_pending_v1 (export_id, owner_id) VALUES (?1, ?2)",
            rusqlite::params![vec![1_u8; 15], owner_id.as_str()],
        )?;
        fixture
            .store
            .conn
            .execute_batch("PRAGMA ignore_check_constraints = OFF")?;
        assert!(load_recipient_export_pending(&fixture.store.conn, &fixture.owner).is_err());

        let mut publication = recipient_test_publication(&fixture, [2; 16]);
        publication.recipient = RecipientKeyDescriptorV1::for_grantee(
            fixture.owner.grantee_id,
            u64::MAX,
            fixture.descriptor.public_key(),
        )?;
        assert!(
            record_recipient_export_catalog(&fixture.store.conn, &fixture.owner, &publication)
                .is_err()
        );

        let mut publication = recipient_test_publication(&fixture, [3; 16]);
        publication.local_head = Seq::from_u64(u64::MAX);
        assert!(
            record_recipient_export_catalog(&fixture.store.conn, &fixture.owner, &publication)
                .is_err()
        );

        let mut publication = recipient_test_publication(&fixture, [4; 16]);
        publication.logical_head = Seq::from_u64(u64::MAX);
        assert!(
            record_recipient_export_catalog(&fixture.store.conn, &fixture.owner, &publication)
                .is_err()
        );

        let mut publication = recipient_test_publication(&fixture, [5; 16]);
        publication.ciphertext_length = u64::MAX;
        assert!(
            record_recipient_export_catalog(&fixture.store.conn, &fixture.owner, &publication)
                .is_err()
        );
        Ok(())
    }

    #[cfg(feature = "test-support")]
    #[test]
    fn recipient_export_objects_and_recovery_reject_unsafe_paths() -> RecipientTestResult {
        let fixture = recipient_publication_fixture()?;
        let unsafe_id = [81; 16];
        let final_name = recipient_export_final_name(unsafe_id);
        let final_path = fixture.owner.directory.join(
            std::str::from_utf8(&final_name)
                .map_err(|error| CoreError::Storage(error.to_string()))?,
        );
        std::fs::write(&final_path, b"unsafe")?;
        std::fs::set_permissions(&final_path, std::fs::Permissions::from_mode(0o644))?;
        let metadata = std::fs::metadata(&final_path)?;
        assert!(validate_recipient_export_file(&metadata, &fixture.owner, 6).is_err());
        assert!(verify_recipient_export_entry(&fixture.owner, &final_name, 6).is_err());
        assert!(remove_pending_recipient_export_object(&fixture.owner, &final_name).is_err());

        std::fs::set_permissions(&final_path, std::fs::Permissions::from_mode(0o600))?;
        set_unlink_failure(true);
        assert!(remove_pending_recipient_export_object(&fixture.owner, &final_name).is_err());
        set_unlink_failure(false);
        assert!(remove_pending_recipient_export_object(
            &fixture.owner,
            &final_name
        )?);
        set_stat_failure(true);
        assert!(recipient_export_test_object_exists(&fixture.owner, &final_name).is_err());
        set_stat_failure(false);

        assert!(read_recipient_export_ciphertext(
            &fixture.owner,
            unsafe_id,
            MAX_RECIPIENT_EXPORT_CIPHERTEXT_BYTES + 1,
        )
        .is_err());
        std::fs::set_permissions(
            &fixture.owner.directory,
            std::fs::Permissions::from_mode(0o755),
        )?;
        assert!(
            write_recipient_export_ciphertext(&fixture.owner, [82; 16], b"ciphertext").is_err()
        );
        std::fs::set_permissions(
            &fixture.owner.directory,
            std::fs::Permissions::from_mode(0o700),
        )?;

        ensure_recipient_export_catalog(&fixture.store.conn)?;
        let catalog_id = [83; 16];
        let publication = recipient_test_publication(&fixture, catalog_id);
        record_recipient_export_catalog(&fixture.store.conn, &fixture.owner, &publication)?;
        record_recipient_export_pending(&fixture.store.conn, &fixture.owner, catalog_id)?;
        assert_eq!(
            reconcile_recipient_export_objects(&fixture.store.conn, &fixture.owner)?,
            RecipientExportRecoveryProgressV1::Complete
        );

        let staged_id = [84; 16];
        let staging_name = recipient_export_staging_name(staged_id);
        let staging_path = fixture.owner.directory.join(
            std::str::from_utf8(&staging_name)
                .map_err(|error| CoreError::Storage(error.to_string()))?,
        );
        std::fs::write(&staging_path, b"staged")?;
        std::fs::set_permissions(&staging_path, std::fs::Permissions::from_mode(0o600))?;
        record_recipient_export_pending(&fixture.store.conn, &fixture.owner, staged_id)?;
        assert_eq!(
            reconcile_recipient_export_objects(&fixture.store.conn, &fixture.owner)?,
            RecipientExportRecoveryProgressV1::Complete
        );
        assert!(!staging_path.exists());

        let sync_id = [85; 16];
        let sync_name = recipient_export_final_name(sync_id);
        let sync_path = fixture.owner.directory.join(
            std::str::from_utf8(&sync_name)
                .map_err(|error| CoreError::Storage(error.to_string()))?,
        );
        std::fs::write(&sync_path, b"sync")?;
        std::fs::set_permissions(&sync_path, std::fs::Permissions::from_mode(0o600))?;
        record_recipient_export_pending(&fixture.store.conn, &fixture.owner, sync_id)?;
        fail_fsync_at(0);
        assert!(reconcile_recipient_export_objects(&fixture.store.conn, &fixture.owner).is_err());
        clear_fsync_fault();

        let unsafe_pending_id = [86; 16];
        let unsafe_pending_name = recipient_export_final_name(unsafe_pending_id);
        let unsafe_pending_path = fixture.owner.directory.join(
            std::str::from_utf8(&unsafe_pending_name)
                .map_err(|error| CoreError::Storage(error.to_string()))?,
        );
        std::fs::write(&unsafe_pending_path, b"unsafe")?;
        std::fs::set_permissions(&unsafe_pending_path, std::fs::Permissions::from_mode(0o644))?;
        record_recipient_export_pending(&fixture.store.conn, &fixture.owner, unsafe_pending_id)?;
        assert!(reconcile_recipient_export_objects(&fixture.store.conn, &fixture.owner).is_err());
        Ok(())
    }

    #[cfg(feature = "test-support")]
    #[test]
    fn recipient_export_publication_rejects_missing_or_mismatched_material() -> RecipientTestResult
    {
        let mut fixture = recipient_publication_fixture()?;
        let registry = fixture
            .store
            .load_key_registry()?
            .ok_or("recipient registry is unavailable")?;
        let registered_digest = registry
            .key_record(fixture.descriptor.identity())
            .and_then(|record| record.private_material_digest)
            .ok_or("recipient material is unavailable")?;

        let (_, foreign_public_key) =
            pos_crypto::recipient_key::derive_recipient_keypair_v1(&[9; 32]);
        let absent_recipient = RecipientKeyDescriptorV1::for_grantee(
            fixture.owner.grantee_id,
            fixture.descriptor.identity().epoch + 1,
            foreign_public_key,
        )?;
        let absent_request = recipient_publication_request(
            fixture.timeline,
            absent_recipient,
            &fixture.evaluation,
            &fixture.token,
        );
        assert!(matches!(
            fixture
                .store
                .publish_recipient_export_with_registered_material(
                    &fixture.owner,
                    &absent_request,
                    registered_digest,
                    [91; 16],
                    Seq::from_u64(1),
                ),
            Err(RecipientExportPublicationErrorV1::MaterialUnavailable)
        ));

        let mismatched_recipient = RecipientKeyDescriptorV1::for_grantee(
            fixture.owner.grantee_id,
            fixture.descriptor.identity().epoch,
            foreign_public_key,
        )?;
        let mismatched_request = recipient_publication_request(
            fixture.timeline,
            mismatched_recipient,
            &fixture.evaluation,
            &fixture.token,
        );
        assert!(matches!(
            fixture
                .store
                .publish_recipient_export_with_registered_material(
                    &fixture.owner,
                    &mismatched_request,
                    registered_digest,
                    [92; 16],
                    Seq::from_u64(1),
                ),
            Err(RecipientExportPublicationErrorV1::MaterialUnavailable)
        ));
        Ok(())
    }

    #[cfg(feature = "test-support")]
    #[test]
    fn recipient_export_publication_rejects_tampered_inventory_and_private_key(
    ) -> RecipientTestResult {
        let mut fixture = recipient_publication_fixture()?;
        let request = recipient_publication_request(
            fixture.timeline,
            fixture.descriptor,
            &fixture.evaluation,
            &fixture.token,
        );
        let replacement_digest = Hash::from_bytes([93; 32]);
        fixture.store.conn.execute(
            "UPDATE recipient_key_inventory_v1 SET material_digest = ?1",
            [replacement_digest.as_bytes().as_slice()],
        )?;
        assert!(matches!(
            fixture
                .store
                .publish_recipient_export_with_registered_material(
                    &fixture.owner,
                    &request,
                    replacement_digest,
                    [93; 16],
                    Seq::from_u64(1),
                ),
            Err(RecipientExportPublicationErrorV1::MaterialUnavailable)
        ));

        let (_, private_path, _, _) = SqliteStore::recipient_inventory_path(
            &fixture.store.conn,
            &fixture.owner,
            fixture.descriptor.identity(),
        )?;
        let (replacement_private, _) =
            pos_crypto::recipient_key::derive_recipient_keypair_v1(&[10; 32]);
        let replacement_digest = key_material_digest(&replacement_private);
        std::fs::write(&private_path, replacement_private)?;
        fixture.store.conn.execute(
            "UPDATE recipient_key_inventory_v1 SET material_digest = ?1",
            [replacement_digest.as_bytes().as_slice()],
        )?;
        assert!(matches!(
            fixture
                .store
                .publish_recipient_export_with_registered_material(
                    &fixture.owner,
                    &request,
                    replacement_digest,
                    [94; 16],
                    Seq::from_u64(1),
                ),
            Err(RecipientExportPublicationErrorV1::Registry(
                KeyRegistryErrorV1::EncryptionKeyMismatch
            ))
        ));
        Ok(())
    }

    #[cfg(feature = "test-support")]
    #[test]
    fn recipient_export_publication_recovers_after_seed_entropy_failure() -> RecipientTestResult {
        let mut entropy_fixture = recipient_publication_fixture()?;
        entropy_fixture
            .store
            .set_recipient_export_publication_test_export_id([95; 16])?;
        set_random_failure(true);
        let entropy_request = recipient_publication_request(
            entropy_fixture.timeline,
            entropy_fixture.descriptor,
            &entropy_fixture.evaluation,
            &entropy_fixture.token,
        );
        assert!(entropy_fixture
            .store
            .publish_recipient_export(
                &entropy_fixture.authority,
                &entropy_fixture.owner,
                &entropy_request,
            )
            .is_err());
        set_random_failure(false);
        entropy_fixture
            .store
            .recover_recipient_exports(&entropy_fixture.authority, &entropy_fixture.owner)?;
        Ok(())
    }

    #[test]
    fn recipient_export_publication_maps_initial_preflight_failures() -> RecipientTestResult {
        let mut head_fixture = recipient_publication_fixture()?;
        let head_request = recipient_publication_request(
            head_fixture.timeline,
            head_fixture.descriptor,
            &head_fixture.evaluation,
            &head_fixture.token,
        );
        deny_recipient_export_sql_action(
            &mut head_fixture.store.conn,
            RecipientExportSqlAction::Select,
        )?;
        let head_result = head_fixture.store.publish_recipient_export(
            &head_fixture.authority,
            &head_fixture.owner,
            &head_request,
        );
        clear_recipient_export_authorizer(&mut head_fixture.store.conn)?;
        assert!(head_result.is_err());

        let mut gate_fixture = recipient_publication_fixture()?;
        let gate_request = recipient_publication_request(
            gate_fixture.timeline,
            gate_fixture.descriptor,
            &gate_fixture.evaluation,
            &gate_fixture.token,
        );
        gate_fixture.store.erasure_gate = None;
        assert!(gate_fixture
            .store
            .publish_recipient_export(&gate_fixture.authority, &gate_fixture.owner, &gate_request)
            .is_err());

        let mut durability_fixture = recipient_publication_fixture()?;
        let durability_request = recipient_publication_request(
            durability_fixture.timeline,
            durability_fixture.descriptor,
            &durability_fixture.evaluation,
            &durability_fixture.token,
        );
        durability_fixture
            .store
            .conn
            .execute_batch("PRAGMA journal_mode=DELETE")?;
        assert!(durability_fixture
            .store
            .publish_recipient_export(
                &durability_fixture.authority,
                &durability_fixture.owner,
                &durability_request,
            )
            .is_err());

        let mut synchronous_fixture = recipient_publication_fixture()?;
        let synchronous_request = recipient_publication_request(
            synchronous_fixture.timeline,
            synchronous_fixture.descriptor,
            &synchronous_fixture.evaluation,
            &synchronous_fixture.token,
        );
        set_recipient_export_synchronous_read_failure(true);
        let synchronous_result = synchronous_fixture.store.publish_recipient_export(
            &synchronous_fixture.authority,
            &synchronous_fixture.owner,
            &synchronous_request,
        );
        set_recipient_export_synchronous_read_failure(false);
        assert!(matches!(
            synchronous_result,
            Err(RecipientExportPublicationErrorV1::Store(CoreError::Storage(message)))
                if message.contains("injected recipient export synchronous read failure")
        ));
        Ok(())
    }

    #[cfg(feature = "test-support")]
    #[test]
    fn recipient_export_publication_maps_source_head_append_failure() -> RecipientTestResult {
        let mut fixture = recipient_publication_fixture()?;
        let request = recipient_publication_request(
            fixture.timeline,
            fixture.descriptor,
            &fixture.evaluation,
            &fixture.token,
        );
        fixture
            .store
            .inject_recipient_export_publication_test_fault(
                RecipientExportPublicationTestFaultV1::SourceHeadChanged,
            )?;
        set_begin_failure(true);
        let result =
            fixture
                .store
                .publish_recipient_export(&fixture.authority, &fixture.owner, &request);
        set_begin_failure(false);
        assert!(result.is_err());
        Ok(())
    }

    #[test]
    fn recipient_export_publication_maps_inner_writer_reservation_failure() -> RecipientTestResult {
        let mut fixture = recipient_publication_fixture()?;
        let request = recipient_publication_request(
            fixture.timeline,
            fixture.descriptor,
            &fixture.evaluation,
            &fixture.token,
        );
        deny_nth_recipient_export_begin(&mut fixture.store.conn, 3)?;
        let result =
            fixture
                .store
                .publish_recipient_export(&fixture.authority, &fixture.owner, &request);
        clear_recipient_export_authorizer(&mut fixture.store.conn)?;
        assert!(result.is_err());
        Ok(())
    }

    #[test]
    fn recipient_export_pre_authorization_maps_query_failures() -> RecipientTestResult {
        let mut owner_fixture = recipient_publication_fixture()?;
        let owner_request = recipient_publication_request(
            owner_fixture.timeline,
            owner_fixture.descriptor,
            &owner_fixture.evaluation,
            &owner_fixture.token,
        );
        deny_recipient_export_sql_action(
            &mut owner_fixture.store.conn,
            RecipientExportSqlAction::Read("timeline_owners"),
        )?;
        let owner_result = owner_fixture.store.publish_recipient_export(
            &owner_fixture.authority,
            &owner_fixture.owner,
            &owner_request,
        );
        clear_recipient_export_authorizer(&mut owner_fixture.store.conn)?;
        assert!(owner_result.is_err());

        let mut registry_fixture = recipient_publication_fixture()?;
        let registry_request = recipient_publication_request(
            registry_fixture.timeline,
            registry_fixture.descriptor,
            &registry_fixture.evaluation,
            &registry_fixture.token,
        );
        deny_recipient_export_sql_action(
            &mut registry_fixture.store.conn,
            RecipientExportSqlAction::Read("key_registry"),
        )?;
        let registry_result = registry_fixture.store.publish_recipient_export(
            &registry_fixture.authority,
            &registry_fixture.owner,
            &registry_request,
        );
        clear_recipient_export_authorizer(&mut registry_fixture.store.conn)?;
        assert!(registry_result.is_err());
        Ok(())
    }

    #[test]
    fn recipient_export_pre_authorization_rejects_lost_pending_reservation() -> RecipientTestResult
    {
        let mut fixture = recipient_publication_fixture()?;
        ensure_recipient_export_catalog(&fixture.store.conn)?;
        fixture.store.conn.execute_batch(
            "CREATE TRIGGER remove_recipient_export_reservation
             AFTER INSERT ON recipient_export_pending_v1
             BEGIN
                 DELETE FROM recipient_export_pending_v1 WHERE export_id = NEW.export_id;
             END",
        )?;
        let request = recipient_publication_request(
            fixture.timeline,
            fixture.descriptor,
            &fixture.evaluation,
            &fixture.token,
        );
        let expected_head =
            SqliteStore::logical_head_unchecked_on(&fixture.store.conn, fixture.timeline)?;
        assert!(matches!(
            fixture.store.publish_recipient_export_under_fences(
                &fixture.authority,
                &fixture.owner,
                &request,
                expected_head,
            ),
            Err(RecipientExportPublicationErrorV1::Store(CoreError::Storage(message)))
                if message.contains("reservation is unavailable")
        ));
        Ok(())
    }

    #[test]
    fn recipient_export_reservation_maps_begin_and_directory_failures() -> RecipientTestResult {
        let fixture = recipient_publication_fixture()?;
        set_begin_failure(true);
        let begin_result = fixture
            .store
            .reserve_recipient_export_id(&fixture.authority, &fixture.owner);
        set_begin_failure(false);
        assert!(begin_result.is_err());

        let fixture = recipient_publication_fixture()?;
        std::fs::set_permissions(
            &fixture.owner.directory,
            std::fs::Permissions::from_mode(0o755),
        )?;
        let directory_result = fixture
            .store
            .reserve_recipient_export_id(&fixture.authority, &fixture.owner);
        std::fs::set_permissions(
            &fixture.owner.directory,
            std::fs::Permissions::from_mode(0o700),
        )?;
        assert!(directory_result.is_err());

        let mut fixture = recipient_publication_fixture()?;
        fixture
            .store
            .conn
            .execute_batch("DROP TABLE recipient_key_inventory_v1")?;
        deny_recipient_export_sql_action(
            &mut fixture.store.conn,
            RecipientExportSqlAction::CreateTable("recipient_key_inventory_v1"),
        )?;
        let custody_result = fixture
            .store
            .reserve_recipient_export_id(&fixture.authority, &fixture.owner);
        clear_recipient_export_authorizer(&mut fixture.store.conn)?;
        assert!(custody_result.is_err());

        let mut fixture = recipient_publication_fixture()?;
        deny_recipient_export_sql_action(
            &mut fixture.store.conn,
            RecipientExportSqlAction::Read("recipient_custody_directory_claims_v1"),
        )?;
        let claim_result = fixture
            .store
            .reserve_recipient_export_id(&fixture.authority, &fixture.owner);
        clear_recipient_export_authorizer(&mut fixture.store.conn)?;
        assert!(claim_result.is_err());
        Ok(())
    }

    #[test]
    fn recipient_export_reservation_maps_catalog_and_pending_failures() -> RecipientTestResult {
        let mut fixture = recipient_publication_fixture()?;
        ensure_recipient_export_catalog(&fixture.store.conn)?;
        fixture
            .store
            .conn
            .execute_batch("DROP TABLE recipient_export_catalog_v1")?;
        deny_recipient_export_sql_action(
            &mut fixture.store.conn,
            RecipientExportSqlAction::CreateTable("recipient_export_catalog_v1"),
        )?;
        let catalog_setup_result = fixture
            .store
            .reserve_recipient_export_id(&fixture.authority, &fixture.owner);
        clear_recipient_export_authorizer(&mut fixture.store.conn)?;
        assert!(catalog_setup_result.is_err());

        let mut fixture = recipient_publication_fixture()?;
        deny_recipient_export_sql_action(
            &mut fixture.store.conn,
            RecipientExportSqlAction::Read("recipient_export_catalog_v1"),
        )?;
        let catalog_result = fixture
            .store
            .reserve_recipient_export_id(&fixture.authority, &fixture.owner);
        clear_recipient_export_authorizer(&mut fixture.store.conn)?;
        assert!(catalog_result.is_err());

        let mut fixture = recipient_publication_fixture()?;
        deny_recipient_export_sql_action(
            &mut fixture.store.conn,
            RecipientExportSqlAction::Read("recipient_export_pending_v1"),
        )?;
        let pending_result = fixture
            .store
            .reserve_recipient_export_id(&fixture.authority, &fixture.owner);
        clear_recipient_export_authorizer(&mut fixture.store.conn)?;
        assert!(pending_result.is_err());

        let mut fixture = recipient_publication_fixture()?;
        deny_recipient_export_sql_action(
            &mut fixture.store.conn,
            RecipientExportSqlAction::Insert("recipient_export_pending_v1"),
        )?;
        let insert_result = fixture
            .store
            .reserve_recipient_export_id(&fixture.authority, &fixture.owner);
        clear_recipient_export_authorizer(&mut fixture.store.conn)?;
        assert!(insert_result.is_err());
        Ok(())
    }

    #[test]
    fn recipient_export_recovery_maps_preflight_and_object_failures() -> RecipientTestResult {
        let fixture = recipient_publication_fixture()?;
        set_begin_failure(true);
        let begin_result = fixture
            .store
            .recover_recipient_exports_under_writer(&fixture.authority, &fixture.owner);
        set_begin_failure(false);
        assert!(begin_result.is_err());

        let fixture = recipient_publication_fixture()?;
        std::fs::set_permissions(
            &fixture.owner.directory,
            std::fs::Permissions::from_mode(0o755),
        )?;
        let directory_result = fixture
            .store
            .recover_recipient_exports_under_writer(&fixture.authority, &fixture.owner);
        std::fs::set_permissions(
            &fixture.owner.directory,
            std::fs::Permissions::from_mode(0o700),
        )?;
        assert!(directory_result.is_err());

        let mut fixture = recipient_publication_fixture()?;
        fixture
            .store
            .conn
            .execute_batch("DROP TABLE recipient_key_inventory_v1")?;
        deny_recipient_export_sql_action(
            &mut fixture.store.conn,
            RecipientExportSqlAction::CreateTable("recipient_key_inventory_v1"),
        )?;
        let custody_result = fixture
            .store
            .recover_recipient_exports_under_writer(&fixture.authority, &fixture.owner);
        clear_recipient_export_authorizer(&mut fixture.store.conn)?;
        assert!(custody_result.is_err());

        let mut fixture = recipient_publication_fixture()?;
        ensure_recipient_export_catalog(&fixture.store.conn)?;
        fixture
            .store
            .conn
            .execute_batch("DROP TABLE recipient_export_catalog_v1")?;
        deny_recipient_export_sql_action(
            &mut fixture.store.conn,
            RecipientExportSqlAction::CreateTable("recipient_export_catalog_v1"),
        )?;
        let catalog_result = fixture
            .store
            .recover_recipient_exports_under_writer(&fixture.authority, &fixture.owner);
        clear_recipient_export_authorizer(&mut fixture.store.conn)?;
        assert!(catalog_result.is_err());

        let fixture = recipient_publication_fixture()?;
        ensure_recipient_export_catalog(&fixture.store.conn)?;
        record_recipient_export_pending(&fixture.store.conn, &fixture.owner, [17; 16])?;
        set_stat_failure(true);
        let object_result = fixture
            .store
            .recover_recipient_exports_under_writer(&fixture.authority, &fixture.owner);
        set_stat_failure(false);
        assert!(object_result.is_err());
        Ok(())
    }

    #[test]
    fn recipient_export_recovery_rejects_unavailable_durability() -> RecipientTestResult {
        let mut fixture = recipient_publication_fixture()?;
        fixture
            .store
            .conn
            .execute_batch("PRAGMA journal_mode=DELETE")?;
        assert!(fixture
            .store
            .recover_recipient_exports(&fixture.authority, &fixture.owner)
            .is_err());
        Ok(())
    }

    #[test]
    fn recipient_export_reader_requires_a_bound_erasure_gate() -> RecipientTestResult {
        let mut fixture = recipient_publication_fixture()?;
        let request = recipient_publication_request(
            fixture.timeline,
            fixture.descriptor,
            &fixture.evaluation,
            &fixture.token,
        );
        let publication =
            fixture
                .store
                .publish_recipient_export(&fixture.authority, &fixture.owner, &request)?;
        fixture.store.erasure_gate = None;
        assert!(matches!(
            fixture
                .store
                .read_recipient_export(&fixture.owner, publication.export_id),
            Err(RecipientExportPublicationErrorV1::Store(
                CoreError::ErasureContainmentUnavailable
            ))
        ));
        Ok(())
    }

    #[test]
    fn recipient_export_reader_maps_directory_catalog_and_object_failures() -> RecipientTestResult {
        let fixture = recipient_publication_fixture()?;
        std::fs::set_permissions(
            &fixture.owner.directory,
            std::fs::Permissions::from_mode(0o755),
        )?;
        let directory_result = fixture
            .store
            .read_recipient_export(&fixture.owner, [18; 16]);
        std::fs::set_permissions(
            &fixture.owner.directory,
            std::fs::Permissions::from_mode(0o700),
        )?;
        assert!(directory_result.is_err());

        let mut fixture = recipient_publication_fixture()?;
        deny_recipient_export_sql_action(
            &mut fixture.store.conn,
            RecipientExportSqlAction::Select,
        )?;
        let catalog_result = fixture
            .store
            .read_recipient_export(&fixture.owner, [19; 16]);
        clear_recipient_export_authorizer(&mut fixture.store.conn)?;
        assert!(catalog_result.is_err());

        let fixture = recipient_publication_fixture()?;
        ensure_recipient_export_catalog(&fixture.store.conn)?;
        let publication = recipient_test_publication(&fixture, [20; 16]);
        record_recipient_export_catalog(&fixture.store.conn, &fixture.owner, &publication)?;
        set_open_failure(true);
        let object_result = fixture
            .store
            .read_recipient_export(&fixture.owner, publication.export_id);
        set_open_failure(false);
        assert!(object_result.is_err());

        std::fs::set_permissions(
            &fixture.owner.directory,
            std::fs::Permissions::from_mode(0o755),
        )?;
        let ciphertext_result = read_recipient_export_ciphertext(&fixture.owner, [21; 16], 0);
        std::fs::set_permissions(
            &fixture.owner.directory,
            std::fs::Permissions::from_mode(0o700),
        )?;
        assert!(ciphertext_result.is_err());
        Ok(())
    }

    #[test]
    fn recipient_export_catalog_reader_maps_schema_and_column_failures() -> RecipientTestResult {
        let mut connection = Connection::open_in_memory()?;
        deny_recipient_export_sql_action(&mut connection, RecipientExportSqlAction::Select)?;
        let schema_result = load_recipient_export_catalog(&connection, [1; 16]);
        clear_recipient_export_authorizer(&mut connection)?;
        assert!(schema_result.is_err());

        connection.execute_batch(
            "CREATE TABLE recipient_export_catalog_v1 (
                export_id,
                owner_id,
                recipient_epoch,
                recipient_descriptor,
                timeline_id,
                local_head,
                logical_head,
                ciphertext_length,
                ciphertext_digest
            )",
        )?;
        for values in [
            "X'01010101010101010101010101010101', X'00', 1, X'00', 'timeline', 1, 1, 1, X'00'",
            "X'01010101010101010101010101010101', 'owner', X'00', X'00', 'timeline', 1, 1, 1, X'00'",
            "X'01010101010101010101010101010101', 'owner', 1, 1, 'timeline', 1, 1, 1, X'00'",
            "X'01010101010101010101010101010101', 'owner', 1, X'00', X'00', 1, 1, 1, X'00'",
            "X'01010101010101010101010101010101', 'owner', 1, X'00', 'timeline', X'00', 1, 1, X'00'",
            "X'01010101010101010101010101010101', 'owner', 1, X'00', 'timeline', 1, X'00', 1, X'00'",
            "X'01010101010101010101010101010101', 'owner', 1, X'00', 'timeline', 1, 1, X'00', X'00'",
            "X'01010101010101010101010101010101', 'owner', 1, X'00', 'timeline', 1, 1, 1, 1",
        ] {
            connection.execute_batch("DELETE FROM recipient_export_catalog_v1")?;
            connection.execute_batch(&format!(
                "INSERT INTO recipient_export_catalog_v1 VALUES ({values})"
            ))?;
            assert!(load_recipient_export_catalog(&connection, [1; 16]).is_err());
        }
        Ok(())
    }

    #[test]
    fn recipient_export_publication_maps_export_catalog_and_pending_failures() -> RecipientTestResult
    {
        let mut catalog_fixture = recipient_publication_fixture()?;
        let catalog_request = recipient_publication_request(
            catalog_fixture.timeline,
            catalog_fixture.descriptor,
            &catalog_fixture.evaluation,
            &catalog_fixture.token,
        );
        deny_recipient_export_sql_action(
            &mut catalog_fixture.store.conn,
            RecipientExportSqlAction::Insert("recipient_export_catalog_v1"),
        )?;
        let catalog_result = catalog_fixture.store.publish_recipient_export(
            &catalog_fixture.authority,
            &catalog_fixture.owner,
            &catalog_request,
        );
        clear_recipient_export_authorizer(&mut catalog_fixture.store.conn)?;
        assert!(catalog_result.is_err());

        let mut pending_fixture = recipient_publication_fixture()?;
        let pending_request = recipient_publication_request(
            pending_fixture.timeline,
            pending_fixture.descriptor,
            &pending_fixture.evaluation,
            &pending_fixture.token,
        );
        deny_recipient_export_sql_action(
            &mut pending_fixture.store.conn,
            RecipientExportSqlAction::Delete("recipient_export_pending_v1"),
        )?;
        let pending_result = pending_fixture.store.publish_recipient_export(
            &pending_fixture.authority,
            &pending_fixture.owner,
            &pending_request,
        );
        clear_recipient_export_authorizer(&mut pending_fixture.store.conn)?;
        assert!(pending_result.is_err());
        Ok(())
    }

    #[test]
    fn recipient_export_publication_maps_source_export_failure() -> RecipientTestResult {
        let mut fixture = recipient_publication_fixture()?;
        let registry = fixture
            .store
            .load_key_registry()?
            .ok_or("recipient registry is unavailable")?;
        let registered_digest = registry
            .key_record(fixture.descriptor.identity())
            .and_then(|record| record.private_material_digest)
            .ok_or("recipient material is unavailable")?;
        let absent_timeline = TimelineId::from_ulid(Ulid::from(96_u128));
        let request = recipient_publication_request(
            absent_timeline,
            fixture.descriptor,
            &fixture.evaluation,
            &fixture.token,
        );
        assert!(fixture
            .store
            .publish_recipient_export_with_registered_material(
                &fixture.owner,
                &request,
                registered_digest,
                [22; 16],
                Seq::from_u64(1),
            )
            .is_err());
        Ok(())
    }

    #[test]
    fn recipient_export_reconciliation_maps_loader_and_catalog_failures() -> RecipientTestResult {
        let mut fixture = recipient_publication_fixture()?;
        let empty = Connection::open_in_memory()?;
        assert!(reconcile_recipient_export_objects(&empty, &fixture.owner).is_err());

        ensure_recipient_export_catalog(&fixture.store.conn)?;
        record_recipient_export_pending(&fixture.store.conn, &fixture.owner, [23; 16])?;
        deny_recipient_export_sql_action(
            &mut fixture.store.conn,
            RecipientExportSqlAction::Read("recipient_export_catalog_v1"),
        )?;
        let catalog_result =
            reconcile_recipient_export_objects(&fixture.store.conn, &fixture.owner);
        clear_recipient_export_authorizer(&mut fixture.store.conn)?;
        assert!(catalog_result.is_err());
        remove_recipient_export_pending(&fixture.store.conn, [23; 16])?;

        let catalog_id = [24; 16];
        let publication = recipient_test_publication(&fixture, catalog_id);
        record_recipient_export_catalog(&fixture.store.conn, &fixture.owner, &publication)?;
        record_recipient_export_pending(&fixture.store.conn, &fixture.owner, catalog_id)?;
        deny_recipient_export_sql_action(
            &mut fixture.store.conn,
            RecipientExportSqlAction::Delete("recipient_export_pending_v1"),
        )?;
        let delete_result = reconcile_recipient_export_objects(&fixture.store.conn, &fixture.owner);
        clear_recipient_export_authorizer(&mut fixture.store.conn)?;
        assert!(delete_result.is_err());
        Ok(())
    }

    #[test]
    fn recipient_export_reconciliation_maps_object_and_pending_failures() -> RecipientTestResult {
        let mut fixture = recipient_publication_fixture()?;
        ensure_recipient_export_catalog(&fixture.store.conn)?;
        record_recipient_export_pending(&fixture.store.conn, &fixture.owner, [25; 16])?;
        set_stat_failure(true);
        let object_result = reconcile_recipient_export_objects(&fixture.store.conn, &fixture.owner);
        set_stat_failure(false);
        assert!(object_result.is_err());

        record_recipient_export_pending(&fixture.store.conn, &fixture.owner, [26; 16])?;
        deny_recipient_export_sql_action(
            &mut fixture.store.conn,
            RecipientExportSqlAction::Delete("recipient_export_pending_v1"),
        )?;
        let pending_result =
            reconcile_recipient_export_objects(&fixture.store.conn, &fixture.owner);
        clear_recipient_export_authorizer(&mut fixture.store.conn)?;
        assert!(pending_result.is_err());
        Ok(())
    }

    #[test]
    fn recipient_export_pending_helpers_reject_absent_and_invalid_rows() -> RecipientTestResult {
        let fixture = recipient_publication_fixture()?;
        ensure_recipient_export_catalog(&fixture.store.conn)?;
        assert!(remove_recipient_export_pending(&fixture.store.conn, [27; 16]).is_err());
        let owner_id = recipient_owner_id_from_grantee(fixture.owner.grantee_id)?;
        fixture
            .store
            .conn
            .execute_batch("PRAGMA ignore_check_constraints = ON")?;
        fixture.store.conn.execute(
            "INSERT INTO recipient_export_pending_v1 (export_id, owner_id) VALUES (?1, ?2)",
            rusqlite::params![1_i64, owner_id.as_str()],
        )?;
        fixture
            .store
            .conn
            .execute_batch("PRAGMA ignore_check_constraints = OFF")?;
        assert!(load_recipient_export_pending(&fixture.store.conn, &fixture.owner).is_err());
        fixture
            .store
            .conn
            .execute_batch("DELETE FROM recipient_export_pending_v1")?;
        fixture
            .store
            .conn
            .execute_batch("PRAGMA ignore_check_constraints = ON")?;
        fixture.store.conn.execute(
            "INSERT INTO recipient_export_pending_v1 (export_id, owner_id) VALUES (?1, ?2)",
            rusqlite::params![vec![1_u8; 15], owner_id.as_str()],
        )?;
        fixture
            .store
            .conn
            .execute_batch("PRAGMA ignore_check_constraints = OFF")?;
        assert!(reconcile_recipient_export_objects(&fixture.store.conn, &fixture.owner).is_err());

        fixture
            .store
            .conn
            .execute_batch("DELETE FROM recipient_export_pending_v1")?;
        let previous_limit = fixture
            .store
            .conn
            .set_limit(Limit::SQLITE_LIMIT_LENGTH, 1)?;
        let query_result = reconcile_recipient_export_objects(&fixture.store.conn, &fixture.owner);
        fixture
            .store
            .conn
            .set_limit(Limit::SQLITE_LIMIT_LENGTH, previous_limit)?;
        assert!(query_result.is_err());
        Ok(())
    }

    #[cfg(feature = "test-support")]
    #[test]
    fn recipient_export_test_pause_lock_rejects_poisoned_state() {
        let pauses = Arc::new(std::sync::Mutex::new(Vec::new()));
        let poisoned = Arc::clone(&pauses);
        assert!(std::thread::spawn(move || {
            let _guard = poisoned.lock().unwrap_or_else(|_| {
                std::panic::resume_unwind(Box::new("recipient export pause lock is poisoned"))
            });
            std::panic::resume_unwind(Box::new("poison recipient export pause lock"));
        })
        .join()
        .is_err());
        assert!(lock_recipient_export_publication_test_fence_pauses(&pauses).is_err());
    }

    #[test]
    fn recipient_export_inventory_validation_rejects_malformed_and_unbound_rows(
    ) -> RecipientTestResult {
        let fixture = recipient_publication_fixture()?;
        let owner_id = recipient_owner_id_from_grantee(fixture.owner.grantee_id)?;
        let registry = fixture
            .store
            .load_key_registry()?
            .ok_or("recipient registry is unavailable")?;
        let material_digest = registry
            .key_record(fixture.descriptor.identity())
            .and_then(|record| record.private_material_digest)
            .ok_or("recipient material is unavailable")?;

        let malformed_descriptor = StoredRecipientKeyInventoryV1 {
            descriptor: vec![0],
            material_digest: Vec::new(),
            private_path: Vec::new(),
            file_device: Vec::new(),
            file_inode: Vec::new(),
            file_uid: Vec::new(),
        };
        assert!(validate_recipient_key_inventory(
            &fixture.owner,
            &owner_id,
            &registry,
            &[malformed_descriptor],
        )
        .is_err());

        let mut mismatched_digest = material_digest.as_bytes().to_vec();
        mismatched_digest[0] ^= 1;
        let unbound_identity = StoredRecipientKeyInventoryV1 {
            descriptor: fixture.descriptor.encode(),
            material_digest: mismatched_digest,
            private_path: Vec::new(),
            file_device: Vec::new(),
            file_inode: Vec::new(),
            file_uid: Vec::new(),
        };
        assert!(validate_recipient_key_inventory(
            &fixture.owner,
            &owner_id,
            &registry,
            &[unbound_identity],
        )
        .is_err());

        let malformed_identity = StoredRecipientKeyInventoryV1 {
            descriptor: fixture.descriptor.encode(),
            material_digest: material_digest.as_bytes().to_vec(),
            private_path: Vec::new(),
            file_device: Vec::new(),
            file_inode: Vec::new(),
            file_uid: Vec::new(),
        };
        assert!(validate_recipient_key_inventory(
            &fixture.owner,
            &owner_id,
            &registry,
            &[malformed_identity],
        )
        .is_err());
        Ok(())
    }

    #[test]
    fn recipient_export_staged_recovery_rejects_malformed_names_and_owner_mismatch(
    ) -> RecipientTestResult {
        use std::os::unix::ffi::OsStrExt;

        assert_eq!(
            staged_recipient_epoch(std::ffi::OsStr::from_bytes(&[0xff])),
            None
        );
        assert_eq!(
            staged_recipient_epoch(std::ffi::OsStr::new("recipient-1-not-a-key")),
            None
        );
        assert_eq!(
            staged_recipient_epoch(std::ffi::OsStr::new("recipient-1.key")),
            None
        );
        assert_eq!(
            staged_recipient_epoch(std::ffi::OsStr::new("recipient-not-an-epoch-key.key")),
            None
        );
        assert_eq!(
            staged_recipient_epoch(std::ffi::OsStr::new("recipient-1-staged.key")),
            Some(1)
        );

        let (_temporary, _store, owner) = owner_fixture()?;
        let name = std::path::Path::new("recipient-1-staged.key");
        let staged_path = owner.directory.join(name);
        std::fs::write(&staged_path, [7_u8; 32])?;
        std::fs::set_permissions(&staged_path, std::fs::Permissions::from_mode(0o600))?;
        quarantine_unregistered_owned_staged_material(&owner)?;
        assert!(staged_path.exists());

        set_file_owner_mismatch(true);
        let owner_mismatch = read_unregistered_staged_private_key(&owner, name);
        set_file_owner_mismatch(false);
        assert!(owner_mismatch.is_err());
        Ok(())
    }
}

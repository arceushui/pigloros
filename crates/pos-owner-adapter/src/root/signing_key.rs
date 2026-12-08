//! Custody of the owner's signing key in the E16 state directory leaf.
//!
//! The key is a 32-byte Ed25519 seed in a `0600` file next to the append-MAC
//! key. It is created at first use, only while the registry holds no owner
//! signing identity, and loaded on later runs. A file of any other shape is
//! refused and never replaced, and a lost file is never recreated once an
//! identity is registered, because a replacement key could not match it. The
//! seed is filled and read in place in one heap buffer and never returned by
//! value.

use std::fs::{self, File, OpenOptions, Permissions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;

use ed25519_dalek::SigningKey;
use pos_crypto::key_roles::SigningKeyMaterial;
use pos_store::sqlite::owner_store_adapters::owner_signing_identity_registered;
use rand::{rngs::SysRng, TryRng};
use rustix::fs::OFlags;
use zeroize::Zeroizing;

use super::{report, OwnerRootErrorV1, OwnerRootV1, OwnerStoreCompositionErrorV1};

/// The file in the state directory leaf that holds the owner signing seed.
pub(super) const SIGNING_KEY_FILE_NAME: &str = "owner-signing-key.v1";
const NEW_FILE_NAME: &str = "owner-signing-key.v1.new";
const SEED_FILE_LEN: u64 = 32;
const REGULAR_FILE_MODE_0600: u32 = 0o100_600;
const OPEN_FLAGS: i32 = OFlags::NOFOLLOW
    .union(OFlags::CLOEXEC)
    .union(OFlags::NONBLOCK)
    .bits()
    .cast_signed();

type Seed = Box<Zeroizing<[u8; 32]>>;

impl OwnerRootV1 {
    /// Load the owner signing key, creating it at first use, and register it
    /// at `epoch` under the fixed owner id and role.
    ///
    /// A key is created only while the registry holds no epoch of the owner
    /// signing identity.
    ///
    /// # Errors
    /// Returns `InterfaceUnavailable` when the key file cannot be read or
    /// created, or is not a regular `0600` file with one link, owned by the
    /// effective user and exactly 32 bytes long; such a file is left in
    /// place. Returns `SigningIdentityRefused` when the key file is missing
    /// although an owner signing identity is registered (no file is
    /// written), and when the registry refuses the key, including a key that
    /// differs from the identity registered at the epoch. When the store's guarded
    /// read of the registry did not run, returns the store's reported refusal
    /// (`StoreLockUnavailable` or `InterfaceUnavailable`), and
    /// `InterfaceUnavailable` when that read failed.
    pub fn load_or_create_signing_identity(
        &mut self,
        epoch: u64,
    ) -> Result<SigningKeyMaterial, OwnerRootErrorV1> {
        self.store
            .guarded(owner_signing_identity_registered)
            .map_err(OwnerStoreCompositionErrorV1::Store)
            .map_err(report)
            .and_then(|read| read.ok().ok_or(OwnerRootErrorV1::InterfaceUnavailable))
            .and_then(|registered| load_or_create(&self.state_leaf, registered))
            .and_then(|material| {
                self.register_signing_identity(epoch, &material)
                    .map(|_registered| material)
            })
    }
}

fn load_or_create(leaf: &Path, registered: bool) -> Result<SigningKeyMaterial, OwnerRootErrorV1> {
    let path = leaf.join(SIGNING_KEY_FILE_NAME);
    let mut seed: Seed = Box::new(Zeroizing::new([0; 32]));
    match read_seed(&path, &mut seed) {
        Err(error) if error.kind() == io::ErrorKind::NotFound && registered => {
            Err(OwnerRootErrorV1::SigningIdentityRefused)
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            create_seed(leaf, &path, &mut seed)
                .ok()
                .ok_or(OwnerRootErrorV1::InterfaceUnavailable)
        }
        other => other.ok().ok_or(OwnerRootErrorV1::InterfaceUnavailable),
    }
    .map(|()| SigningKeyMaterial::new(SigningKey::from_bytes(&seed)))
}

fn admitted(metadata: &fs::Metadata) -> bool {
    (
        metadata.mode(),
        metadata.uid(),
        metadata.nlink(),
        metadata.len(),
    ) == (
        REGULAR_FILE_MODE_0600,
        rustix::process::geteuid().as_raw(),
        1,
        SEED_FILE_LEN,
    )
}

/// Read the seed into `seed`, refusing symlinks, devices and every wrong shape.
fn read_seed(path: &Path, seed: &mut Seed) -> io::Result<()> {
    OpenOptions::new()
        .read(true)
        .custom_flags(OPEN_FLAGS)
        .open(path)
        .and_then(|mut file| {
            file.metadata()
                .and_then(|metadata| {
                    admitted(&metadata)
                        .then_some(())
                        .ok_or_else(|| io::ErrorKind::InvalidData.into())
                })
                .and_then(|()| file.read_exact(seed.as_mut_slice()))
        })
}

/// Fill `seed` and publish it under the reserved name without replacing an
/// existing entry. The temporary name is unlinked on every outcome, so a
/// partial or abandoned seed never stays behind.
fn create_seed(leaf: &Path, path: &Path, seed: &mut Seed) -> io::Result<()> {
    let temporary = leaf.join(NEW_FILE_NAME);
    drop(fs::remove_file(&temporary));
    let published = SysRng
        .try_fill_bytes(seed.as_mut_slice())
        .map_err(io::Error::other)
        .and_then(|()| {
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&temporary)
        })
        .and_then(|mut file| {
            file.set_permissions(Permissions::from_mode(0o600))
                .and_then(|()| file.write_all(seed.as_slice()))
                .and_then(|()| file.sync_all())
        })
        .and_then(|()| fs::hard_link(&temporary, path));
    drop(fs::remove_file(&temporary));
    published.and_then(|()| File::open(leaf).and_then(|directory| directory.sync_all()))
}

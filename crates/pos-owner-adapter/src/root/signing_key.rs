//! Custody of the owner's signing key in the E16 state directory leaf.
//!
//! The key is a 32-byte Ed25519 seed in a `0600` file next to the append-MAC
//! key. It is created at first use and loaded on later runs; a file of any
//! other shape is refused and never replaced, because a replacement key could
//! not match the identity already registered.

use std::fs::{self, File, OpenOptions, Permissions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;

use ed25519_dalek::SigningKey;
use pos_crypto::key_roles::SigningKeyMaterial;
use pos_crypto::signing::generate_keypair;
use zeroize::Zeroizing;

use super::{OwnerRootErrorV1, OwnerRootV1};

/// The file in the state directory leaf that holds the owner signing seed.
pub(super) const SIGNING_KEY_FILE_NAME: &str = "owner-signing-key.v1";
const NEW_FILE_NAME: &str = "owner-signing-key.v1.new";
const SEED_FILE_LEN: u64 = 32;
const REGULAR_FILE_MODE_0600: u32 = 0o100_600;

type Seed = Zeroizing<[u8; 32]>;

impl OwnerRootV1 {
    /// Load the owner signing key, creating it at first use, and register it
    /// at `epoch` under the fixed owner id and role.
    ///
    /// # Errors
    /// Returns `InterfaceUnavailable` when the key file cannot be read or
    /// created, or is not a regular `0600` file with one link, owned by the
    /// effective user and exactly 32 bytes long; such a file is left in
    /// place. Returns `SigningIdentityRefused` when the registry refuses the
    /// key, including a key that differs from the identity already registered
    /// at the epoch, and the report of the store's refusal otherwise.
    pub fn load_or_create_signing_identity(
        &mut self,
        epoch: u64,
    ) -> Result<SigningKeyMaterial, OwnerRootErrorV1> {
        load_or_create(&self.state_leaf)
            .ok()
            .ok_or(OwnerRootErrorV1::InterfaceUnavailable)
            .and_then(|material| {
                self.register_signing_identity(epoch, &material)
                    .map(|_registered| material)
            })
    }
}

fn load_or_create(leaf: &Path) -> io::Result<SigningKeyMaterial> {
    let path = leaf.join(SIGNING_KEY_FILE_NAME);
    read_seed(&path)
        .or_else(|error| {
            if error.kind() == io::ErrorKind::NotFound {
                create_seed(leaf, &path)
            } else {
                Err(error)
            }
        })
        .map(|seed| SigningKeyMaterial::new(SigningKey::from_bytes(&seed)))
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

/// Read the seed, refusing symlinks, devices and every wrong shape.
fn read_seed(path: &Path) -> io::Result<Seed> {
    let mut seed = Zeroizing::new([0; 32]);
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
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
        .map(|()| seed)
}

/// Write a new seed to a temporary name, sync it, and rename it into place, so
/// the reserved name never holds a partial key.
fn create_seed(leaf: &Path, path: &Path) -> io::Result<Seed> {
    let seed: Seed = Zeroizing::new(generate_keypair().0.to_bytes());
    let temporary = leaf.join(NEW_FILE_NAME);
    drop(fs::remove_file(&temporary));
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temporary)
        .and_then(|mut file| {
            file.set_permissions(Permissions::from_mode(0o600))
                .and_then(|()| file.write_all(seed.as_slice()))
                .and_then(|()| file.sync_all())
        })
        .and_then(|()| fs::rename(&temporary, path))
        .and_then(|()| File::open(leaf).and_then(|directory| directory.sync_all()))
        .map(|()| seed)
}

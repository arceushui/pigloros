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
    /// # Errors
    /// Returns `InterfaceUnavailable` on key-file I/O, permission, or guarded-read failures,
    /// `SigningIdentityRefused` if the key is missing or mismatches the registered identity,
    /// or the store refusal if the guarded operation did not run.
    pub fn load_or_create_signing_identity(
        &mut self,
        epoch: u64,
    ) -> Result<SigningKeyMaterial, OwnerRootErrorV1> {
        self.store
            .guarded(owner_signing_identity_registered)
            .map_err(OwnerStoreCompositionErrorV1::Store)
            .map_err(report)
            .and_then(|read| read.ok().ok_or(OwnerRootErrorV1::InterfaceUnavailable))
            .and_then(|registered| load_or_create(&self.lock.held_leaf(), registered))
            .and_then(|material| {
                self.register_signing_identity(epoch, &material)
                    .map(|_registered| material)
            })
    }
}

fn load_or_create(leaf: &Path, registered: bool) -> Result<SigningKeyMaterial, OwnerRootErrorV1> {
    let path = leaf.join(SIGNING_KEY_FILE_NAME);
    drop(fs::remove_file(leaf.join(NEW_FILE_NAME)));
    let mut seed: Seed = Box::new(Zeroizing::new([0; 32]));
    match read_seed(&path, &mut seed) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            if registered {
                Err(OwnerRootErrorV1::SigningIdentityRefused)
            } else {
                create_seed(leaf, &path, &mut seed)
                    .ok()
                    .ok_or(OwnerRootErrorV1::InterfaceUnavailable)
            }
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

fn create_seed(leaf: &Path, path: &Path, seed: &mut Seed) -> io::Result<()> {
    let temporary = leaf.join(NEW_FILE_NAME);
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

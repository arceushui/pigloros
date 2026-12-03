#![cfg(any(test, feature = "test-support"))]
#![cfg(target_os = "linux")]
//! Seeds an owner store's subject data through the owner write API.
//!
//! The owner write API runs only over an installed owner store, and an
//! installed store cannot be opened as an ordinary one. Each seeded value
//! therefore installs the namespace, writes through the API, closes the owner
//! store and removes the namespace again, so a fixture can reopen the file as
//! an ordinary store for its next step.

use std::collections::BTreeMap;
use std::error::Error;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;

use pos_core::{Event, EventId, TimelineId};
use pos_crypto::key_roles::SigningKeyMaterial;

use super::subject_append_receipts::SubjectAppendMacKeyV1;
use crate::owner_store_binding::{OwnerStoreContextV1, QualifiedSqliteStoreV1};
use crate::owner_store_composition::OwnerStoreRootGuardV1;
use crate::owner_store_installation::install_owner_store_namespace_v1;
use crate::owner_store_mode_lock::OwnerStoreModeLockKindV1;
use crate::protected_sqlite_namespace::COORDINATION_DIRECTORY;
use crate::subject_data_consumer::owner_write::{
    append_owner_subject_field, OwnerSubjectFieldAppendV1, SubjectDataAppendOutcomeV1,
};
use crate::subject_data_consumer::{
    SubjectKeyringV1, SubjectNonceReservationPortV1, PERSONA_PREFERENCE_WEIGHTS_FIELD_TAG,
};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

/// Seeded retry identities start here, above the small ones the tests pick.
const RETRY_BASE: u64 = 0x80;

/// The owner's write-side state shared by every value a fixture seeds.
pub(super) struct OwnerSeedWriterV1 {
    state: tempfile::TempDir,
    mac_key: SubjectAppendMacKeyV1,
    latest: BTreeMap<TimelineId, EventId>,
    retries: u64,
}

/// One value to seed into the store file of `directory`.
pub(super) struct SeedAppendV1<'a> {
    pub(super) directory: &'a Path,
    pub(super) main: &'a str,
    pub(super) keys: &'a mut SubjectKeyringV1,
    pub(super) nonces: &'a mut dyn SubjectNonceReservationPortV1,
    pub(super) signing: &'a SigningKeyMaterial,
    pub(super) timeline: TimelineId,
    pub(super) plaintext: &'a [u8],
}

impl OwnerSeedWriterV1 {
    pub(super) fn new() -> TestResult<Self> {
        let state = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir()?;
        Ok(Self {
            mac_key: SubjectAppendMacKeyV1::load_or_create(state.path())?,
            state,
            latest: BTreeMap::new(),
            retries: 0,
        })
    }

    /// The state directory and append-MAC key the seeded receipts were made with.
    pub(super) fn into_state(self) -> (tempfile::TempDir, SubjectAppendMacKeyV1) {
        (self.state, self.mac_key)
    }

    /// A Fork inherits its parent's latest value as of the call.
    pub(super) fn forked(&mut self, parent: TimelineId, child: TimelineId) {
        if let Some(latest) = self.latest.get(&parent).copied() {
            self.latest.insert(child, latest);
        }
    }

    /// Commit one value through the owner write API and return its Event.
    pub(super) fn append(&mut self, request: SeedAppendV1<'_>) -> TestResult<Event> {
        self.retries += 1;
        let mut retry = [0_u8; 32];
        retry[..8].copy_from_slice(&(RETRY_BASE + self.retries).to_le_bytes());
        let predecessor = self.latest.get(&request.timeline).copied();
        let mac_key = &self.mac_key;
        let outcome = installed(request.directory, request.main, move |store| {
            append_owner_subject_field(
                store,
                request.keys,
                request.nonces,
                mac_key,
                &OwnerSubjectFieldAppendV1 {
                    timeline_id: request.timeline,
                    epoch: 1,
                    field_tag: PERSONA_PREFERENCE_WEIGHTS_FIELD_TAG,
                    plaintext: request.plaintext,
                    retry_identity: &retry,
                    expected_predecessor: predecessor,
                    signing: request.signing,
                },
            )
        })?;
        match outcome {
            Ok(SubjectDataAppendOutcomeV1::Committed(event)) => {
                self.latest.insert(request.timeline, event.id);
                Ok(event)
            }
            other => Err(format!("expected a seeded commit, got {other:?}").into()),
        }
    }
}

/// Run `operation` over the owner store of `main`, installing its namespace
/// first and removing it after the owner store closed.
fn installed<T>(
    directory: &Path,
    main: &str,
    operation: impl FnOnce(&mut QualifiedSqliteStoreV1) -> T,
) -> TestResult<T> {
    let guard = install_and_lock(directory, main)?;
    let mut store = QualifiedSqliteStoreV1::open(Arc::new(OwnerStoreContextV1::default()), &guard)?;
    let result = operation(&mut store);
    close_and_remove(store, guard, directory)?;
    Ok(result)
}

fn install_and_lock(directory: &Path, main: &str) -> TestResult<OwnerStoreRootGuardV1> {
    std::fs::set_permissions(directory.join(main), std::fs::Permissions::from_mode(0o600))?;
    install_owner_store_namespace_v1(directory, main)?;
    Ok(OwnerStoreRootGuardV1::lock_lease_free(
        directory,
        main,
        OwnerStoreModeLockKindV1::Shared,
    )?)
}

fn close_and_remove(
    store: QualifiedSqliteStoreV1,
    guard: OwnerStoreRootGuardV1,
    directory: &Path,
) -> TestResult {
    store
        .close()
        .map_err(|error| format!("owner store close failed: {error:?}"))?;
    drop(guard);
    std::fs::remove_dir_all(directory.join(COORDINATION_DIRECTORY))?;
    Ok(())
}

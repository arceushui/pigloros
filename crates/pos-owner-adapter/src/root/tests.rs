#![cfg(any(test, feature = "test-support"))]
use std::fs::{self, DirBuilder, Permissions};
use std::os::unix::fs::{symlink, DirBuilderExt, PermissionsExt};

use pos_core::{
    EntityId, GatewayModeBindingErrorV1, GatewayModeBindingHostV1, GatewayModeBindingPortV1,
    GatewayModeProfileRefV1, Hash, KeyIdentityV1, KeyRoleV1, OwnerIdV1,
};
use pos_crypto::signing::generate_keypair;
use pos_crypto::subject_field_read::SubjectFieldOwnerReadErrorV1;
use pos_crypto::subject_key::subject_owner_id;
use pos_crypto::subject_nonce_ledger::{SubjectNonceLedgerRowV1, SubjectNonceLedgerV1};
use pos_store::owner_store_installation::install_owner_store_namespace_v1;
use pos_store::sqlite::gateway_consent_lease::GatewayConsentLeaseErrorV1;
use pos_store::sqlite::subject_append_receipts::APPEND_MAC_KEY_FILE_NAME;
use pos_store::sqlite::SqliteStore;
use pos_store::subject_data_consumer::{SubjectDataConsumerErrorV1, SubjectNonceReservationPortV1};
use sha2::{Digest, Sha256};
use ulid::Ulid;

use super::*;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const MAIN: &str = "store.db";
const STATE_LEAF: &str = "pigloros";
const LEDGER: &str = "subject-nonce-ledger.v1";

fn derived<const N: usize>(label: &str) -> [u8; N] {
    std::array::from_fn(|index| {
        let mut hasher = Sha256::new();
        hasher.update(label.as_bytes());
        hasher.update([u8::try_from(index / 32).unwrap_or(u8::MAX)]);
        hasher.finalize()[index % 32]
    })
}

struct Fixture {
    state: tempfile::TempDir,
    database: tempfile::TempDir,
}

impl Fixture {
    fn paths(&self) -> OwnerRootPathsV1<'_> {
        OwnerRootPathsV1 {
            state_base: OwnerStateBase::Directory(self.state.path().to_path_buf()),
            database_directory: self.database.path(),
            main_basename: MAIN,
        }
    }

    fn leaf(&self) -> std::path::PathBuf {
        self.state.path().join(STATE_LEAF)
    }

    /// The same store, with the state resolved below the directory as a home.
    fn paths_under_home(&self) -> OwnerRootPathsV1<'_> {
        OwnerRootPathsV1 {
            state_base: OwnerStateBase::Home(self.state.path().to_path_buf()),
            ..self.paths()
        }
    }
}

fn private_directory() -> std::io::Result<tempfile::TempDir> {
    tempfile::Builder::new()
        .permissions(Permissions::from_mode(0o700))
        .tempdir()
}

fn profile() -> TestResult<GatewayModeProfileRefV1> {
    Ok(GatewayModeProfileRefV1::try_new(
        "owner-root-test",
        derived("owner root profile"),
    )?)
}

fn open_new(path: &Path) -> TestResult<SqliteStore> {
    Ok(SqliteStore::open(path.to_str().ok_or("path")?)?)
}

fn bind_if(store: &mut SqliteStore, bind: bool) -> TestResult {
    if bind {
        store.bind_empty_store_mode(GatewayModeBindingHostV1::new().authorize_bind(profile()?))?;
    }
    Ok(())
}

fn create_store(directory: &Path, bind: bool) -> TestResult {
    let path = directory.join(MAIN);
    let mut store = open_new(&path)?;
    bind_if(&mut store, bind)?;
    drop(store);
    fs::set_permissions(path, Permissions::from_mode(0o600))?;
    Ok(())
}

fn fixture_without_store() -> TestResult<Fixture> {
    Ok(Fixture {
        state: private_directory()?,
        database: private_directory()?,
    })
}

fn uninstalled(bind: bool) -> TestResult<Fixture> {
    let fixture = fixture_without_store()?;
    create_store(fixture.database.path(), bind)?;
    Ok(fixture)
}

fn installed(bind: bool) -> TestResult<Fixture> {
    let fixture = uninstalled(bind)?;
    install_owner_store_namespace_v1(fixture.database.path(), MAIN)?;
    Ok(fixture)
}

fn refusal(fixture: &Fixture) -> Option<OwnerRootErrorV1> {
    OwnerRootV1::compose(&fixture.paths()).err()
}

#[test]
fn composing_an_installed_store_binds_the_permit_and_creates_the_key() -> TestResult {
    let fixture = installed(true)?;
    let mut root = OwnerRootV1::compose(&fixture.paths())?;
    let key = fixture.leaf().join(APPEND_MAC_KEY_FILE_NAME);
    assert_eq!(fs::metadata(key)?.permissions().mode() & 0o777, 0o600);
    let seams = root.seams();
    assert_eq!(bind_owner_consent_permit(seams.store, seams.permit), Ok(()));
    assert_eq!(
        bind_owner_consent_permit(seams.store, mint_owner_consent_permit()?),
        Err(OwnerStoreBindingErrorV1::Unavailable)
    );
    root.close()?;
    Ok(())
}

#[test]
fn a_home_base_keeps_the_owner_state_below_the_default_state_path() -> TestResult {
    let fixture = installed(true)?;
    let root = OwnerRootV1::compose(&fixture.paths_under_home())?;
    let leaf = fixture.state.path().join(".local/state/pigloros");
    assert!(leaf.join(APPEND_MAC_KEY_FILE_NAME).is_file());
    assert!(leaf.join(LEDGER).is_file());
    assert!(!fixture.leaf().exists());
    root.close()?;
    Ok(())
}

#[test]
fn a_symlinked_component_below_a_home_base_is_refused_and_not_followed() -> TestResult {
    let fixture = installed(true)?;
    let elsewhere = private_directory()?;
    symlink(elsewhere.path(), fixture.state.path().join(".local"))?;
    assert_eq!(
        OwnerRootV1::compose(&fixture.paths_under_home()).err(),
        Some(OwnerRootErrorV1::InterfaceUnavailable)
    );
    assert_eq!(fs::read_dir(elsewhere.path())?.count(), 0);
    Ok(())
}

#[test]
fn owner_files_stay_in_the_held_leaf_when_its_path_is_replaced() -> TestResult {
    let fixture = installed(true)?;
    let mut root = OwnerRootV1::compose(&fixture.paths())?;
    let moved = fixture.state.path().join("moved");
    fs::rename(fixture.leaf(), &moved)?;
    DirBuilder::new().mode(0o700).create(fixture.leaf())?;
    root.load_or_create_signing_identity(1)?;
    assert!(moved
        .join(crate::root::signing_key::SIGNING_KEY_FILE_NAME)
        .is_file());
    assert_eq!(fs::read_dir(fixture.leaf())?.count(), 0);
    root.close()?;
    Ok(())
}

#[test]
fn the_encryptor_lock_is_held_for_the_root_lifetime() -> TestResult {
    let fixture = installed(true)?;
    let root = OwnerRootV1::compose(&fixture.paths())?;
    assert_eq!(
        SubjectEncryptorLock::acquire(fixture.state.path()).err(),
        Some(pos_owner_bridge::BridgeError::Unavailable(
            pos_owner_bridge::UnavailableCode::InterfaceUnavailable
        ))
    );
    assert_eq!(
        refusal(&fixture),
        Some(OwnerRootErrorV1::InterfaceUnavailable)
    );
    assert!(std::ptr::eq(root.lock(), std::ptr::addr_of!(root.lock)));
    root.close()?;
    Ok(())
}

#[test]
fn the_seams_hand_out_the_held_encryptor_lock() -> TestResult {
    let fixture = installed(true)?;
    let mut root = OwnerRootV1::compose(&fixture.paths())?;
    let seams_lock = std::ptr::from_ref(root.seams().lock);
    assert!(std::ptr::eq(root.lock(), seams_lock));
    assert_eq!(
        refusal(&fixture),
        Some(OwnerRootErrorV1::InterfaceUnavailable)
    );
    root.close()?;
    Ok(())
}

#[test]
fn a_held_exclusive_mode_lock_is_reported_before_the_store_opens() -> TestResult {
    let fixture = installed(true)?;
    let holder = OwnerStoreRootGuardV1::lock_lease_free(
        fixture.database.path(),
        MAIN,
        OwnerStoreModeLockKindV1::Exclusive,
    )?;
    assert_eq!(
        refusal(&fixture),
        Some(OwnerRootErrorV1::StoreLockUnavailable)
    );
    drop(holder);
    assert_eq!(OwnerRootV1::compose(&fixture.paths())?.close(), Ok(()));
    Ok(())
}

#[test]
fn an_unbound_store_is_reported_as_interface_unavailable() -> TestResult {
    let fixture = installed(false)?;
    assert_eq!(
        refusal(&fixture),
        Some(OwnerRootErrorV1::InterfaceUnavailable)
    );
    Ok(())
}

#[test]
fn a_store_that_is_not_installed_is_reported_as_store_lock_unavailable() -> TestResult {
    let fixture = uninstalled(true)?;
    assert_eq!(
        refusal(&fixture),
        Some(OwnerRootErrorV1::StoreLockUnavailable)
    );
    Ok(())
}

#[test]
fn a_missing_main_file_is_reported_as_store_lock_unavailable() -> TestResult {
    let fixture = fixture_without_store()?;
    assert_eq!(
        refusal(&fixture),
        Some(OwnerRootErrorV1::StoreLockUnavailable)
    );
    Ok(())
}

#[test]
fn closing_the_root_closes_the_store_and_releases_the_encryptor_lock() -> TestResult {
    let fixture = installed(true)?;
    let root = OwnerRootV1::compose(&fixture.paths())?;
    assert_eq!(root.close(), Ok(()));
    assert!(SubjectEncryptorLock::acquire(fixture.state.path()).is_ok());
    assert_eq!(OwnerRootV1::compose(&fixture.paths())?.close(), Ok(()));
    Ok(())
}

#[test]
fn a_key_refusal_after_the_open_closes_the_store() -> TestResult {
    let fixture = installed(true)?;
    let blocked = fixture.leaf().join(APPEND_MAC_KEY_FILE_NAME);
    fs::create_dir_all(&blocked)?;
    fs::set_permissions(fixture.leaf(), Permissions::from_mode(0o700))?;
    assert_eq!(
        refusal(&fixture),
        Some(OwnerRootErrorV1::InterfaceUnavailable)
    );
    fs::remove_dir(blocked)?;
    assert_eq!(OwnerRootV1::compose(&fixture.paths())?.close(), Ok(()));
    Ok(())
}

#[test]
fn every_composition_refusal_has_its_reported_form() {
    let store_lock = OwnerRootErrorV1::StoreLockUnavailable;
    let interface = OwnerRootErrorV1::InterfaceUnavailable;
    let binding = OwnerStoreCompositionErrorV1::Store;
    let cases = [
        (
            OwnerStoreCompositionErrorV1::StoreLockUnavailable,
            store_lock,
        ),
        (
            OwnerStoreCompositionErrorV1::Lease(GatewayConsentLeaseErrorV1::LeaseHeld),
            store_lock,
        ),
        (binding(OwnerStoreBindingErrorV1::Unavailable), store_lock),
        (
            binding(OwnerStoreBindingErrorV1::IdentityMismatch),
            store_lock,
        ),
        (binding(OwnerStoreBindingErrorV1::Quarantined), store_lock),
        (
            binding(OwnerStoreBindingErrorV1::Admission(
                SubjectFieldOwnerReadErrorV1::OperationActive,
            )),
            interface,
        ),
        (
            binding(OwnerStoreBindingErrorV1::ModeBinding(
                GatewayModeBindingErrorV1::Unbound,
            )),
            interface,
        ),
    ];
    for (error, reported) in cases {
        assert_eq!(report(error), reported);
    }
}

fn subject() -> EntityId {
    EntityId::from_ulid(Ulid::from_bytes(derived("owner root subject")))
}

fn encryption_identity() -> TestResult<KeyIdentityV1> {
    Ok(KeyIdentityV1::new(
        OwnerIdV1::new(subject_owner_id(subject())?)?,
        KeyRoleV1::SubjectDataEncryption,
        1,
    ))
}

fn ledger_row(root: Hash, root_store: &OwnerRootV1) -> TestResult<SubjectNonceLedgerRowV1> {
    Ok(SubjectNonceLedgerRowV1 {
        owner_id: subject_owner_id(subject())?,
        epoch: 1,
        root_material_digest: *root.as_bytes(),
        store_file_id: root_store.store.store_file_id(),
        data_next: 12,
        bootstrap_next: 3,
    })
}

fn write_ledger(fixture: &Fixture, row: SubjectNonceLedgerRowV1) -> TestResult {
    let path = fixture.leaf().join(LEDGER);
    fs::write(&path, SubjectNonceLedgerV1::new([row])?.as_bytes())?;
    fs::set_permissions(path, Permissions::from_mode(0o600))?;
    Ok(())
}

fn ledger_data_next(fixture: &Fixture) -> TestResult<u64> {
    let bytes = fs::read(fixture.leaf().join(LEDGER))?;
    let ledger = SubjectNonceLedgerV1::from_bytes(&bytes)?;
    let next = ledger.rows().next().ok_or("no row")?.data_next;
    Ok(next)
}

#[test]
fn the_nonce_seam_reserves_through_the_held_ledger_for_the_proven_store() -> TestResult {
    let fixture = installed(true)?;
    let mut root = OwnerRootV1::compose(&fixture.paths())?;
    let digest = Hash::from_bytes(derived("owner root subject root"));
    write_ledger(&fixture, ledger_row(digest, &root)?)?;
    let identity = encryption_identity()?;
    let mut seams = root.seams();
    assert_eq!(seams.nonces.reserve_data_counter(identity, digest), Ok(12));
    assert_eq!(ledger_data_next(&fixture)?, 13);
    let other = Hash::from_bytes(derived("another subject root"));
    assert_eq!(
        seams.nonces.reserve_data_counter(identity, other),
        Err(SubjectDataConsumerErrorV1::NonceReservationRefused)
    );
    assert_eq!(ledger_data_next(&fixture)?, 13);
    root.close()?;
    Ok(())
}

fn empty_ledger_image() -> TestResult<Vec<u8>> {
    Ok(SubjectNonceLedgerV1::new(Vec::new())?.as_bytes().to_vec())
}

#[test]
fn composing_provisions_the_canonical_empty_ledger_and_reserves_nothing() -> TestResult {
    let fixture = installed(true)?;
    let mut root = OwnerRootV1::compose(&fixture.paths())?;
    let path = fixture.leaf().join(LEDGER);
    let image = empty_ledger_image()?;
    assert_eq!(fs::read(&path)?, image);
    assert_eq!(fs::metadata(&path)?.permissions().mode() & 0o7777, 0o600);
    assert_eq!(
        fs::metadata(fixture.leaf())?.permissions().mode() & 0o7777,
        0o700
    );
    let digest = Hash::from_bytes(derived("owner root subject root"));
    let identity = encryption_identity()?;
    let mut ledger = OwnerNonceLedgerV1 { lock: &root.lock };
    assert_eq!(ledger.read_ledger_bytes(), Ok(image.clone()));
    assert_eq!(
        root.seams().nonces.reserve_data_counter(identity, digest),
        Err(SubjectDataConsumerErrorV1::NonceReservationRefused)
    );
    assert_eq!(fs::read(&path)?, image);
    root.close()?;
    Ok(())
}

fn recompose(fixture: &Fixture) -> TestResult {
    OwnerRootV1::compose(&fixture.paths())?.close()?;
    Ok(())
}

fn replace_ledger(fixture: &Fixture, bytes: &[u8]) -> TestResult {
    fs::write(fixture.leaf().join(LEDGER), bytes)?;
    Ok(())
}

fn ledger_with_row() -> TestResult<Vec<u8>> {
    let row = SubjectNonceLedgerRowV1 {
        owner_id: subject_owner_id(subject())?,
        epoch: 1,
        root_material_digest: derived("owner root subject root"),
        store_file_id: pos_crypto::subject_nonce_ledger::SubjectStoreFileIdV1::Linux {
            device: 7,
            inode: 11,
        },
        data_next: 12,
        bootstrap_next: 3,
    };
    Ok(SubjectNonceLedgerV1::new([row])?.as_bytes().to_vec())
}

#[test]
fn composing_never_touches_a_present_valid_ledger() -> TestResult {
    let fixture = installed(true)?;
    let valid = ledger_with_row()?;
    let mut root = OwnerRootV1::compose(&fixture.paths())?;
    root.register_signing_identity(1, &signing_material())?;
    root.close()?;
    replace_ledger(&fixture, &valid)?;
    recompose(&fixture)?;
    assert_eq!(fs::read(fixture.leaf().join(LEDGER))?, valid);
    Ok(())
}

#[test]
fn an_absent_registry_with_a_ledger_row_refuses_readiness_and_changes_nothing() -> TestResult {
    let fixture = installed(true)?;
    recompose(&fixture)?;
    let valid = ledger_with_row()?;
    replace_ledger(&fixture, &valid)?;
    assert_eq!(
        refusal(&fixture),
        Some(OwnerRootErrorV1::InterfaceUnavailable)
    );
    assert_eq!(fs::read(fixture.leaf().join(LEDGER))?, valid);
    assert!(SubjectEncryptorLock::acquire(fixture.state.path()).is_ok());
    Ok(())
}

#[test]
fn a_present_corrupt_ledger_refuses_readiness_and_is_never_touched() -> TestResult {
    let fixture = installed(true)?;
    recompose(&fixture)?;
    replace_ledger(&fixture, b"not a ledger")?;
    assert_eq!(
        refusal(&fixture),
        Some(OwnerRootErrorV1::InterfaceUnavailable)
    );
    assert_eq!(fs::read(fixture.leaf().join(LEDGER))?, b"not a ledger");
    assert!(SubjectEncryptorLock::acquire(fixture.state.path()).is_ok());
    Ok(())
}

fn registry_rows(fixture: &Fixture) -> TestResult<i64> {
    Ok(
        rusqlite::Connection::open(fixture.database.path().join(MAIN))?.query_row(
            "SELECT count(*) FROM key_registry",
            [],
            |row| row.get(0),
        )?,
    )
}

#[test]
fn composing_over_an_absent_registry_writes_none_and_registration_creates_it() -> TestResult {
    let fixture = installed(true)?;
    recompose(&fixture)?;
    assert_eq!(registry_rows(&fixture)?, 0);
    let mut root = OwnerRootV1::compose(&fixture.paths())?;
    assert_eq!(
        root.register_signing_identity(1, &signing_material()),
        Ok(KeyRegistrationOutcomeV1::Registered)
    );
    root.close()?;
    assert_eq!(registry_rows(&fixture)?, 1);
    Ok(())
}

#[test]
fn a_store_without_a_key_registry_has_nothing_to_resume_and_composes() -> TestResult {
    let fixture = installed(true)?;
    let mut root = OwnerRootV1::compose(&fixture.paths())?;
    let seams = root.seams();
    assert_eq!(
        resume_destructions(seams.lock, seams.store),
        Err(DestructionFailureV1::DestructionRetryLater)
    );
    root.close()?;
    recompose(&fixture)
}

fn report_failing(failure: DestructionFailureV1) -> TestResult<DestructionReportV1> {
    Ok(DestructionReportV1 {
        destroyed: Vec::new(),
        failed: vec![(encryption_identity()?, failure)],
    })
}

#[test]
fn a_pass_that_cannot_run_or_meets_a_quarantine_refuses_readiness() -> TestResult {
    assert_eq!(settle(Ok(DestructionReportV1::default())), Ok(()));
    for failure in [
        DestructionFailureV1::DestructionRetryLater,
        DestructionFailureV1::ContextQuarantined,
    ] {
        assert_eq!(
            settle(Err(failure)),
            Err(OwnerRootErrorV1::InterfaceUnavailable)
        );
    }
    assert_eq!(
        settle(Ok(report_failing(
            DestructionFailureV1::ContextQuarantined
        )?)),
        Err(OwnerRootErrorV1::InterfaceUnavailable)
    );
    Ok(())
}

fn mixed_report(failures: [DestructionFailureV1; 3]) -> TestResult<DestructionReportV1> {
    let identity = encryption_identity()?;
    Ok(DestructionReportV1 {
        destroyed: Vec::new(),
        failed: failures.map(|failure| (identity, failure)).to_vec(),
    })
}

#[test]
fn a_quarantine_at_any_position_of_a_mixed_report_refuses_readiness() -> TestResult {
    use DestructionFailureV1::{
        ArtifactIdentityMismatch, ContextQuarantined, DestructionRetryLater,
    };
    for failures in [
        [
            ArtifactIdentityMismatch,
            ContextQuarantined,
            DestructionRetryLater,
        ],
        [
            ContextQuarantined,
            ArtifactIdentityMismatch,
            DestructionRetryLater,
        ],
        [
            ArtifactIdentityMismatch,
            DestructionRetryLater,
            ContextQuarantined,
        ],
    ] {
        assert_eq!(
            settle(Ok(mixed_report(failures)?)),
            Err(OwnerRootErrorV1::InterfaceUnavailable)
        );
    }
    Ok(())
}

#[test]
fn a_mixed_report_without_a_quarantine_does_not_refuse_readiness() -> TestResult {
    use DestructionFailureV1::{ArtifactIdentityMismatch, DestructionRetryLater};
    assert_eq!(
        settle(Ok(mixed_report([
            ArtifactIdentityMismatch,
            DestructionRetryLater,
            ArtifactIdentityMismatch
        ])?)),
        Ok(())
    );
    Ok(())
}

#[test]
fn an_unreadable_key_registry_refuses_readiness() -> TestResult {
    let fixture = uninstalled(true)?;
    seed_fence_rows(
        &fixture,
        "INSERT INTO key_registry (singleton, state_cbor) VALUES (1, X'01')",
    )?;
    install_owner_store_namespace_v1(fixture.database.path(), MAIN)?;
    assert_eq!(
        refusal(&fixture),
        Some(OwnerRootErrorV1::InterfaceUnavailable)
    );
    assert!(SubjectEncryptorLock::acquire(fixture.state.path()).is_ok());
    Ok(())
}

const FENCE_INSERT: &str = "INSERT INTO erasure_fence_rows \
    (timeline_id, erasure_request_id, lifecycle_code) VALUES";

fn seed_fence_rows(fixture: &Fixture, statements: &str) -> TestResult {
    let path = fixture.database.path().join(MAIN);
    rusqlite::Connection::open(&path)?.execute_batch(statements)?;
    fs::set_permissions(path, Permissions::from_mode(0o600))?;
    Ok(())
}

fn installed_with_fence_rows(statements: &str) -> TestResult<Fixture> {
    let fixture = uninstalled(true)?;
    seed_fence_rows(&fixture, statements)?;
    install_owner_store_namespace_v1(fixture.database.path(), MAIN)?;
    Ok(fixture)
}

#[test]
fn a_valid_fence_row_never_blocks_readiness_at_any_lifecycle_code() -> TestResult {
    let rows = (2..=6)
        .map(|code| format!("('01ARZ3NDEKTSV4RRFFQ69G5FA{code}', zeroblob(32), {code})"))
        .collect::<Vec<_>>()
        .join(", ");
    let fixture = installed_with_fence_rows(&format!("{FENCE_INSERT} {rows};"))?;
    OwnerRootV1::compose(&fixture.paths())?.close()?;
    assert!(fixture.leaf().join(LEDGER).exists());
    Ok(())
}

fn assert_refused_before_any_ledger(fixture: &Fixture, label: &str) {
    assert_eq!(
        refusal(fixture),
        Some(OwnerRootErrorV1::ErasureFenceUnreadable),
        "{label}"
    );
    assert!(!fixture.leaf().join(LEDGER).exists(), "{label}");
    assert!(SubjectEncryptorLock::acquire(fixture.state.path()).is_ok());
}

#[test]
fn an_unreadable_fence_table_refuses_before_any_ledger_is_created() -> TestResult {
    let statements = [
        ("missing", "DROP TABLE erasure_fence_rows"),
        (
            "wrong columns",
            "DROP TABLE erasure_fence_rows; CREATE TABLE erasure_fence_rows (timeline_id TEXT)",
        ),
    ];
    for (label, statement) in statements {
        let fixture = installed(true)?;
        seed_fence_rows(&fixture, statement)?;
        assert_refused_before_any_ledger(&fixture, label);
    }
    Ok(())
}

#[test]
fn a_malformed_row_of_another_timeline_does_not_refuse_compose() -> TestResult {
    let fixture = uninstalled(true)?;
    seed_fence_rows(
        &fixture,
        &format!(
            "PRAGMA ignore_check_constraints = ON; \
             {FENCE_INSERT} ('01arz3ndektsv4rrffq69g5fav', zeroblob(31), 0);"
        ),
    )?;
    install_owner_store_namespace_v1(fixture.database.path(), MAIN)?;
    OwnerRootV1::compose(&fixture.paths())?.close()?;
    assert!(fixture.leaf().join(LEDGER).exists());
    Ok(())
}

#[test]
fn a_blocked_ledger_creation_is_reported_as_interface_unavailable() -> TestResult {
    let fixture = installed(true)?;
    let lock = SubjectEncryptorLock::acquire(fixture.state.path())?;
    fs::create_dir(fixture.leaf().join("subject-nonce-ledger.v1.tmp"))?;
    assert_eq!(
        provision_ledger(&lock),
        Err(OwnerRootErrorV1::InterfaceUnavailable)
    );
    assert!(!fixture.leaf().join(LEDGER).exists());
    Ok(())
}

fn signing_material() -> SigningKeyMaterial {
    SigningKeyMaterial::new(generate_keypair().0)
}

#[test]
fn the_registrar_registers_the_owner_identity_once_per_key_and_epoch() -> TestResult {
    let fixture = installed(true)?;
    let mut root = OwnerRootV1::compose(&fixture.paths())?;
    let first = signing_material();
    assert_eq!(
        root.register_signing_identity(1, &first),
        Ok(KeyRegistrationOutcomeV1::Registered)
    );
    assert_eq!(
        root.register_signing_identity(1, &first),
        Ok(KeyRegistrationOutcomeV1::AlreadyRegistered)
    );
    assert_eq!(
        root.register_signing_identity(1, &signing_material()),
        Err(OwnerRootErrorV1::SigningIdentityRefused)
    );
    assert_eq!(
        root.register_signing_identity(0, &signing_material()),
        Err(OwnerRootErrorV1::SigningIdentityRefused)
    );
    assert_eq!(
        root.register_signing_identity(2, &signing_material()),
        Ok(KeyRegistrationOutcomeV1::Registered)
    );
    root.close()?;
    Ok(())
}

mod signing_key;

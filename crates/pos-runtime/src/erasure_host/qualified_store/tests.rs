#![cfg(any(test, feature = "test-support"))]
//! The host over the qualified owner-store view: commands, the consent
//! seams, refusals before an operation began, and the managed close.

use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use pos_core::{
    ConsentAuthority, ConsentAuthorityOriginV1, ConsentLeaseGenerationV1, ErasureHostErrorV1,
    ErasureProtectedOperationV1, ErasureRecoveryLimitsV1, GatewayModeBindingHostV1,
    GatewayModeBindingPortV1, GatewayModeProfileRefV1,
};
use pos_store::owner_store_binding::OwnerStoreContextV1;
use pos_store::owner_store_composition::{release_retired_roots_in, OwnerStoreRootGuardV1};
use pos_store::owner_store_installation::install_owner_store_namespace_v1;
use pos_store::sqlite::qualified_host_store::{QualifiedHostStoreV1, StoreRefusalV1};
use pos_store::sqlite::SqliteStore;

use super::super::{
    ErasureCoordinatorCompositionV1, ErasureExecutionHostV1, ErasureHostCloseErrorV1,
    ErasureHostStatusV1,
};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const MAIN: &str = "store.db";

struct Fixture {
    directory: tempfile::TempDir,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        release_retired_roots_in(self.directory.path());
    }
}

impl Fixture {
    fn new() -> TestResult<Self> {
        let directory = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir()?;
        let path = directory.path().join(MAIN);
        let profile = GatewayModeProfileRefV1::try_new("qualified-store-test", [9; 32])?;
        SqliteStore::open(path.to_str().ok_or("path")?)?
            .bind_empty_store_mode(GatewayModeBindingHostV1::new().authorize_bind(profile))?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
        install_owner_store_namespace_v1(directory.path(), MAIN)?;
        Ok(Self { directory })
    }

    fn view(&self) -> TestResult<(QualifiedHostStoreV1, Option<ConsentLeaseGenerationV1>)> {
        compose(self.directory.path())
    }
}

fn compose(
    directory: &Path,
) -> TestResult<(QualifiedHostStoreV1, Option<ConsentLeaseGenerationV1>)> {
    let composed = OwnerStoreRootGuardV1::lock_leased(directory, MAIN)?
        .open(Arc::new(OwnerStoreContextV1::default()))?;
    Ok((
        QualifiedHostStoreV1::new(composed.store, |_| {}),
        composed.generation,
    ))
}

fn open(view: QualifiedHostStoreV1) -> Result<ErasureExecutionHostV1, ErasureHostErrorV1> {
    ErasureExecutionHostV1::open_qualified_with_authority(
        view,
        &ErasureCoordinatorCompositionV1::closed(),
        ErasureRecoveryLimitsV1::compiled_maximum(),
    )
}

fn no_sleep(_: Duration) {}

#[test]
fn a_host_over_the_view_serves_its_seams_and_closes() -> TestResult {
    let fixture = Fixture::new()?;
    let (view, generation) = fixture.view()?;
    let generation = generation.ok_or("a leased composition carries a generation")?;
    let mut host = open(view)?;
    assert_eq!(host.status(), ErasureHostStatusV1::Ready);
    let timeline = host.command_sender()?.create_timeline("alpha")?;
    let id = timeline.id();
    let authority = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
    {
        let mut sender = host.read_sender()?;
        let seen = sender.read_in_consent_snapshot(&authority, &mut no_sleep, |store| {
            store.list_timelines().map(|rows| rows.len())
        });
        assert!(matches!(seen, Ok(1)));
    }
    {
        let mut sender = host.command_sender()?;
        let mut ran = false;
        sender.with_protected_effect_fence(id, ErasureProtectedOperationV1::Read, &mut |_| {
            ran = true;
        })?;
        assert!(ran);
    }
    let journal = host
        .command_sender()?
        .consent_revocation_journal()?
        .ok_or("the view carries a journal")?;
    assert_eq!(journal.verify(generation, &mut no_sleep), Ok(()));
    host.close().map_err(|_| "close")?;
    release_retired_roots_in(fixture.directory.path());
    let (view, _) = fixture.view()?;
    let host = open(view)?;
    assert_eq!(host.status(), ErasureHostStatusV1::Ready);
    host.close().map_err(|_| "close")?;
    Ok(())
}

#[test]
fn a_host_refused_before_a_call_began_stays_ready_where_it_can() -> TestResult {
    let mut never_began = 0;
    let mut poisoned = 0;
    for from_call in 1..=40 {
        let fixture = Fixture::new()?;
        let (view, _) = fixture.view()?;
        view.refuse_from_call_for_test(from_call, StoreRefusalV1::Busy);
        let Ok(mut host) = open(view) else {
            continue;
        };
        let outcome = host
            .command_sender()
            .and_then(|mut sender| sender.create_timeline("alpha"));
        let status = host.status();
        let fenced = host.command_sender().and_then(|mut sender| {
            sender.with_protected_effect_fence(
                pos_core::TimelineId::new(),
                ErasureProtectedOperationV1::Read,
                &mut |_| {},
            )
        });
        match (outcome, status, fenced) {
            (Err(ErasureHostErrorV1::RecoveryUnavailable), ErasureHostStatusV1::Ready, _)
            | (_, ErasureHostStatusV1::Ready, Err(ErasureHostErrorV1::RecoveryUnavailable)) => {
                never_began += 1;
            }
            (_, ErasureHostStatusV1::Poisoned, _) => poisoned += 1,
            _ => {}
        }
        host.close().ok();
    }
    assert!(never_began > 0);
    assert!(poisoned > 0);
    Ok(())
}

#[test]
fn a_quarantined_view_leaves_the_connection_retained_at_close() -> TestResult {
    let fixture = Fixture::new()?;
    let (view, _) = fixture.view()?;
    let mut host = open(view)?;
    let wal = fixture.directory.path().join(format!("{MAIN}-wal"));
    std::fs::rename(&wal, fixture.directory.path().join("moved"))?;
    std::fs::File::create_new(&wal)?;
    std::fs::set_permissions(&wal, std::fs::Permissions::from_mode(0o600))?;
    assert!(host
        .command_sender()
        .and_then(|mut sender| sender.create_timeline("alpha"))
        .is_err());
    assert_eq!(host.close(), Err(ErasureHostCloseErrorV1::Retained));
    Ok(())
}

//! The launch composition on the production serve composition, over
//! constructed release tables and real trust state stores.

use axum::{http::StatusCode, Router};
use piglor_ledger::LedgerView;
use pos_core::world_bodies_timeline;
use pos_runtime::{ErasureCoordinatorCompositionV1, ErasureExecutionHostV1, PreviewRequestV1};
use pos_store::StoreConfig;
use serde_json::json;

use super::*;
use crate::{
    decision_preview::tests::{permit, seed, send, served, store_path},
    installed_profiles::tests::{
        raise_minimum, remove_minimum, replace_signing_root, revoke_digest, revoke_signing_key,
        Change, Deployment, Row, LOCAL,
    },
    local_principal::{local_gateway_over, local_gateway_serving, local_gateway_with_catalogue},
    mode_profile::{test_attach_host, test_binding, test_bound_host, GatewayModeProfileIdV1},
    router,
    simulated_action::test_seam::{SeamActionCatalogueV1, UnboundActionCatalogueV1},
    startup::{open_recovered_erasure_host, GatewayHostStoreV1},
    world_bodies::provision_world_bodies_on_host,
    AppState, LedgerWriteMode, EVENT_TYPE_ACTION,
};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const LIVE: &str = "live-local-v1";

const BODY: &str = "01JC0GATEWAYW90B0DY0000001";

const REGISTERED: &str = "piglor-gateway: registration is active\n\
    piglor-gateway: the World catalogue is composed\n";

/// The report of a composition whose registration `reason` refused.
fn refused(reason: &str) -> String {
    format!(
        "piglor-gateway: registration is inactive: {reason}\n\
         piglor-gateway: no World catalogue is composed: no catalogue is installed\n"
    )
}

fn report_of(gateway: &Gateway) -> TestResult<String> {
    let mut log = Vec::new();
    gateway.report_composition(&mut log);
    Ok(String::from_utf8(log)?)
}

/// Record one world body in the bound store `host` owns.
pub(crate) fn provision_body(host: &mut ErasureExecutionHostV1) -> io::Result<()> {
    let document = format!("schema_version = 1\nbodies = [\"{BODY}\"]");
    provision_world_bodies_on_host(host, &document)
}

/// Both registries the composition configured approve a move of the body
/// [`provision_body`] records.
pub(crate) fn assert_body_accepted(gateway: &Gateway) -> Result<(), String> {
    let actor = EntityId::new();
    let payload = json!({
        "actor_entity_id": actor.to_string(),
        "body_entity_id": BODY,
        "action_kind": "impulse",
        "params": [0.5, 0.25],
        "action_scope": 0,
        "catalogue_version": 1,
        "tick": 1,
    });
    let proposal =
        crate::build_proposed_action(actor, EVENT_TYPE_ACTION, &payload, "world.action.v1.submit")
            .map_err(|error| format!("{error:?}"))?;
    let world = gateway
        .simulated_actions
        .registry
        .as_ref()
        .map_err(ToString::to_string)?;
    for registry in [&gateway.action_registry, world] {
        registry
            .submit_action(world_bodies_timeline(), &proposal)
            .map_err(|error| format!("{error:?}"))?;
    }
    Ok(())
}

/// The host table holds the live EPF1 of `deployment` on this thread.
fn install_host_epf1(deployment: &Deployment) {
    pos_runtime::install_test_host_execution_profile_v1(
        LIVE,
        LOCAL,
        deployment.bytes(Row::LiveLocal).to_vec(),
    );
}

/// A store with a provisioned Local Principal and a committed room, and a
/// preview request over that room.
async fn provisioned() -> TestResult<(tempfile::TempDir, PreviewRequestV1)> {
    let directory = tempfile::tempdir()?;
    let served = served(&directory).await?;
    let request = seed(&served).await?;
    served.gateway.shutdown().await?;
    drop(served);
    Ok((directory, request))
}

fn reopened(directory: &tempfile::TempDir) -> TestResult<ErasureExecutionHostV1> {
    let host = open_recovered_erasure_host(
        StoreConfig::Sqlite {
            path: store_path(directory)?,
        },
        GatewayHostStoreV1::Standard,
        &ErasureCoordinatorCompositionV1::closed(),
    )?;
    Ok(test_attach_host(
        host,
        &test_binding(GatewayModeProfileIdV1::Local, []),
    ))
}

/// The production composition over the store of `directory` under
/// `registration`, with the profiles of `rows` installed from `deployment`.
fn composed(
    directory: &tempfile::TempDir,
    registration: PositiveRegistrationV1,
    deployment: &Deployment,
    rows: &[Row],
) -> TestResult<Gateway> {
    let binding = test_binding(GatewayModeProfileIdV1::Local, []);
    let tuples = deployment.tuples(rows);
    let install =
        |gateway: Gateway| gateway.with_table_profiles(&tuples, &deployment.path(), LOCAL, None);
    Ok(local_gateway_over(
        reopened(directory)?,
        None,
        &binding,
        (registration, install),
    )?)
}

/// The status of the Session read, which needs no registration.
async fn session_status(gateway: &Gateway) -> TestResult<StatusCode> {
    let app: Router = router(AppState {
        gateway: gateway.clone(),
        ledger_view: LedgerView::default(),
        ledger_write: LedgerWriteMode::Disabled,
    });
    Ok(send(&app, "GET", "/v1/session", None, None).await?.0)
}

/// The profile digest of one fresh live Decision Preview, or its refusal.
async fn live_preview(
    gateway: &Gateway,
    key: &str,
    request: &PreviewRequestV1,
) -> TestResult<Result<[u8; 32], String>> {
    let request = PreviewRequestV1 {
        profile_id: LIVE.to_owned(),
        ..request.clone()
    };
    let permit = permit(gateway).await?;
    let answered = gateway.create_decision_preview(permit, key, request).await;
    Ok(answered
        .map(|receipt| receipt.claim.profile_digest)
        .map_err(|error| format!("{error:?}")))
}

fn incompatible() -> Result<[u8; 32], String> {
    Err("IncompatibleProfile".to_owned())
}

#[tokio::test]
async fn without_the_start_option_nothing_is_registered() -> TestResult {
    let deployment = Deployment::provisioned(LOCAL)?;
    let (directory, request) = provisioned().await?;
    install_host_epf1(&deployment);
    let gateway = composed(
        &directory,
        PositiveRegistrationV1::Refused,
        &deployment,
        &Row::ALL,
    )?;
    assert!(!gateway.registration_active());
    assert!(!gateway.world_composed());
    assert!(gateway.action_registry.composition().plugins.is_empty());
    assert_eq!(
        report_of(&gateway)?,
        refused("serve was not started with --allow-positive-registration")
    );
    assert_eq!(session_status(&gateway).await?, StatusCode::OK);
    assert_eq!(
        live_preview(&gateway, "k-1", &request).await?,
        incompatible()
    );
    gateway.shutdown().await?;
    drop(gateway);
    Ok(())
}

#[tokio::test]
async fn the_option_registers_the_launch_composition_over_an_installed_live_row() -> TestResult {
    let deployment = Deployment::provisioned(LOCAL)?;
    let (directory, request) = provisioned().await?;
    provision_body(&mut reopened(&directory)?)?;
    install_host_epf1(&deployment);
    let gateway = composed(
        &directory,
        PositiveRegistrationV1::Allowed,
        &deployment,
        &Row::ALL,
    )?;
    assert!(gateway.registration_active());
    assert!(gateway.world_composed());
    assert_eq!(report_of(&gateway)?, REGISTERED);
    assert_body_accepted(&gateway)?;

    let rows = gateway.action_registry.plugin_ownership_rows();
    assert_eq!(rows.len(), 1);
    let closure = rows[0].1.as_deref().ok_or("the entry has no closure")?;
    let envelope =
        pos_core::OutputPolicyClosureEnvelopeV1::from_canonical_bytes_unbound_v1(closure)
            .map_err(|error| format!("{error:?}"))?;
    assert_eq!(
        envelope.execution_profile_artifact(),
        deployment.bytes(Row::LiveLocal)
    );
    let budget =
        pos_core::ExecutableBudgetPolicyV1::from_canonical_cbor(envelope.executable_budget_bytes())
            .map_err(|error| format!("{error:?}"))?;
    assert_eq!(
        budget.fields().worldcut_meter,
        pos_core::WorldCutMeterIdentityV1::NotInstalled
    );

    assert_eq!(
        live_preview(&gateway, "k-1", &request).await?,
        Ok(deployment.digest(Row::LiveLocal))
    );
    gateway.shutdown().await?;
    drop(gateway);
    Ok(())
}

#[tokio::test]
async fn the_option_registers_nothing_without_an_installed_live_row() -> TestResult {
    let deployment = Deployment::provisioned(LOCAL)?;
    let (directory, request) = provisioned().await?;
    install_host_epf1(&deployment);
    // An empty table, then one without the live row.
    for rows in [&[][..], &[Row::ReplayLocal, Row::DeterministicLocal][..]] {
        let gateway = composed(
            &directory,
            PositiveRegistrationV1::Allowed,
            &deployment,
            rows,
        )?;
        assert!(!gateway.registration_active());
        assert!(!gateway.world_composed());
        assert!(gateway.action_registry.composition().plugins.is_empty());
        assert_eq!(
            report_of(&gateway)?,
            refused("the execution profile live-local-v1 is not installed")
        );
        assert_eq!(
            live_preview(&gateway, "k-1", &request).await?,
            incompatible()
        );
        gateway.shutdown().await?;
        drop(gateway);
    }
    Ok(())
}

#[tokio::test]
async fn a_refused_registration_leaves_the_gateway_serving() -> TestResult {
    let deployment = Deployment::provisioned(LOCAL)?;
    let (directory, request) = provisioned().await?;
    // The installed port admits the live row, but the host table holds no
    // EPF1 to register under.
    let gateway = composed(
        &directory,
        PositiveRegistrationV1::Allowed,
        &deployment,
        &Row::ALL,
    )?;
    assert!(!gateway.registration_active());
    assert!(!gateway.world_composed());
    assert!(gateway.action_registry.composition().plugins.is_empty());
    let report = report_of(&gateway)?;
    for line in [
        "registration is inactive: gateway-world-actions did not register: ",
        "no World catalogue is composed: the catalogue did not bind: ",
    ] {
        assert!(report.contains(line), "{report}");
    }
    assert_eq!(session_status(&gateway).await?, StatusCode::OK);
    assert_eq!(
        live_preview(&gateway, "k-1", &request).await?,
        incompatible()
    );
    gateway.shutdown().await?;
    drop(gateway);
    Ok(())
}

#[tokio::test]
async fn a_successor_trust_policy_stops_live_previews_without_a_restart() -> TestResult {
    // `None` leaves the trust state unreadable.
    let changes: [Option<Change>; 6] = [
        Some(revoke_digest),
        Some(revoke_signing_key),
        Some(replace_signing_root),
        Some(remove_minimum),
        Some(raise_minimum),
        None,
    ];
    for change in changes {
        let deployment = Deployment::provisioned(LOCAL)?;
        let (directory, request) = provisioned().await?;
        install_host_epf1(&deployment);
        let gateway = composed(
            &directory,
            PositiveRegistrationV1::Allowed,
            &deployment,
            &Row::ALL,
        )?;
        let digest = deployment.digest(Row::LiveLocal);
        assert_eq!(live_preview(&gateway, "k-1", &request).await?, Ok(digest));
        if let Some(change) = change {
            deployment.advance(|successor| change(successor, digest))?;
        } else {
            rusqlite::Connection::open(deployment.path())?
                .execute("DELETE FROM deployment_trust_audit", [])?;
        }
        assert_eq!(
            live_preview(&gateway, "k-2", &request).await?,
            incompatible()
        );
        // The composition's result is not read again.
        assert!(gateway.registration_active());
        gateway.shutdown().await?;
        drop(gateway);
    }
    Ok(())
}

#[tokio::test]
async fn an_expired_trust_policy_stops_live_previews_without_a_restart() -> TestResult {
    // The operator command refuses an expired successor, so the state it
    // would leave is written directly; a current one proves the write.
    for (through, expired) in [
        ("9999-12-31T23:59:59Z", false),
        ("2000-01-01T00:00:00Z", true),
    ] {
        let deployment = Deployment::provisioned(LOCAL)?;
        let (directory, request) = provisioned().await?;
        install_host_epf1(&deployment);
        let gateway = composed(
            &directory,
            PositiveRegistrationV1::Allowed,
            &deployment,
            &Row::ALL,
        )?;
        let digest = deployment.digest(Row::LiveLocal);
        assert_eq!(live_preview(&gateway, "k-1", &request).await?, Ok(digest));
        deployment.store_successor_valid_through(through)?;
        let after = if expired { incompatible() } else { Ok(digest) };
        assert_eq!(live_preview(&gateway, "k-2", &request).await?, after);
        gateway.shutdown().await?;
        drop(gateway);
    }
    Ok(())
}

#[tokio::test]
async fn the_library_constructor_registers_only_under_the_start_option() -> TestResult {
    let deployment = Deployment::provisioned(LOCAL)?;
    install_host_epf1(&deployment);
    for (registration, active) in [
        (PositiveRegistrationV1::Refused, false),
        (PositiveRegistrationV1::Allowed, true),
    ] {
        let mut host = ErasureExecutionHostV1::open_verified_empty(
            StoreConfig::Memory,
            pos_core::ErasureRecoveryLimitsV1::compiled_maximum(),
        )
        .map_err(|error| format!("{error:?}"))?;
        let binding = test_bound_host(&mut host, GatewayModeProfileIdV1::Local);
        let gateway = Gateway::new_with_erasure_host_and_authorization(
            host,
            [EntityId::new()],
            crate::authorization::test_sourced_authorization_for(EntityId::new()),
            &binding,
            registration,
        )?;
        assert_eq!(gateway.registration_active(), active);
        assert_eq!(
            gateway.action_registry.composition().plugins.len(),
            usize::from(active)
        );
        gateway.shutdown().await?;
        drop(gateway);
    }
    Ok(())
}

#[tokio::test]
async fn a_world_catalogue_never_changes_registration_active() -> TestResult {
    let deployment = Deployment::provisioned(LOCAL)?;
    let (directory, _) = provisioned().await?;
    let binding = test_binding(GatewayModeProfileIdV1::Local, []);
    let fixture = local_gateway_serving(
        reopened(&directory)?,
        None,
        &binding,
        |gateway, bodies, gate| {
            gateway.with_simulated_actions(&SeamActionCatalogueV1, LIVE, bodies, gate)
        },
    )?;
    assert!(fixture.world_composed());
    assert!(!fixture.registration_active());
    fixture.shutdown().await?;
    drop(fixture);

    install_host_epf1(&deployment);
    let release = local_gateway_with_catalogue(
        reopened(&directory)?,
        None,
        &binding,
        (
            &ReleaseActionCatalogueV1 { registers: true },
            &[EntityId::new()],
        ),
    )?;
    assert!(release.world_composed());
    assert!(!release.registration_active());

    // A body list past its bound refuses the registration itself.
    let gate = ErasureExecutionHostV1::open_verified_empty(
        StoreConfig::Memory,
        pos_core::ErasureRecoveryLimitsV1::compiled_maximum(),
    )
    .map_err(|error| format!("{error:?}"))?
    .containment_gate();
    let unresolved = release.clone().with_launch_registration(
        Ok(()),
        std::iter::repeat(EntityId::new()),
        LIVE,
        Arc::clone(&gate),
    );
    assert!(!unresolved.registration_active());
    let report = report_of(&unresolved)?;
    assert!(
        report.contains("inactive: gateway-world-actions did not register: "),
        "{report}"
    );
    drop(unresolved);
    release.shutdown().await?;
    drop(release);

    // A catalogue that fails leaves an active registration active.
    let active = composed(
        &directory,
        PositiveRegistrationV1::Allowed,
        &deployment,
        &Row::ALL,
    )?;
    assert!(active.registration_active());
    assert!(active.world_composed());
    let unbound = active
        .clone()
        .with_simulated_actions(&UnboundActionCatalogueV1, LIVE, &[], gate);
    assert!(unbound.registration_active());
    assert!(!unbound.world_composed());
    drop(unbound);
    active.shutdown().await?;
    drop(active);
    Ok(())
}

#[test]
fn launch_entries_register_in_order_and_stop_at_the_first_refusal() -> TestResult {
    let deployment = Deployment::provisioned(LOCAL)?;
    install_host_epf1(&deployment);
    let configuration = FrozenGatewayActionConfiguration::resolve([EntityId::new()])?;
    let action = |registry: &mut PluginRegistry| {
        register_gateway_action_entry(registry, &configuration, LIVE)
    };
    let area = |_: &mut PluginRegistry| -> Result<(), RuntimeError> {
        Err(pos_runtime::OutputAdmissionErrorV1::ArtifactInvalid {
            kind: "configuration",
        }
        .into())
    };
    let entries: [(&[LaunchEntryV1<'_>], usize); 2] = [
        // A later refusal keeps the action entry.
        (&[(GATEWAY_ACTION_ENTRY, &action), ("area", &area)], 1),
        // The action entry's turn never comes.
        (&[("area", &area), (GATEWAY_ACTION_ENTRY, &action)], 0),
    ];
    for (entries, registered) in entries {
        let mut registry = PluginRegistry::new().without_erasure_gate();
        let refusal = register_launch_entries(&mut registry, entries)
            .err()
            .map(|error| error.to_string())
            .ok_or("every entry registered")?;
        assert!(refusal.starts_with("area did not register: "), "{refusal}");
        assert_eq!(registry.composition().plugins.len(), registered);
    }
    Ok(())
}

//! The Subject Export admission and reads on the production composition.
//!
//! ADR-142 S2: a bound `SQLite` store, a provisioned Local Principal whose
//! one consent governs timeline creation, so a `timeline.create` decision
//! is a consent-bound decision and a `decision-preview.create` one is on the
//! root chain, and the `ExecutorStore::Host` store worker.

use axum::{body::Body, http::Request, http::StatusCode, Router};
use piglor_ledger::LedgerView;
use pos_core::{
    AuthorityPersistencePortV1, AuthorizationDenialEvidenceV1, PrincipalRefV1,
    MAX_AUTHORIZATION_DENIALS_PER_READ,
};
use pos_runtime::ErasureCoordinatorCompositionV1;
use pos_store::{sqlite::SqliteStore, StoreConfig};
use serde_json::{json, Value};
use tower::ServiceExt;

use super::*;
use crate::{
    decision_preview::tests::store_path,
    executor::decision_preview::tests::{actor, entity, PRINCIPAL},
    executor::subject_export::tests::EVENTS,
    local_principal::{
        local_gateway, provision_on_host, LocalConsentDraftV1, LocalConsentGrantDraftV1,
        LocalPrincipalProvisionV1,
    },
    mode_profile::{bind_test_store, test_attach_host, test_binding, GatewayModeProfileIdV1},
    operation::ACTOR_ENTITY_HEADER,
    router,
    startup::{open_recovered_erasure_host, GatewayHostStoreV1},
    AppState, GatewayOperationV1, LedgerWriteMode,
};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

/// The golden GMP1 digest of the Local profile.
const LOCAL_DIGEST: &str = "26d6c7e75b11df673a1ef2d3210733b4ca431648eab0b9ae93bf4a6f6e69da3f";

/// A served Gateway, its router and its Principal's one consent.
struct ServedExport {
    gateway: Gateway,
    app: Router,
    consent: EntityId,
}

async fn send(
    app: &Router,
    method: &str,
    uri: &str,
    body: Option<&Value>,
) -> TestResult<(StatusCode, Value)> {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header(ACTOR_ENTITY_HEADER, actor()?.to_string())
        .header("content-type", "application/json");
    if body.is_some() {
        builder = builder.header("idempotency-key", "revoke");
    }
    let request =
        builder.body(body.map_or_else(Body::empty, |body| Body::from(body.to_string())))?;
    let response = app.clone().oneshot(request).await?;
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20).await?;
    Ok((
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    ))
}

/// The fixture Principal with one consent the actor grants itself over
/// timeline creation, with `export_permitted` as given.
fn provision(export_permitted: bool) -> TestResult<LocalPrincipalProvisionV1> {
    let actor = actor()?;
    Ok(LocalPrincipalProvisionV1::try_new_provisioned(
        &PrincipalRefV1::try_new(PRINCIPAL, "local")?,
        [actor],
        [
            GatewayOperationV1::CREATE_DECISION_PREVIEW,
            GatewayOperationV1::CREATE_TIMELINE,
            GatewayOperationV1::READ_EVENTS,
            GatewayOperationV1::READ_SESSION,
            GatewayOperationV1::REVOKE_CONSENT,
        ],
        Some(&LocalConsentDraftV1 {
            subject: actor,
            grantee: actor,
            grants: vec![LocalConsentGrantDraftV1 {
                purpose: "operation".to_owned(),
                data_categories: vec!["timeline".to_owned()],
                export_permitted,
            }],
        }),
        None,
    )?)
}

async fn served(directory: &tempfile::TempDir, export_permitted: bool) -> TestResult<ServedExport> {
    let path = store_path(directory)?;
    bind_test_store(
        &mut SqliteStore::open(&path)?,
        GatewayModeProfileIdV1::Local,
    )?;
    let host = || {
        open_recovered_erasure_host(
            StoreConfig::Sqlite { path: path.clone() },
            GatewayHostStoreV1::Standard,
            &ErasureCoordinatorCompositionV1::closed(),
        )
    };
    provision_on_host(&mut host()?, &provision(export_permitted)?)?;
    let binding = test_binding(GatewayModeProfileIdV1::Local, []);
    let gateway = local_gateway(test_attach_host(host()?, &binding), None, &binding)?;
    let app = router(AppState {
        gateway: gateway.clone(),
        ledger_view: LedgerView::default(),
        ledger_write: LedgerWriteMode::Disabled,
    });
    let (_, session) = send(&app, "GET", "/v1/session", None).await?;
    let consent = session["consents"][0]["consent_ref"]
        .as_str()
        .ok_or("the Principal discloses its consent")?;
    Ok(ServedExport {
        consent: entity(consent)?,
        gateway,
        app,
    })
}

/// A permit of the fixture actor for `operation`.
async fn permit(
    gateway: &Gateway,
    operation: GatewayOperationV1,
) -> TestResult<GatewayOperationPermitV1> {
    Ok(gateway
        .authorize_operation(operation, Some(actor()?), None, None)
        .await?)
}

/// A consent-bound permit: the fixture consent governs timeline creation.
async fn consented(gateway: &Gateway) -> TestResult<GatewayOperationPermitV1> {
    permit(gateway, GatewayOperationV1::CREATE_TIMELINE).await
}

/// A permit decided on the root chain, where no consent governs.
async fn rooted(gateway: &Gateway) -> TestResult<GatewayOperationPermitV1> {
    permit(gateway, GatewayOperationV1::CREATE_DECISION_PREVIEW).await
}

/// Create one root owned by the fixture actor, holding one Event.
async fn owned(gateway: &Gateway) -> TestResult<TimelineId> {
    let actor = actor()?;
    let created = gateway
        .store
        .subject_export_command(move |host| {
            Ok(host
                .command_sender()
                .and_then(|mut commands| commands.create_owned_timeline("t", actor)))
        })
        .await
        .map_err(|error| format!("{error:?}"))?
        .map_err(|error| format!("{error:?}"))??;
    Ok(created.id())
}

/// Whether the store records the `exports` Timeline.
async fn exports_recorded(gateway: &Gateway) -> TestResult<bool> {
    Ok(gateway
        .store
        .subject_export_command(|host| {
            Ok(host
                .command_sender()
                .and_then(|mut commands| commands.records_timeline(subject_exports_timeline())))
        })
        .await
        .map_err(|error| format!("{error:?}"))?
        .map_err(|error| format!("{error:?}"))??)
}

fn refused<T: std::fmt::Debug>(result: Result<T, SubjectExportFailureV1>) -> String {
    result
        .err()
        .map_or_else(String::new, |error| format!("{error:?}"))
}

fn admitted<T>(result: Result<T, SubjectExportFailureV1>) -> Result<T, String> {
    result.map_err(|error| format!("{error:?}"))
}

/// The ADN1 denial outcomes the store at `directory` recorded.
fn denial_outcomes(directory: &tempfile::TempDir) -> TestResult<Vec<AuthorizationOutcomeV1>> {
    Ok(SqliteStore::open(&store_path(directory)?)?
        .load_authorization_denials(0, MAX_AUTHORIZATION_DENIALS_PER_READ)?
        .into_iter()
        .filter_map(|(_, evidence)| match evidence {
            AuthorizationDenialEvidenceV1::Denial(record) => Some(record.outcome()),
            AuthorizationDenialEvidenceV1::Suppressed(_) => None,
        })
        .collect())
}

#[tokio::test]
async fn an_export_is_admitted_retried_and_read_through_the_gateway() -> TestResult {
    let directory = tempfile::tempdir()?;
    let ServedExport {
        gateway,
        app,
        consent,
    } = served(&directory, true).await?;
    owned(&gateway).await?;
    let receipt = admitted(
        gateway
            .admit_subject_export(consented(&gateway).await?, "k-1", EVENTS)
            .await,
    )?;
    assert_eq!(
        receipt.idempotency_key_digest,
        *blake3::hash(b"k-1").as_bytes()
    );
    assert_eq!(
        blake3::Hash::from_bytes(receipt.mode_profile)
            .to_hex()
            .as_str(),
        LOCAL_DIGEST
    );
    // An exact retry is answered with the identical receipt.
    let retried = admitted(
        gateway
            .admit_subject_export(consented(&gateway).await?, "k-1", EVENTS)
            .await,
    )?;
    assert_eq!(retried, receipt);
    let page = admitted(
        gateway
            .read_subject_export(rooted(&gateway).await?, receipt.export_id, None)
            .await,
    )?;
    assert_eq!(page.claim.consent_ref.inner(), consent.inner());
    assert_eq!(page.claim.consent_digest, receipt.consent);
    assert_eq!((page.member_count, page.next), (2, None));
    let bytes = admitted(
        gateway
            .read_subject_export_member(rooted(&gateway).await?, receipt.export_id, 1)
            .await,
    )?;
    let content = page.members[1]
        .content
        .ok_or("a readable member has bytes")?;
    assert_eq!(content.byte_size, u64::try_from(bytes.len())?);
    // The exports Timeline is a host Timeline: no client route reaches it.
    let (status, problem) = send(
        &app,
        "GET",
        &format!("/v1/timelines/{}/events", subject_exports_timeline()),
        None,
    )
    .await?;
    assert_eq!(
        (status, problem["code"].clone()),
        (StatusCode::NOT_FOUND, json!("not-found-or-unavailable"))
    );
    gateway.shutdown().await?;
    drop(gateway);
    Ok(())
}

/// ADR-142 P3: a decision on the root chain, where no consent governs
/// `export.create`, is `403 consent-invalid`, recorded as an ADN1 denial
/// with outcome `ConsentMissing`; nothing is recorded on the store.
#[tokio::test]
async fn a_decision_on_the_root_chain_is_a_recorded_consent_denial() -> TestResult {
    let directory = tempfile::tempdir()?;
    let ServedExport { gateway, .. } = served(&directory, true).await?;
    let refusal = gateway
        .admit_subject_export(rooted(&gateway).await?, "k-1", EVENTS)
        .await;
    assert!(
        matches!(
            refusal,
            Err(SubjectExportFailureV1::Gateway(
                GatewayError::AuthorizationDenied(_)
            ))
        ),
        "{refusal:?}"
    );
    assert!(!exports_recorded(&gateway).await?);
    gateway.shutdown().await?;
    drop(gateway);
    assert_eq!(
        denial_outcomes(&directory)?,
        [AuthorizationOutcomeV1::ConsentMissing]
    );
    Ok(())
}

/// ADR-142 P3: a covering consent without `export_permitted` is a recorded
/// `ConsentMissing` denial too.
#[tokio::test]
async fn a_consent_without_export_permitted_is_a_recorded_denial() -> TestResult {
    let directory = tempfile::tempdir()?;
    let ServedExport { gateway, .. } = served(&directory, false).await?;
    let refusal = gateway
        .admit_subject_export(consented(&gateway).await?, "k-1", EVENTS)
        .await;
    assert!(
        matches!(
            refusal,
            Err(SubjectExportFailureV1::Gateway(
                GatewayError::AuthorizationDenied(_)
            ))
        ),
        "{refusal:?}"
    );
    gateway.shutdown().await?;
    drop(gateway);
    assert_eq!(
        denial_outcomes(&directory)?,
        [AuthorizationOutcomeV1::ConsentMissing]
    );
    Ok(())
}

/// ADR-142 P33: one build at a time store-wide, shared by the three
/// Gateway-level functions; an exact retry builds nothing and is answered.
#[tokio::test]
async fn one_build_runs_at_a_time_store_wide() -> TestResult {
    let directory = tempfile::tempdir()?;
    let ServedExport { gateway, .. } = served(&directory, true).await?;
    let receipt = admitted(
        gateway
            .admit_subject_export(consented(&gateway).await?, "k-1", EVENTS)
            .await,
    )?;
    let slot = ExportBuildSlotV1::take_export_build_slot(&gateway.subject_exports.building)
        .ok_or("the slot is free")?;
    assert!(ExportBuildSlotV1::take_export_build_slot(&gateway.subject_exports.building).is_none());
    let fresh = gateway
        .admit_subject_export(consented(&gateway).await?, "k-2", EVENTS)
        .await;
    assert_eq!(refused(fresh), "BuildBusy");
    let retried = gateway
        .admit_subject_export(consented(&gateway).await?, "k-1", EVENTS)
        .await;
    assert_eq!(admitted(retried)?, receipt);
    let read = gateway
        .read_subject_export(rooted(&gateway).await?, receipt.export_id, None)
        .await;
    assert_eq!(refused(read), "BuildBusy");
    let member = gateway
        .read_subject_export_member(rooted(&gateway).await?, receipt.export_id, 0)
        .await;
    assert_eq!(refused(member), "BuildBusy");
    drop(slot);
    admitted(
        gateway
            .read_subject_export(rooted(&gateway).await?, receipt.export_id, None)
            .await,
    )?;
    gateway.shutdown().await?;
    drop(gateway);
    Ok(())
}

/// ADR-142 P4, P39 and D7: once the stored consent is revoked a member read
/// is a recorded `403 revoked` that takes no build slot, while `getExport`
/// stays answered.
#[tokio::test]
async fn a_member_read_after_revocation_is_refused_before_the_slot() -> TestResult {
    let directory = tempfile::tempdir()?;
    let ServedExport {
        gateway,
        app,
        consent,
    } = served(&directory, true).await?;
    let receipt = admitted(
        gateway
            .admit_subject_export(consented(&gateway).await?, "k-1", EVENTS)
            .await,
    )?;
    let (status, _) = send(
        &app,
        "POST",
        "/v1/me/consent-revocations",
        Some(&json!({"consent_ref": consent.to_string()})),
    )
    .await?;
    assert_eq!(status, StatusCode::CREATED);
    let slot = ExportBuildSlotV1::take_export_build_slot(&gateway.subject_exports.building)
        .ok_or("the slot is free")?;
    let member = gateway
        .read_subject_export_member(rooted(&gateway).await?, receipt.export_id, 0)
        .await;
    assert!(
        matches!(
            member,
            Err(SubjectExportFailureV1::Gateway(
                GatewayError::AuthorizationDenied(_)
            ))
        ),
        "{member:?}"
    );
    let unknown = gateway
        .read_subject_export_member(rooted(&gateway).await?, EventId::new(), 0)
        .await;
    assert_eq!(refused(unknown), "NotFound");
    drop(slot);
    admitted(
        gateway
            .read_subject_export(rooted(&gateway).await?, receipt.export_id, None)
            .await,
    )?;
    gateway.shutdown().await?;
    drop(gateway);
    assert_eq!(
        denial_outcomes(&directory)?,
        [AuthorizationOutcomeV1::RevokedAtFence]
    );
    Ok(())
}

/// ADR-142 P28 and P30 on the `ExecutorStore::Host` composition: a passed
/// build deadline is the time-bound answer and a size refusal the
/// `ExportBuildTooLarge` variant, and neither appends anything.
#[tokio::test]
async fn the_build_bounds_hold_on_the_host_composition() -> TestResult {
    let directory = tempfile::tempdir()?;
    let ServedExport { gateway, .. } = served(&directory, true).await?;
    owned(&gateway).await?;
    let expired = gateway
        .clone()
        .with_subject_export_limits_for_test(ExportLimitsV1 {
            build_budget: Duration::ZERO,
            ..ExportLimitsV1::SERVED
        });
    let late = expired
        .admit_subject_export(consented(&expired).await?, "k-1", EVENTS)
        .await;
    assert_eq!(
        refused(late),
        "Gateway(EventReadTimeExceeded { maximum_micros: 0 })"
    );
    let small = gateway
        .clone()
        .with_subject_export_limits_for_test(ExportLimitsV1 {
            data_members: 0,
            ..ExportLimitsV1::SERVED
        });
    let large = small
        .admit_subject_export(consented(&small).await?, "k-1", EVENTS)
        .await;
    assert_eq!(
        refused(large),
        "Gateway(ExportBuildTooLarge { maximum: 0 })"
    );
    assert!(!exports_recorded(&gateway).await?);
    drop((expired, small));
    gateway.shutdown().await?;
    drop(gateway);
    Ok(())
}

#[tokio::test]
async fn an_export_fails_closed_without_a_decision_a_host_or_an_executor() -> TestResult {
    let directory = tempfile::tempdir()?;
    let ServedExport { gateway, .. } = served(&directory, true).await?;
    let open = Gateway::new(pos_store::open_store(StoreConfig::Memory)?);
    let undecided = || {
        open.authorize_operation(
            GatewayOperationV1::READ_SESSION,
            Some(EntityId::new()),
            None,
            None,
        )
    };
    let unavailable = "Gateway(AuthorizationUnavailable)";
    assert_eq!(
        refused(
            gateway
                .admit_subject_export(undecided().await?, "k-1", EVENTS)
                .await
        ),
        unavailable
    );
    assert_eq!(
        refused(
            gateway
                .read_subject_export(undecided().await?, EventId::new(), None)
                .await
        ),
        unavailable
    );
    assert_eq!(
        refused(
            gateway
                .read_subject_export_member(undecided().await?, EventId::new(), 0)
                .await
        ),
        unavailable
    );
    let hostless = open.store.subject_export_command(|_| Ok(())).await;
    assert_eq!(
        format!("{hostless:?}"),
        "Ok(Err(Store(ErasureContainmentUnavailable)))"
    );
    open.shutdown().await?;
    drop(open);
    let outcome = {
        let permit = consented(&gateway).await?;
        gateway
            .store
            .shutdown()
            .await
            .map_err(|error| format!("{error:?}"))?;
        refused(gateway.admit_subject_export(permit, "k-1", EVENTS).await)
    };
    assert_eq!(outcome, "Gateway(StoreExecutorClosed)");
    drop(gateway);
    Ok(())
}

//! The Subject Export admission and reads on the production composition.
//!
//! ADR-142 S2: a bound `SQLite` store, a provisioned Local Principal whose
//! one consent governs exports, so an `export.create` decision is a
//! consent-bound decision and a `decision-preview.create` one is on the root
//! chain, and the `ExecutorStore::Host` store worker.

use std::{io::Write as _, sync::atomic::AtomicUsize};

use axum::{body::Body, http::Request, http::StatusCode, Router};
use piglor_ledger::LedgerView;
use pos_core::{
    subject_exports_timeline, AuthorityPersistencePortV1, AuthorizationDenialEvidenceV1,
    CanonicalBytes, EventDraft, Kind, PrincipalRefV1, TimelineId,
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
    executor::subject_export::tests::{MustV1, EVENTS},
    local_principal::{
        local_gateway,
        owner_seed::{revoked_grant_view, revoked_view, seed_gateway_grants},
        provision_on_host, LocalConsentDraftV1, LocalConsentGrantDraftV1,
        LocalPrincipalProvisionV1,
    },
    mode_profile::{bind_test_store, test_attach_host, test_binding, GatewayModeProfileIdV1},
    operation::ACTOR_ENTITY_HEADER,
    router,
    startup::{open_recovered_erasure_host, GatewayHostStoreV1},
    AppState, GatewayOperationV1, LedgerWriteMode,
};

/// The golden GMP1 digest of the Local profile.
const LOCAL_DIGEST: &str = "26d6c7e75b11df673a1ef2d3210733b4ca431648eab0b9ae93bf4a6f6e69da3f";

/// A served Gateway, its router and its Principal's one consent.
struct ServedExport {
    gateway: Gateway,
    app: Router,
    consent: EntityId,
}

async fn send_export_request(
    app: &Router,
    method: &str,
    uri: &str,
    body: Option<&Value>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder()
        .header("host", "localhost")
        .method(method)
        .uri(uri)
        .header(ACTOR_ENTITY_HEADER, actor().must().to_string())
        .header("content-type", "application/json");
    if body.is_some() {
        builder = builder.header("idempotency-key", "revoke");
    }
    let request = builder
        .body(body.map_or_else(Body::empty, |body| Body::from(body.to_string())))
        .must();
    let response = app.clone().oneshot(request).await.must();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .must();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

/// The fixture Principal with one consent the actor grants itself over
/// exports, with `export_permitted` as given.
fn provision_export(export_permitted: bool) -> LocalPrincipalProvisionV1 {
    let actor = actor().must();
    LocalPrincipalProvisionV1::try_new_provisioned(
        &PrincipalRefV1::try_new(PRINCIPAL, "local").must(),
        [actor],
        [
            GatewayOperationV1::CREATE_DECISION_PREVIEW,
            GatewayOperationV1::CREATE_EXPORT,
            GatewayOperationV1::READ_EXPORT,
            GatewayOperationV1::READ_EXPORT_MEMBER,
            GatewayOperationV1::READ_EVENTS,
            GatewayOperationV1::READ_SESSION,
            GatewayOperationV1::REVOKE_CONSENT,
        ],
        Some(&LocalConsentDraftV1 {
            subject: actor,
            grantee: actor,
            grants: vec![LocalConsentGrantDraftV1 {
                purpose: "operation".to_owned(),
                data_categories: vec!["export".to_owned()],
                export_permitted,
                fork_permitted: false,
            }],
        }),
        None,
    )
    .must()
}

async fn served_export(directory: &tempfile::TempDir, export_permitted: bool) -> ServedExport {
    let path = store_path(directory).must();
    bind_test_store(
        &mut SqliteStore::open(&path).must(),
        GatewayModeProfileIdV1::Local,
    )
    .must();
    let host = || {
        open_recovered_erasure_host(
            StoreConfig::Sqlite { path: path.clone() },
            GatewayHostStoreV1::Standard,
            &ErasureCoordinatorCompositionV1::closed(),
        )
    };
    let provision = provision_export(export_permitted);
    provision_on_host(&mut host().must(), &provision).must();
    seed_gateway_grants(&path, &provision).must();
    provision_on_host(&mut host().must(), &provision).must();
    let binding = test_binding(GatewayModeProfileIdV1::Local, []);
    let mut gateway = local_gateway(
        test_attach_host(host().must(), &binding),
        None,
        &binding,
        crate::PositiveRegistrationV1::Refused,
    )
    .must();
    gateway.store.lift_deadlines_for_test();
    let app = router(AppState {
        gateway: gateway.clone(),
        ledger_view: LedgerView::default(),
        ledger_write: LedgerWriteMode::Disabled,
    });
    let (_, session) = send_export_request(&app, "GET", "/v1/session", None).await;
    let consent = session["consents"][0]["consent_ref"]
        .as_str()
        .ok_or("the Principal discloses its consent")
        .must();
    ServedExport {
        consent: entity(consent).must(),
        gateway,
        app,
    }
}

/// A permit of the fixture actor for `operation`.
async fn operation_permit(
    gateway: &Gateway,
    operation: GatewayOperationV1,
) -> GatewayOperationPermitV1 {
    gateway
        .authorize_operation(operation, Some(actor().must()), None, None)
        .await
        .must()
}

/// A consent-bound permit: the fixture consent governs exports.
async fn consented(gateway: &Gateway) -> GatewayOperationPermitV1 {
    operation_permit(gateway, GatewayOperationV1::CREATE_EXPORT).await
}

/// A permit decided on the root chain, where no consent governs.
async fn rooted(gateway: &Gateway) -> GatewayOperationPermitV1 {
    operation_permit(gateway, GatewayOperationV1::CREATE_DECISION_PREVIEW).await
}

/// Create one empty root owned by the fixture actor.
async fn owned_export_root(gateway: &Gateway) -> TimelineId {
    let actor = actor().must();
    let created = gateway
        .store
        .subject_export_command(move |host| {
            Ok(host
                .command_sender()
                .and_then(|mut commands| commands.create_owned_timeline("t", actor)))
        })
        .await
        .must()
        .must()
        .must();
    created.id()
}

/// Whether the store records the `exports` Timeline.
async fn exports_recorded(gateway: &Gateway) -> bool {
    gateway
        .store
        .subject_export_command(|host| {
            Ok(host
                .command_sender()
                .and_then(|mut commands| commands.records_timeline(subject_exports_timeline())))
        })
        .await
        .must()
        .must()
        .must()
}

fn refused_text<T: std::fmt::Debug>(result: Result<T, SubjectExportFailureV1>) -> String {
    result
        .err()
        .map_or_else(String::new, |error| format!("{error:?}"))
}

fn admitted_export<T>(result: Result<T, SubjectExportFailureV1>) -> Result<T, String> {
    result.map_err(|error| format!("{error:?}"))
}

/// The ADN1 denial outcomes the store at `directory` recorded.
fn denial_outcomes(directory: &tempfile::TempDir) -> Vec<AuthorizationOutcomeV1> {
    SqliteStore::open(&store_path(directory).must())
        .must()
        .load_authorization_denials(0, MAX_AUTHORIZATION_DENIALS_PER_READ)
        .must()
        .into_iter()
        .filter_map(|(_, evidence)| match evidence {
            AuthorizationDenialEvidenceV1::Denial(record) => Some(record.outcome()),
            AuthorizationDenialEvidenceV1::Suppressed(_) => None,
        })
        .collect()
}

#[tokio::test]
async fn an_export_is_admitted_retried_and_read_through_the_gateway() {
    let directory = tempfile::tempdir().must();
    let ServedExport {
        gateway,
        app,
        consent,
    } = served_export(&directory, true).await;
    owned_export_root(&gateway).await;
    let receipt = admitted_export(
        gateway
            .admit_subject_export(consented(&gateway).await, "k-1", EVENTS, None)
            .await,
    )
    .must();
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
    let retried = admitted_export(
        gateway
            .admit_subject_export(consented(&gateway).await, "k-1", EVENTS, None)
            .await,
    )
    .must();
    assert_eq!(retried, receipt);
    let page = admitted_export(
        gateway
            .read_subject_export(rooted(&gateway).await, receipt.export_id, None)
            .await,
    )
    .must();
    assert_eq!(page.claim.consent_ref.inner(), consent.inner());
    assert_eq!(page.claim.consent_digest, receipt.consent);
    assert_eq!((page.member_count, page.next), (2, None));
    let bytes = admitted_export(
        gateway
            .read_subject_export_member(rooted(&gateway).await, receipt.export_id, 1)
            .await,
    )
    .must();
    let content = page.members[1]
        .content
        .ok_or("a readable member has bytes")
        .must();
    assert_eq!(content.byte_size, u64::try_from(bytes.len()).must());
    // The exports Timeline is a host Timeline: no client route reaches it.
    let (status, problem) = send_export_request(
        &app,
        "GET",
        &format!("/v1/timelines/{}/events", subject_exports_timeline()),
        None,
    )
    .await;
    assert_eq!(
        (status, problem["code"].clone()),
        (StatusCode::NOT_FOUND, json!("not-found-or-unavailable"))
    );
    gateway.shutdown().await.must();
    drop(gateway);
}

/// ADR-142 P3: a decision on the root chain, where no consent governs
/// `export.create`, is `403 consent-invalid`, recorded as an ADN1 denial
/// with outcome `ConsentMissing`; nothing is recorded on the store.
#[tokio::test]
async fn a_decision_on_the_root_chain_is_a_recorded_consent_denial() {
    let directory = tempfile::tempdir().must();
    let ServedExport { gateway, .. } = served_export(&directory, true).await;
    let refusal = gateway
        .admit_subject_export(rooted(&gateway).await, "k-1", EVENTS, None)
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
    assert!(!exports_recorded(&gateway).await);
    gateway.shutdown().await.must();
    drop(gateway);
    assert_eq!(
        denial_outcomes(&directory),
        [AuthorizationOutcomeV1::ConsentMissing]
    );
}

/// ADR-142 P3: a covering consent without `export_permitted` is a recorded
/// `ConsentMissing` denial too.
#[tokio::test]
async fn a_consent_without_export_permitted_is_a_recorded_denial() {
    let directory = tempfile::tempdir().must();
    let ServedExport { gateway, .. } = served_export(&directory, false).await;
    let refusal = gateway
        .admit_subject_export(consented(&gateway).await, "k-1", EVENTS, None)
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
    gateway.shutdown().await.must();
    drop(gateway);
    assert_eq!(
        denial_outcomes(&directory),
        [AuthorizationOutcomeV1::ConsentMissing]
    );
}

/// ADR-142 P33: one build at a time store-wide, shared by the three
/// Gateway-level functions; an exact retry builds nothing and is answered.
#[tokio::test]
async fn one_build_runs_at_a_time_store_wide() {
    let directory = tempfile::tempdir().must();
    let ServedExport { gateway, .. } = served_export(&directory, true).await;
    let receipt = admitted_export(
        gateway
            .admit_subject_export(consented(&gateway).await, "k-1", EVENTS, None)
            .await,
    )
    .must();
    let slot = ExportBuildSlotV1::take_export_build_slot(&gateway.subject_exports.building)
        .ok_or("the slot is free")
        .must();
    assert!(ExportBuildSlotV1::take_export_build_slot(&gateway.subject_exports.building).is_none());
    let fresh = gateway
        .admit_subject_export(consented(&gateway).await, "k-2", EVENTS, None)
        .await;
    assert_eq!(refused_text(fresh), "BuildBusy");
    let retried = gateway
        .admit_subject_export(consented(&gateway).await, "k-1", EVENTS, None)
        .await;
    assert_eq!(admitted_export(retried).must(), receipt);
    let read = gateway
        .read_subject_export(rooted(&gateway).await, receipt.export_id, None)
        .await;
    assert_eq!(refused_text(read), "BuildBusy");
    let member = gateway
        .read_subject_export_member(rooted(&gateway).await, receipt.export_id, 0)
        .await;
    assert_eq!(refused_text(member), "BuildBusy");
    drop(slot);
    admitted_export(
        gateway
            .read_subject_export(rooted(&gateway).await, receipt.export_id, None)
            .await,
    )
    .must();
    gateway.shutdown().await.must();
    drop(gateway);
}

/// ADR-142 P4, P39 and D7: once the stored consent is revoked a member read
/// is a recorded `403 revoked` that takes no build slot, while `getExport`
/// stays answered.
#[tokio::test]
async fn a_member_read_after_revocation_is_refused_before_the_slot() {
    let directory = tempfile::tempdir().must();
    let ServedExport {
        gateway,
        app,
        consent,
    } = served_export(&directory, true).await;
    let receipt = admitted_export(
        gateway
            .admit_subject_export(consented(&gateway).await, "k-1", EVENTS, None)
            .await,
    )
    .must();
    let (status, _) = send_export_request(
        &app,
        "POST",
        "/v1/me/consent-revocations",
        Some(&json!({"consent_ref": consent.to_string()})),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let slot = ExportBuildSlotV1::take_export_build_slot(&gateway.subject_exports.building)
        .ok_or("the slot is free")
        .must();
    let member = gateway
        .read_subject_export_member(rooted(&gateway).await, receipt.export_id, 0)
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
        .read_subject_export_member(rooted(&gateway).await, EventId::new(), 0)
        .await;
    assert_eq!(refused_text(unknown), "NotFound");
    drop(slot);
    admitted_export(
        gateway
            .read_subject_export(rooted(&gateway).await, receipt.export_id, None)
            .await,
    )
    .must();
    gateway.shutdown().await.must();
    drop(gateway);
    assert_eq!(
        denial_outcomes(&directory),
        [AuthorizationOutcomeV1::RevokedAtFence]
    );
}

/// The members of a later volume are refused like any other once the consent
/// it was made under is revoked.
#[tokio::test]
async fn a_later_volume_member_read_after_revocation_is_refused() {
    let directory = tempfile::tempdir().must();
    let ServedExport {
        gateway,
        app,
        consent,
    } = served_export(&directory, true).await;
    owned_export_root(&gateway).await;
    owned_export_root(&gateway).await;
    let small = gateway
        .clone()
        .with_subject_export_limits_for_test(ExportLimitsV1 {
            data_members: 1,
            ..ExportLimitsV1::SERVED
        });
    let first = admitted_export(
        small
            .admit_subject_export(consented(&small).await, "k-1", EVENTS, None)
            .await,
    )
    .must();
    let second = admitted_export(
        small
            .admit_subject_export(
                consented(&small).await,
                "k-2",
                EVENTS,
                Some(first.export_id),
            )
            .await,
    )
    .must();
    let (status, _) = send_export_request(
        &app,
        "POST",
        "/v1/me/consent-revocations",
        Some(&json!({"consent_ref": consent.to_string()})),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let member = small
        .read_subject_export_member(rooted(&small).await, second.export_id, 1)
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
    drop(small);
    gateway.shutdown().await.must();
    drop(gateway);
    assert_eq!(
        denial_outcomes(&directory),
        [AuthorizationOutcomeV1::RevokedAtFence]
    );
}

/// On the `ExecutorStore::Host` composition a passed build deadline is the
/// time-bound answer and appends nothing, and a bound ends a volume that the
/// next request continues.
#[tokio::test]
async fn the_build_bounds_hold_on_the_host_composition() {
    let directory = tempfile::tempdir().must();
    let ServedExport { gateway, .. } = served_export(&directory, true).await;
    owned_export_root(&gateway).await;
    owned_export_root(&gateway).await;
    let expired = gateway
        .clone()
        .with_subject_export_limits_for_test(ExportLimitsV1 {
            build_budget: Duration::ZERO,
            ..ExportLimitsV1::SERVED
        });
    let late = expired
        .admit_subject_export(consented(&expired).await, "k-1", EVENTS, None)
        .await;
    assert_eq!(
        refused_text(late),
        "Gateway(EventReadTimeExceeded { maximum_micros: 0 })"
    );
    assert!(!exports_recorded(&gateway).await);
    let small = gateway
        .clone()
        .with_subject_export_limits_for_test(ExportLimitsV1 {
            data_members: 1,
            ..ExportLimitsV1::SERVED
        });
    let first = small
        .admit_subject_export(consented(&small).await, "k-1", EVENTS, None)
        .await;
    let first = admitted_export(first).must().export_id;
    let second = small
        .admit_subject_export(consented(&small).await, "k-2", EVENTS, Some(first))
        .await;
    let second = admitted_export(second).must().export_id;
    let mut series = Vec::new();
    for export_id in [first, second] {
        let page = small
            .read_subject_export(rooted(&small).await, export_id, None)
            .await;
        series.push(admitted_export(page).must().series);
    }
    let volume = |volume, next_export_id, more| SubjectExportSeriesV1 {
        series_id: first,
        volume,
        next_export_id,
        more,
    };
    assert_eq!(
        series,
        [volume(1, Some(second), true), volume(2, None, false)]
    );
    drop((expired, small));
    gateway.shutdown().await.must();
    drop(gateway);
}

#[tokio::test]
async fn a_denial_that_could_not_be_built_fails_closed_as_given() {
    let directory = tempfile::tempdir().must();
    let ServedExport { gateway, .. } = served_export(&directory, true).await;
    let answer = gateway
        .record_export_denial(Err(GatewayError::AuthorizationEvidenceUnavailable))
        .await;
    assert_eq!(format!("{answer:?}"), "AuthorizationEvidenceUnavailable");
    gateway.shutdown().await.must();
    drop(gateway);
}

#[tokio::test]
async fn an_export_fails_closed_without_a_decision_a_host_or_an_executor() {
    let directory = tempfile::tempdir().must();
    let ServedExport { gateway, .. } = served_export(&directory, true).await;
    let open = Gateway::new(pos_store::open_store(StoreConfig::Memory).must());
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
        refused_text(
            gateway
                .admit_subject_export(undecided().await.must(), "k-1", EVENTS, None)
                .await
        ),
        unavailable
    );
    assert_eq!(
        refused_text(
            gateway
                .read_subject_export(undecided().await.must(), EventId::new(), None)
                .await
        ),
        unavailable
    );
    assert_eq!(
        refused_text(
            gateway
                .read_subject_export_member(undecided().await.must(), EventId::new(), 0)
                .await
        ),
        unavailable
    );
    let hostless = open.store.subject_export_command(|_| Ok(())).await;
    assert_eq!(
        format!("{hostless:?}"),
        "Ok(Err(Store(ErasureContainmentUnavailable)))"
    );
    open.shutdown().await.must();
    drop(open);
    let outcome = {
        let permit = consented(&gateway).await;
        gateway
            .store
            .shutdown()
            .await
            .map_err(|error| format!("{error:?}"))
            .must();
        refused_text(
            gateway
                .admit_subject_export(permit, "k-1", EVENTS, None)
                .await,
        )
    };
    assert_eq!(outcome, "Gateway(StoreExecutorClosed)");
    drop(gateway);
}

/// Append `count` small Events of `entity` to new roots of the fixture actor,
/// at most 8,192 to each.
async fn append_notes(gateway: &Gateway, count: usize, entity: EntityId) {
    let draft = EventDraft::new(
        entity,
        Kind::new("note.kept"),
        CanonicalBytes::from_vec(vec![7]),
    );
    let mut left = count;
    while left > 0 {
        let drafts = vec![draft.clone(); left.min(8_192)];
        left -= drafts.len();
        let root = owned_export_root(gateway).await;
        gateway
            .store
            .subject_export_command(move |host| {
                Ok(host
                    .command_sender()
                    .and_then(|mut commands| commands.append(root, &drafts)))
            })
            .await
            .must()
            .must()
            .must();
    }
}

/// An export of sealed Events is admitted and its first page read, with
/// another entity's Events, whose rows are withheld, and with the actor's own,
/// whose rows are kept. With `PIGLOROS_MEASURE_LARGEST` set, each export grows
/// to 131,072 Events and the times are printed.
#[tokio::test]
async fn an_export_of_sealed_events_is_built_within_its_budget() {
    let measured = std::env::var_os("PIGLOROS_MEASURE_LARGEST").is_some();
    let counts: &[usize] = if measured {
        &[8_192, 16_384, 32_768, 65_536, 131_072]
    } else {
        &[64]
    };
    for entity in [EntityId::new(), actor().must()] {
        sealed_exports_fit(counts, entity).await;
    }
}

/// Admit and read one export at each of `counts` Events of `entity`.
async fn sealed_exports_fit(counts: &[usize], entity: EntityId) {
    let directory = tempfile::tempdir().must();
    let ServedExport { gateway, .. } = served_export(&directory, true).await;
    let mut held = 0;
    for &count in counts {
        append_notes(&gateway, count - held, entity).await;
        held = count;
        let key = format!("k-{count}");
        let started = Instant::now();
        let admitted = gateway
            .admit_subject_export(consented(&gateway).await, &key, EVENTS, None)
            .await;
        let admitting = started.elapsed();
        let export_id = admitted_export(admitted).must().export_id;
        let started = Instant::now();
        let read = gateway
            .read_subject_export(rooted(&gateway).await, export_id, None)
            .await;
        let reading = started.elapsed();
        admitted_export(read).must();
        writeln!(
            std::io::stderr().lock(),
            "export of {count} Events: admit {admitting:?}, first page {reading:?}",
        )
        .must();
    }
    gateway.shutdown().await.must();
}

/// An installed release that answers for a replayable export.
#[cfg(target_os = "linux")]
struct Replayable;

#[cfg(target_os = "linux")]
impl crate::decision_preview::InstalledProfilesV1 for Replayable {
    fn installed_epf1(
        &self,
        _profile_id: &str,
    ) -> Option<crate::decision_preview::InstalledEpf1V1> {
        None
    }

    fn replay_release(&self) -> Option<pos_runtime::ExportReplayReleaseV1> {
        Some(pos_runtime::ExportReplayReleaseV1 {
            epf1: pos_conformance::draft_execution_profile_bytes_v1("replay-v1").must(),
            tps1: b"trust-policy".to_vec(),
            continuity: None,
            evaluator_digest: [7; 32],
        })
    }
}

/// With an installed Replay profile and the export key, a new export has its
/// `EXP1` member and every page is signed.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_replayable_export_is_sealed_and_its_pages_are_signed() {
    let directory = tempfile::tempdir().must();
    let served = served_export(&directory, true).await;
    owned_export_root(&served.gateway).await;
    let actor = actor().must();
    let signer = served
        .gateway
        .store
        .run_on_host(move |host| {
            host.assign_test_person_key(actor).must();
            crate::export_signer::serve_export_signer(host, true, None).must()
        })
        .await
        .must()
        .flatten();
    let gateway = served
        .gateway
        .with_installed_profiles_for_test(std::sync::Arc::new(Replayable))
        .with_export_signer(signer);
    let receipt = admitted_export(
        gateway
            .admit_subject_export(consented(&gateway).await, "k-1", EVENTS, None)
            .await,
    )
    .must();
    let page = admitted_export(
        gateway
            .read_subject_export(rooted(&gateway).await, receipt.export_id, None)
            .await,
    )
    .must();
    assert_eq!(page.member_count, 3);
    assert!(page.signature.is_some());
    gateway.shutdown().await.must();
    drop(gateway);
}

/// `gateway` with a withdrawal of `consent` through `app` run at each pause
/// between two commands of a build.
fn withdrawing(gateway: &Gateway, app: &Router, consent: EntityId) -> Gateway {
    let app = app.clone();
    let runtime = tokio::runtime::Handle::current();
    let pauses = AtomicUsize::new(0);
    gateway
        .clone()
        .with_between_steps_for_test(Arc::new(move || {
            if pauses.fetch_add(1, Ordering::SeqCst) == 0 {
                let body = json!({"consent_ref": consent.to_string()});
                let request =
                    send_export_request(&app, "POST", "/v1/me/consent-revocations", Some(&body));
                let (status, _) = tokio::task::block_in_place(|| runtime.block_on(request));
                assert_eq!(status, StatusCode::CREATED);
            }
        }))
}

#[tokio::test(flavor = "multi_thread")]
async fn another_route_is_answered_between_two_commands_of_a_build() {
    let directory = tempfile::tempdir().must();
    let ServedExport { gateway, app, .. } = served_export(&directory, true).await;
    owned_export_root(&gateway).await;
    let answers = Arc::new(Mutex::new(Vec::new()));
    let collected = Arc::clone(&answers);
    let runtime = tokio::runtime::Handle::current();
    let paused = gateway
        .clone()
        .with_between_steps_for_test(Arc::new(move || {
            let request = send_export_request(&app, "GET", "/v1/session", None);
            let (status, _) = tokio::task::block_in_place(|| runtime.block_on(request));
            collected.lock().must().push(status);
        }));
    let admitted = paused
        .admit_subject_export(consented(&paused).await, "k-1", EVENTS, None)
        .await;
    admitted_export(admitted).must();
    assert_eq!(*answers.lock().must(), [StatusCode::OK]);
    drop(paused);
    gateway.shutdown().await.must();
    drop(gateway);
}

/// A consent withdrawn while a build runs completes at once, and the request
/// is then a recorded denial that appends and sends nothing.
#[tokio::test(flavor = "multi_thread")]
async fn a_consent_withdrawn_between_two_commands_is_a_recorded_denial() {
    for member in [false, true] {
        let directory = tempfile::tempdir().must();
        let ServedExport {
            gateway,
            app,
            consent,
        } = served_export(&directory, true).await;
        owned_export_root(&gateway).await;
        let export_id = if member {
            let admitted = gateway
                .admit_subject_export(consented(&gateway).await, "k-1", EVENTS, None)
                .await;
            Some(admitted_export(admitted).must().export_id)
        } else {
            None
        };
        let paused = withdrawing(&gateway, &app, consent);
        let refused = match export_id {
            Some(export_id) => paused
                .read_subject_export_member(rooted(&paused).await, export_id, 1)
                .await
                .map(drop),
            None => paused
                .admit_subject_export(consented(&paused).await, "k-1", EVENTS, None)
                .await
                .map(drop),
        };
        assert!(
            matches!(
                refused,
                Err(SubjectExportFailureV1::Gateway(
                    GatewayError::AuthorizationDenied(_)
                ))
            ),
            "{member}: {refused:?}"
        );
        assert_eq!(exports_recorded(&gateway).await, member);
        drop(paused);
        gateway.shutdown().await.must();
        drop(gateway);
        assert_eq!(denial_outcomes(&directory).len(), 1, "{member}");
    }
}

/// The root grant revoked between two commands of a read is a recorded denial
/// that sends nothing. `getExport` and `getExportMember` are decided on that
/// grant; `createExport` is decided on the grant of its consent, which ends
/// with the consent.
#[tokio::test(flavor = "multi_thread")]
async fn a_grant_revoked_between_two_commands_is_a_recorded_denial() {
    for member in [false, true] {
        let directory = tempfile::tempdir().must();
        let ServedExport { gateway, .. } = served_export(&directory, true).await;
        owned_export_root(&gateway).await;
        let admitted = gateway
            .admit_subject_export(consented(&gateway).await, "k-1", EVENTS, None)
            .await;
        let export_id = admitted_export(admitted).must().export_id;
        let authorization = gateway
            .authorization
            .clone()
            .ok_or("a provisioned host has an authorizer")
            .must();
        let view = revoked_view(&provision_export(true)).must();
        let runtime = tokio::runtime::Handle::current();
        let calls = AtomicUsize::new(0);
        let paused = gateway
            .clone()
            .with_between_steps_for_test(Arc::new(move || {
                if calls.fetch_add(1, Ordering::SeqCst) == 0 {
                    let replaced = authorization.replace_authority(view.clone());
                    tokio::task::block_in_place(|| runtime.block_on(replaced)).must();
                }
            }));
        let refused = if member {
            let read = paused
                .read_subject_export_member(rooted(&paused).await, export_id, 0)
                .await;
            read.map(drop)
        } else {
            let read = paused
                .read_subject_export(rooted(&paused).await, export_id, None)
                .await;
            read.map(drop)
        };
        assert!(
            matches!(
                refused,
                Err(SubjectExportFailureV1::Gateway(
                    GatewayError::AuthorizationDenied(_)
                ))
            ),
            "{member}: {refused:?}"
        );
        drop(paused);
        gateway.shutdown().await.must();
        drop(gateway);
        assert_eq!(denial_outcomes(&directory).len(), 1, "{member}");
    }
}

/// `gateway` with the grant of its consent revoked at its pause numbered
/// `at`, counting its pauses in `pauses`.
fn revoking_consent_grant(gateway: &Gateway, at: usize, pauses: &Arc<AtomicUsize>) -> Gateway {
    let authorization = gateway
        .authorization
        .clone()
        .ok_or("a provisioned host has an authorizer")
        .must();
    let runtime = tokio::runtime::Handle::current();
    let counted = Arc::clone(pauses);
    gateway
        .clone()
        .with_between_steps_for_test(Arc::new(move || {
            if counted.fetch_add(1, Ordering::SeqCst) + 1 == at {
                let record = authorization
                    .consented_record_for_test(|registry, grant| {
                        let view = revoked_grant_view(registry, grant).must();
                        Some(view.authority().clone())
                    })
                    .ok_or("the Principal's consent is pinned")
                    .must();
                let refreshed = authorization.refresh(Ok(record));
                tokio::task::block_in_place(|| runtime.block_on(refreshed)).must();
            }
        }))
}

/// `createExport` is decided on the grant of its consent: revoked between two
/// commands of the build, it is a recorded denial that appends nothing.
#[tokio::test(flavor = "multi_thread")]
async fn a_consent_grant_revoked_during_create_export_is_a_recorded_denial() {
    let directory = tempfile::tempdir().must();
    let ServedExport { gateway, .. } = served_export(&directory, true).await;
    owned_export_root(&gateway).await;
    let paused = revoking_consent_grant(&gateway, 1, &Arc::default());
    let refused = paused
        .admit_subject_export(consented(&paused).await, "k-1", EVENTS, None)
        .await;
    let refused = refused.map(drop);
    assert!(
        matches!(
            refused,
            Err(SubjectExportFailureV1::Gateway(
                GatewayError::AuthorizationDenied(_)
            ))
        ),
        "{refused:?}"
    );
    assert!(!exports_recorded(&gateway).await);
    drop(paused);
    gateway.shutdown().await.must();
    drop(gateway);
    assert_eq!(denial_outcomes(&directory).len(), 1);
}

/// The grant revoked after the last build step of `createExport`: every
/// member is built, and the decision taken again for the final step refuses.
/// An export with a Replay profile pauses again before its fold step, which
/// is after that last build step.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread")]
async fn a_consent_grant_revoked_after_the_last_build_step_refuses_create_export() {
    let directory = tempfile::tempdir().must();
    let ServedExport { gateway, .. } = served_export(&directory, true).await;
    owned_export_root(&gateway).await;
    let actor = actor().must();
    gateway
        .store
        .run_on_host(move |host| host.assign_test_person_key(actor).must())
        .await
        .must()
        .ok_or("the host assigned the key")
        .must();
    let gateway = gateway.with_installed_profiles_for_test(Arc::new(Replayable));
    let pause_count = Arc::new(AtomicUsize::new(0));
    // One pause before the only build step, one before the only fold step.
    let paused = revoking_consent_grant(&gateway, 2, &pause_count);
    let refused = paused
        .admit_subject_export(consented(&paused).await, "k-1", EVENTS, None)
        .await;
    let refused = refused.map(drop);
    assert!(
        matches!(
            refused,
            Err(SubjectExportFailureV1::Gateway(
                GatewayError::AuthorizationDenied(_)
            ))
        ),
        "{refused:?}"
    );
    assert_eq!(pause_count.load(Ordering::SeqCst), 2);
    assert!(!exports_recorded(&gateway).await);
    drop(paused);
    gateway.shutdown().await.must();
    drop(gateway);
    assert_eq!(
        denial_outcomes(&directory),
        [AuthorizationOutcomeV1::RevokedAtFence]
    );
}

/// A createExport request that goes away ends its build before the next step
/// and leaves no claim; the same key then builds again.
#[tokio::test(flavor = "multi_thread")]
async fn a_dropped_create_export_request_leaves_no_claim() {
    let directory = tempfile::tempdir().must();
    let ServedExport { gateway, .. } = served_export(&directory, true).await;
    owned_export_root(&gateway).await;
    let (entered, waiting) = tokio::sync::oneshot::channel::<()>();
    let (release, released) = std::sync::mpsc::channel::<()>();
    let hold = Mutex::new(Some((entered, released)));
    let calls = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&calls);
    let paused = gateway
        .clone()
        .with_between_steps_for_test(Arc::new(move || {
            counted.fetch_add(1, Ordering::SeqCst);
            let taken = hold.lock().must().take();
            if let Some((entered, released)) = taken {
                entered.send(()).must();
                tokio::task::block_in_place(|| released.recv()).must();
            }
        }));
    let app = router(AppState {
        gateway: paused.clone(),
        ledger_view: LedgerView::default(),
        ledger_write: LedgerWriteMode::Disabled,
    });
    let body = json!({
        "schema_version": 1,
        "include": ["events"],
        "external_copy_acknowledged": true,
    });
    let (requesting, sent) = (app.clone(), body.clone());
    let request = tokio::spawn(async move {
        send_export_request(&requesting, "POST", "/v1/me/exports", Some(&sent)).await
    });
    waiting.await.must();
    request.abort();
    assert!(request.await.is_err_and(|error| error.is_cancelled()));
    release.send(()).must();
    // The detached build gives the slot back when it has ended.
    while paused.export_build_slot().is_err() {
        tokio::task::yield_now().await;
    }
    assert!(!exports_recorded(&gateway).await);
    let (status, _) = send_export_request(&app, "POST", "/v1/me/exports", Some(&body)).await;
    assert_eq!(status, StatusCode::ACCEPTED);
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    drop((app, paused));
    gateway.shutdown().await.must();
    drop(gateway);
}

/// A build that ends past its deadline or for a dropped request leaves no
/// claim, frees the slot and counts nothing, so the same key then works and
/// is the one claim counted.
#[tokio::test]
async fn a_build_that_ends_early_leaves_no_claim_slot_or_quota_behind() {
    let directory = tempfile::tempdir().must();
    let ServedExport { gateway, .. } = served_export(&directory, true).await;
    owned_export_root(&gateway).await;
    let one = gateway
        .clone()
        .with_subject_export_limits_for_test(ExportLimitsV1 {
            per_minute: 1,
            ..ExportLimitsV1::SERVED
        });
    let late = one
        .clone()
        .with_subject_export_limits_for_test(ExportLimitsV1 {
            build_budget: Duration::ZERO,
            per_minute: 1,
            ..ExportLimitsV1::SERVED
        });
    let expired = late
        .admit_subject_export(consented(&late).await, "k-1", EVENTS, None)
        .await;
    assert_eq!(
        refused_text(expired),
        "Gateway(EventReadTimeExceeded { maximum_micros: 0 })"
    );
    let abandoned = Arc::new(AtomicBool::new(false));
    let abandoning = Arc::clone(&abandoned);
    let dropped = one.clone().with_between_steps_for_test(Arc::new(move || {
        abandoning.store(true, Ordering::Release);
    }));
    let ended = dropped
        .admit_subject_export_unless(consented(&dropped).await, "k-1", (EVENTS, None), &abandoned)
        .await;
    assert_eq!(refused_text(ended), "Store(ErasureContainmentUnavailable)");
    assert!(!exports_recorded(&gateway).await);
    let admitted = one
        .admit_subject_export(consented(&one).await, "k-1", EVENTS, None)
        .await;
    admitted_export(admitted).must();
    let over = one
        .admit_subject_export(consented(&one).await, "k-2", EVENTS, None)
        .await;
    assert!(refused_text(over).starts_with("QuotaExceeded"));
    drop((one, late, dropped));
    gateway.shutdown().await.must();
    drop(gateway);
}

/// `gateway` with `root` frozen at its first pause between two commands of a
/// build.
fn freezing(gateway: &Gateway, root: TimelineId) -> Gateway {
    let inner = gateway.clone();
    let runtime = tokio::runtime::Handle::current();
    let pauses = AtomicUsize::new(0);
    gateway
        .clone()
        .with_between_steps_for_test(Arc::new(move || {
            if pauses.fetch_add(1, Ordering::SeqCst) == 0 {
                let frozen = inner.store.subject_export_command(move |host| {
                    host.freeze_timeline_for_test(root);
                    Ok(())
                });
                tokio::task::block_in_place(|| runtime.block_on(frozen))
                    .must()
                    .must();
            }
        }))
}

/// A build step that meets a freeze ends its create, page read or member read
/// as a change.
#[tokio::test(flavor = "multi_thread")]
async fn a_freeze_met_by_a_build_step_ends_its_request_as_a_change() {
    for request in 0..3 {
        let directory = tempfile::tempdir().must();
        let ServedExport { gateway, .. } = served_export(&directory, true).await;
        let root = owned_export_root(&gateway).await;
        let admitted = gateway
            .admit_subject_export(consented(&gateway).await, "k-1", EVENTS, None)
            .await;
        let export_id = admitted_export(admitted).must().export_id;
        let paused = freezing(&gateway, root);
        let refused = match request {
            0 => paused
                .admit_subject_export(consented(&paused).await, "k-2", EVENTS, None)
                .await
                .map(drop),
            1 => paused
                .read_subject_export(rooted(&paused).await, export_id, None)
                .await
                .map(drop),
            _ => paused
                .read_subject_export_member(rooted(&paused).await, export_id, 0)
                .await
                .map(drop),
        };
        let refused = refused_text(refused);
        assert_eq!(refused, "Store(ErasureContainmentUnavailable)", "{request}");
        drop(paused);
        gateway.shutdown().await.must();
        drop(gateway);
    }
}

/// A member read whose request is gone ends its build and sends nothing.
#[tokio::test]
async fn an_abandoned_member_read_sends_nothing() {
    let directory = tempfile::tempdir().must();
    let ServedExport { gateway, .. } = served_export(&directory, true).await;
    owned_export_root(&gateway).await;
    let admitted = gateway
        .admit_subject_export(consented(&gateway).await, "k-1", EVENTS, None)
        .await;
    let export_id = admitted_export(admitted).must().export_id;
    let abandoned = AtomicBool::new(true);
    let read = gateway
        .read_subject_export_member_unless(rooted(&gateway).await, export_id, 0, &abandoned)
        .await;
    assert_eq!(refused_text(read), "Store(ErasureContainmentUnavailable)");
    gateway.shutdown().await.must();
    drop(gateway);
}

/// Poll `future` once, and answer whether it is still pending.
#[cfg(target_os = "linux")]
fn pending_after_one_poll<F: std::future::Future>(future: std::pin::Pin<&mut F>) -> bool {
    let mut context = std::task::Context::from_waker(std::task::Waker::noop());
    std::future::Future::poll(future, &mut context).is_pending()
}

/// A request whose claim another request of its key commits between its
/// lookup and its pin step answers that claim.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_claim_committed_between_the_lookup_and_the_pin_step_is_answered() {
    let directory = tempfile::tempdir().must();
    let ServedExport { gateway, .. } = served_export(&directory, true).await;
    owned_export_root(&gateway).await;
    let first = consented(&gateway).await;
    let second = consented(&gateway).await;
    let (release, held) = std::sync::mpsc::channel::<()>();
    // The store worker waits, so the claim lookup of the second request is
    // queued ahead of every command of the first.
    let mut holding = Box::pin(gateway.store.run_on_host(move |_| held.recv().must()));
    assert!(pending_after_one_poll(holding.as_mut()));
    let mut waiting = Box::pin(gateway.admit_subject_export(second, "k-1", EVENTS, None));
    assert!(pending_after_one_poll(waiting.as_mut()));
    release.send(()).must();
    let kept = gateway
        .admit_subject_export(first, "k-1", EVENTS, None)
        .await;
    let kept = admitted_export(kept).must();
    assert_eq!(admitted_export(waiting.await).must(), kept);
    holding.await.must();
    gateway.shutdown().await.must();
    drop(gateway);
}

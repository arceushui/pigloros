//! The served Subject Export routes: the request grammar, the problem of
//! every refusal, the rendering of a page and the three routes on the
//! production composition.

use std::{num::NonZeroU64, sync::Arc, time::Duration};

use axum::{
    body::Body,
    http::{HeaderMap, Request},
    Router,
};
use piglor_ledger::LedgerView;
use pos_core::{
    CoreError, EntityId, ErasureContainmentGateV1, ErasureReferenceV1, ErasureReplayClaimV1,
    EventStore as _, GatewayModeProfileRefV1, KeyIdentityV1, KeyRoleV1, OwnerIdV1, PrincipalRefV1,
    ResidentFileNoteV1, ResidentHolderV1, ResidentKeyAssignmentV1, ResidentKeyStorePortV1,
    ResidentLoggedErasureV1, ResidentNotedFileV1, TimelineId, WallTime,
};
use pos_runtime::{
    decode_export_ensemble_member_v1, export_manifest_digest_v3, export_member_digest_v1,
    ErasureCoordinatorCompositionV1, ExportClaimV3, ExportMemberContentV1, ExportSeriesV1,
    MAX_EXPORT_MEMBER_BYTES_V1,
};
use pos_store::{sqlite::SqliteStore, StoreConfig};
use tower::ServiceExt;

use super::*;
use crate::{
    decision_preview::tests::store_path,
    executor::decision_preview::tests::{actor, PRINCIPAL},
    executor::subject_export::{
        export_results_root,
        tests::{
            admit_geography, enroll_results_root, recorded_results_root, seed_records, MustV1,
        },
        ExportLimitsV1,
    },
    local_principal::{
        local_gateway, owner_seed::seed_gateway_grants, provision_on_host, LocalConsentDraftV1,
        LocalConsentGrantDraftV1, LocalPrincipalProvisionV1,
    },
    mode_profile::{
        attach_offline_writer_v1, bind_test_store, test_attach_host, test_binding,
        GatewayModeProfileIdV1,
    },
    operation::ACTOR_ENTITY_HEADER,
    router,
    scenario_room::digest_bytes,
    startup::{open_recovered_erasure_host, GatewayHostStoreV1},
    subject_export::ExportBuildSlotV1,
    telemetry::tests::{assert_commits, commits},
    AppState, GatewayOperationV1, LedgerWriteMode,
};

#[cfg(target_os = "linux")]
mod replay;

/// The create route.
const EXPORTS: &str = "/v1/me/exports";
/// The golden GMP1 digest of the Local mode profile.
const LOCAL_DIGEST: &str = "26d6c7e75b11df673a1ef2d3210733b4ca431648eab0b9ae93bf4a6f6e69da3f";
/// A canonical ULID no fixture export has.
const UNKNOWN_EXPORT: &str = "01JC0GATEWAYW90PREV1EW0099";
/// Another canonical ULID no fixture export has.
const EXPORTS_OTHER: &str = "01JC0GATEWAYW90PREV1EW0098";
/// Every operation of the export family and the ones the fixtures need.
const EXPORT_GRANTS: [GatewayOperationV1; 6] = [
    GatewayOperationV1::CREATE_EXPORT,
    GatewayOperationV1::CREATE_TIMELINE,
    GatewayOperationV1::READ_EXPORT,
    GatewayOperationV1::READ_EXPORT_MEMBER,
    GatewayOperationV1::READ_SESSION,
    GatewayOperationV1::REVOKE_CONSENT,
];

/// A served Gateway, its router and its Principal's one consent.
struct ServedRoutes {
    gateway: Gateway,
    app: Router,
    consent: String,
}

/// One answer of the router.
struct Reply {
    status: StatusCode,
    headers: HeaderMap,
    body: Vec<u8>,
}

impl Reply {
    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or(Value::Null)
    }

    fn code(&self) -> Value {
        self.json()["code"].clone()
    }
}

/// One request: the Idempotency-Key, the body and the acting entity are
/// optional.
async fn call(
    app: &Router,
    method: &str,
    uri: &str,
    key: Option<&str>,
    body: Option<String>,
    acting: bool,
) -> Reply {
    let mut builder = Request::builder()
        .header("host", "localhost")
        .method(method)
        .uri(uri)
        .header("content-type", "application/json");
    if let Some(key) = key {
        builder = builder.header("idempotency-key", key);
    }
    if acting {
        builder = builder.header(ACTOR_ENTITY_HEADER, actor().must().to_string());
    }
    let request = builder
        .body(body.map_or_else(Body::empty, Body::from))
        .must();
    let response = app.clone().oneshot(request).await.must();
    let (parts, body) = response.into_parts();
    let bytes = axum::body::to_bytes(body, 1 << 22).await.must();
    Reply {
        status: parts.status,
        headers: parts.headers,
        body: bytes.to_vec(),
    }
}

/// A `GET` by the acting entity.
async fn get(app: &Router, uri: &str) -> Reply {
    call(app, "GET", uri, None, None, true).await
}

/// A `createExport` request under `key` with `body`.
async fn create(app: &Router, key: &str, body: &Value) -> Reply {
    call(
        app,
        "POST",
        EXPORTS,
        Some(key),
        Some(body.to_string()),
        true,
    )
    .await
}

/// A well formed `createExport` body of `include`.
fn request_of(include: &Value) -> Value {
    json!({
        "schema_version": 1,
        "include": include,
        "external_copy_acknowledged": true,
    })
}

fn provision(
    categories: &[&str],
    export_permitted: bool,
    grants: &[GatewayOperationV1],
) -> LocalPrincipalProvisionV1 {
    let actor = actor().must();
    LocalPrincipalProvisionV1::try_new_provisioned(
        &PrincipalRefV1::try_new(PRINCIPAL, "local").must(),
        [actor],
        grants.iter().copied(),
        Some(&LocalConsentDraftV1 {
            subject: actor,
            grantee: actor,
            grants: vec![LocalConsentGrantDraftV1 {
                purpose: "operation".to_owned(),
                data_categories: categories
                    .iter()
                    .map(|category| (*category).to_owned())
                    .collect(),
                export_permitted,
                fork_permitted: false,
            }],
        }),
        None,
    )
    .must()
}

/// A served Gateway whose Principal holds `grants` and one consent over
/// `categories`.
async fn served_with(
    directory: &tempfile::TempDir,
    categories: &[&str],
    export_permitted: bool,
    grants: &[GatewayOperationV1],
) -> ServedRoutes {
    served_over(
        directory,
        &provision(categories, export_permitted, grants),
        (GatewayHostStoreV1::Standard, |_| ()),
    )
    .await
}

/// A served Gateway of `provision` over a host of kind `kind`, opened after
/// `prepare` ran on the store's path.
async fn served_over(
    directory: &tempfile::TempDir,
    provision: &LocalPrincipalProvisionV1,
    store: (GatewayHostStoreV1, fn(&str)),
) -> ServedRoutes {
    let mode = GatewayModeProfileIdV1::Local;
    served_bound(directory, provision, store, mode).await
}

/// [`served_over`] on the composition of `mode`.
async fn served_bound(
    directory: &tempfile::TempDir,
    provision: &LocalPrincipalProvisionV1,
    (kind, prepare): (GatewayHostStoreV1, fn(&str)),
    mode: GatewayModeProfileIdV1,
) -> ServedRoutes {
    let path = store_path(directory).must();
    bind_test_store(&mut SqliteStore::open(&path).must(), mode).must();
    let host = |kind| {
        open_recovered_erasure_host(
            StoreConfig::Sqlite { path: path.clone() },
            kind,
            &ErasureCoordinatorCompositionV1::closed(),
        )
    };
    let standard = || host(GatewayHostStoreV1::Standard);
    provision_on_host(&mut standard().must(), provision).must();
    seed_gateway_grants(&path, provision).must();
    provision_on_host(&mut standard().must(), provision).must();
    prepare(&path);
    let binding = test_binding(mode, []);
    let host = test_attach_host(host(kind).must(), &binding);
    let mut gateway =
        local_gateway(host, None, &binding, crate::PositiveRegistrationV1::Refused).must();
    // These tests test no executor deadline, so a slow runner must not fail them.
    gateway.store.lift_deadlines_for_test();
    served_of(gateway).await
}

/// `gateway` with its router and the consent its session discloses.
async fn served_of(gateway: Gateway) -> ServedRoutes {
    let app = router(AppState {
        gateway: gateway.clone(),
        ledger_view: LedgerView::default(),
        ledger_write: LedgerWriteMode::Disabled,
    });
    let session = get(&app, "/v1/session").await.json();
    let consent = session["consents"][0]["consent_ref"]
        .as_str()
        .ok_or("the Principal discloses its consent")
        .must()
        .to_owned();
    ServedRoutes {
        gateway,
        app,
        consent,
    }
}

/// The fixture Principal with every export operation and a consent that
/// governs `export.create`.
async fn served(directory: &tempfile::TempDir) -> ServedRoutes {
    served_with(directory, &["export"], true, &EXPORT_GRANTS).await
}

/// Create one empty root owned by the fixture actor.
async fn owned_root(gateway: &Gateway) {
    let actor = actor().must();
    gateway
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
}

async fn finish(served: &ServedRoutes) {
    served.gateway.shutdown().await.must();
}

/// The export ID a `202` names.
fn export_id_of(reply: &Reply) -> String {
    reply.json()["request_id"]
        .as_str()
        .ok_or("the receipt names its export")
        .must()
        .to_owned()
}

fn hex_of(digest: [u8; 32]) -> String {
    blake3::Hash::from_bytes(digest).to_hex().to_string()
}

/// The problem body and `Retry-After` of a handler's answer, before the
/// router renders it.
fn problem_of(response: &Response) -> (Value, Option<String>) {
    let problem = response
        .extensions()
        .get::<ProblemV1>()
        .ok_or("the answer is a problem")
        .must();
    let retry_after = response
        .headers()
        .get(header::RETRY_AFTER)
        .map(|value| value.to_str().must().to_owned());
    (problem.body(EXPORTS), retry_after)
}

/// Each refusal is its contract problem. A quota refusal states
/// `Retry-After` in whole seconds, rounded up; a store or host that cannot
/// answer now is the retryable `503`; every other store failure is the
/// internal-failure arm.
#[test]
fn every_refusal_answers_its_problem() {
    use SubjectExportFailureV1 as Failure;
    const LIMIT: &str = "resource-limit-exceeded";
    const UNAVAILABLE: &str = "temporarily-unavailable";
    const INTERNAL: &str = "internal-safe-failure";
    let late = Failure::Gateway(GatewayError::EventReadTimeExceeded {
        maximum_micros: 2_000_000,
    });
    let quota = Failure::QuotaExceeded {
        retry_after: Duration::from_millis(36_200),
    };
    let cases: [(Failure, u16, &str, bool, Option<&str>); 15] = [
        (
            Failure::Gateway(GatewayError::AuthorizationUnavailable),
            401,
            "unauthenticated",
            false,
            None,
        ),
        (
            Failure::InvalidContinuation,
            400,
            "invalid-request",
            false,
            None,
        ),
        (late, 504, UNAVAILABLE, true, None),
        (Failure::BuildBusy, 429, LIMIT, true, None),
        (
            Failure::NotFound,
            404,
            "not-found-or-unavailable",
            false,
            None,
        ),
        (
            Failure::IdempotencyConflict,
            409,
            "idempotency-conflict",
            false,
            None,
        ),
        (quota, 429, LIMIT, true, Some("37")),
        (Failure::StoreFull, 429, LIMIT, false, None),
        (Failure::StaleCursor, 409, "append-conflict", false, None),
        (
            Failure::CursorOutOfRange,
            400,
            "invalid-request",
            false,
            None,
        ),
        (Failure::MemberDeleted, 403, "deleted", false, None),
        (Failure::Internal, 500, INTERNAL, false, None),
        (
            Failure::Store(CoreError::ErasureContainmentUnavailable),
            503,
            UNAVAILABLE,
            true,
            None,
        ),
        (
            Failure::Store(CoreError::ModeBindingStale),
            503,
            UNAVAILABLE,
            true,
            None,
        ),
        (
            Failure::Store(CoreError::ErasureAccessFrozen),
            500,
            INTERNAL,
            false,
            None,
        ),
    ];
    for (error, status, code, retryable, retry_after) in cases {
        let case = format!("{error:?}");
        let response = export_problem(error);
        assert_eq!(response.status().as_u16(), status, "{case}");
        let (body, header) = problem_of(&response);
        assert_eq!(body["code"], code, "{case}");
        assert_eq!(body["retryable"], retryable, "{case}");
        assert_eq!(header.as_deref(), retry_after, "{case}");
    }
}

/// The two `400`s of an export name what each refuses.
#[test]
fn each_invalid_request_names_what_it_refuses() {
    use SubjectExportFailureV1 as Failure;
    let cases = [
        (
            Failure::InvalidContinuation,
            "the export cannot be continued with this request",
        ),
        (
            Failure::CursorOutOfRange,
            "the cursor names a member past the export",
        ),
    ];
    for (error, detail) in cases {
        let (body, _) = problem_of(&export_problem(error));
        assert_eq!(body["detail"], detail);
    }
}

/// The request grammar: a body outside the schema is `invalid-request` and
/// any number but the integer 1 is an unsupported version.
#[test]
fn a_create_body_is_parsed_by_its_schema() {
    let ok = |include: Value| {
        parse_export_request(&request_of(&include))
            .map(|(include, _)| include)
            .map_err(|problem| problem.code())
    };
    assert_eq!(
        ok(json!(["events"])),
        Ok(ExportIncludeV1 {
            events: true,
            revisions: false,
            ensemble: false,
        })
    );
    assert_eq!(
        ok(json!(["revisions"])),
        Ok(ExportIncludeV1 {
            events: false,
            revisions: true,
            ensemble: false,
        })
    );
    assert_eq!(
        ok(json!(["revisions", "events"])),
        Ok(ExportIncludeV1 {
            events: true,
            revisions: true,
            ensemble: false,
        })
    );
    assert_eq!(
        ok(json!(["ensemble"])),
        Ok(ExportIncludeV1 {
            events: false,
            revisions: false,
            ensemble: true,
        })
    );
    assert_eq!(
        ok(json!(["ensemble", "revisions", "events"])),
        Ok(ExportIncludeV1 {
            events: true,
            revisions: true,
            ensemble: true,
        })
    );
    for include in [
        json!([]),
        json!(["ensemble", "ensemble"]),
        json!(["events", "events"]),
        json!(["trace"]),
        json!("events"),
    ] {
        assert_eq!(ok(include), Err(ProblemCodeV1::InvalidRequest));
    }
}

/// The other members of a create body: the volume to continue, the
/// disclosure and the version.
#[test]
fn a_create_body_is_parsed_by_its_other_members() {
    let with = |field: &str, value: Value| {
        let mut body = request_of(&json!(["events"]));
        body[field] = value;
        parse_export_request(&body)
            .map(|(_, continue_from)| continue_from)
            .map_err(|problem| problem.code())
    };
    let volume = EventId::new();
    assert_eq!(
        with("continue_from", json!(volume.to_string())),
        Ok(Some(volume))
    );
    assert_eq!(
        parse_export_request(&request_of(&json!(["events"])))
            .map(|(_, continue_from)| continue_from)
            .map_err(|problem| problem.code()),
        Ok(None)
    );
    for text in [json!(null), json!(""), json!("x"), json!(1)] {
        assert_eq!(
            with("continue_from", text),
            Err(ProblemCodeV1::InvalidRequest)
        );
    }
    assert_eq!(
        with("external_copy_acknowledged", json!(false)),
        Err(ProblemCodeV1::InvalidRequest)
    );
    assert_eq!(
        with("external_copy_acknowledged", json!("true")),
        Err(ProblemCodeV1::InvalidRequest)
    );
    assert_eq!(
        with("preview_id", json!("x")),
        Err(ProblemCodeV1::InvalidRequest)
    );
    for version in [
        json!(0),
        json!(2),
        json!(1.5),
        json!(-1),
        json!(1.0),
        json!(u64::MAX),
    ] {
        assert_eq!(
            with("schema_version", version),
            Err(ProblemCodeV1::UnsupportedVersion)
        );
    }
    for version in [json!("1"), json!(null), json!(true)] {
        assert_eq!(
            with("schema_version", version),
            Err(ProblemCodeV1::InvalidRequest)
        );
    }
    let mut missing = request_of(&json!(["events"]));
    missing
        .as_object_mut()
        .ok_or("the body is an object")
        .must()
        .remove("schema_version");
    assert_eq!(
        parse_export_request(&missing).map_err(|problem| problem.code()),
        Err(ProblemCodeV1::InvalidRequest)
    );
    assert_eq!(
        parse_export_request(&json!([])).map_err(|problem| problem.code()),
        Err(ProblemCodeV1::InvalidRequest)
    );
}

/// A canonical decimal is `0` or digits without a leading zero, no larger
/// than its maximum.
#[test]
fn a_canonical_decimal_is_bounded() {
    assert_eq!(canonical_decimal("0", 1023), Some(0));
    assert_eq!(canonical_decimal("7", 1023), Some(7));
    assert_eq!(canonical_decimal("1023", 1023), Some(1023));
    assert_eq!(canonical_decimal("1024", 1023), None);
    for text in [
        "",
        "00",
        "01",
        "+1",
        "-1",
        "1a",
        " 1",
        "1 ",
        "99999999999999999999",
    ] {
        assert_eq!(canonical_decimal(text, u64::MAX), None, "{text:?}");
    }
    assert_eq!(
        canonical_decimal("18446744073709551615", u64::MAX),
        Some(u64::MAX)
    );
}

/// A cursor is `e1.<export>.<generation>.<index>` with canonical integers
/// within their maxima.
#[test]
fn a_cursor_is_parsed_and_rendered_exactly() {
    let export = EventId::new();
    let text = |generation: &str, index: &str| format!("e1.{export}.{generation}.{index}");
    assert_eq!(
        parse_cursor_text(&text("0", "0")),
        Some((
            export,
            SubjectExportCursorV1 {
                generation: 0,
                next_index: 0,
            }
        ))
    );
    assert_eq!(
        parse_cursor_text(&text("9007199254740991", "1023")),
        Some((
            export,
            SubjectExportCursorV1 {
                generation: 9_007_199_254_740_991,
                next_index: 1023,
            }
        ))
    );
    for rejected in [
        text("9007199254740992", "1"),
        text("0", "1024"),
        text("00", "1"),
        text("0", "01"),
        text("", "1"),
        text("0", ""),
        format!("e2.{export}.0.1"),
        format!("E1.{export}.0.1"),
        format!("e1.{export}.0"),
        format!("e1.{export}.0.1.1"),
        format!("e1.{}.0.1", export.to_string().to_lowercase()),
        "e1.x.0.1".to_owned(),
        String::new(),
    ] {
        assert_eq!(parse_cursor_text(&rejected), None, "{rejected}");
    }
    let cursor = SubjectExportCursorV1 {
        generation: 3,
        next_index: 5,
    };
    assert_eq!(export_cursor_text(export, cursor), text("3", "5"));
}

/// No query is no cursor; the only field is one `cursor` that parses.
#[test]
fn the_page_query_carries_only_a_cursor() {
    let export = EventId::new();
    let cursor = format!("cursor=e1.{export}.2.9");
    let parsed = |query: Option<&str>| parse_page_cursor(query).map_err(|problem| problem.code());
    assert_eq!(parsed(None), Ok(None));
    assert_eq!(parsed(Some("")), Ok(None));
    assert_eq!(
        parsed(Some(cursor.as_str())),
        Ok(Some((
            export,
            SubjectExportCursorV1 {
                generation: 2,
                next_index: 9,
            }
        )))
    );
    for rejected in [
        "cursor=".to_owned(),
        "cursor".to_owned(),
        "limit=1".to_owned(),
        format!("{cursor}&limit=1"),
        format!("limit=1&{cursor}"),
        format!("{cursor}&{cursor}"),
        format!("cursor=x{export}"),
    ] {
        assert_eq!(
            parsed(Some(rejected.as_str())),
            Err(ProblemCodeV1::InvalidRequest),
            "{rejected}"
        );
    }
}

/// The wire names of the member classes, states and lifecycles are the
/// contract's.
#[test]
fn the_wire_names_are_the_contract_values() {
    assert_eq!(
        [
            SubjectExportClassV1::ReproManifest,
            SubjectExportClassV1::Events,
            SubjectExportClassV1::Revisions,
            SubjectExportClassV1::Ensemble,
        ]
        .map(export_class_name_v1),
        ["repro-manifest", "events", "revisions", "ensemble"]
    );
    assert_eq!(
        [
            ArtifactRedactionStateV1::None,
            ArtifactRedactionStateV1::RedactedViews,
            ArtifactRedactionStateV1::StructuralOnly,
            ArtifactRedactionStateV1::EvidenceMissing,
        ]
        .map(export_state_name),
        [
            "none",
            "redacted-views",
            "structural-only",
            "evidence-missing"
        ]
    );
    assert_eq!(
        [
            SubjectExportLifecycleV1::Exported,
            SubjectExportLifecycleV1::Degraded,
        ]
        .map(export_lifecycle_name),
        ["exported", "degraded"]
    );
    assert_eq!(
        export_include_names(ExportIncludeV1 {
            events: false,
            revisions: true,
            ensemble: false,
        }),
        ["revisions"]
    );
    assert_eq!(
        export_include_names(ExportIncludeV1 {
            events: true,
            revisions: true,
            ensemble: false,
        }),
        ["events", "revisions"]
    );
    assert_eq!(
        export_include_names(ExportIncludeV1 {
            events: true,
            revisions: false,
            ensemble: false,
        }),
        ["events"]
    );
    assert_eq!(
        export_include_names(ExportIncludeV1 {
            events: true,
            revisions: false,
            ensemble: true,
        }),
        ["events", "ensemble"]
    );
}

fn record(epoch: u64, digest: [u8; 32]) -> GatewayModeBindingRecordV1 {
    GatewayModeBindingRecordV1::new(
        GatewayModeProfileRefV1::try_new("gateway-mode-local-v1", digest).must(),
        NonZeroU64::new(epoch).ok_or("a binding epoch").must(),
    )
}

fn local_record(epoch: u64) -> GatewayModeBindingRecordV1 {
    record(epoch, digest_bytes(LOCAL_DIGEST).ok_or("a digest").must())
}

fn item(
    index: u64,
    class: SubjectExportClassV1,
    content: Option<ExportMemberContentV1>,
    state: ArtifactRedactionStateV1,
    replay_claim: ErasureReplayClaimV1,
) -> SubjectExportMemberItemV1 {
    SubjectExportMemberItemV1 {
        index,
        class,
        member_ref: [u8::try_from(index).must() + 1; 32],
        content,
        state,
        replay_claim,
        hidden: false,
    }
}

fn content(seed: u8, byte_size: u64) -> ExportMemberContentV1 {
    ExportMemberContentV1 {
        digest: [seed; 32],
        byte_size,
    }
}

/// A degraded page of an export of both classes: its member without
/// evidence is withheld by its position in the page, its cursor continues
/// the export and its produced-under entries are the compiled bindings.
fn degraded_page() -> SubjectExportPageV1 {
    SubjectExportPageV1 {
        export_id: EventId::new(),
        claim: ExportClaimV3 {
            principal_id: [1; 16],
            actor_entity_id: EntityId::new(),
            include: ExportIncludeV1 {
                events: true,
                revisions: true,
                ensemble: false,
            },
            consent_ref: EventId::new(),
            consent_digest: [2; 32],
            mode_profile_digest: [3; 32],
            produced_under_epochs: Vec::new(),
            timelines: Vec::new(),
            revisions: Vec::new(),
            seal_id: None,
            series: ExportSeriesV1::first_volume(None),
        },
        series: SubjectExportSeriesV1 {
            series_id: EventId::from_ulid(ulid::Ulid::from_bytes([4; 16])),
            volume: 2,
            next_export_id: Some(EventId::from_ulid(ulid::Ulid::from_bytes([5; 16]))),
            more: true,
        },
        generation: 3,
        mode_profile: local_record(2),
        provenance_digest: [7; 32],
        manifest: ExportMemberContentV1 {
            digest: [8; 32],
            byte_size: 99,
        },
        replay_claim: ErasureReplayClaimV1::UnverifiableArtifactsMissing,
        lifecycle: SubjectExportLifecycleV1::Degraded,
        produced_under: vec![local_record(1), local_record(2)],
        member_count: 8,
        members: vec![
            item(
                4,
                SubjectExportClassV1::Events,
                None,
                ArtifactRedactionStateV1::EvidenceMissing,
                ErasureReplayClaimV1::UnverifiableArtifactsMissing,
            ),
            item(
                5,
                SubjectExportClassV1::Revisions,
                Some(content(9, 12)),
                ArtifactRedactionStateV1::StructuralOnly,
                ErasureReplayClaimV1::StructuralOnly,
            ),
        ],
        next: Some(SubjectExportCursorV1 {
            generation: 3,
            next_index: 6,
        }),
        signature: None,
    }
}

/// A member of a hidden Timeline is withheld as `unavailable`, not as
/// `deleted`.
#[test]
fn a_hidden_member_is_withheld_as_unavailable() {
    let mut page = degraded_page();
    page.members[0].hidden = true;
    let resource = export_resource(&page).ok_or("the page renders").must();
    assert_eq!(
        resource["availability"]["withheld"],
        json!([{"member": "/members/0/digest", "reason": "unavailable"}])
    );
}

/// A page renders as the `Export` resource: its withheld members by page
/// position, its state, claim, cursor and every digest in hex.
#[test]
fn a_degraded_page_renders_as_the_export_resource() {
    let page = degraded_page();
    let resource = export_resource(&page).ok_or("the page renders").must();
    let id = page.export_id.to_string();
    assert_eq!(
        resource["schema_id"],
        "urn:pigloros:gateway:v1:schema:export"
    );
    assert_eq!(resource["id"], id);
    assert_eq!(resource["generation"], 3);
    assert_eq!(
        resource["provenance"],
        json!({"digest": hex_of([7; 32]), "origin": "host-derived"})
    );
    assert_eq!(
        resource["mode_profile"],
        json!({
            "profile_kind": "gateway-mode-v1",
            "mode_profile_id": "gateway-mode-local-v1",
            "mode": "local",
            "mode_profile_digest": LOCAL_DIGEST,
            "binding_epoch": 2,
        })
    );
    assert_eq!(
        resource["execution_profile"],
        json!({"profile_kind": "epf1", "state": "unavailable", "reason": "not-installed"})
    );
    assert_eq!(
        resource["availability"],
        json!({
            "state": "partial",
            "withheld": [{"member": "/members/0/digest", "reason": "deleted"}],
        })
    );
    assert_eq!(resource["include"], json!(["events", "revisions"]));
    assert_eq!(resource["state"], "degraded");
    assert_eq!(
        resource["repro_manifest"],
        json!({
            "digest": hex_of([8; 32]),
            "byte_size": 99,
            "signature": "unsigned",
            "replay_claim": "unverifiable-artifacts-missing",
        })
    );
    assert_eq!(resource["member_count"], 8);
    assert_eq!(
        resource["series"],
        json!({
            "series_id": page.series.series_id.to_string(),
            "volume": 2,
            "next_export_id": page.series.next_export_id.map(|id| id.to_string()),
            "more": true,
        })
    );
    assert_eq!(resource["next_cursor"], format!("e1.{id}.3.6"));
    assert_eq!(resource["replay_claim"], "unverifiable-artifacts-missing");
    assert_eq!(
        resource["external_copy_disclosure"],
        "copies-outside-pigloros-cannot-be-recalled"
    );
    let produced = |epoch: u64| {
        json!({
            "mode_profile_id": "gateway-mode-local-v1",
            "mode_profile_digest": LOCAL_DIGEST,
            "binding_epoch": epoch,
        })
    };
    assert_eq!(
        resource["produced_under_mode_profiles"],
        json!([produced(1), produced(2)])
    );
    assert_eq!(
        resource["members"],
        json!([
            {
                "index": 4,
                "class": "events",
                "ref": hex_of([5; 32]),
                "media_type": "application/cbor",
                "digest": null,
                "byte_size": null,
                "state": "evidence-missing",
                "replay_claim": "unverifiable-artifacts-missing",
                "optionality": "required",
            },
            {
                "index": 5,
                "class": "revisions",
                "ref": hex_of([6; 32]),
                "media_type": "application/cbor",
                "digest": hex_of([9; 32]),
                "byte_size": 12,
                "state": "structural-only",
                "replay_claim": "structural-only",
                "optionality": "required",
            },
        ])
    );
}

/// A signed page carries the signature beside its `signed` state.
#[test]
fn a_signed_page_renders_its_manifest_signature() {
    let mut page = degraded_page();
    page.signature = Some(SubjectExportSignatureV1 {
        identity: KeyIdentityV1 {
            owner_id: OwnerIdV1::from_static("piglor-gateway"),
            role: KeyRoleV1::ExportManifestSigning,
            epoch: 4,
        },
        public_key: [0x0a; 32],
        signature: [0xf1; 64],
    });
    let resource = export_resource(&page).ok_or("the page renders").must();
    assert_eq!(resource["repro_manifest"]["signature"], "signed");
    assert_eq!(
        resource["manifest_signature"],
        json!({
            "algorithm": "ed25519",
            "owner": "piglor-gateway",
            "role": 11,
            "epoch": 4,
            "public_key": "0a".repeat(32),
            "signature": "f1".repeat(64),
        })
    );
    assert_eq!(
        export_resource(&degraded_page())
            .and_then(|unsigned| unsigned.get("manifest_signature").cloned()),
        None
    );
}

/// The last page has no cursor, an export without a withheld member is
/// available, and a binding of no compiled profile cannot be rendered.
#[test]
fn a_last_page_has_no_cursor_and_an_unknown_binding_is_refused() {
    let mut page = degraded_page();
    page.next = None;
    page.members.remove(0);
    page.lifecycle = SubjectExportLifecycleV1::Exported;
    let resource = export_resource(&page).ok_or("the page renders").must();
    assert_eq!(resource["next_cursor"], Value::Null);
    assert_eq!(resource["state"], "exported");
    assert_eq!(
        resource["availability"],
        json!({"state": "available", "withheld": []})
    );
    let mut unknown_mode = page.clone();
    unknown_mode.mode_profile = record(1, [0; 32]);
    assert_eq!(export_resource(&unknown_mode), None);
    let mut unknown_produced = page;
    unknown_produced.produced_under = vec![local_record(1), record(2, [0; 32])];
    assert_eq!(export_resource(&unknown_produced), None);
}

/// The withheld entries name each member without evidence by its position
/// in the page, not by its index in the export.
#[test]
fn withheld_members_are_named_by_page_position() {
    let missing = |index| {
        item(
            index,
            SubjectExportClassV1::Events,
            None,
            ArtifactRedactionStateV1::EvidenceMissing,
            ErasureReplayClaimV1::UnverifiableArtifactsMissing,
        )
    };
    let present = item(
        1,
        SubjectExportClassV1::Events,
        Some(content(1, 1)),
        ArtifactRedactionStateV1::None,
        ErasureReplayClaimV1::Exact,
    );
    assert_eq!(
        export_withheld(&[present, missing(2), present, missing(4)]),
        [
            json!({"member": "/members/1/digest", "reason": "deleted"}),
            json!({"member": "/members/3/digest", "reason": "deleted"}),
        ]
    );
    assert!(export_withheld(&[present]).is_empty());
}

/// An export is admitted, retried byte for byte, read, paged and delivered
/// over HTTP on the production composition.
#[tokio::test]
async fn an_export_is_admitted_retried_read_and_delivered() {
    let directory = tempfile::tempdir().must();
    let served = served(&directory).await;
    owned_root(&served.gateway).await;
    let body = request_of(&json!(["events"]));
    let before = commits(&served.gateway);
    let created = create(&served.app, "k-1", &body).await;
    assert_eq!(created.status, StatusCode::ACCEPTED);
    assert_commits(&served.gateway, "/v1/me/exports", before);
    assert_eq!(created.headers[header::CACHE_CONTROL], "no-store");
    let id = export_id_of(&created);
    let receipt = created.json();
    assert_eq!(
        receipt["schema_id"],
        "urn:pigloros:gateway:v1:schema:admission-receipt"
    );
    assert_eq!(receipt["operation_id"], id);
    assert_eq!(receipt["state"], "admitted");
    assert_eq!(receipt["operation_url"], format!("/v1/me/exports/{id}"));
    assert_eq!(
        receipt["idempotency_key_digest"],
        hex_of(*blake3::hash(b"k-1").as_bytes())
    );
    assert_eq!(receipt["bound_inputs"]["mode_profile"], LOCAL_DIGEST);
    assert_eq!(
        receipt["bound_inputs"]
            .as_object()
            .map(serde_json::Map::len),
        Some(3)
    );
    let retried = create(&served.app, "k-1", &body).await;
    assert_eq!(retried.status, StatusCode::ACCEPTED);
    assert_eq!(retried.body, created.body);

    let page = get(&served.app, &format!("/v1/me/exports/{id}")).await;
    assert_eq!(page.status, StatusCode::OK);
    assert_eq!(page.headers[header::CACHE_CONTROL], "no-store");
    let page = page.json();
    assert_eq!(page["id"], id);
    assert_eq!(page["generation"], 0);
    assert_eq!(page["state"], "exported");
    assert_eq!(page["include"], json!(["events"]));
    assert_eq!(page["member_count"], 2);
    assert_eq!(page["next_cursor"], Value::Null);
    assert_eq!(page["replay_claim"], "exact");
    assert_eq!(page["produced_under_mode_profiles"], json!([]));
    assert_eq!(page["mode_profile"]["mode_profile_digest"], LOCAL_DIGEST);
    assert_eq!(page["availability"]["state"], "available");
    let members = page["members"].as_array().ok_or("members").must();
    assert_eq!(members.len(), 2);
    assert_eq!(
        (members[0]["index"].clone(), members[0]["class"].clone()),
        (json!(0), json!("repro-manifest"))
    );
    assert_eq!(
        (members[1]["index"].clone(), members[1]["class"].clone()),
        (json!(1), json!("events"))
    );
    assert_eq!(page["repro_manifest"]["digest"], members[0]["digest"]);
    assert_eq!(page["repro_manifest"]["byte_size"], members[0]["byte_size"]);
    for (index, member) in members.iter().enumerate() {
        assert_eq!(member["state"], "none");
        assert_eq!(member["replay_claim"], "exact");
        let delivered = get(&served.app, &format!("/v1/me/exports/{id}/members/{index}")).await;
        assert_eq!(delivered.status, StatusCode::OK);
        assert_eq!(delivered.headers[header::CONTENT_TYPE], "application/cbor");
        assert_eq!(delivered.headers[header::CACHE_CONTROL], "no-store");
        let digest = if index == 0 {
            export_manifest_digest_v3(&delivered.body)
        } else {
            export_member_digest_v1(&delivered.body)
        };
        assert_eq!(member["digest"], hex_of(digest));
        assert_eq!(member["byte_size"], delivered.body.len());
    }

    let second = get(
        &served.app,
        &format!("/v1/me/exports/{id}?cursor=e1.{id}.0.1"),
    )
    .await;
    assert_eq!(second.status, StatusCode::OK);
    let second = second.json();
    assert_eq!(second["members"].as_array().map(Vec::len), Some(1));
    assert_eq!(second["members"][0]["index"], 1);
    assert_eq!(second["next_cursor"], Value::Null);
    finish(&served).await;
    drop(served);
}

/// The bytes that mark the values of the resident rows, notes and files.
const RESIDENT_MARKS: [u8; 6] = [0x5A, 0xA1, 0xB2, 0xC3, 0xD4, 0xE5];

/// Write a marked row and note to the store at `path`, and marked key files
/// beside it.
fn write_resident_records(directory: &tempfile::TempDir, path: &str) {
    for name in ["resident-keys.v1", "resident-keys.v1.copy"] {
        std::fs::write(directory.path().join(name), [0x5A; 64]).must();
    }
    let marked = |byte| EntityId::from_ulid(ulid::Ulid::from_bytes([byte; 16]));
    let mut store = SqliteStore::open(path).must();
    store
        .assign_resident_key(
            [0xA1; 16],
            ResidentKeyAssignmentV1::PersonSpeech {
                room: marked(0xB2),
                person: marked(0xC3),
            },
            false,
            pos_core::WallTime::from_micros(0),
        )
        .must();
    store
        .note_resident_key_file(
            ResidentHolderV1::Gateway,
            &ResidentFileNoteV1 {
                file: ResidentNotedFileV1 {
                    file_id: [0xD4; 16],
                    number: NonZeroU64::new(7),
                },
                logged_erasures: vec![ResidentLoggedErasureV1 {
                    request: ErasureReferenceV1::from_digest([0xE5; 32]),
                    person: marked(0xC3),
                    time: WallTime::from_micros(7),
                }],
                logged_grants: Vec::new(),
            },
        )
        .must();
}

/// `output` holds no marked value as bytes, as a CBOR or JSON list of
/// numbers, as hex or as a ULID.
fn assert_shows_no_resident_record(output: &[u8]) {
    for byte in RESIDENT_MARKS {
        let forms = [
            vec![byte; 16],
            [0x18, byte].repeat(16),
            vec![byte.to_string(); 16].join(",").into_bytes(),
            format!("{byte:02x}").repeat(16).into_bytes(),
            ulid::Ulid::from_bytes([byte; 16]).to_string().into_bytes(),
        ];
        for form in forms {
            assert!(
                !output.windows(form.len()).any(|window| window == form),
                "{byte:#x}"
            );
        }
    }
}

/// No page or member of a Subject Export shows a row or note of the resident
/// key store, or a key file beside the store.
#[tokio::test]
async fn an_export_shows_nothing_of_the_resident_key_store() {
    let directory = tempfile::tempdir().must();
    write_resident_records(&directory, &store_path(&directory).must());
    let served = served(&directory).await;
    owned_root(&served.gateway).await;
    let body = request_of(&json!(["events"]));
    let created = create(&served.app, "k-resident", &body).await;
    assert_eq!(created.status, StatusCode::ACCEPTED);
    let id = export_id_of(&created);
    let page = get(&served.app, &format!("/v1/me/exports/{id}")).await;
    assert_eq!(page.status, StatusCode::OK);
    assert_shows_no_resident_record(&created.body);
    assert_shows_no_resident_record(&page.body);
    let count = page.json()["member_count"].as_u64().unwrap_or_default();
    assert!(count >= 2);
    for index in 0..count {
        let delivered = get(&served.app, &format!("/v1/me/exports/{id}/members/{index}")).await;
        assert_eq!(delivered.status, StatusCode::OK);
        assert_shows_no_resident_record(&delivered.body);
    }
    finish(&served).await;
    drop(served);
}

/// A cursor of another export is refused before the authority decision, so a
/// Principal without the grant gets the `400`, while a cursor of its own
/// export reaches the decision and is `403`.
#[tokio::test]
async fn a_foreign_cursor_is_refused_before_the_authority_decision() {
    let directory = tempfile::tempdir().must();
    let served = served_with(
        &directory,
        &["timeline"],
        true,
        &[
            GatewayOperationV1::CREATE_TIMELINE,
            GatewayOperationV1::READ_SESSION,
        ],
    )
    .await;
    let foreign = get(
        &served.app,
        &format!("/v1/me/exports/{UNKNOWN_EXPORT}?cursor=e1.{EXPORTS_OTHER}.0.1"),
    )
    .await;
    assert_eq!(
        (foreign.status, foreign.code()),
        (StatusCode::BAD_REQUEST, json!("invalid-request"))
    );
    let own = get(
        &served.app,
        &format!("/v1/me/exports/{UNKNOWN_EXPORT}?cursor=e1.{UNKNOWN_EXPORT}.0.1"),
    )
    .await;
    assert_eq!(
        (own.status, own.code()),
        (StatusCode::FORBIDDEN, json!("unauthorized"))
    );
    finish(&served).await;
    drop(served);
}

/// A stale or foreign cursor and every malformed path or query are refused
/// as the contract states.
#[tokio::test]
async fn a_cursor_or_path_outside_the_contract_is_refused() {
    let directory = tempfile::tempdir().must();
    let served = served(&directory).await;
    owned_root(&served.gateway).await;
    let created = create(&served.app, "k-1", &request_of(&json!(["events"]))).await;
    let id = export_id_of(&created);
    let page = |query: String| {
        let app = served.app.clone();
        let uri = format!("/v1/me/exports/{id}{query}");
        async move { get(&app, &uri).await }
    };
    let stale = page(format!("?cursor=e1.{id}.1.1")).await;
    assert_eq!(
        (stale.status, stale.code()),
        (StatusCode::CONFLICT, json!("append-conflict"))
    );
    let beyond = page(format!("?cursor=e1.{id}.0.2")).await;
    assert_eq!(
        (beyond.status, beyond.code()),
        (StatusCode::BAD_REQUEST, json!("invalid-request"))
    );
    let foreign = page(format!("?cursor=e1.{UNKNOWN_EXPORT}.0.1")).await;
    assert_eq!(
        (foreign.status, foreign.code()),
        (StatusCode::BAD_REQUEST, json!("invalid-request"))
    );
    for query in [
        "?limit=1",
        "?cursor=",
        "?cursor=e1.x.0.1",
        "?cursor=e1.0.0.1",
    ] {
        let refused = page(query.to_owned()).await;
        assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{query}");
    }
    for uri in [
        "/v1/me/exports/not-a-ulid".to_owned(),
        "/v1/me/exports/not-a-ulid/members/0".to_owned(),
        format!("/v1/me/exports/{id}/members/abc"),
        format!("/v1/me/exports/{id}/members/01"),
        format!("/v1/me/exports/{id}/members/-1"),
        format!("/v1/me/exports/{id}/members/1024"),
    ] {
        let refused = get(&served.app, &uri).await;
        assert_eq!(
            (refused.status, refused.code()),
            (StatusCode::BAD_REQUEST, json!("invalid-request")),
            "{uri}"
        );
    }
    let unknown = get(&served.app, &format!("/v1/me/exports/{UNKNOWN_EXPORT}")).await;
    assert_eq!(
        (unknown.status, unknown.code()),
        (StatusCode::NOT_FOUND, json!("not-found-or-unavailable"))
    );
    for uri in [
        format!("/v1/me/exports/{UNKNOWN_EXPORT}/members/0"),
        format!("/v1/me/exports/{id}/members/2"),
        format!("/v1/me/exports/{id}/members/1023"),
    ] {
        let missing = get(&served.app, &uri).await;
        assert_eq!(
            (missing.status, missing.code()),
            (StatusCode::NOT_FOUND, json!("not-found-or-unavailable")),
            "{uri}"
        );
    }
    let unauthenticated = call(
        &served.app,
        "GET",
        &format!("/v1/me/exports/{id}"),
        None,
        None,
        false,
    )
    .await;
    assert_eq!(unauthenticated.status, StatusCode::UNAUTHORIZED);
    finish(&served).await;
    drop(served);
}

/// A create body outside the schema is refused before the authority
/// decision, and a key reused for another request is a conflict.
#[tokio::test]
async fn a_create_request_outside_the_contract_is_refused() {
    let directory = tempfile::tempdir().must();
    let served = served(&directory).await;
    owned_root(&served.gateway).await;
    let events = request_of(&json!(["events"]));
    let mut unacknowledged = events.clone();
    unacknowledged["external_copy_acknowledged"] = json!(false);
    let mut other_version = events.clone();
    other_version["schema_version"] = json!(2);
    for (key, body, status, code) in [
        ("k-1", &unacknowledged, 400, "invalid-request"),
        ("k-1", &other_version, 400, "unsupported-version"),
        (
            "k-1",
            &request_of(&json!(["trace"])),
            400,
            "invalid-request",
        ),
    ] {
        let refused = create(&served.app, key, body).await;
        assert_eq!(refused.status.as_u16(), status, "{body}");
        assert_eq!(refused.code(), code, "{body}");
    }
    let malformed = call(
        &served.app,
        "POST",
        EXPORTS,
        Some("k-1"),
        Some("{".to_owned()),
        true,
    )
    .await;
    assert_eq!(malformed.status, StatusCode::BAD_REQUEST);
    let keyless = call(
        &served.app,
        "POST",
        EXPORTS,
        None,
        Some(events.to_string()),
        true,
    )
    .await;
    assert_eq!(
        (keyless.status, keyless.code()),
        (StatusCode::BAD_REQUEST, json!("invalid-request"))
    );
    let created = create(&served.app, "k-1", &events).await;
    assert_eq!(created.status, StatusCode::ACCEPTED);
    let conflict = create(&served.app, "k-1", &request_of(&json!(["revisions"]))).await;
    assert_eq!(
        (conflict.status, conflict.code()),
        (StatusCode::CONFLICT, json!("idempotency-conflict"))
    );
    let revisions = create(&served.app, "k-2", &request_of(&json!(["revisions"]))).await;
    assert_eq!(revisions.status, StatusCode::ACCEPTED);
    finish(&served).await;
    drop(served);
}

/// A consent that does not govern `export.create`, one without
/// `export_permitted` and a Principal without the grant are refused.
#[tokio::test]
async fn a_create_request_needs_its_grant_and_its_consent() {
    let body = request_of(&json!(["events"]));
    let cases: [(&[&str], bool, &[GatewayOperationV1], &str); 3] = [
        (&["timeline"], true, &EXPORT_GRANTS, "consent-invalid"),
        (&["export"], false, &EXPORT_GRANTS, "consent-invalid"),
        (
            &["timeline"],
            true,
            &[
                GatewayOperationV1::CREATE_TIMELINE,
                GatewayOperationV1::READ_SESSION,
            ],
            "unauthorized",
        ),
    ];
    for (categories, permitted, grants, code) in cases {
        let directory = tempfile::tempdir().must();
        let served = served_with(&directory, categories, permitted, grants).await;
        let refused = create(&served.app, "k-1", &body).await;
        assert_eq!(
            (refused.status, refused.code()),
            (StatusCode::FORBIDDEN, json!(code)),
            "{categories:?} {permitted}"
        );
        finish(&served).await;
        drop(served);
    }
}

/// A revoked consent stops creation and delivery and leaves the status read
/// answered.
#[tokio::test]
async fn a_revoked_consent_stops_creation_and_delivery_not_the_status() {
    let directory = tempfile::tempdir().must();
    let served = served(&directory).await;
    owned_root(&served.gateway).await;
    let created = create(&served.app, "k-1", &request_of(&json!(["events"]))).await;
    let id = export_id_of(&created);
    let revoked = call(
        &served.app,
        "POST",
        "/v1/me/consent-revocations",
        Some("revoke"),
        Some(json!({"consent_ref": served.consent}).to_string()),
        true,
    )
    .await;
    assert_eq!(revoked.status, StatusCode::CREATED);
    let fresh = create(&served.app, "k-2", &request_of(&json!(["events"]))).await;
    assert_eq!(
        (fresh.status, fresh.code()),
        (StatusCode::FORBIDDEN, json!("revoked"))
    );
    let status = get(&served.app, &format!("/v1/me/exports/{id}")).await;
    assert_eq!(status.status, StatusCode::OK);
    let member = get(&served.app, &format!("/v1/me/exports/{id}/members/1")).await;
    assert_eq!(
        (member.status, member.code()),
        (StatusCode::FORBIDDEN, json!("revoked"))
    );
    finish(&served).await;
    drop(served);
}

/// While another build holds the store-wide slot, every route answers the
/// retryable `429` without `Retry-After`, and an exact retry builds nothing.
#[tokio::test]
async fn a_busy_build_slot_is_a_retryable_429() {
    let directory = tempfile::tempdir().must();
    let served = served(&directory).await;
    owned_root(&served.gateway).await;
    let body = request_of(&json!(["events"]));
    let created = create(&served.app, "k-1", &body).await;
    let id = export_id_of(&created);
    let slot = ExportBuildSlotV1::take_export_build_slot(&served.gateway.subject_exports.building)
        .ok_or("the slot is free")
        .must();
    let busy = [
        create(&served.app, "k-2", &body).await,
        get(&served.app, &format!("/v1/me/exports/{id}")).await,
        get(&served.app, &format!("/v1/me/exports/{id}/members/1")).await,
    ];
    for reply in &busy {
        assert_eq!(reply.status, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(reply.code(), "resource-limit-exceeded");
        assert_eq!(reply.json()["retryable"], true);
        assert!(!reply.headers.contains_key(header::RETRY_AFTER));
    }
    let retried = create(&served.app, "k-1", &body).await;
    assert_eq!(retried.body, created.body);
    drop(slot);
    assert_eq!(
        get(&served.app, &format!("/v1/me/exports/{id}"))
            .await
            .status,
        StatusCode::OK
    );
    finish(&served).await;
    drop(served);
}

/// A passed build deadline is the retryable `504`.
#[tokio::test]
async fn a_passed_build_deadline_is_a_retryable_504() {
    let directory = tempfile::tempdir().must();
    let served = served(&directory).await;
    owned_root(&served.gateway).await;
    let late = limited(
        &served,
        ExportLimitsV1 {
            build_budget: Duration::ZERO,
            ..ExportLimitsV1::SERVED
        },
    );
    let timed_out = create(&late, "k-1", &request_of(&json!(["events"]))).await;
    assert_eq!(
        (timed_out.status, timed_out.code()),
        (
            StatusCode::GATEWAY_TIMEOUT,
            json!("temporarily-unavailable")
        )
    );
    assert_eq!(timed_out.json()["retryable"], true);
    drop(late);
    finish(&served).await;
    drop(served);
}

/// A router over the served Gateway with `limits` as its export limits.
fn limited(served: &ServedRoutes, limits: ExportLimitsV1) -> Router {
    let gateway = served
        .gateway
        .clone()
        .with_subject_export_limits_for_test(limits);
    router(AppState {
        gateway,
        ledger_view: LedgerView::default(),
        ledger_write: LedgerWriteMode::Disabled,
    })
}

/// A create body that continues the volume `previous`.
fn continued(include: &Value, previous: &str) -> Value {
    let mut body = request_of(include);
    body["continue_from"] = json!(previous);
    body
}

/// A bound ends a volume and `continue_from` makes the next one; the page
/// names the place of each volume in its series, and a request that cannot
/// continue the named volume is answered with its problem.
#[tokio::test]
async fn a_large_export_is_continued_volume_by_volume_over_http() {
    let directory = tempfile::tempdir().must();
    let served = served(&directory).await;
    owned_root(&served.gateway).await;
    owned_root(&served.gateway).await;
    let small = limited(
        &served,
        ExportLimitsV1 {
            data_members: 1,
            ..ExportLimitsV1::SERVED
        },
    );
    let events = json!(["events"]);
    let (first, page) = exported(&small, "k-1", &events).await;
    assert_eq!(
        page["series"],
        json!({"series_id": first, "volume": 1, "next_export_id": null, "more": true})
    );

    let problem = |reply: Reply| (reply.status, reply.code());
    let unknown = continued(&events, &EventId::new().to_string());
    assert_eq!(
        problem(create(&small, "k-x", &unknown).await),
        (StatusCode::NOT_FOUND, json!("not-found-or-unavailable"))
    );
    let other = continued(&json!(["events", "revisions"]), &first);
    assert_eq!(
        problem(create(&small, "k-x", &other).await),
        (StatusCode::BAD_REQUEST, json!("invalid-request"))
    );
    let used = continued(&events, &first);
    assert_eq!(
        problem(create(&small, "k-1", &used).await),
        (StatusCode::CONFLICT, json!("idempotency-conflict"))
    );

    let next = create(&small, "k-2", &used).await;
    assert_eq!(next.status, StatusCode::ACCEPTED);
    let second = export_id_of(&next);
    assert_eq!(create(&small, "k-2", &used).await.body, next.body);
    assert_eq!(
        problem(create(&small, "k-3", &used).await),
        (StatusCode::CONFLICT, json!("idempotency-conflict"))
    );
    assert_eq!(
        problem(create(&small, "k-2", &request_of(&events)).await),
        (StatusCode::CONFLICT, json!("idempotency-conflict"))
    );
    let last = continued(&events, &second);
    assert_eq!(
        problem(create(&small, "k-4", &last).await),
        (StatusCode::BAD_REQUEST, json!("invalid-request"))
    );

    let first_page = get(&small, &format!("/v1/me/exports/{first}")).await;
    assert_eq!(first_page.json()["series"]["next_export_id"], second);
    let second_page = get(&small, &format!("/v1/me/exports/{second}")).await;
    assert_eq!(
        second_page.json()["series"],
        json!({"series_id": first, "volume": 2, "next_export_id": null, "more": false})
    );
    drop(small);
    finish(&served).await;
    drop(served);
}

/// The export of an actor that owns nothing is its manifest alone, of the
/// length the conformance fixtures capture.
#[tokio::test]
async fn an_empty_export_is_a_manifest_of_84_bytes() {
    let directory = tempfile::tempdir().must();
    let served = served(&directory).await;
    let (_, page) = exported(&served.app, "k-1", &json!(["events"])).await;
    assert_eq!(page["member_count"], 1);
    assert_eq!(page["repro_manifest"]["byte_size"], 84);
    assert_eq!(page["series"]["more"], false);
    finish(&served).await;
    drop(served);
}

/// The served limits the contract states are the Gateway's own constants.
#[test]
fn the_contract_limits_are_the_gateway_constants() {
    let path = format!(
        "{}/../../contracts/gateway/v1/openapi.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let contract: Value = serde_json::from_str(&std::fs::read_to_string(path).must()).must();
    let limit = |name: &str| contract["x-pigloros-limits"][name]["value"].clone();
    let served = ExportLimitsV1::SERVED;
    assert_eq!(limit("export_members"), served.data_members + 2);
    assert_eq!(limit("export_bytes"), served.bytes);
    assert_eq!(limit("export_member_bytes"), MAX_EXPORT_MEMBER_BYTES_V1);
    assert_eq!(limit("export_read_bytes"), served.read_bytes);
    assert_eq!(limit("export_mode_profiles"), served.mode_profiles);
    assert_eq!(limit("exports_per_store"), served.exports);
    assert_eq!(limit("exports_per_minute"), served.per_minute);
    assert_eq!(limit("export_builds_in_flight"), 1);
    assert_eq!(served.build_budget, Duration::from_secs(8));
    assert_eq!(MAX_MEMBER_INDEX + 1, 1024);
    assert_eq!(limit("export_members"), MAX_MEMBER_INDEX + 1);
}

/// The three grants are the operations the contract names, keyed by their
/// own resources; only the status read is consent-exempt.
#[test]
fn the_export_grants_are_keyed_and_only_the_status_is_exempt() {
    let grants = [
        (
            GatewayOperationV1::CREATE_EXPORT,
            "export.create",
            "export",
            "create",
            "operation",
        ),
        (
            GatewayOperationV1::READ_EXPORT,
            "export.read",
            "export.status",
            "read",
            "read",
        ),
        (
            GatewayOperationV1::READ_EXPORT_MEMBER,
            "export.member.read",
            "export.member",
            "read",
            "read",
        ),
    ];
    for (operation, name, resource, action, purpose) in grants {
        assert_eq!(
            (
                operation.name(),
                operation.resource(),
                operation.action(),
                operation.purpose()
            ),
            (name, resource, action, purpose)
        );
        assert!(GatewayOperationV1::ALL.contains(&operation), "{name}");
    }
    assert!(!GatewayOperationV1::CREATE_EXPORT.consent_exempt());
    assert!(GatewayOperationV1::READ_EXPORT.consent_exempt());
    assert!(!GatewayOperationV1::READ_EXPORT_MEMBER.consent_exempt());
}

/// Record the fixture actor's results root with its counterfactual records.
async fn counterfactual_root(gateway: &Gateway) -> TimelineId {
    let actor = actor().must();
    gateway
        .store
        .subject_export_command(move |host| {
            let root = recorded_results_root(host, actor);
            seed_records(host, root);
            Ok(root)
        })
        .await
        .must()
        .must()
}

/// Create an export of `include` under `key` and read its first page.
async fn exported(app: &Router, key: &str, include: &Value) -> (String, Value) {
    let created = create(app, key, &request_of(include)).await;
    assert_eq!(created.status, StatusCode::ACCEPTED);
    let id = export_id_of(&created);
    let page = get(app, &format!("/v1/me/exports/{id}")).await;
    assert_eq!(page.status, StatusCode::OK);
    (id, page.json())
}

fn classes_of(page: &Value) -> Vec<Value> {
    page["members"]
        .as_array()
        .ok_or("members")
        .must()
        .iter()
        .map(|member| member["class"].clone())
        .collect()
}

#[tokio::test]
async fn an_ensemble_export_is_admitted_retried_read_and_delivered() {
    let directory = tempfile::tempdir().must();
    let served = served(&directory).await;
    owned_root(&served.gateway).await;
    let root = counterfactual_root(&served.gateway).await;
    let include = json!(["events", "ensemble"]);
    let created = create(&served.app, "k-1", &request_of(&include)).await;
    assert_eq!(created.status, StatusCode::ACCEPTED);
    let retried = create(&served.app, "k-1", &request_of(&include)).await;
    assert_eq!(retried.status, StatusCode::ACCEPTED);
    assert_eq!(retried.body, created.body);

    let id = export_id_of(&created);
    let page = get(&served.app, &format!("/v1/me/exports/{id}"))
        .await
        .json();
    assert_eq!(page["include"], include);
    assert_eq!(page["state"], "exported");
    assert_eq!(page["replay_claim"], "exact");
    assert_eq!(page["member_count"], 3);
    assert_eq!(
        classes_of(&page),
        [json!("repro-manifest"), json!("events"), json!("ensemble")]
    );
    let delivered = get(&served.app, &format!("/v1/me/exports/{id}/members/2")).await;
    assert_eq!(delivered.status, StatusCode::OK);
    assert_eq!(delivered.headers[header::CONTENT_TYPE], "application/cbor");
    let member = &page["members"][2];
    assert_eq!(member["state"], "none");
    assert_eq!(
        member["digest"],
        hex_of(export_member_digest_v1(&delivered.body))
    );
    assert_eq!(member["byte_size"], delivered.body.len());
    let decoded = decode_export_ensemble_member_v1(&delivered.body, actor().must())
        .map_err(|error| error.to_string())
        .must();
    assert_eq!((decoded.timeline_id, decoded.rows.len()), (root, 3));
    finish(&served).await;
    drop(served);
}

#[tokio::test]
async fn an_ensemble_export_without_a_results_root_is_only_the_manifest() {
    let directory = tempfile::tempdir().must();
    let served = served(&directory).await;
    owned_root(&served.gateway).await;
    let (_, page) = exported(&served.app, "k-1", &json!(["ensemble"])).await;
    assert_eq!(page["include"], json!(["ensemble"]));
    assert_eq!(page["state"], "exported");
    assert_eq!(page["replay_claim"], "exact");
    assert_eq!(classes_of(&page), [json!("repro-manifest")]);
    finish(&served).await;
    drop(served);
}

#[tokio::test]
async fn a_frozen_results_root_degrades_the_ensemble_member_over_http() {
    let directory = tempfile::tempdir().must();
    let served = served(&directory).await;
    let root = counterfactual_root(&served.gateway).await;
    let (id, _) = exported(&served.app, "k-1", &json!(["ensemble"])).await;
    let frozen = served
        .gateway
        .store
        .run_on_host(move |host| host.freeze_timeline_for_test(root))
        .await;
    assert!(matches!(frozen, Ok(Some(()))));

    let page = get(&served.app, &format!("/v1/me/exports/{id}"))
        .await
        .json();
    let (later, pinned) = exported(&served.app, "k-2", &json!(["ensemble"])).await;
    assert_eq!(page["state"], "degraded");
    for (export, read) in [(id, page), (later, pinned)] {
        assert_eq!(read["members"][1]["state"], "evidence-missing");
        assert_eq!(
            read["availability"]["withheld"],
            json!([{"member": "/members/1/digest", "reason": "deleted"}])
        );
        let member = get(&served.app, &format!("/v1/me/exports/{export}/members/1")).await;
        assert_eq!(
            (member.status, member.code()),
            (StatusCode::FORBIDDEN, json!("deleted"))
        );
    }
    finish(&served).await;
    drop(served);
}

/// Enroll the fixture actor's results root in the store at `path`, as the
/// offline writer.
fn enrolled_results_root(path: &str) {
    let mut store = SqliteStore::open(path).must();
    attach_offline_writer_v1(&mut store)
        .map_err(|error| format!("{error:?}"))
        .must();
    store
        .bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open()))
        .must();
    enroll_results_root(&mut store, actor().must());
}

#[tokio::test]
async fn a_hidden_results_root_is_withheld_as_unavailable_over_http() {
    let directory = tempfile::tempdir().must();
    let served = served_over(
        &directory,
        &provision(&["export"], true, &EXPORT_GRANTS),
        (GatewayHostStoreV1::OwnTracks, enrolled_results_root),
    )
    .await;
    let acting = actor().must();
    let root = export_results_root(acting);
    served
        .gateway
        .store
        .subject_export_command(move |host| {
            seed_records(host, root);
            Ok(())
        })
        .await
        .must()
        .must();
    let (id, _) = exported(&served.app, "k-1", &json!(["ensemble"])).await;
    served
        .gateway
        .store
        .subject_export_command(move |host| {
            admit_geography(host, root, acting);
            Ok(())
        })
        .await
        .must()
        .must();

    let page = get(&served.app, &format!("/v1/me/exports/{id}"))
        .await
        .json();
    let (later, pinned) = exported(&served.app, "k-2", &json!(["ensemble"])).await;
    assert_eq!(page["state"], "degraded");
    for (export, read) in [(id, page), (later, pinned)] {
        assert_eq!(
            read["availability"]["withheld"],
            json!([{"member": "/members/1/digest", "reason": "unavailable"}])
        );
        let member = get(&served.app, &format!("/v1/me/exports/{export}/members/1")).await;
        assert_eq!(
            (member.status, member.code()),
            (StatusCode::NOT_FOUND, json!("not-found-or-unavailable"))
        );
    }
    finish(&served).await;
    drop(served);
}

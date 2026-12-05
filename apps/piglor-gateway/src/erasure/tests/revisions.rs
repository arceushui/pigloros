//! The Gateway part of the revision erasure: a
//! served `requestErasure` deletes the subject's Preference and
//! `OptionSpec` revisions, and the reads, the retries and a Decision
//! Preview answer as the contract states, in every serve mode.

use super::*;
use crate::decision_preview::route::tests::body_of;
use crate::decision_preview::tests::seam;
use crate::executor::decision_preview::tests::{entity, seeded, ACTOR as PREVIEW_ACTOR};
use crate::local_principal::{LocalConsentDraftV1, LocalConsentGrantDraftV1};

const PREFERENCES: &str = "/v1/preferences";
const OPTION_SPECS: &str = "/v1/option-specs";

/// The erasure operations, Timeline creation and both revision families.
const REVISIONS: [GatewayOperationV1; 8] = [
    GatewayOperationV1::CREATE_TIMELINE,
    GatewayOperationV1::READ_EVENTS,
    GatewayOperationV1::REQUEST_ERASURE,
    GatewayOperationV1::READ_ERASURE,
    GatewayOperationV1::CREATE_PREFERENCE,
    GatewayOperationV1::READ_PREFERENCE,
    GatewayOperationV1::CREATE_OPTION_SPEC,
    GatewayOperationV1::READ_OPTION_SPEC,
];

fn preference_body(dimension: &str, weight_micro: i64) -> Value {
    json!({
        "schema_version": 1,
        "weights": [{"dimension": dimension, "weight_micro": weight_micro}],
    })
}

fn option_spec_body() -> Value {
    json!({
        "schema_version": 1,
        "options": [
            {"key": "coast", "label": "An option", "tags": []},
            {"key": "city", "label": "An option", "tags": []},
        ],
    })
}

/// Create a revision as `actor` under `key`: its read path.
async fn create(
    served: &Served,
    actor: EntityId,
    (collection, key): (&str, &str),
    body: &Value,
) -> TestResult<String> {
    let answer = served
        .send("POST", collection, actor, Some(key), Some(body.clone()))
        .await?;
    assert_eq!(answer.status, StatusCode::CREATED);
    let created = answer.json()?;
    let id = created["id"].as_str().ok_or("no revision id")?;
    Ok(format!(
        "{collection}/{id}/revisions/{}",
        created["revision"]
    ))
}

/// The status of reading `uri` as `actor`.
async fn read_status(served: &Served, actor: EntityId, uri: &str) -> TestResult<StatusCode> {
    Ok(served.send("GET", uri, actor, None, None).await?.status)
}

/// The `(required, positive)` counts of the acknowledgement class `name`.
fn class_counts(projection: &Value, name: &str) -> TestResult<(u64, u64)> {
    let classes = projection["acknowledgements"]["classes"]
        .as_array()
        .ok_or("no classes")?;
    let class = classes
        .iter()
        .find(|class| class["class"] == name)
        .ok_or("the class is not in the closure")?;
    Ok((
        class["required"].as_u64().ok_or("no required count")?,
        class["positive"].as_u64().ok_or("no positive count")?,
    ))
}

/// The problem answering the create of `body` under `key` as `actor`.
async fn retry_answer(
    served: &Served,
    actor: EntityId,
    (collection, key, body): (&str, &str, &Value),
) -> TestResult<(StatusCode, String, bool)> {
    let answer = served
        .send("POST", collection, actor, Some(key), Some(body.clone()))
        .await?;
    answer.problem()
}

/// The retries of the original creates, as `actor` and as `other`.
async fn assert_retries_answer_gone_then_conflict(
    served: &Served,
    (actor, other): (EntityId, EntityId),
    created: [(&str, &str, &Value); 2],
) -> TestResult {
    let deleted = (StatusCode::GONE, "deleted".to_owned(), false);
    let conflict = (
        StatusCode::CONFLICT,
        "idempotency-conflict".to_owned(),
        false,
    );
    for retry in created {
        assert_eq!(retry_answer(served, actor, retry).await?, deleted);
        assert_eq!(retry_answer(served, other, retry).await?, conflict);
    }
    Ok(())
}

/// Admit `actor`'s erasure `erasure-1` of `scope` and wait for its
/// first receipt: the last projection observed.
async fn erase_privately(served: &Served, actor: EntityId, scope: &str) -> TestResult<Value> {
    let admitted = served.request(actor, "erasure-1", scope).await?;
    assert_eq!(admitted.status, StatusCode::ACCEPTED);
    let id = erasure_id(actor, "erasure-1")?.to_string();
    let observed = served.receipted(actor, &id).await?;
    Ok(observed.last().ok_or("no projection")?.clone())
}

/// Reading `uri` as `actor` answers `200`.
async fn read_ok(served: &Served, actor: EntityId, uri: &str) -> TestResult {
    assert_eq!(
        read_status(served, actor, uri).await?,
        StatusCode::OK,
        "{uri}"
    );
    Ok(())
}

/// Each of `uris` reads `200` as `actor`.
async fn read_ok_all(served: &Served, actor: EntityId, uris: &[String]) -> TestResult {
    for uri in uris {
        read_ok(served, actor, uri).await?;
    }
    Ok(())
}

/// The actor's Preference and `OptionSpec` paths, created.
async fn seed_own(served: &Served, actor: EntityId) -> TestResult<[String; 2]> {
    let preference = create(
        served,
        actor,
        (PREFERENCES, "pref-1"),
        &preference_body("nature", 5),
    )
    .await?;
    let option_spec = create(served, actor, (OPTION_SPECS, "spec-1"), &option_spec_body()).await?;
    Ok([preference, option_spec])
}

/// The actor's Preference and `OptionSpec` and the other actor's
/// Preference, each read back `200`.
async fn seed_revisions(
    served: &Served,
    (actor, other): (EntityId, EntityId),
) -> TestResult<([String; 2], String)> {
    let own = seed_own(served, actor).await?;
    let foreign = create(
        served,
        other,
        (PREFERENCES, "pref-2"),
        &preference_body("nature", 5),
    )
    .await?;
    read_ok_all(served, actor, &own).await?;
    read_ok(served, other, &foreign).await?;
    Ok((own, foreign))
}

/// A Served world and its driver, with the two actors.
fn serve_actors(
    mode: ServeMode,
) -> TestResult<(Served, LocalErasureDriverTaskV1, (EntityId, EntityId))> {
    let (served, driver) = Served::serve(mode, &REVISIONS, compiled())?;
    Ok((served, driver, (actor()?, other_actor()?)))
}

/// The private-subject erasure leaves the class row positive and the
/// replay claim weakened.
async fn assert_erasure_projection(served: &Served, actor: EntityId) -> TestResult {
    let last = erase_privately(served, actor, "private-subject-data").await?;
    assert_eq!(last["state"], "partial-failure");
    assert_eq!(class_counts(&last, "gateway-revision")?, (1, 1));
    assert_eq!(last["replay_claim"], "structural-only");
    Ok(())
}

/// The retries of the two original creates.
async fn assert_original_retries(served: &Served, pair: (EntityId, EntityId)) -> TestResult {
    assert_retries_answer_gone_then_conflict(
        served,
        pair,
        [
            (PREFERENCES, "pref-1", &preference_body("nature", 5)),
            (OPTION_SPECS, "spec-1", &option_spec_body()),
        ],
    )
    .await
}

/// While the erasure holds the subject, the subject's creates answer
/// `403 deleted` and another actor's create is unaffected.
async fn assert_frozen_creates(
    served: &Served,
    (actor, other): (EntityId, EntityId),
) -> TestResult {
    let frozen = (StatusCode::FORBIDDEN, "deleted".to_owned(), false);
    let creates = [
        (PREFERENCES, "pref-3", preference_body("nature", 7)),
        (OPTION_SPECS, "spec-3", option_spec_body()),
    ];
    for (collection, key, body) in creates {
        let answer = served
            .send("POST", collection, actor, Some(key), Some(body))
            .await?;
        assert_eq!(answer.problem()?, frozen, "{collection}");
    }
    create(
        served,
        other,
        (PREFERENCES, "pref-4"),
        &preference_body("nature", 9),
    )
    .await?;
    Ok(())
}

/// The erased subject's own paths read `410`, the other actor's Preference
/// stays readable and the retries answer as the contract states.
async fn assert_private_erasure(
    served: &Served,
    pair: (EntityId, EntityId),
    (own, foreign): (&[String; 2], &str),
) -> TestResult {
    assert_erasure_projection(served, pair.0).await?;
    assert_deleted_to_subject_only(served, pair, own).await?;
    read_ok(served, pair.1, foreign).await?;
    assert_original_retries(served, pair).await
}

/// Seed the revisions, erase the actor's private subject and check the
/// result; the actor's own paths.
async fn seed_and_erase(served: &Served, pair: (EntityId, EntityId)) -> TestResult<[String; 2]> {
    let (own, foreign) = seed_revisions(served, pair).await?;
    assert_private_erasure(served, pair, (&own, &foreign)).await?;
    assert_frozen_creates(served, pair).await?;
    Ok(own)
}

/// A restarted Gateway over `world` still answers `410`.
async fn assert_after_restart(
    world: World,
    mode: ServeMode,
    pair: (EntityId, EntityId),
    own: &[String; 2],
) -> TestResult {
    let (served, driver) = Served::over(world, mode, compiled())?;
    assert_deleted_to_subject_only(&served, pair, own).await?;
    served.stop(driver).await?;
    Ok(())
}

/// Acceptance of the revision erasure through the served router: the
/// actor's Preference and `OptionSpec` are deleted by its private-subject
/// erasure and read `410 deleted` to it, `404` to another actor; another
/// actor's own Preference stays readable. The retry of each original
/// create is `410 deleted` from the subject and `409 idempotency-conflict`
/// from another actor. The class row is positive, the replay claim is
/// weakened to `structural-only`, a create while the erasure holds the
/// subject is `403 deleted`, and a restarted Gateway still answers `410`.
async fn a_served_erasure_tombstones_preferences_and_optionspecs_and_the_reads_answer_410(
    mode: ServeMode,
) -> TestResult {
    let (served, driver, pair) = serve_actors(mode)?;
    let own = seed_and_erase(&served, pair).await?;
    let world = served.stop(driver).await?;
    assert_after_restart(world, mode, pair, &own).await
}

/// Each of `uris` is `410 deleted` to `actor` and `404` to `other`.
async fn assert_deleted_to_subject_only(
    served: &Served,
    (actor, other): (EntityId, EntityId),
    uris: &[String; 2],
) -> TestResult {
    for uri in uris {
        let answer = served.send("GET", uri, actor, None, None).await?;
        assert_eq!(
            answer.problem()?,
            (StatusCode::GONE, "deleted".to_owned(), false),
            "{uri}"
        );
        assert_eq!(
            read_status(served, other, uri).await?,
            StatusCode::NOT_FOUND,
            "{uri}"
        );
    }
    Ok(())
}

/// The names of the acknowledgement classes of `projection`.
fn class_names(projection: &Value) -> TestResult<Vec<String>> {
    let classes = projection["acknowledgements"]["classes"]
        .as_array()
        .ok_or("no classes")?;
    Ok(classes
        .iter()
        .map(|class| {
            class["class"]
                .as_str()
                .map(str::to_owned)
                .ok_or("no class name")
        })
        .collect::<Result<Vec<_>, _>>()?)
}

/// The consented-shared-data erasure names no `gateway-revision` class
/// and leaves the actor's paths readable.
async fn assert_consented_outcome(
    served: &Served,
    actor: EntityId,
    own: &[String; 2],
) -> TestResult {
    let last = erase_privately(served, actor, "consented-shared-data").await?;
    let names = class_names(&last)?;
    assert!(!names.is_empty(), "{last}");
    assert!(
        !names.iter().any(|name| name == "gateway-revision"),
        "{names:?}"
    );
    read_ok_all(served, actor, own).await
}

/// A consented-shared-data erasure has no revision obligation: the actor's
/// revisions stay readable and the closure names no `gateway-revision`
/// class.
async fn a_consented_scope_erasure_leaves_the_revisions_readable(mode: ServeMode) -> TestResult {
    let (served, driver, pair) = serve_actors(mode)?;
    let (own, _) = seed_revisions(&served, pair).await?;
    assert_consented_outcome(&served, pair.0, &own).await?;
    served.stop(driver).await?;
    Ok(())
}

in_every_serve_mode!(
    a_served_erasure_tombstones_preferences_and_optionspecs_and_the_reads_answer_410,
    a_consented_scope_erasure_leaves_the_revisions_readable,
);

/// The operations of the preview test: previews, the Session and the
/// erasure pair.
const PREVIEWS: [GatewayOperationV1; 6] = [
    GatewayOperationV1::CREATE_DECISION_PREVIEW,
    GatewayOperationV1::READ_DECISION_PREVIEW,
    GatewayOperationV1::READ_SESSION,
    GatewayOperationV1::CREATE_TIMELINE,
    GatewayOperationV1::REQUEST_ERASURE,
    GatewayOperationV1::READ_ERASURE,
];

/// The provision of a Principal acting as the preview fixture actor that
/// holds that actor's one consent.
fn preview_provision() -> TestResult<LocalPrincipalProvisionV1> {
    let subject = entity(PREVIEW_ACTOR)?;
    Ok(LocalPrincipalProvisionV1::try_new_with_consent(
        &principal()?,
        [subject, other_actor()?],
        PREVIEWS,
        Some(&LocalConsentDraftV1 {
            subject,
            grantee: subject,
            grants: vec![LocalConsentGrantDraftV1 {
                purpose: "operation".to_owned(),
                data_categories: vec!["timeline".to_owned()],
                export_permitted: true,
            }],
        }),
    )?)
}

/// A Local erasure world whose Principal acts as the preview fixture actor.
fn preview_world() -> TestResult<World> {
    ServeMode::Local.provisioned(&preview_provision()?)
}

/// The preview Served world, its driver and the preview fixture actor.
fn preview_served() -> TestResult<(Served, LocalErasureDriverTaskV1, EntityId)> {
    let (mut served, driver) = Served::over(preview_world()?, ServeMode::Local, compiled())?;
    served.app = routed(&seam(&served.gateway));
    Ok((served, driver, entity(PREVIEW_ACTOR)?))
}

/// The consent the Session of `subject` lists first.
async fn consent_of(served: &Served, subject: EntityId) -> TestResult<EntityId> {
    let session = served
        .send("GET", "/v1/session", subject, None, None)
        .await?
        .json()?;
    let consent = session["consents"][0]["consent_ref"]
        .as_str()
        .ok_or("no consent")?;
    Ok(entity(consent)?)
}

/// The path of the preview created for `request`.
async fn created_preview_uri(
    served: &Served,
    subject: EntityId,
    request: &pos_runtime::PreviewRequestV1,
) -> TestResult<String> {
    let created = served
        .send(
            "POST",
            "/v1/decision-previews",
            subject,
            Some("preview-1"),
            Some(body_of(request)),
        )
        .await?;
    assert_eq!(created.status, StatusCode::ACCEPTED);
    let preview = created.json()?["request_id"]
        .as_str()
        .ok_or("no preview id")?
        .to_owned();
    Ok(format!("/v1/decision-previews/{preview}"))
}

/// The preview at `uri` as `subject`.
async fn read_preview(served: &Served, subject: EntityId, uri: &str) -> TestResult<Value> {
    served.send("GET", uri, subject, None, None).await?.json()
}

/// Create the preview over the seeded revisions and read it computed: its
/// path.
async fn computed_preview(served: &Served, subject: EntityId) -> TestResult<String> {
    let consent = consent_of(served, subject).await?;
    let request =
        crate::decision_preview::tests::on_host(&served.gateway, move |host| seeded(host, consent))
            .await?;
    let uri = created_preview_uri(served, subject, &request).await?;
    let computed = read_preview(served, subject, &uri).await?;
    assert_eq!(computed["state"], "committed");
    assert_eq!(computed["recommendation"]["status"], "computed");
    Ok(uri)
}

/// After the erasure the preview at `uri` reads degraded.
async fn assert_erased_degraded(served: &Served, subject: EntityId, uri: &str) -> TestResult {
    let last = erase_privately(served, subject, "private-subject-data").await?;
    assert_eq!(class_counts(&last, "gateway-revision")?, (1, 1));
    let degraded = read_preview(served, subject, uri).await?;
    assert_eq!(degraded["state"], "degraded");
    assert_eq!(degraded["recommendation"], json!({"status": "withheld"}));
    assert_eq!(
        degraded["availability"],
        json!({
            "state": "partial",
            "withheld": [{"member": "/recommendation", "reason": "deleted"}],
        })
    );
    assert_eq!(
        degraded["committed"]["event_schema_id"],
        "preview.result.v1"
    );
    Ok(())
}

/// A preview computed over the subject's Preference and `OptionSpec` reads
/// `degraded` once the subject's served erasure deleted them: its
/// Recommendation is withheld with reason `deleted` and its commit stays.
#[tokio::test]
async fn a_decision_preview_bound_to_erased_revisions_reads_degraded() -> TestResult {
    let (served, driver, subject) = preview_served()?;
    let uri = computed_preview(&served, subject).await?;
    assert_erased_degraded(&served, subject, &uri).await?;
    served.stop(driver).await?;
    Ok(())
}

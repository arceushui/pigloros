//! The Gateway part of the revision erasure of ADR-136 Amendment 3: a
//! served `requestErasure` deletes the subject's Preference and
//! `OptionSpec` revisions, and the reads, the retries and a Decision
//! Preview answer as the contract states, in every serve mode.

use super::*;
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
    for (collection, key, body) in created {
        let own = served
            .send("POST", collection, actor, Some(key), Some(body.clone()))
            .await?;
        assert_eq!(own.problem()?, deleted, "{collection}");
        let foreign = served
            .send("POST", collection, other, Some(key), Some(body.clone()))
            .await?;
        assert_eq!(foreign.problem()?, conflict, "{collection}");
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

/// The actor's Preference and `OptionSpec` and the other actor's
/// Preference, each read back `200`: the two own read paths, then the
/// foreign one.
async fn seed_revisions(
    served: &Served,
    (actor, other): (EntityId, EntityId),
) -> TestResult<([String; 2], String)> {
    // Each created path is bound before the next await, so no `?` result
    // is held across one (`future_not_send`).
    let preference = create(
        served,
        actor,
        (PREFERENCES, "pref-1"),
        &preference_body("nature", 5),
    )
    .await?;
    let option_spec = create(served, actor, (OPTION_SPECS, "spec-1"), &option_spec_body()).await?;
    let own = [preference, option_spec];
    let foreign = create(
        served,
        other,
        (PREFERENCES, "pref-2"),
        &preference_body("nature", 5),
    )
    .await?;
    for uri in &own {
        assert_eq!(read_status(served, actor, uri).await?, StatusCode::OK);
    }
    assert_eq!(read_status(served, other, &foreign).await?, StatusCode::OK);
    Ok((own, foreign))
}

/// Acceptance of the revision erasure through the served router: the
/// actor's Preference and `OptionSpec` are deleted by its private-subject
/// erasure and read `410 deleted` to it, `404` to another actor; another
/// actor's own Preference stays readable. The retry of each original
/// create is `410 deleted` from the subject and `409 idempotency-conflict`
/// from another actor. The class row is positive, the replay claim is
/// weakened to `structural-only`, and a restarted Gateway still answers
/// `410`.
async fn a_served_erasure_tombstones_preferences_and_optionspecs_and_the_reads_answer_410(
    mode: ServeMode,
) -> TestResult {
    let (served, driver) = Served::serve(mode, &REVISIONS, compiled())?;
    let (actor, other) = (actor()?, other_actor()?);
    let (own, foreign) = seed_revisions(&served, (actor, other)).await?;
    let last = erase_privately(&served, actor, "private-subject-data").await?;
    assert_eq!(last["state"], "partial-failure");
    assert_eq!(class_counts(&last, "gateway-revision")?, (1, 1));
    assert_eq!(last["replay_claim"], "structural-only");
    assert_deleted_to_subject_only(&served, (actor, other), &own).await?;
    assert_eq!(read_status(&served, other, &foreign).await?, StatusCode::OK);
    assert_retries_answer_gone_then_conflict(
        &served,
        (actor, other),
        [
            (PREFERENCES, "pref-1", &preference_body("nature", 5)),
            (OPTION_SPECS, "spec-1", &option_spec_body()),
        ],
    )
    .await?;
    let world = served.stop(driver).await?;
    let (served, driver) = Served::over(world, mode, compiled())?;
    assert_deleted_to_subject_only(&served, (actor, other), &own).await?;
    served.stop(driver).await?;
    Ok(())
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

/// A consented-shared-data erasure has no revision obligation: the actor's
/// revisions stay readable and the closure names no `gateway-revision`
/// class.
async fn a_consented_scope_erasure_leaves_the_revisions_readable(mode: ServeMode) -> TestResult {
    let (served, driver) = Served::serve(mode, &REVISIONS, compiled())?;
    let (actor, other) = (actor()?, other_actor()?);
    let (own, _) = seed_revisions(&served, (actor, other)).await?;
    let last = erase_privately(&served, actor, "consented-shared-data").await?;
    assert!(class_counts(&last, "gateway-revision").is_err());
    for uri in &own {
        assert_eq!(read_status(&served, actor, uri).await?, StatusCode::OK);
    }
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

/// A Local erasure world whose Principal acts as the preview fixture actor
/// and holds that actor's one consent.
fn preview_world() -> TestResult<World> {
    let subject = entity(PREVIEW_ACTOR)?;
    ServeMode::Local.provisioned(&LocalPrincipalProvisionV1::try_new_with_consent(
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

/// One `RevisionRef` of a preview body.
fn reference(reference: &pos_runtime::PreviewRevisionRefV1) -> Value {
    json!({
        "id": reference.id.to_string(),
        "revision": reference.revision.get(),
        "digest": blake3::Hash::from_bytes(reference.digest).to_hex().to_string(),
    })
}

/// The `createDecisionPreview` body of `request`.
fn preview_body(request: &pos_runtime::PreviewRequestV1) -> Value {
    json!({
        "schema_version": 1,
        "scenario_room": reference(&request.scenario_room),
        "preference": reference(&request.preference),
        "option_spec": reference(&request.option_spec),
        "profile_id": request.profile_id,
    })
}

/// A preview computed over the subject's Preference and `OptionSpec` reads
/// `degraded` once the subject's served erasure deleted them: its
/// Recommendation is withheld with reason `deleted` and its commit stays.
#[tokio::test]
async fn a_decision_preview_bound_to_erased_revisions_reads_degraded() -> TestResult {
    let (mut served, driver) = Served::over(preview_world()?, ServeMode::Local, compiled())?;
    served.app = routed(&seam(&served.gateway));
    let subject = entity(PREVIEW_ACTOR)?;
    let session = served
        .send("GET", "/v1/session", subject, None, None)
        .await?
        .json()?;
    let consent = entity(
        session["consents"][0]["consent_ref"]
            .as_str()
            .ok_or("no consent")?,
    )?;
    let request =
        crate::decision_preview::tests::on_host(&served.gateway, move |host| seeded(host, consent))
            .await?;
    let created = served
        .send(
            "POST",
            "/v1/decision-previews",
            subject,
            Some("preview-1"),
            Some(preview_body(&request)),
        )
        .await?;
    assert_eq!(created.status, StatusCode::ACCEPTED);
    let preview = created.json()?["request_id"]
        .as_str()
        .ok_or("no preview id")?
        .to_owned();
    let uri = format!("/v1/decision-previews/{preview}");
    let computed = served
        .send("GET", &uri, subject, None, None)
        .await?
        .json()?;
    assert_eq!(computed["state"], "committed");
    assert_eq!(computed["recommendation"]["status"], "computed");
    let last = erase_privately(&served, subject, "private-subject-data").await?;
    assert_eq!(class_counts(&last, "gateway-revision")?, (1, 1));
    let degraded = served
        .send("GET", &uri, subject, None, None)
        .await?
        .json()?;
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
    served.stop(driver).await?;
    Ok(())
}

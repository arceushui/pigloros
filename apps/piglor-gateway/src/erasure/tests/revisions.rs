//! The Gateway part of the revision erasure: a
//! served `requestErasure` deletes the subject's Preference and
//! `OptionSpec` revisions, and the reads, the retries and a Decision
//! Preview answer as the contract states, in every serve mode.

use pos_core::{
    ArtifactRedactionStateV1, GatewayRevisionPortV1 as _, GatewayRevisionStateV1, Hash,
    ResidentKeyStorePortV1 as _, ResidentPersonDestructionV1,
};
use pos_runtime::{
    decode_export_manifest_v1, decode_export_revision_member_v1, evaluate_export_manifest_v1,
    export_manifest_digest_v1, ExportEvaluationV1, ExportMemberEvaluationV1,
};

use super::*;
use crate::decision_preview::route::tests::body_of;
use crate::decision_preview::tests::seam;
use crate::executor::decision_preview::tests::{entity, seeded, ACTOR as PREVIEW_ACTOR};
use crate::local_principal::{LocalConsentDraftV1, LocalConsentGrantDraftV1};
use crate::mode_profile::attach_offline_writer_v1;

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

/// Give each of `persons` a person key of the test key file, without which
/// no revision of theirs can be created.
async fn give_keys(served: &Served, persons: [EntityId; 2]) -> TestResult {
    crate::decision_preview::tests::on_host(&served.gateway, move |host| {
        persons.into_iter().try_for_each(|person| {
            host.assign_test_person_key(person)
                .map_err(|error| format!("{error:?}"))
        })
    })
    .await?;
    Ok(())
}

/// The actor's Preference and `OptionSpec` and the other actor's
/// Preference, each read back `200`.
async fn seed_revisions(
    served: &Served,
    (actor, other): (EntityId, EntityId),
) -> TestResult<([String; 2], String)> {
    give_keys(served, [actor, other]).await?;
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
/// replay claim weakened. It ends in `partial-failure`, as no host answers
/// for the local backups of the destroyed person key.
async fn assert_erasure_projection(served: &Served, actor: EntityId) -> TestResult {
    let last = erase_privately(served, actor, "private-subject-data").await?;
    assert_eq!(last["state"], "partial-failure");
    // Only a Gateway with resident keys says whether a deletion is final.
    assert!(last.get("deletion_final").is_none());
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
/// weakened to `structural-only`, and a restarted Gateway still answers
/// `410`.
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
                fork_permitted: false,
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

/// Move `person`'s key of the test key file to waiting for its destruction,
/// as an erasure's key step does. No erasure removes the rows under it here.
fn pend_person_key(served: &Served, person: EntityId) -> TestResult {
    let mut store = SqliteStore::open(&served.world.fixture.path)?;
    attach_offline_writer_v1(&mut store)?;
    store.begin_resident_person_key_destruction(
        person.inner().to_bytes(),
        ResidentPersonDestructionV1::LogEntry(Hash::from_bytes([3; 32])),
    )?;
    Ok(())
}

/// The store still holds `count` revisions of `person`, with their content.
fn assert_rows_still_stored(served: &Served, person: EntityId, count: usize) -> TestResult {
    let store = SqliteStore::open(&served.world.fixture.path)?;
    let keys = store.gateway_revisions_of_subject(person, 8)?;
    assert_eq!(keys.len(), count);
    for key in keys {
        assert!(matches!(
            store.load_gateway_revision(key)?,
            Some(GatewayRevisionStateV1::Present(_))
        ));
    }
    Ok(())
}

/// After the erasure the preview at `uri` reads degraded.
async fn assert_erased_degraded(served: &Served, subject: EntityId, uri: &str) -> TestResult {
    let last = erase_privately(served, subject, "private-subject-data").await?;
    assert_eq!(class_counts(&last, "gateway-revision")?, (1, 1));
    assert_preview_degraded(served, subject, uri).await
}

/// The preview at `uri` reads degraded, as its inputs are deleted.
async fn assert_preview_degraded(served: &Served, subject: EntityId, uri: &str) -> TestResult {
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

/// While the subject's key waits to be destroyed, a preview computed over the
/// subject's revisions reads `degraded`, though the store still holds them.
#[tokio::test]
async fn a_decision_preview_reads_degraded_while_the_person_key_is_pending() -> TestResult {
    let (served, driver, subject) = preview_served()?;
    let uri = computed_preview(&served, subject).await?;
    pend_person_key(&served, subject)?;
    assert_preview_degraded(&served, subject, &uri).await?;
    assert_rows_still_stored(&served, subject, 2)?;
    served.stop(driver).await?;
    Ok(())
}

/// Both revision families, both erasure operations and the export family.
const EXPORTED: [GatewayOperationV1; 9] = [
    GatewayOperationV1::CREATE_PREFERENCE,
    GatewayOperationV1::READ_PREFERENCE,
    GatewayOperationV1::CREATE_OPTION_SPEC,
    GatewayOperationV1::READ_OPTION_SPEC,
    GatewayOperationV1::REQUEST_ERASURE,
    GatewayOperationV1::READ_ERASURE,
    GatewayOperationV1::CREATE_EXPORT,
    GatewayOperationV1::READ_EXPORT,
    GatewayOperationV1::READ_EXPORT_MEMBER,
];

/// A world whose Principal holds [`EXPORTED`] and the actor's one consent
/// that governs `export.create`.
fn export_world(mode: ServeMode) -> TestResult<World> {
    let (actor, other) = (actor()?, other_actor()?);
    mode.provisioned(&LocalPrincipalProvisionV1::try_new_with_consent(
        &principal()?,
        [actor, other],
        EXPORTED,
        Some(&export_consent(actor)),
    )?)
}

/// The actor's consent that governs `export.create`.
fn export_consent(actor: EntityId) -> LocalConsentDraftV1 {
    LocalConsentDraftV1 {
        subject: actor,
        grantee: actor,
        grants: vec![LocalConsentGrantDraftV1 {
            purpose: "operation".to_owned(),
            data_categories: vec!["export".to_owned()],
            export_permitted: true,
            fork_permitted: false,
        }],
    }
}

/// A Served export world, its driver and the two actors.
fn serve_exports(
    mode: ServeMode,
) -> TestResult<(Served, LocalErasureDriverTaskV1, (EntityId, EntityId))> {
    let (served, driver) = Served::over(export_world(mode)?, mode, compiled())?;
    Ok((served, driver, (actor()?, other_actor()?)))
}

/// The ID of the revisions export `key` of `actor` admits.
async fn created_export(served: &Served, actor: EntityId, key: &str) -> TestResult<String> {
    created_export_of(served, actor, key, &json!(["revisions"])).await
}

/// The ID of the export of the classes `include` that `key` of `actor` admits.
async fn created_export_of(
    served: &Served,
    actor: EntityId,
    key: &str,
    include: &Value,
) -> TestResult<String> {
    let body = json!({
        "schema_version": 1,
        "include": include,
        "external_copy_acknowledged": true,
    });
    let answer = served
        .send("POST", "/v1/me/exports", actor, Some(key), Some(body))
        .await?;
    assert_eq!(answer.status, StatusCode::ACCEPTED);
    Ok(answer.json()?["operation_id"]
        .as_str()
        .ok_or("no export id")?
        .to_owned())
}

/// The first page of the export `id` as `actor`.
async fn export_page(served: &Served, actor: EntityId, id: &str) -> TestResult<Value> {
    let answer = served
        .send("GET", &format!("/v1/me/exports/{id}"), actor, None, None)
        .await?;
    assert_eq!(answer.status, StatusCode::OK);
    answer.json()
}

/// The export `page` of the actor's two revisions is `lifecycle` with
/// `claim`, and each revision member is in `member_state`.
fn assert_revision_export(page: &Value, (lifecycle, claim, member_state): (&str, &str, &str)) {
    assert_eq!(page["state"], lifecycle);
    assert_eq!(page["replay_claim"], claim);
    assert_eq!(page["member_count"], 3);
    let members = page["members"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default();
    assert_eq!(members.len(), 3);
    for member in &members[1..] {
        assert_eq!(member["class"], "revisions");
        assert_eq!(member["state"], member_state);
        assert_eq!(member["replay_claim"], claim);
    }
}

/// The first revision member of the export `id` is the tombstone `EXR1`.
async fn assert_tombstone_member(served: &Served, actor: EntityId, id: &str) -> TestResult {
    let uri = format!("/v1/me/exports/{id}/members/1");
    let answer = served.send("GET", &uri, actor, None, None).await?;
    assert_eq!(answer.status, StatusCode::OK);
    let member = decode_export_revision_member_v1(&answer.bytes, actor)
        .map_err(|error| error.to_string())?;
    assert!(member.present.is_none());
    Ok(())
}

/// The actor's revisions export before the erasure lists both revisions
/// with their content and claims `exact`.
async fn exported_before_erasure(served: &Served, actor: EntityId) -> TestResult<String> {
    let id = created_export(served, actor, "export-1").await?;
    let page = export_page(served, actor, &id).await?;
    assert_revision_export(&page, ("exported", "exact", "none"));
    Ok(id)
}

/// Seed both actors' revisions, then export the first actor's.
async fn seeded_export(served: &Served, pair: (EntityId, EntityId)) -> TestResult<String> {
    seed_revisions(served, pair).await?;
    exported_before_erasure(served, pair.0).await
}

/// An export admitted after the erasure lists the erased revisions as
/// tombstone members and claims `structural-only`.
async fn fresh_export_after_erasure(served: &Served, actor: EntityId) -> TestResult {
    let id = created_export(served, actor, "export-2").await?;
    let page = export_page(served, actor, &id).await?;
    assert_revision_export(&page, ("exported", "structural-only", "structural-only"));
    assert_tombstone_member(served, actor, &id).await
}

/// Erase the actor's private subject, then the earlier export reads degraded
/// and a fresh one lists tombstones.
async fn erase_and_reexport(served: &Served, actor: EntityId, before: &str) -> TestResult {
    assert_erasure_projection(served, actor).await?;
    assert_export_erased(served, actor, before).await
}

/// The export `before` reads degraded and a fresh one lists tombstones.
async fn assert_export_erased(served: &Served, actor: EntityId, before: &str) -> TestResult {
    let degraded = export_page(served, actor, before).await?;
    assert_revision_export(
        &degraded,
        ("degraded", "structural-only", "structural-only"),
    );
    fresh_export_after_erasure(served, actor).await
}

/// While the subject's key waits to be destroyed, each revision reads `410`
/// to the subject and `404` to another actor, an export lists it as erased and
/// a retry answers as for a deleted one, though the store still holds the
/// rows.
#[tokio::test]
async fn a_revision_under_a_pending_person_key_reads_as_erased() -> TestResult {
    let (served, driver, pair) = serve_exports(ServeMode::Local)?;
    let (own, _) = seed_revisions(&served, pair).await?;
    let before = exported_before_erasure(&served, pair.0).await?;
    pend_person_key(&served, pair.0)?;
    assert_deleted_to_subject_only(&served, pair, &own).await?;
    assert_export_erased(&served, pair.0, &before).await?;
    assert_original_retries(&served, pair).await?;
    assert_rows_still_stored(&served, pair.0, 2)?;
    served.stop(driver).await?;
    Ok(())
}

/// Acceptance of the subject export after a served erasure: an export
/// created before it lists the actor's Preference and `OptionSpec`, reads
/// `degraded` with the weaker claim once they are erased, and an export
/// created after it lists them as structural tombstones with that claim
/// and never the other actor's revision.
async fn a_served_export_lists_erased_revisions_as_tombstones(mode: ServeMode) -> TestResult {
    let (served, driver, pair) = serve_exports(mode)?;
    let before = seeded_export(&served, pair).await?;
    erase_and_reexport(&served, pair.0, &before).await?;
    served.stop(driver).await?;
    Ok(())
}

in_every_serve_mode!(a_served_export_lists_erased_revisions_as_tombstones);

/// [`EXPORTED`] and the creation of a Timeline and of a Signal on it.
const FULL_EXPORT: [GatewayOperationV1; 11] = [
    GatewayOperationV1::CREATE_PREFERENCE,
    GatewayOperationV1::READ_PREFERENCE,
    GatewayOperationV1::CREATE_OPTION_SPEC,
    GatewayOperationV1::READ_OPTION_SPEC,
    GatewayOperationV1::REQUEST_ERASURE,
    GatewayOperationV1::READ_ERASURE,
    GatewayOperationV1::CREATE_EXPORT,
    GatewayOperationV1::READ_EXPORT,
    GatewayOperationV1::READ_EXPORT_MEMBER,
    GatewayOperationV1::CREATE_TIMELINE,
    GatewayOperationV1::APPEND_SIGNAL,
];

/// The actor's consent that governs the export, the Timeline and the Signal.
fn full_export_consent(actor: EntityId) -> LocalConsentDraftV1 {
    LocalConsentDraftV1 {
        subject: actor,
        grantee: actor,
        grants: vec![LocalConsentGrantDraftV1 {
            purpose: "operation".to_owned(),
            data_categories: ["export", "timeline", "society.signal"]
                .map(str::to_owned)
                .to_vec(),
            export_permitted: true,
            fork_permitted: false,
        }],
    }
}

/// A world whose Principal holds [`FULL_EXPORT`] under that consent.
fn full_export_world(mode: ServeMode) -> TestResult<World> {
    let actor = actor()?;
    mode.provisioned(&LocalPrincipalProvisionV1::try_new_with_consent(
        &principal()?,
        [actor, other_actor()?],
        FULL_EXPORT,
        Some(&full_export_consent(actor)),
    )?)
}

/// A Served full-export world, its driver and the two actors.
fn serve_full_exports(
    mode: ServeMode,
) -> TestResult<(Served, LocalErasureDriverTaskV1, (EntityId, EntityId))> {
    let (served, driver) = Served::over(full_export_world(mode)?, mode, compiled())?;
    Ok((served, driver, (actor()?, other_actor()?)))
}

/// What a read of an export committed to: its manifest digest and its
/// provenance digest, and the manifest bytes.
struct ExportSnapshot {
    id: String,
    digests: [String; 2],
    manifest: Vec<u8>,
}

/// The manifest and provenance digests of the export `page`.
fn digests_of(page: &Value) -> TestResult<[String; 2]> {
    let text = |value: &Value| value.as_str().map(str::to_owned).ok_or("no digest");
    Ok([
        text(&page["repro_manifest"]["digest"])?,
        text(&page["provenance"]["digest"])?,
    ])
}

/// `digest` in lower-case hex.
fn digest_hex(digest: [u8; 32]) -> String {
    blake3::Hash::from_bytes(digest).to_hex().to_string()
}

/// The `EXM1` bytes of the export `id`, member 0, as `actor`.
async fn manifest_bytes(served: &Served, actor: EntityId, id: &str) -> TestResult<Vec<u8>> {
    let uri = format!("/v1/me/exports/{id}/members/0");
    let answer = served.send("GET", &uri, actor, None, None).await?;
    assert_eq!(answer.status, StatusCode::OK);
    Ok(answer.bytes)
}

/// The evaluation of the `EXM1` `bytes` by the public offline evaluator.
fn offline_evaluation(bytes: &[u8]) -> TestResult<ExportEvaluationV1> {
    let manifest = decode_export_manifest_v1(bytes).map_err(|error| error.to_string())?;
    Ok(evaluate_export_manifest_v1(&manifest).map_err(|error| error.to_string())?)
}

/// The evaluated member in `state` with `replay_claim`.
const fn evaluated_member(
    state: ArtifactRedactionStateV1,
    replay_claim: ErasureReplayClaimV1,
) -> ExportMemberEvaluationV1 {
    ExportMemberEvaluationV1 {
        state,
        replay_claim,
    }
}

/// The offline evaluation of `bytes` claims `claim` and rates the Timeline
/// member and both revision members as `members` in that order.
fn assert_offline_evaluation(
    bytes: &[u8],
    claim: ErasureReplayClaimV1,
    members: [ExportMemberEvaluationV1; 3],
) -> TestResult {
    let evaluation = offline_evaluation(bytes)?;
    assert_eq!(evaluation.replay_claim, claim);
    assert_eq!(evaluation.members, members);
    Ok(())
}

/// The manifest `bytes` of the export before the erasure evaluate to an
/// exact claim over three members with nothing redacted.
fn assert_exact_manifest(bytes: &[u8]) -> TestResult {
    let intact = evaluated_member(ArtifactRedactionStateV1::None, ErasureReplayClaimV1::Exact);
    assert_offline_evaluation(bytes, ErasureReplayClaimV1::Exact, [intact; 3])
}

/// The manifest `bytes` of the export after the erasure evaluate to the
/// weakest claim, the Timeline as missing evidence and both revisions as
/// structure only.
fn assert_unavailable_manifest(bytes: &[u8]) -> TestResult {
    let missing = evaluated_member(
        ArtifactRedactionStateV1::EvidenceMissing,
        ErasureReplayClaimV1::UnverifiableArtifactsMissing,
    );
    let structural = evaluated_member(
        ArtifactRedactionStateV1::StructuralOnly,
        ErasureReplayClaimV1::StructuralOnly,
    );
    assert_offline_evaluation(
        bytes,
        ErasureReplayClaimV1::UnverifiableArtifactsMissing,
        [missing, structural, structural],
    )
}

/// The members of the export `page`.
fn page_members(page: &Value) -> &[Value] {
    page["members"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default()
}

/// A page member of `class` in `state` with `claim`.
fn assert_member(member: &Value, (class, (state, claim)): (&str, (&str, &str))) {
    assert_eq!(member["class"], class);
    assert_eq!(member["state"], state);
    assert_eq!(member["replay_claim"], claim);
}

/// The export `page` of one Timeline and two revisions is `lifecycle` with
/// `claim`, and its Timeline member and revision members are rated
/// `(events, revisions)` as `(state, claim)`.
fn assert_full_export(
    page: &Value,
    (lifecycle, claim): (&str, &str),
    (events, revisions): ((&str, &str), (&str, &str)),
) {
    assert_eq!(page["state"], lifecycle);
    assert_eq!(page["replay_claim"], claim);
    assert_eq!(page["include"], json!(["events", "revisions"]));
    assert_eq!(page["member_count"], 4);
    let members = page_members(page);
    assert_eq!(members.len(), 4);
    assert_eq!(members[0]["class"], "repro-manifest");
    assert_member(&members[1], ("events", events));
    for member in &members[2..] {
        assert_member(member, ("revisions", revisions));
    }
}

/// The Timeline member of the export `page` has neither digest nor size and
/// is the one withheld member.
fn assert_timeline_withheld(page: &Value) {
    let timeline = &page_members(page)[1];
    assert_eq!(timeline["digest"], Value::Null);
    assert_eq!(timeline["byte_size"], Value::Null);
    assert_eq!(
        page["availability"],
        json!({
            "state": "partial",
            "withheld": [{"member": "/members/1/digest", "reason": "deleted"}],
        })
    );
}

/// The actor's Timeline with one Signal and the two actors' revisions.
async fn seed_full(served: &Served, pair: (EntityId, EntityId)) -> TestResult {
    let timeline = created_timeline(served, pair.0, "owned").await?;
    let body = json!({"entity_id": pair.0.to_string(), "dimension": "trust", "value": 0.4});
    let uri = format!("/v1/timelines/{timeline}/signals");
    let signal = served.send("POST", &uri, pair.0, None, Some(body)).await?;
    assert_eq!(signal.status, StatusCode::CREATED);
    seed_revisions(served, pair).await?;
    Ok(())
}

/// The snapshot of the export `id` read as `page` and checked as exact.
async fn exact_snapshot(
    served: &Served,
    actor: EntityId,
    id: String,
    page: &Value,
) -> TestResult<ExportSnapshot> {
    let manifest = manifest_bytes(served, actor, &id).await?;
    assert_eq!(
        page["repro_manifest"]["digest"],
        digest_hex(export_manifest_digest_v1(&manifest))
    );
    assert_exact_manifest(&manifest)?;
    Ok(ExportSnapshot {
        id,
        digests: digests_of(page)?,
        manifest,
    })
}

/// Seed the Timeline and the revisions, then export both classes: the
/// export reads exported, exact and each member intact.
async fn exported_events_and_revisions(
    served: &Served,
    pair: (EntityId, EntityId),
) -> TestResult<ExportSnapshot> {
    seed_full(served, pair).await?;
    let include = json!(["events", "revisions"]);
    let id = created_export_of(served, pair.0, "export-1", &include).await?;
    let page = export_page(served, pair.0, &id).await?;
    assert_full_export(
        &page,
        ("exported", "exact"),
        (("none", "exact"), ("none", "exact")),
    );
    exact_snapshot(served, pair.0, id, &page).await
}

/// The reread export `page` and its manifest differ from `before`, and the
/// manifest evaluates offline to the weakened claim.
async fn assert_changed_commitments(
    served: &Served,
    actor: EntityId,
    before: &ExportSnapshot,
    page: &Value,
) -> TestResult {
    let [manifest_digest, provenance_digest] = digests_of(page)?;
    assert_ne!(manifest_digest, before.digests[0]);
    assert_ne!(provenance_digest, before.digests[1]);
    let manifest = manifest_bytes(served, actor, &before.id).await?;
    assert_ne!(manifest, before.manifest);
    assert_eq!(
        manifest_digest,
        digest_hex(export_manifest_digest_v1(&manifest))
    );
    assert_unavailable_manifest(&manifest)
}

/// The index of the frozen Timeline member answers `403 deleted`.
async fn assert_timeline_member_deleted(served: &Served, actor: EntityId, id: &str) -> TestResult {
    let uri = format!("/v1/me/exports/{id}/members/1");
    let answer = served.send("GET", &uri, actor, None, None).await?;
    assert_eq!(
        answer.problem()?,
        (StatusCode::FORBIDDEN, "deleted".to_owned(), false)
    );
    Ok(())
}

/// The erasure `projection` names classes and none of them is an export
/// class.
fn assert_no_export_class(projection: &Value) -> TestResult {
    let names = class_names(projection)?;
    assert!(!names.is_empty(), "{projection}");
    assert!(
        names.iter().all(|name| !name.contains("export")),
        "{projection}"
    );
    Ok(())
}

/// Erase the actor's private subject, then the same export reads degraded
/// with the Timeline withheld, both revisions structural-only and every
/// commitment changed.
async fn erase_and_reread(served: &Served, actor: EntityId, before: &ExportSnapshot) -> TestResult {
    let last = erase_privately(served, actor, "private-subject-data").await?;
    assert_eq!(last["state"], "partial-failure");
    assert_eq!(last["replay_claim"], "structural-only");
    assert_no_export_class(&last)?;
    assert_timeline_member_deleted(served, actor, &before.id).await?;
    let page = export_page(served, actor, &before.id).await?;
    let unavailable = "unverifiable-artifacts-missing";
    assert_full_export(
        &page,
        ("degraded", unavailable),
        (
            ("evidence-missing", unavailable),
            ("structural-only", "structural-only"),
        ),
    );
    assert_timeline_withheld(&page);
    assert_changed_commitments(served, actor, before, &page).await
}

/// Acceptance of one served export of both classes across an erasure: it
/// lists the Timeline and the actor's two revisions intact with an exact
/// claim; after the actor's private-subject erasure the same export reads
/// `degraded`, its Timeline member is `evidence-missing` without a digest,
/// its revision members are `structural-only`, the claim is
/// `unverifiable-artifacts-missing` and the manifest and provenance digests
/// differ; the public offline evaluator, run over the `EXM1` bytes fetched
/// before and after, reports exact members and then the unavailable and
/// structural artifacts with the weakened claim.
async fn a_served_export_of_events_and_revisions_rereads_weakened_after_erasure(
    mode: ServeMode,
) -> TestResult {
    let (served, driver, pair) = serve_full_exports(mode)?;
    let before = exported_events_and_revisions(&served, pair).await?;
    erase_and_reread(&served, pair.0, &before).await?;
    served.stop(driver).await?;
    Ok(())
}

in_every_serve_mode!(a_served_export_of_events_and_revisions_rereads_weakened_after_erasure);

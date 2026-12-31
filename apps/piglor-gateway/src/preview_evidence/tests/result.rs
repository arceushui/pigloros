//! The served result of a society ensemble that ran, and the admission of its
//! measures.

use std::time::Duration;

use axum::http::StatusCode;
use pos_core::TimelineId;
use pos_plugin_society::AREA_A_INTERVENTION_FIELD;
use serde_json::{json, Value};

use super::lab::{
    app_of, ensemble_request, lab, list, measure_body, on_host, profile_of, refusal_on, refused,
    stored_claim, LabV1, PlanV1, TestResult, OPERATIONS,
};
use crate::{
    decision_preview::tests::send,
    executor::{
        counterfactual::claim_records::read_member_results, decision_preview::tests::actor,
    },
    mode_profile::GatewayModeProfileIdV1,
    GatewayOperationV1,
};

/// A lab whose actor may also read the result, and with `world` submit World
/// actions.
async fn result_lab(world: bool, run: u8) -> TestResult<LabV1> {
    let mut operations = OPERATIONS.to_vec();
    operations.push(GatewayOperationV1::READ_ENSEMBLE_RESULT);
    operations.extend(world.then_some(GatewayOperationV1::SUBMIT_WORLD_ACTION));
    lab(PlanV1 {
        operations,
        run: Some(run),
        ..PlanV1::default()
    })
    .await
}

fn result_uri(lab: &LabV1) -> String {
    format!("/v1/ensembles/{}/result", lab.ensemble_id)
}

#[tokio::test]
async fn an_ensemble_that_ran_serves_its_result() -> TestResult {
    let lab = result_lab(true, 2).await?;
    let result = lab.read(&result_uri(&lab)).await?;
    assert_eq!(
        result["schema_id"],
        "urn:pigloros:gateway:v1:schema:ensemble-result"
    );
    assert_eq!(result["id"], json!(lab.ensemble_id.to_string()));
    assert_eq!(result["preview_id"], json!(lab.preview_id.to_string()));
    let ensemble = lab
        .read(&format!("/v1/ensembles/{}", lab.ensemble_id))
        .await?;
    assert_eq!(result["generation"], ensemble["generation"]);
    assert_eq!(result["provenance"], ensemble["provenance"]);
    assert_eq!(result["availability"]["state"], "available");
    assert_eq!(result["tier"], "strict");
    assert_eq!(result["control_check_recorded"], false);
    assert_eq!(result["people_after_cut"], "absent");
    assert_eq!(result["measures"], json!([]));
    assert_eq!(result["measures_outcome"], json!({"state": "complete"}));
    let conditions = list(&result["conditions"]);
    assert_eq!(conditions.len(), 2);
    for condition in conditions {
        assert_eq!(condition["complete_members"], 1);
        assert_eq!(condition["excluded_members"], 0);
        assert_eq!(condition["measures"], json!([]));
    }
    let members = list(&result["members"]);
    assert_eq!(members.len(), 2);
    for member in members {
        assert_eq!(member["state"], "complete");
        assert_eq!(member["counterfactual_claim"], "profile-recomputation");
        assert_eq!(member["measures"], json!([]));
    }
    assert!(!result.to_string().contains("cfr1"));
    // The same record is served on every read.
    assert_eq!(lab.read(&result_uri(&lab)).await?, result);
    drop(lab);
    Ok(())
}

#[tokio::test]
async fn a_reader_without_world_actions_gets_no_measures() -> TestResult {
    let lab = result_lab(false, 1).await?;
    let result = lab.read(&result_uri(&lab)).await?;
    assert_eq!(result["availability"]["state"], "partial");
    let withheld: Vec<_> = list(&result["availability"]["withheld"])
        .iter()
        .map(|entry| entry["member"].clone())
        .collect();
    assert_eq!(
        withheld,
        [
            "/conditions/0/measures",
            "/conditions/1/measures",
            "/members/0/measures",
            "/members/1/measures",
        ]
    );
    for entry in list(&result["conditions"])
        .iter()
        .chain(list(&result["members"]))
    {
        assert!(entry.get("measures").is_none());
    }
    let states: Vec<_> = list(&result["members"])
        .iter()
        .map(|member| member["state"].clone())
        .collect();
    assert_ne!(states, ["complete", "complete"]);
    drop(lab);
    Ok(())
}

/// The refusal of a second ensemble of the lab that measures the society.
async fn measuring(lab: &LabV1) -> TestResult<String> {
    let horizon = (PlanV1::default().horizon, PlanV1::default().assignments);
    let profile = profile_of(GatewayModeProfileIdV1::Local);
    let mut request = ensemble_request(
        lab.preview_id.inner(),
        lab.parent,
        lab.society,
        profile,
        horizon,
    );
    measure_body(&mut request, lab.society);
    let refused = lab
        .gateway
        .create_counterfactual(
            lab.gateway
                .authorize_operation(
                    GatewayOperationV1::CREATE_ENSEMBLE,
                    Some(actor()?),
                    None,
                    None,
                )
                .await?,
            "measured",
            request,
        )
        .await
        .map(drop);
    Ok(format!("{refused:?}"))
}

#[tokio::test]
async fn a_measure_of_an_unobserved_entity_is_not_admissible() -> TestResult {
    let lab = result_lab(true, 2).await?;
    let refused = measuring(&lab).await?;
    assert!(refused.contains("Rejected"), "{refused}");
    assert!(refused.contains("measure 0 names an entity"), "{refused}");
    assert!(!refused.contains(&lab.society.inner().to_string()));
    drop(lab);
    Ok(())
}

#[tokio::test]
async fn measures_need_the_world_actions_of_the_parent() -> TestResult {
    let lab = result_lab(false, 2).await?;
    let refused = measuring(&lab).await?;
    assert!(refused.contains("AuthorizationDenied"), "{refused}");
    let (status, ..) = refusal_on(&lab.app, "/v1/ensembles/no/result").await?;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    drop(lab);
    Ok(())
}

#[tokio::test]
async fn measured_values_come_from_each_member_fork() -> TestResult {
    let mut operations = OPERATIONS.to_vec();
    operations.push(GatewayOperationV1::READ_ENSEMBLE_RESULT);
    operations.push(GatewayOperationV1::SUBMIT_WORLD_ACTION);
    let lab = lab(PlanV1 {
        operations,
        measured: true,
        ..PlanV1::default()
    })
    .await?;
    let result = lab.read(&result_uri(&lab)).await?;
    assert_eq!(result["measures_outcome"], json!({"state": "complete"}));
    assert_eq!(result["measures"][0]["field"], "pos_x");
    let members = list(&result["members"]);
    assert_eq!(members.len(), 2);
    for member in members {
        let value = &member["measures"][0];
        assert_eq!(value["value_micro"], json!(1_000_000), "{value}");
        assert_eq!(value["observed_seq"], json!(2), "{value}");
        assert_eq!(value["observed_in_horizon_tick"], false, "{value}");
    }
    assert_eq!(list(&result["conditions"]).len(), 2);
    drop(lab);
    Ok(())
}

#[tokio::test]
async fn no_served_result_holds_a_member_result_digest() -> TestResult {
    let lab = result_lab(true, 2).await?;
    let claim = stored_claim(&lab.gateway, lab.ensemble_id).await?;
    let results = on_host(&lab.gateway, move |host| {
        read_member_results(host, claim.claim_ref()).map_err(|error| format!("{error:?}"))
    })
    .await?;
    let served = lab.read(&result_uri(&lab)).await?.to_string();
    assert_eq!(results.len(), 2);
    for result in results {
        let digest = result.cfr1_digest.ok_or("a complete member has a digest")?;
        let hex = blake3::Hash::from_bytes(digest).to_hex();
        assert!(!served.contains(hex.as_str()), "{served}");
    }
    drop(lab);
    Ok(())
}

#[tokio::test]
async fn an_erased_actor_serves_no_result() -> TestResult {
    let lab = result_lab(true, 2).await?;
    lab.read(&result_uri(&lab)).await?;
    let claim = stored_claim(&lab.gateway, lab.ensemble_id).await?;
    let root = TimelineId::from_ulid(claim.record.request_content_ref.timeline_id);
    on_host(&lab.gateway, move |host| {
        host.freeze_timeline_for_test(root);
        Ok(())
    })
    .await?;
    assert_eq!(
        refusal_on(&lab.app, &result_uri(&lab)).await?,
        refused(StatusCode::GONE, "deleted", false)
    );
    drop(lab);
    Ok(())
}

/// The body of an ensemble request of the lab that measures the society.
fn measured_body(lab: &LabV1) -> Value {
    let condition = |name: &str, value_micro: i64| {
        let item = json!({
            "ordinal": 0,
            "effective_tick": 1,
            "target_entity_id": lab.society.inner().to_string(),
            "field": AREA_A_INTERVENTION_FIELD,
            "operation": "set",
            "value_micro": value_micro,
        });
        json!({"label": "member", "condition": name, "interventions": [item]})
    };
    json!({
        "parent_cut": {"timeline_id": lab.parent.to_string(), "seq": 2},
        "horizon_ticks": PlanV1::default().horizon,
        "profile_id": profile_of(GatewayModeProfileIdV1::Local),
        "conditions": [condition("ordinary", 500_000), condition("adversarial", -500_000)],
        "measures": [{
            "state_schema_id": "world.body.v1",
            "entity_id": lab.society.inner().to_string(),
            "field": "pos_x",
        }],
    })
}

#[tokio::test]
async fn a_measure_check_over_its_time_is_a_gateway_timeout() -> TestResult {
    let mut operations = OPERATIONS.to_vec();
    operations.push(GatewayOperationV1::SUBMIT_WORLD_ACTION);
    let lab = lab(PlanV1 {
        operations,
        run: None,
        measured: true,
        ..PlanV1::default()
    })
    .await?;
    let create = format!("/v1/decision-previews/{}/ensembles", lab.preview_id);
    let slow = app_of(
        lab.gateway
            .clone()
            .with_measure_time_for_test(Duration::ZERO),
    );
    let body = measured_body(&lab);
    let (status, answer) = send(&slow, "POST", &create, Some("late"), Some(&body)).await?;
    assert_eq!(status, StatusCode::GATEWAY_TIMEOUT, "{answer}");
    assert_eq!(answer["code"], "temporarily-unavailable");
    assert_eq!(answer["retryable"], true);
    // With its time, the same request is admitted.
    let (status, answer) = send(&lab.app, "POST", &create, Some("late"), Some(&body)).await?;
    assert_eq!(status, StatusCode::ACCEPTED, "{answer}");
    drop(lab);
    Ok(())
}

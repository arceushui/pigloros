use axum::http::StatusCode;
use serde_json::{json, Value};
use ulid::Ulid;

use super::*;

const PREVIEW: &str = "01JC0GATEWAYW90PREV1EW0001";
const PARENT: &str = "01JC0GATEWAYW90T1ME11NE001";
const TARGET: &str = "01JC0GATEWAYF1XTVREACT0R00";

fn id(text: &str) -> Ulid {
    canonical_ulid(text).unwrap_or_default()
}

fn item() -> Value {
    json!({
        "ordinal": 0,
        "effective_tick": 5,
        "target_entity_id": TARGET,
        "field": "price",
        "operation": "set",
        "value_micro": 7,
    })
}

fn fork_body() -> Value {
    json!({
        "parent_cut": {"timeline_id": PARENT, "seq": 2},
        "horizon_ticks": 10,
        "profile_id": "deterministic-local-v1",
        "label": "first",
        "interventions": [item()],
    })
}

fn condition(name: &str) -> Value {
    json!({"label": "member", "condition": name, "interventions": [item()]})
}

fn ensemble_body() -> Value {
    json!({
        "parent_cut": {"timeline_id": PARENT, "seq": 2},
        "horizon_ticks": 10,
        "profile_id": "deterministic-local-v1",
        "conditions": [condition("ordinary"), condition("adversarial")],
        "measures": [],
    })
}

/// `body` with the member at the JSON pointer `pointer` set to `value`.
fn with(mut body: Value, pointer: &str, value: Value) -> Value {
    if let Some(member) = body.pointer_mut(pointer) {
        *member = value;
    }
    body
}

/// `body` with the object member `name` at the pointer `object` set.
fn added(mut body: Value, object: &str, name: &str, value: Value) -> Value {
    if let Some(Value::Object(members)) = body.pointer_mut(object) {
        members.insert(name.to_owned(), value);
    }
    body
}

fn intervention(rationale: Option<&str>) -> InterventionRequestV1 {
    InterventionRequestV1 {
        effective_tick: 5,
        ordinal: 0,
        target_entity_id: id(TARGET),
        field: "price".to_owned(),
        value_micro: 7,
        rationale: rationale.map(str::to_owned),
    }
}

fn cut() -> ParentCutV1 {
    ParentCutV1 {
        timeline_id: id(PARENT),
        seq: 2,
    }
}

#[test]
fn a_fork_body_is_the_stored_request() {
    let body = added(fork_body(), "/interventions/0", "rationale", json!("why"));
    let expected = CommitRequestV1::Fork(ForkRequestV1 {
        preview_id: id(PREVIEW),
        parent_cut: cut(),
        horizon_ticks: 10,
        profile_id: "deterministic-local-v1".to_owned(),
        label: "first".to_owned(),
        interventions: vec![intervention(Some("why"))],
    });
    assert_eq!(fork_request(PREVIEW, &body), Ok(expected));
}

#[test]
fn an_ensemble_body_is_the_stored_request() {
    let member = |condition| EnsembleForkRequestV1 {
        label: "member".to_owned(),
        condition,
        interventions: vec![intervention(None)],
    };
    let expected = CommitRequestV1::Ensemble(EnsembleRequestV1 {
        preview_id: id(PREVIEW),
        parent_cut: cut(),
        horizon_ticks: 10,
        profile_id: "deterministic-local-v1".to_owned(),
        forks: vec![
            member(ConditionV1::Ordinary),
            member(ConditionV1::Adversarial),
        ],
        measures: Vec::new(),
    });
    assert_eq!(ensemble_request(PREVIEW, &ensemble_body()), Ok(expected));
}

#[test]
fn a_fork_body_outside_the_contract_is_malformed() {
    let bodies = [
        json!([]),
        added(fork_body(), "", "extra", json!(1)),
        with(fork_body(), "/profile_id", json!("Local")),
        with(fork_body(), "/parent_cut/timeline_id", json!("no")),
        with(
            fork_body(),
            "/interventions/0/target_entity_id",
            json!("no"),
        ),
        with(fork_body(), "/interventions/0/operation", json!("add")),
        added(fork_body(), "/interventions/0", "rationale", Value::Null),
        with(fork_body(), "/label", json!("x".repeat(129))),
        with(fork_body(), "/label", json!("é".repeat(65))),
        added(
            fork_body(),
            "/interventions/0",
            "rationale",
            json!("é".repeat(65)),
        ),
        with(fork_body(), "/horizon_ticks", json!(70_000)),
        with(fork_body(), "/horizon_ticks", json!(0)),
        with(fork_body(), "/interventions", json!([])),
    ];
    for body in bodies {
        assert_eq!(fork_request(PREVIEW, &body), Err(malformed()), "{body}");
    }
    assert_eq!(fork_request("no", &fork_body()), Err(malformed()));
    assert_eq!(malformed().status(), StatusCode::BAD_REQUEST);
}

#[test]
fn an_ensemble_body_outside_the_contract_is_malformed() {
    let seventeen: Vec<Value> = (0..17).map(|_| condition("adversarial")).collect();
    let bodies = [
        json!([]),
        added(ensemble_body(), "", "label", json!("x")),
        with(ensemble_body(), "/conditions", json!([])),
        with(ensemble_body(), "/conditions", json!(seventeen)),
        with(ensemble_body(), "/measures", json!(vec![1; 17])),
        with(ensemble_body(), "/profile_id", json!("Local")),
        with(ensemble_body(), "/conditions/0/condition", json!("neutral")),
        with(ensemble_body(), "/parent_cut/timeline_id", json!("no")),
        with(
            ensemble_body(),
            "/conditions/1/interventions/0/target_entity_id",
            json!("no"),
        ),
        with(ensemble_body(), "/conditions/0/label", json!("")),
        with(
            ensemble_body(),
            "/conditions/0/label",
            json!("é".repeat(65)),
        ),
    ];
    for body in bodies {
        assert_eq!(ensemble_request(PREVIEW, &body), Err(malformed()), "{body}");
    }
    assert_eq!(ensemble_request("no", &ensemble_body()), Err(malformed()));
}

/// The measure of the field `field` of one entity.
fn measure(field: &str) -> Value {
    json!({"state_schema_id": "world.body.v1", "entity_id": TARGET, "field": field})
}

#[test]
fn a_measure_list_outside_the_contract_is_malformed() {
    let outside = [
        json!(1),
        json!(["world.body.v1", TARGET, "pos_x"]),
        json!({"state_schema_id": "world.body.v1", "entity_id": TARGET}),
        added(measure("pos_x"), "", "unit", json!("micrometre")),
        with(measure("pos_x"), "/state_schema_id", json!(1)),
        with(measure("pos_x"), "/field", json!(1)),
        with(measure("pos_x"), "/entity_id", json!("no")),
        with(measure("pos_x"), "/state_schema_id", json!("")),
        with(measure("pos_x"), "/state_schema_id", json!("World.body")),
        with(measure("pos_x"), "/state_schema_id", json!("0world.body")),
        with(measure("pos_x"), "/state_schema_id", json!("world body")),
        with(measure("pos_x"), "/state_schema_id", json!("a".repeat(257))),
        measure(""),
        measure("Pos_x"),
        measure("0pos_x"),
        measure("pos:x"),
        measure(&"a".repeat(129)),
    ];
    let lists = outside.into_iter().map(|item| json!([item])).chain([json!([
        measure("pos_x"),
        measure("pos_y"),
        measure("pos_x")
    ])]);
    for list in lists {
        let body = with(ensemble_body(), "/measures", list);
        assert_eq!(ensemble_request(PREVIEW, &body), Err(malformed()), "{body}");
    }
}

const UNMEASURED: &str =
    "only the position and linear velocity of a world.body.v1 entity are measured";

#[test]
fn the_position_and_linear_velocity_of_a_body_are_admitted_in_order() {
    let fields = ["vel_lin_z", "pos_x"];
    let list: Vec<Value> = fields.iter().map(|field| measure(field)).collect();
    let body = with(ensemble_body(), "/measures", json!(list));
    let Ok(CommitRequestV1::Ensemble(request)) = ensemble_request(PREVIEW, &body) else {
        std::panic::resume_unwind(Box::new("expected an ensemble"));
    };
    let stored: Vec<_> = request
        .measures
        .iter()
        .map(|measure| {
            (
                measure.state_schema_id.as_str(),
                measure.entity_id,
                measure.field.as_str(),
            )
        })
        .collect();
    assert_eq!(
        stored,
        fields.map(|field| ("world.body.v1", id(TARGET), field))
    );
}

#[test]
fn what_no_run_does_yet_is_rejected() {
    let sixteen: Vec<Value> = (0..16)
        .map(|index| measure(&format!("field_{index}")))
        .collect();
    let replicated = [
        ("replicates", json!(1)),
        ("replicates", json!(16)),
        ("reissue_content_mode", json!("recorded")),
        ("reissue_content_mode", json!("fresh")),
        ("min_complete", json!(1)),
        ("min_complete", json!(16)),
    ]
    .map(|(name, value)| {
        let body = added(ensemble_body(), "/conditions/1", name, value);
        (body, "replicates are not run yet")
    });
    let others = [
        (
            with(ensemble_body(), "/measures", json!(sixteen)),
            UNMEASURED,
        ),
        (
            with(ensemble_body(), "/conditions/0/interventions", json!([])),
            "a condition needs an Intervention",
        ),
        (
            with(
                ensemble_body(),
                "/conditions",
                json!([with(condition("ordinary"), "/interventions", json!([]))]),
            ),
            "a condition needs an Intervention",
        ),
        (
            with(
                ensemble_body(),
                "/measures",
                json!([with(
                    measure("pos_x"),
                    "/state_schema_id",
                    json!(format!("a:b-c_d.{}", "9".repeat(248)))
                )]),
            ),
            UNMEASURED,
        ),
    ];
    for (body, detail) in replicated.into_iter().chain(others) {
        assert_eq!(
            ensemble_request(PREVIEW, &body),
            Err(not_run_yet(detail)),
            "{body}"
        );
    }
    let status = not_run_yet("x").status();
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
}

#[test]
fn a_replication_member_outside_the_contract_is_malformed() {
    let outside = [
        ("replicates", Value::Null),
        ("replicates", json!(0)),
        ("replicates", json!(17)),
        ("replicates", json!("3")),
        ("min_complete", Value::Null),
        ("min_complete", json!(0)),
        ("min_complete", json!(17)),
        ("reissue_content_mode", Value::Null),
        ("reissue_content_mode", json!("stale")),
        ("reissue_content_mode", json!({"fresh": null})),
    ];
    for (name, value) in outside {
        let body = added(ensemble_body(), "/conditions/1", name, value);
        assert_eq!(ensemble_request(PREVIEW, &body), Err(malformed()), "{body}");
    }
}

/// A body that is both outside the contract and more than any run does yet is
/// outside the contract.
#[test]
fn a_malformed_body_is_refused_before_the_interim_rule() {
    let measured = with(ensemble_body(), "/measures", json!([measure("pos_x")]));
    let unmoved = with(ensemble_body(), "/conditions/0/interventions", json!([]));
    let bodies = [
        added(measured.clone(), "/conditions/1", "replicates", Value::Null),
        with(measured.clone(), "/conditions/1/label", json!("")),
        with(measured, "/horizon_ticks", json!(0)),
        with(unmoved.clone(), "/conditions/0/label", json!("")),
        with(unmoved.clone(), "/parent_cut/seq", json!(0)),
        with(unmoved, "/conditions/1/interventions/0/field", json!("A")),
    ];
    for body in bodies {
        assert_eq!(ensemble_request(PREVIEW, &body), Err(malformed()), "{body}");
    }
    let huge = with(large(2_048), "/measures", json!([measure("pos_x")]));
    assert_eq!(ensemble_request(PREVIEW, &huge), Err(oversized()));
}

#[test]
fn one_condition_is_read_for_admission_to_refuse() {
    let body = with(
        ensemble_body(),
        "/conditions",
        json!([condition("adversarial")]),
    );
    let expected = CommitRequestV1::Ensemble(EnsembleRequestV1 {
        preview_id: id(PREVIEW),
        parent_cut: cut(),
        horizon_ticks: 10,
        profile_id: "deterministic-local-v1".to_owned(),
        forks: vec![EnsembleForkRequestV1 {
            label: "member".to_owned(),
            condition: ConditionV1::Adversarial,
            interventions: vec![intervention(None)],
        }],
        measures: Vec::new(),
    });
    assert_eq!(ensemble_request(PREVIEW, &body), Ok(expected));
    // Its one member is still bounded.
    let unlabelled = with(body.clone(), "/conditions/0/label", json!(""));
    assert_eq!(ensemble_request(PREVIEW, &unlabelled), Err(malformed()));
    let endless = with(body, "/horizon_ticks", json!(0));
    assert_eq!(ensemble_request(PREVIEW, &endless), Err(malformed()));
}

#[test]
fn an_array_in_place_of_an_object_is_malformed() {
    let item_array = json!([0, 5, TARGET, "price", "set", 7]);
    let cut_array = json!([PARENT, 2]);
    let fork = [
        json!([cut_array, 10, "deterministic-local-v1", "first", [item()]]),
        with(fork_body(), "/parent_cut", cut_array.clone()),
        with(fork_body(), "/interventions/0", item_array.clone()),
    ];
    for body in fork {
        assert_eq!(fork_request(PREVIEW, &body), Err(malformed()), "{body}");
    }
    let ensemble = [
        json!([cut_array, 10, "deterministic-local-v1", [], []]),
        with(ensemble_body(), "/parent_cut", cut_array),
        with(
            ensemble_body(),
            "/conditions/1",
            json!(["member", "adversarial", [item()]]),
        ),
        with(ensemble_body(), "/conditions/1/interventions/0", item_array),
    ];
    for body in ensemble {
        assert_eq!(ensemble_request(PREVIEW, &body), Err(malformed()), "{body}");
    }
}

#[test]
fn a_name_written_as_an_object_is_malformed() {
    let operation = json!({"set": null});
    let fork = with(fork_body(), "/interventions/0/operation", operation.clone());
    assert_eq!(fork_request(PREVIEW, &fork), Err(malformed()));
    for (path, value) in [
        ("/conditions/1/condition", json!({"adversarial": null})),
        ("/conditions/1/interventions/0/operation", operation),
    ] {
        let body = with(ensemble_body(), path, value);
        assert_eq!(ensemble_request(PREVIEW, &body), Err(malformed()), "{body}");
    }
}

/// An ensemble body of two members of 1,024 Interventions each, the first
/// `explained` of which carry a rationale.
fn large(explained: usize) -> Value {
    let rationale = "r".repeat(100);
    let member = |name: &str, first: usize| {
        let items: Vec<Value> = (0..1_024)
            .map(|ordinal| {
                let mut entry = with(item(), "/ordinal", json!(ordinal));
                if first + ordinal < explained {
                    entry = added(entry, "", "rationale", json!(rationale));
                }
                entry
            })
            .collect();
        with(condition(name), "/interventions", json!(items))
    };
    let conditions = json!([member("ordinary", 0), member("adversarial", 1_024)]);
    with(ensemble_body(), "/conditions", conditions)
}

#[test]
fn a_request_that_does_not_fit_one_record_is_oversized() {
    let fits = |explained: &usize| ensemble_request(PREVIEW, &large(*explained)).is_ok();
    let counts: Vec<usize> = (0..=2_048).collect();
    let first_refused = counts.partition_point(fits);
    assert!((1..2_048).contains(&first_refused));
    // The first refusal still encodes: it only leaves no room for the record.
    let request = ensemble_request(PREVIEW, &large(first_refused - 1));
    let Ok(CommitRequestV1::Ensemble(mut stored)) = request else {
        std::panic::resume_unwind(Box::new("expected an ensemble"));
    };
    let longer = stored
        .forks
        .iter_mut()
        .flat_map(|fork| &mut fork.interventions);
    for item in longer.skip(first_refused - 1).take(1) {
        item.rationale = Some("r".repeat(100));
    }
    let length = stored.to_bytes().map(|bytes| bytes.len());
    let plan = EnsemblePlanRecordV1::admission_len(&stored);
    assert_eq!(
        length.map(|len| ensemble_request_fits(len, plan)),
        Ok(false)
    );
    for explained in [first_refused, 2_048] {
        assert_eq!(
            ensemble_request(PREVIEW, &large(explained)),
            Err(oversized()),
            "{explained}"
        );
    }
    assert_eq!(oversized().status(), StatusCode::PAYLOAD_TOO_LARGE);
}

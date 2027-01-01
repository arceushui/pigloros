//! The transcript checker through its public functions and its command.

use std::error::Error;
use std::fs;
use std::process::Command;

use pos_reference::client_transcript::{
    check_client_transcript_v1, ClientFixtureRulesV1, GatewayContractV1, TranscriptRejectionV1,
    TranscriptRuleV1, TranscriptSetupErrorV1, TranscriptUnavailableV1, MAX_BODY_BYTES,
    MAX_EXCHANGES, MAX_HEADERS, MAX_HEADER_NAME_BYTES, MAX_HEADER_VALUE_BYTES, MAX_TARGET_BYTES,
    MAX_TRANSCRIPT_BYTES,
};
use serde_json::{json, Value};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

const CONTRACT: &[u8] = include_bytes!("../../../contracts/gateway/v1/openapi.json");
const TRANSCRIPT: &[u8] = include_bytes!("vectors/client_transcript/transcript.json");
const RECORDED: &[u8] = include_bytes!("vectors/client_transcript/recorded.json");
const RULES: &[u8] = include_bytes!("vectors/client_transcript/rules.json");
const OUTCOME: &[u8] = include_bytes!("vectors/client_transcript/outcome.cbor");

const ACTOR: &str = "01JC0GATEWAYF1XTVREACT0R00";
const OTHER: &str = "01JC0GATEWAYW9ENT1TY000001";
const TIMELINE: &str = "01JC0GATEWAYW9T1ME11NE0001";
const EXPORT: &str = "01JC0GATEWAYW90EXP0RT00001";

const UNREADABLE: &str = "transcript-unreadable";
const TRUNCATED: &str = "transcript-truncated";
const OVER_LIMIT: &str = "transcript-over-limit";
const INVALID: &str = "invalid-request";
const NOT_SERVED: &str = "operation-not-served";
const RESENT: &str = "unsettled-request-resent";
const FAILED_READ: &str = "failed-read";
const INVALID_ANSWER: &str = "invalid-answer";

fn rules_value() -> Value {
    json!({
        "format": "pigloros.client-fixture-rules.v1",
        "peer": "real-gateway",
        "request_fields": {},
        "drop": [],
        "label": [],
        "refused_reads": [],
        "lost_answers": [],
    })
}

fn hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<Vec<_>>()
        .concat()
}

fn answer(status: u16, body: &Value) -> Value {
    json!({"status": status, "headers": [], "body": hex(body.to_string().as_bytes())})
}

const fn lost() -> Value {
    Value::Null
}

/// One exchange of the actor; `body` is sent as written.
fn exchange(method: &str, target: &str, key: Option<&str>, body: &str, reply: Value) -> Value {
    let mut headers = vec![json!(["x-piglor-actor-entity", ACTOR])];
    if let Some(key) = key {
        headers.push(json!(["Idempotency-Key", key]));
    }
    if !body.is_empty() {
        headers.push(json!(["Content-Type", "application/json; charset=utf-8"]));
    }
    let mut one = json!({
        "method": method,
        "target": target,
        "headers": headers,
        "body": hex(body.as_bytes()),
        "dropped": false,
    });
    one["answer"] = reply;
    one
}

fn get(target: &str, reply: Value) -> Value {
    exchange("GET", target, None, "", reply)
}

fn health() -> Value {
    get("/health", answer(200, &json!({})))
}

fn events(query: &str, reply: Value) -> Value {
    get(&format!("/v1/timelines/{TIMELINE}/events{query}"), reply)
}

fn session_cursor(cursor: &str) -> String {
    format!("v1.{}.{TIMELINE}.{cursor}", "0a".repeat(32))
}

const EXPORT_BODY: &str =
    r#"{"schema_version":1,"include":["events"],"external_copy_acknowledged":true}"#;

fn export(key: &str, reply: Value) -> Value {
    exchange("POST", "/v1/me/exports", Some(key), EXPORT_BODY, reply)
}

fn timeline(name: &str, reply: Value) -> Value {
    let body = json!({"name": name}).to_string();
    exchange("POST", "/v1/timelines", None, &body, reply)
}

fn created() -> Value {
    answer(201, &json!({"id": TIMELINE, "name": "mine", "head": 0}))
}

fn receipt() -> Value {
    let url = format!("/v1/me/exports/{EXPORT}");
    answer(202, &json!({"request_id": EXPORT, "operation_url": url}))
}

fn problem(status: u16, code: &str, retryable: bool) -> Value {
    answer(status, &json!({"code": code, "retryable": retryable}))
}

fn event(id: &str, sequence: u64, payload: &Value) -> Value {
    json!({
        "id": id,
        "entity": OTHER,
        "event_type": "society.signal",
        "seq": sequence,
        "payload": payload,
        "payload_hex": "a0",
    })
}

fn page(events_read: &[Value]) -> Value {
    answer(
        200,
        &json!({"events": events_read, "next_from_seq": null, "next_cursor": null}),
    )
}

fn transcript_value(mut exchanges: Vec<Value>) -> Value {
    for (n, each) in (1..).zip(&mut exchanges) {
        each["n"] = json!(n);
    }
    let mut whole = json!({
        "format": "pigloros.client-transcript.v1",
        "peer": "real-gateway",
        "truncated": false,
    });
    whole["exchanges"] = Value::Array(exchanges);
    whole
}

fn contract() -> TestResult<GatewayContractV1> {
    GatewayContractV1::parse(CONTRACT).map_err(|error| error.code().into())
}

fn rules(value: &Value) -> TestResult<ClientFixtureRulesV1> {
    ClientFixtureRulesV1::parse(value.to_string().as_bytes()).map_err(|error| error.code().into())
}

fn check_bytes(
    contract: &GatewayContractV1,
    rules_of_case: &Value,
    bytes: &[u8],
) -> TestResult<Result<Vec<u8>, TranscriptRejectionV1>> {
    let rules_of_case = rules(rules_of_case)?;
    Ok(check_client_transcript_v1(contract, &rules_of_case, bytes))
}

fn check_with(
    rules_of_case: &Value,
    exchanges: Vec<Value>,
) -> TestResult<Result<Vec<u8>, TranscriptRejectionV1>> {
    let bytes = transcript_value(exchanges).to_string().into_bytes();
    check_bytes(&contract()?, rules_of_case, &bytes)
}

fn outcome_bytes(rules_of_case: &Value, exchanges: Vec<Value>) -> TestResult<Vec<u8>> {
    check_with(rules_of_case, exchanges)?.map_err(|rejection| rejection.code().into())
}

fn outcome(rules_of_case: &Value, exchanges: Vec<Value>) -> TestResult<Value> {
    let bytes = outcome_bytes(rules_of_case, exchanges)?;
    let decoded: ciborium::value::Value = ciborium::from_reader(bytes.as_slice())?;
    Ok(decoded.deserialized()?)
}

/// The code and exchange number of a rejected transcript, `("pass", 0)` for a passing one.
const fn verdict_of(result: &Result<Vec<u8>, TranscriptRejectionV1>) -> (&'static str, u64) {
    match result {
        Ok(_) => ("pass", 0),
        Err(rejection @ TranscriptRejectionV1::Unavailable(_)) => (rejection.code(), 0),
        Err(rejection @ TranscriptRejectionV1::Fail { exchange, .. }) => {
            (rejection.code(), *exchange)
        }
    }
}

fn verdict(exchanges: Vec<Value>) -> TestResult<(&'static str, u64)> {
    Ok(verdict_of(&check_with(&rules_value(), exchanges)?))
}

fn assert_passes(exchanges: Vec<Value>) -> TestResult {
    assert_eq!(verdict(exchanges)?, ("pass", 0));
    Ok(())
}

#[test]
fn the_vector_transcript_gives_the_independently_encoded_outcome() -> TestResult {
    let pinned = contract()?;
    assert_eq!(pinned.digest(), *blake3::hash(CONTRACT).as_bytes());
    let rules_of_case = serde_json::from_slice(RULES)?;
    let result = check_bytes(&pinned, &rules_of_case, TRANSCRIPT)?;
    assert_eq!(result, Ok(OUTCOME.to_vec()));
    Ok(())
}

#[test]
fn the_recorded_transcript_counts_a_dropped_answer_and_its_retry_once() -> TestResult {
    let mut stand_in = rules_value();
    stand_in["peer"] = json!("stand-in");
    stand_in["lost_answers"] = json!(["createExport"]);
    let result = check_bytes(&contract()?, &stand_in, RECORDED)?;
    let bytes = result.map_err(TranscriptRejectionV1::code)?;
    let decoded: ciborium::value::Value = ciborium::from_reader(bytes.as_slice())?;
    let decoded: Value = decoded.deserialized()?;
    assert_eq!(
        decoded["operations"],
        json!([{"operation": "createExport", "status": 202}])
    );
    Ok(())
}

#[test]
fn a_dropped_exchange_must_be_the_one_the_case_drops() -> TestResult {
    let withheld = |mut one: Value| {
        one["answer"] = lost();
        one["dropped"] = json!(true);
        one
    };
    let drops_an_export = || {
        let mut expecting = rules_value();
        expecting["lost_answers"] = json!(["createExport"]);
        expecting
    };
    let retried = vec![withheld(export("k", lost())), export("k", receipt())];
    assert!(check_with(&drops_an_export(), retried.clone())?.is_ok());
    let other = vec![
        withheld(timeline("mine", lost())),
        export("k", receipt()),
    ];
    for (rules_of_case, exchanges) in [
        (drops_an_export(), vec![export("k", receipt())]),
        (drops_an_export(), other),
        (rules_value(), retried),
    ] {
        let result = check_with(&rules_of_case, exchanges)?;
        assert_eq!(verdict_of(&result), ("lost-answer-mismatch", 0));
    }
    Ok(())
}

#[test]
fn a_stand_in_run_of_a_real_gateway_fixture_fails() -> TestResult {
    let result = check_bytes(&contract()?, &rules_value(), RECORDED)?;
    assert_eq!(verdict_of(&result), ("peer-mismatch", 0));
    Ok(())
}

#[test]
fn every_error_code_is_stable() {
    let unavailable = [
        (TranscriptUnavailableV1::Unreadable, UNREADABLE),
        (TranscriptUnavailableV1::Truncated, TRUNCATED),
        (TranscriptUnavailableV1::OverLimit, OVER_LIMIT),
    ];
    for (reason, code) in unavailable {
        assert_eq!(TranscriptRejectionV1::Unavailable(reason).code(), code);
    }
    let failed = [
        (TranscriptRuleV1::PeerMismatch, "peer-mismatch"),
        (TranscriptRuleV1::OperationNotServed, NOT_SERVED),
        (TranscriptRuleV1::InvalidRequest, INVALID),
        (TranscriptRuleV1::KeyReused, "idempotency-key-reused"),
        (TranscriptRuleV1::UnsettledResent, RESENT),
        (
            TranscriptRuleV1::UnsupportedVersionResent,
            "unsupported-version-resent",
        ),
        (TranscriptRuleV1::UnknownCursor, "unknown-cursor"),
        (TranscriptRuleV1::FailedRead, FAILED_READ),
        (TranscriptRuleV1::InvalidAnswer, INVALID_ANSWER),
        (TranscriptRuleV1::ConflictingEvent, "conflicting-event"),
    ];
    for (rule, code) in failed {
        let rejection = TranscriptRejectionV1::Fail { rule, exchange: 1 };
        assert_eq!(rejection.code(), code);
    }
    assert_eq!(
        TranscriptSetupErrorV1::Contract.code(),
        "contract-unsupported"
    );
    assert_eq!(
        TranscriptSetupErrorV1::Rules.code(),
        "fixture-rules-invalid"
    );
}

#[test]
fn fixture_rules_must_have_their_format() {
    let mut other_format = rules_value();
    other_format["format"] = json!("pigloros.client-fixture-rules.v2");
    let mut unknown = rules_value();
    unknown["extra"] = json!(1);
    for bytes in [
        "{".to_owned(),
        other_format.to_string(),
        unknown.to_string(),
    ] {
        assert_eq!(
            ClientFixtureRulesV1::parse(bytes.as_bytes()).map(|_| ()),
            Err(TranscriptSetupErrorV1::Rules),
            "{bytes}"
        );
    }
}

#[test]
fn an_unreadable_or_truncated_transcript_is_unavailable() -> TestResult {
    let pinned = contract()?;
    let whole = transcript_value(vec![health()]);
    let changed = |pointer: &str, value: Value| -> TestResult<Vec<u8>> {
        let mut changed = whole.clone();
        *changed.pointer_mut(pointer).ok_or("a member")? = value;
        Ok(changed.to_string().into_bytes())
    };
    let cut = whole.to_string().into_bytes();
    let cases = [
        (b"[]".to_vec(), UNREADABLE),
        (cut[..cut.len() - 1].to_vec(), TRUNCATED),
        (changed("/format", json!("other"))?, UNREADABLE),
        (changed("/truncated", json!(true))?, TRUNCATED),
        (changed("/exchanges/0/n", json!(2))?, UNREADABLE),
        (changed("/exchanges/0/dropped", json!(true))?, UNREADABLE),
        (changed("/exchanges/0/body", json!("0"))?, UNREADABLE),
        (changed("/exchanges/0/body", json!("zz"))?, UNREADABLE),
        (changed("/exchanges/0/body", json!("0z"))?, UNREADABLE),
        (
            changed("/exchanges/0/answer/body", json!("0A"))?,
            UNREADABLE,
        ),
    ];
    for (bytes, code) in cases {
        let result = check_bytes(&pinned, &rules_value(), &bytes)?;
        assert_eq!(verdict_of(&result), (code, 0));
    }
    let mut twice = vec![health(), health()];
    for each in &mut twice {
        each["answer"] = lost();
        each["dropped"] = json!(true);
    }
    assert_eq!(verdict(twice)?, (UNREADABLE, 0));
    Ok(())
}

#[test]
fn each_limit_admits_its_value_and_refuses_one_more() -> TestResult {
    let header_count = |count: usize| vec![json!(["x", "y"]); count];
    let named = |length: usize| vec![json!(["x".repeat(length), "y"])];
    let valued = |length: usize| vec![json!(["x", "y".repeat(length)])];
    let headers = [
        (header_count(MAX_HEADERS), header_count(MAX_HEADERS + 1)),
        (
            named(MAX_HEADER_NAME_BYTES),
            named(MAX_HEADER_NAME_BYTES + 1),
        ),
        (
            valued(MAX_HEADER_VALUE_BYTES),
            valued(MAX_HEADER_VALUE_BYTES + 1),
        ),
    ];
    for (most, more) in headers {
        for pointer in ["/headers", "/answer/headers"] {
            for (value, expected) in [(&most, "pass"), (&more, OVER_LIMIT)] {
                let mut one = health();
                *one.pointer_mut(pointer).ok_or("headers")? = json!(value);
                assert_eq!(verdict(vec![one])?.0, expected, "{pointer}");
            }
        }
    }

    let start = format!("/v1/timelines/{TIMELINE}/events?");
    for (length, expected) in [
        (MAX_TARGET_BYTES, "pass"),
        (MAX_TARGET_BYTES + 1, OVER_LIMIT),
    ] {
        let target = format!("{start}{}", "&".repeat(length - start.len()));
        assert_eq!(verdict(vec![get(&target, page(&[]))])?.0, expected);
    }

    assert_eq!(MAX_BODY_BYTES, 8_388_608);
    for (bytes, expected) in [(MAX_BODY_BYTES, "pass"), (MAX_BODY_BYTES + 1, OVER_LIMIT)] {
        let mut one = health();
        one["answer"]["body"] = json!("20".repeat(bytes));
        assert_eq!(verdict(vec![one])?.0, expected);
    }

    for (count, expected) in [(MAX_EXCHANGES, "pass"), (MAX_EXCHANGES + 1, OVER_LIMIT)] {
        assert_eq!(verdict(vec![health(); count])?.0, expected);
    }

    let pinned = contract()?;
    let mut padded = transcript_value(vec![health()]).to_string().into_bytes();
    padded.resize(MAX_TRANSCRIPT_BYTES, b' ');
    let result = check_bytes(&pinned, &rules_value(), &padded)?;
    assert_eq!(verdict_of(&result), ("pass", 0));
    padded.push(b' ');
    let result = check_bytes(&pinned, &rules_value(), &padded)?;
    assert_eq!(verdict_of(&result), (OVER_LIMIT, 0));
    Ok(())
}

#[test]
fn a_request_must_name_a_served_operation() -> TestResult {
    let ok = || answer(200, &json!({}));
    for (method, target) in [
        ("GET", "/v1/nothing"),
        ("PUT", "/health"),
        ("GET", "/health/"),
        ("GET", "/v1/replays"),
        ("GET", "/v1/timelines//events"),
    ] {
        let one = exchange(method, target, None, "", ok());
        assert_eq!(verdict(vec![health(), one])?, (NOT_SERVED, 2), "{target}");
    }

    // A draft operation is in the contract and is not served.
    let draft = json!({
        "components": {"schemas": {}},
        "paths": {"/x": {"post": {"operationId": "x", "x-pigloros-status": "draft"}}},
    });
    let loaded = GatewayContractV1::parse(draft.to_string().as_bytes())
        .map_err(TranscriptSetupErrorV1::code)?;
    let one = exchange("POST", "/x", None, "{}", ok());
    let bytes = transcript_value(vec![one]).to_string().into_bytes();
    let result = check_bytes(&loaded, &rules_value(), &bytes)?;
    assert_eq!(verdict_of(&result), (NOT_SERVED, 1));
    Ok(())
}

#[test]
fn a_request_must_be_valid_under_the_contract() -> TestResult {
    let ok = || page(&[]);
    for query in [
        "",
        "?limit=1",
        "?limit=100",
        "?&from_seq=0&",
        "?%6cimit=%35",
    ] {
        assert_passes(vec![events(query, ok())])?;
    }
    for query in [
        "?limit=0",
        "?limit=101",
        "?limit=x",
        "?limit",
        "?other=1",
        "?limit=1&limit=1",
        "?limit=%z",
        "?%z=1",
    ] {
        assert_eq!(verdict(vec![events(query, ok())])?, (INVALID, 1), "{query}");
    }
    // A percent escape in a path, in either case.
    let encoded = TIMELINE.replacen('J', "%4A", 1).replacen('1', "%31", 1);
    assert_passes(vec![get(&format!("/v1/timelines/{encoded}/events"), ok())])?;
    // A plus sign makes no integer.
    assert_eq!(verdict(vec![events("?limit=%2B5", ok())])?, (INVALID, 1));
    for id in ["short", "%", "%4", "%z0", "%0z", "%ff"] {
        let wrong = get(&format!("/v1/timelines/{id}/events"), ok());
        assert_eq!(verdict(vec![wrong])?, (INVALID, 1), "{id}");
    }

    let with_header = |name: &str, value: &str| {
        let mut one = events("", ok());
        one["headers"] = json!([[name, value]]);
        one
    };
    assert_passes(vec![with_header("unknown", "anything")])?;
    let bad_actor = with_header("X-Piglor-Actor-Entity", "nobody");
    assert_eq!(verdict(vec![bad_actor])?, (INVALID, 1));
    let mut two_actors = events("", ok());
    two_actors["headers"] = json!([
        ["x-piglor-actor-entity", ACTOR],
        ["x-piglor-actor-entity", ACTOR]
    ]);
    assert_eq!(verdict(vec![two_actors])?, (INVALID, 1));
    let body_on_get = exchange("GET", "/health", None, "{}", answer(200, &json!({})));
    assert_eq!(verdict(vec![body_on_get])?, (INVALID, 1));
    Ok(())
}

#[test]
fn a_request_body_must_be_sent_as_the_contract_asks() -> TestResult {
    let post = |body: &str| exchange("POST", "/v1/me/exports", Some("k"), body, receipt());
    assert_passes(vec![post(EXPORT_BODY)])?;
    for body in ["", "{", "{}"] {
        assert_eq!(verdict(vec![post(body)])?, (INVALID, 1), "{body}");
    }
    let without_key = exchange("POST", "/v1/me/exports", None, EXPORT_BODY, receipt());
    assert_eq!(verdict(vec![without_key])?, (INVALID, 1));
    for media in [json!([]), json!([["Content-Type", "text/plain"]])] {
        let mut one = post(EXPORT_BODY);
        let mut headers = vec![json!(["Idempotency-Key", "k"])];
        headers.extend(media.as_array().cloned().unwrap_or_default());
        one["headers"] = json!(headers);
        assert_eq!(verdict(vec![one])?, (INVALID, 1));
    }

    let location = r#"{"_type":"location","lat":1,"lon":2,"tst":3}"#;
    let owntracks = |body: &str, authorization: Option<&str>| {
        let target = "/v1/bridges/owntracks";
        let mut one = exchange("POST", target, None, body, answer(200, &json!([])));
        if let Some(authorization) = authorization {
            let mut headers = one["headers"].as_array().cloned().unwrap_or_default();
            headers.push(json!(["Authorization", authorization]));
            one["headers"] = json!(headers);
        }
        one
    };
    assert_passes(vec![owntracks(location, Some("Basic eA=="))])?;
    assert_passes(vec![owntracks("", Some("Basic eA=="))])?;
    for authorization in [None, Some("Bearer x")] {
        let one = owntracks(location, authorization);
        assert_eq!(verdict(vec![one])?, (INVALID, 1));
    }
    Ok(())
}

#[test]
fn a_header_that_states_one_thing_is_sent_once() -> TestResult {
    let twice = |mut one: Value, name: &str, value: &str| {
        let mut headers = one["headers"].as_array().cloned().unwrap_or_default();
        headers.push(json!([name, value]));
        headers.push(json!([name.to_uppercase(), value]));
        one["headers"] = json!(headers);
        one
    };
    let unkeyed = timeline("mine", created());
    for one in [
        twice(unkeyed.clone(), "idempotency-key", "k"),
        twice(unkeyed, "content-type", "application/json"),
        twice(health(), "authorization", "Basic eA=="),
        twice(health(), "x-piglor-actor-entity", ACTOR),
    ] {
        let headers = one["headers"].clone();
        assert_eq!(verdict(vec![one])?, (INVALID, 1), "{headers}");
    }
    Ok(())
}

#[test]
fn a_target_is_the_same_however_it_is_spelled() -> TestResult {
    let encoded = TIMELINE.replacen('J', "%4A", 1);
    let signal = json!({"entity_id": OTHER, "dimension": "trust", "value": 1}).to_string();
    let append = |id: &str, reply| {
        let target = format!("/v1/timelines/{id}/signals");
        exchange("POST", &target, None, &signal, reply)
    };
    assert_eq!(
        verdict(vec![append(TIMELINE, lost()), append(&encoded, lost())])?,
        (RESENT, 2)
    );
    // A read that fails is made good by the same read in another spelling.
    let first = events("?limit=1&from_seq=0", lost());
    let again = get(
        &format!("/v1/timelines/{encoded}/events?from_seq=0&limit=%31"),
        page(&[]),
    );
    assert_passes(vec![first, again])
}

#[test]
fn an_action_answer_holds_its_event() -> TestResult {
    let mut action = synthetic(&json!(true));
    action["paths"]["/x"]["post"]["operationId"] = json!("submitAction");
    let loaded = GatewayContractV1::parse(action.to_string().as_bytes())
        .map_err(TranscriptSetupErrorV1::code)?;
    let send = |reply: Value| -> TestResult<Result<Vec<u8>, TranscriptRejectionV1>> {
        let one = exchange("POST", "/x", None, "{}", reply);
        let bytes = transcript_value(vec![one]).to_string().into_bytes();
        check_bytes(&loaded, &rules_value(), &bytes)
    };
    let empty = send(answer(201, &json!({})))?;
    assert_eq!(verdict_of(&empty), ("invalid-answer", 1));
    let held = send(answer(201, &event("e", 1, &json!({}))))?;
    let bytes = held.map_err(TranscriptRejectionV1::code)?;
    let decoded: ciborium::value::Value = ciborium::from_reader(bytes.as_slice())?;
    let decoded: Value = decoded.deserialized()?;
    assert_eq!(
        decoded["events"],
        json!([{"event_type": "society.signal", "payload": {}}])
    );
    Ok(())
}

#[test]
fn an_idempotency_key_keeps_its_request() -> TestResult {
    let first = || export("k", receipt());
    assert_passes(vec![first(), first()])?;
    let spaced = format!("{EXPORT_BODY} ");
    let other_body = exchange("POST", "/v1/me/exports", Some("k"), &spaced, receipt());
    let consent = r#"{"consent_ref":"01JC0GATEWAYW90C0NSENT0002"}"#;
    let other_target = exchange(
        "POST",
        "/v1/me/consent-revocations",
        Some("k"),
        consent,
        receipt(),
    );
    let mut other_actor = first();
    other_actor["headers"][0][1] = json!(OTHER);
    let mut other_method = health();
    other_method["headers"] = json!([["idempotency-key", "k"]]);
    for second in [other_body, other_target, other_actor, other_method] {
        assert_eq!(
            verdict(vec![first(), second])?,
            ("idempotency-key-reused", 2)
        );
    }
    Ok(())
}

#[test]
fn an_unsettled_request_is_sent_again_only_with_its_key() -> TestResult {
    let unsettled = [
        lost(),
        problem(500, "internal-safe-failure", false),
        problem(503, "temporarily-unavailable", false),
        problem(504, "temporarily-unavailable", false),
        problem(429, "resource-limit-exceeded", true),
    ];
    for reply in unsettled {
        let keyed = || export("k1", reply.clone());
        assert_passes(vec![keyed(), export("k1", receipt())])?;
        let retried = export("k1", receipt());
        let resent = export("k2", receipt());
        assert_passes(vec![keyed(), retried, resent])?;
        assert_eq!(
            verdict(vec![keyed(), export("k2", receipt())])?,
            (RESENT, 2)
        );
        // The same body written another way is the same request.
        let reordered =
            r#"{"include":["events"],"schema_version":1,"external_copy_acknowledged":true}"#;
        let rewritten = exchange("POST", "/v1/me/exports", Some("k2"), reordered, receipt());
        assert_eq!(verdict(vec![keyed(), rewritten])?, (RESENT, 2));

        let keyless = timeline("mine", reply);
        assert_eq!(
            verdict(vec![keyless.clone(), timeline("mine", created())])?,
            (RESENT, 2)
        );
        assert_passes(vec![keyless.clone(), timeline("other", created())])?;
        let mut other_actor = timeline("mine", created());
        other_actor["headers"][0][1] = json!(OTHER);
        assert_passes(vec![keyless, other_actor])?;
    }
    // An operation without a key is not protected by one the client adds.
    let body = r#"{"name":"mine"}"#;
    let added = |reply| exchange("POST", "/v1/timelines", Some("k"), body, reply);
    assert_eq!(verdict(vec![added(lost()), added(created())])?, (RESENT, 2));
    // A settled answer frees the request.
    for reply in [
        created(),
        problem(400, "invalid-request", false),
        problem(502, "temporarily-unavailable", false),
    ] {
        assert_passes(vec![timeline("mine", reply), timeline("mine", created())])?;
    }
    // A read is never unsettled.
    assert_passes(vec![get("/health", lost()), health()])
}

#[test]
fn an_unsupported_version_request_is_not_sent_again() -> TestResult {
    let refused = || export("k1", problem(400, "unsupported-version", false));
    let mut again = export("k2", receipt());
    again["headers"][0][1] = json!(OTHER);
    assert_eq!(
        verdict(vec![refused(), again])?,
        ("unsupported-version-resent", 2)
    );
    let other = r#"{"schema_version":1,"include":["revisions"],"external_copy_acknowledged":true}"#;
    let changed = exchange("POST", "/v1/me/exports", Some("k2"), other, receipt());
    assert_passes(vec![refused(), changed])?;

    // The rule binds reads too.
    let old = get("/health", problem(503, "unsupported-version", false));
    assert_eq!(
        verdict(vec![old, health()])?,
        ("unsupported-version-resent", 2)
    );
    Ok(())
}

#[test]
fn a_page_cursor_comes_from_an_earlier_answer() -> TestResult {
    let cursor = session_cursor("1");
    let first = |reply_status: u16| {
        // The cursor of an answer that is not successful is never taken.
        let body = json!({"events": [], "next_cursor": cursor});
        events("", answer(reply_status, &body))
    };
    let next = || events(&format!("?cursor={cursor}"), page(&[]));
    assert_passes(vec![first(200), next()])?;
    assert_eq!(verdict(vec![next()])?, ("unknown-cursor", 1));
    assert_eq!(verdict(vec![first(503), next()])?, ("unknown-cursor", 2));
    let other = session_cursor("2");
    let wrong = events(&format!("?cursor={other}"), page(&[]));
    assert_eq!(verdict(vec![first(200), wrong])?, ("unknown-cursor", 2));

    let evidence = |query: &str, reply| {
        let target = format!("/v1/decision-previews/{OTHER}/evidence{query}");
        get(&target, reply)
    };
    let body = json!({"knowledge_next_cursor": "a+b"});
    let issued = evidence("", answer(200, &body));
    let follow = evidence("?knowledge_cursor=a%2Bb", answer(200, &json!({})));
    assert_passes(vec![issued.clone(), follow])?;
    // A plus sign in a query is a space, which no cursor holds.
    let plus = evidence("?knowledge_cursor=a+b", answer(200, &json!({})));
    assert_eq!(verdict(vec![issued, plus])?, (INVALID, 2));
    Ok(())
}

#[test]
fn a_refused_read_must_be_one_the_case_expects() -> TestResult {
    let target = format!("/v1/me/exports/{EXPORT}");
    let refused = |status, code: &str| get(&target, problem(status, code, false));
    for status in [199, 300, 400] {
        assert_eq!(verdict(vec![refused(status, "revoked")])?, (FAILED_READ, 1));
    }

    let mut expecting = rules_value();
    expecting["refused_reads"] = json!([
        {"operation": "getExport", "status": 403, "code": "revoked"},
        {"operation": "getExport", "status": 404},
    ]);
    let bare = get(&target, answer(404, &json!({})));
    let seen = outcome(
        &expecting,
        vec![refused(403, "revoked"), bare, refused(403, "revoked")],
    )?;
    assert_eq!(
        seen["refused_reads"],
        json!([
            {"operation": "getExport", "status": 403, "code": "revoked"},
            {"operation": "getExport", "status": 404, "code": null},
        ])
    );
    assert_eq!(seen["operations"], json!([]));
    for one in [
        refused(403, "deleted"),
        refused(410, "revoked"),
        get("/health", problem(403, "revoked", false)),
    ] {
        let result = check_with(&expecting, vec![one])?;
        assert_eq!(verdict_of(&result), (FAILED_READ, 1));
    }
    // A missing expected refusal changes the outcome.
    assert_ne!(
        outcome_bytes(&expecting, vec![refused(403, "revoked")])?,
        outcome_bytes(&expecting, vec![])?
    );
    Ok(())
}

#[test]
fn a_transient_read_that_later_succeeds_is_not_counted() -> TestResult {
    let target = format!("/v1/me/exports/{EXPORT}");
    let done = || get(&target, answer(200, &json!({"state": "exported"})));
    let once = outcome_bytes(&rules_value(), vec![done()])?;
    for reply in [
        lost(),
        problem(500, "internal-safe-failure", false),
        problem(503, "temporarily-unavailable", false),
        problem(504, "temporarily-unavailable", false),
        problem(429, "resource-limit-exceeded", true),
    ] {
        let failed = || get(&target, reply.clone());
        let polled = vec![failed(), failed(), done()];
        assert_eq!(outcome_bytes(&rules_value(), polled)?, once);
        // Without a later success the read fails where it was first made.
        assert_eq!(
            verdict(vec![health(), failed(), failed()])?,
            (FAILED_READ, 2)
        );
        assert_eq!(verdict(vec![done(), failed()])?, (FAILED_READ, 2));
        // Only the same request makes it good.
        let other = get("/health", answer(200, &json!({})));
        assert_eq!(verdict(vec![failed(), other])?, (FAILED_READ, 1));
    }

    // A refusal that settles the read is not made good by a later success.
    let denied = get(&target, problem(403, "revoked", false));
    assert_eq!(verdict(vec![denied, done()])?, (FAILED_READ, 1));

    let mut expecting = rules_value();
    expecting["refused_reads"] = json!([
        {"operation": "getExport", "status": 503, "code": "temporarily-unavailable"},
    ]);
    let busy = || get(&target, problem(503, "temporarily-unavailable", false));
    assert_eq!(
        outcome(&expecting, vec![busy()])?["refused_reads"],
        json!([{"operation": "getExport", "status": 503, "code": "temporarily-unavailable"}])
    );
    assert_eq!(
        outcome(&expecting, vec![busy(), done()])?["refused_reads"],
        json!([])
    );
    // An expected refusal does not cover a lost answer.
    let result = check_with(&expecting, vec![get(&target, lost())])?;
    assert_eq!(verdict_of(&result), (FAILED_READ, 1));
    Ok(())
}

/// An answer of a stand-in with these headers.
fn replied(status: u16, headers: &Value, body: &[u8]) -> Value {
    json!({"status": status, "headers": headers, "body": hex(body)})
}

fn headers_of(media: &str) -> Value {
    json!([["Content-Type", media], ["Cache-Control", "no-store"]])
}

/// An answer as the Gateway gives it.
fn given(status: u16, body: &Value) -> Value {
    let media = if status < 400 {
        "application/json"
    } else {
        "application/problem+json"
    };
    replied(status, &headers_of(media), body.to_string().as_bytes())
}

fn full_problem(status: u16, code: &str) -> Value {
    json!({
        "type": format!("urn:pigloros:gateway:v1:problem:{code}"),
        "title": "Refused",
        "status": status,
        "detail": "",
        "instance": "/v1/me/exports",
        "code": code,
        "schema_id": "urn:pigloros:gateway:v1:schema:problem",
        "retryable": false,
    })
}

/// The answer body of a golden example of the contract.
fn example_body(name: &str) -> TestResult<Value> {
    let examples = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../contracts/gateway/v1/examples"
    );
    let text = fs::read_to_string(format!("{examples}/{name}.json"))?;
    let example: Value = serde_json::from_str(&text)?;
    Ok(example["response"]["body"].clone())
}

/// A quota refusal that names when to try again.
fn retry_after(seconds: &str) -> Value {
    let mut reply = given(429, &full_problem(429, "resource-limit-exceeded"));
    reply["headers"] = json!([
        ["Content-Type", "Application/Problem+JSON; charset=utf-8"],
        ["Cache-Control", "no-store"],
        ["Retry-After", seconds]
    ]);
    reply
}

fn stand_in_verdict(one: Value) -> TestResult<(&'static str, u64)> {
    let mut rules_of_case = rules_value();
    rules_of_case["peer"] = json!("stand-in");
    let mut whole = transcript_value(vec![one]);
    whole["peer"] = json!("stand-in");
    let bytes = whole.to_string().into_bytes();
    let result = check_bytes(&contract()?, &rules_of_case, &bytes)?;
    Ok(verdict_of(&result))
}

#[test]
fn a_stand_in_gives_the_answers_the_contract_allows() -> TestResult {
    let export_target = format!("/v1/me/exports/{EXPORT}");
    let signals = format!("/v1/timelines/{TIMELINE}/signals");
    let signal = json!({"entity_id": OTHER, "dimension": "trust", "value": 0.5}).to_string();
    let consent = r#"{"consent_ref":"01JC0GATEWAYW90C0NSENT0001"}"#;
    let ok = |body| -> TestResult<Value> { Ok(given(200, &example_body(body)?)) };
    let revoked = given(201, &example_body("consent-revocation-recorded")?);
    let appended = given(201, &example_body("signal-appended")?);
    let admitted = given(202, &example_body("export-admitted")?);
    let member = replied(200, &headers_of("application/cbor"), b"\xff");
    let unlisted = given(502, &full_problem(502, "temporarily-unavailable"));
    let accepted = [
        get("/health", ok("health-ready")?),
        get("/v1/session", ok("session-local")?),
        get(&export_target, ok("export-exported")?),
        get(&format!("{export_target}/members/1"), member),
        exchange(
            "POST",
            "/v1/me/consent-revocations",
            Some("k"),
            consent,
            revoked,
        ),
        exchange("POST", &signals, None, &signal, appended),
        export("k", admitted),
        export("k", given(403, &full_problem(403, "revoked"))),
        export("k", retry_after("1")),
        // An undeclared problem status falls to the `default` answer.
        export("k", unlisted),
        export("k", lost()),
    ];
    for one in accepted {
        let target = one["target"].clone();
        assert_eq!(stand_in_verdict(one)?, ("pass", 0), "{target}");
    }
    Ok(())
}

#[test]
fn a_stand_in_answer_outside_the_contract_fails() -> TestResult {
    let health = |reply| get("/health", reply);
    let right = json!({"ok": true});
    let bare = |headers: Value| replied(200, &headers, right.to_string().as_bytes());
    let mut session = example_body("session-local")?;
    session["extra"] = json!(1);
    let mut problem_part = full_problem(403, "revoked");
    problem_part
        .as_object_mut()
        .ok_or("a problem")?
        .remove("retryable");
    let refused = [
        health(given(200, &json!({"ok": false}))),
        health(given(201, &right)),
        health(bare(json!([["Content-Type", "application/json"]]))),
        health(bare(json!([["Cache-Control", "no-store"]]))),
        health(bare(json!([
            ["Content-Type", "application/json"],
            ["Cache-Control", "public"]
        ]))),
        health(bare(headers_of("text/plain"))),
        health(replied(200, &headers_of("application/json"), b"{")),
        health(bare(json!([
            ["Content-Type", "application/json"],
            ["content-type", "text/plain"],
            ["Cache-Control", "no-store"]
        ]))),
        get("/v1/session", given(200, &session)),
        export("k", given(403, &problem_part)),
        export("k", retry_after("0")),
        export("k", retry_after("+1")),
    ];
    for one in refused {
        let reply = one["answer"].clone();
        assert_eq!(stand_in_verdict(one)?, (INVALID_ANSWER, 1), "{reply}");
    }
    Ok(())
}

#[test]
fn a_request_over_a_limit_of_the_contract_is_invalid() -> TestResult {
    let most = 1_048_576;
    for (length, expected) in [(most, "pass"), (most + 1, INVALID)] {
        let body = format!("{EXPORT_BODY}{}", " ".repeat(length - EXPORT_BODY.len()));
        let one = exchange("POST", "/v1/me/exports", Some("k"), &body, receipt());
        assert_eq!(verdict(vec![one])?.0, expected, "{length}");
    }

    let mut action = synthetic(&json!(true));
    action["x-pigloros-limits"] = json!({
        "request_body_bytes": {"value": 20},
        "event_payload_bytes": {"value": 3},
    });
    let long = r#"{"payload":"abc"}"#;
    assert!(accepts_under(&action, long)?);
    action["paths"]["/x"]["post"]["operationId"] = json!("submitAction");
    for (body, expected) in [
        (r#"{"payload":"ab"}"#, true),
        (long, false),
        (r#"{"other":"abcdefgh"}"#, true),
        (r#"{"other":"abcdefghi"}"#, false),
    ] {
        assert_eq!(accepts_under(&action, body)?, expected, "{body}");
    }

    for label in ["label", "display-label"] {
        let id = format!("urn:pigloros:gateway:v1:schema:{label}");
        let mut labelled = synthetic(&json!({"$ref": id}));
        labelled["components"]["schemas"]["label"] = json!({"$id": id});
        assert!(accepts_under(&labelled, "\"ééé\"")?);
        labelled["x-pigloros-limits"] = json!({"label_bytes": {"value": 4}});
        for (body, expected) in [("\"éé\"", true), ("\"ééé\"", false), ("12345", true)] {
            assert_eq!(accepts_under(&labelled, body)?, expected, "{label} {body}");
        }
    }
    Ok(())
}

#[test]
fn an_answer_that_should_hold_events_must_hold_them() -> TestResult {
    let whole = event("e", 1, &json!({}));
    assert_passes(vec![events("", page(std::slice::from_ref(&whole)))])?;
    assert_eq!(
        verdict(vec![events("", answer(299, &json!({})))])?,
        ("invalid-answer", 1)
    );
    for member in ["id", "seq", "event_type", "payload_hex"] {
        let mut part = whole.clone();
        part.as_object_mut().ok_or("an Event")?.remove(member);
        assert_eq!(
            verdict(vec![events("", page(&[part]))])?,
            ("invalid-answer", 1),
            "{member}"
        );
    }
    let signal = json!({"entity_id": OTHER, "dimension": "trust", "value": 1}).to_string();
    let target = format!("/v1/timelines/{TIMELINE}/signals");
    let unreadable = json!({"status": 201, "headers": [], "body": "7b"});
    let appended = exchange("POST", &target, None, &signal, unreadable);
    assert_eq!(verdict(vec![appended])?, ("invalid-answer", 1));
    // Only a successful answer holds Events.
    for status in [199, 300] {
        let reply = answer(status, &json!({}));
        assert_passes(vec![exchange("POST", &target, None, &signal, reply)])?;
    }
    Ok(())
}

#[test]
fn two_reads_of_one_event_must_agree() -> TestResult {
    let first = event("e", 1, &json!({"value": 1}));
    let read = |one: &Value| events("?limit=1", page(std::slice::from_ref(one)));
    let again = |one: &Value| events("", page(std::slice::from_ref(one)));
    let once = outcome(&rules_value(), vec![read(&first)])?;
    assert_eq!(
        outcome(&rules_value(), vec![read(&first), again(&first)])?,
        once
    );
    for (member, value) in [
        ("seq", json!(2)),
        ("event_type", json!("other")),
        ("payload_hex", json!("a1")),
        ("payload", json!({"value": 2})),
    ] {
        let mut changed = first.clone();
        changed[member] = value;
        assert_eq!(
            verdict(vec![read(&first), again(&changed)])?,
            ("conflicting-event", 2),
            "{member}"
        );
    }
    Ok(())
}

#[test]
fn events_are_ordered_by_sequence_then_masked_content_then_id() -> TestResult {
    let mut labelled = rules_value();
    labelled["label"] = json!(["who"]);
    let late = event("a", 2, &json!({"kind": "a"}));
    let big = event("b", 1, &json!({"kind": "z", "who": "first"}));
    let small = event("c", 1, &json!({"kind": "b", "who": "second"}));
    let expected = json!([
        {"event_type": "society.signal", "payload": {"kind": "b", "who": "label:1"}},
        {"event_type": "society.signal", "payload": {"kind": "z", "who": "label:2"}},
        {"event_type": "society.signal", "payload": {"kind": "a"}},
    ]);
    for read in [
        [late.clone(), big.clone(), small.clone()],
        [small, late, big],
    ] {
        let seen = outcome(&labelled, vec![events("", page(&read))])?;
        assert_eq!(seen["events"], expected);
    }

    // Entries that differ only in a renamed value are ordered by their ids.
    let one = event("a", 1, &json!({"who": "x"}));
    let two = event("b", 1, &json!({"who": "y"}));
    let tied = |read: &[Value]| {
        let again = events("?limit=2", page(std::slice::from_ref(&two)));
        outcome(&labelled, vec![events("", page(read)), again])
    };
    assert_eq!(
        tied(&[two.clone(), one.clone()])?,
        tied(&[one, two.clone()])?
    );
    Ok(())
}

#[test]
fn an_event_without_a_payload_keeps_its_bytes_unless_the_fixture_drops_them() -> TestResult {
    let mut one = event("e", 1, &json!({}));
    one.as_object_mut().ok_or("an Event")?.remove("payload");
    let read = || vec![events("", page(std::slice::from_ref(&one)))];
    assert_eq!(
        outcome(&rules_value(), read())?["events"],
        json!([{"event_type": "society.signal", "payload_hex": "a0"}])
    );
    let mut dropping = rules_value();
    dropping["drop"] = json!(["payload_hex"]);
    assert_eq!(
        outcome(&dropping, read())?["events"],
        json!([{"event_type": "society.signal"}])
    );
    Ok(())
}

#[test]
fn retries_count_once_at_the_first_attempt_with_the_first_settling_answer() -> TestResult {
    let busy = problem(503, "temporarily-unavailable", true);
    let seen = outcome(
        &rules_value(),
        vec![
            export("k1", busy.clone()),
            timeline("mine", created()),
            export("k1", receipt()),
            export("k1", answer(200, &json!({}))),
            timeline("mine", created()),
            export("k2", busy.clone()),
            export("k2", busy),
            timeline("lost", lost()),
        ],
    )?;
    assert_eq!(
        seen["operations"],
        json!([
            {"operation": "createExport", "status": 202},
            {"operation": "createTimeline", "status": 201},
            {"operation": "createTimeline", "status": 201},
            {"operation": "createExport", "unsettled": true},
            {"operation": "createTimeline", "unsettled": true},
        ])
    );
    Ok(())
}

#[test]
fn listed_request_fields_are_kept_dropped_or_renamed() -> TestResult {
    let mut listing = rules_value();
    listing["request_fields"] = json!({"createPrediction": [
        "/title", "/scenario", "/confidence", "/big", "/small", "/tags", "/nested",
        "/secret", "/absent",
    ]});
    listing["drop"] = json!(["secret"]);
    listing["label"] = json!(["scenario", "tags", "who"]);
    let body = json!({
        "title": "t", "statement": "s", "predicted_outcome": "o", "confidence": 0.25,
        "made_at": "m", "resolve_by": "r", "osf_link": "l", "scenario": null,
        "big": u64::MAX, "small": -300, "tags": ["x", null, "y", "x"],
        "nested": [{"who": "y", "secret": 1, "kept": true}], "secret": "s",
    })
    .to_string();
    let reply = answer(201, &json!({"prediction_id": "p"}));
    let predict = exchange("POST", "/v1/ledger/predictions", None, &body, reply);
    let seen = outcome(&listing, vec![predict])?;
    assert_eq!(
        seen["operations"][0]["fields"],
        json!({
            "/title": "t",
            "/scenario": null,
            "/confidence": 0.25,
            "/big": u64::MAX,
            "/small": -300,
            "/tags": ["label:1", null, "label:2", "label:1"],
            "/nested": [{"who": "label:2", "kept": true}],
        })
    );
    Ok(())
}

#[test]
fn a_claim_is_the_last_state_of_each_resource() -> TestResult {
    let export_target = format!("/v1/me/exports/{EXPORT}");
    let erasure_target = format!("/v1/me/erasures/{OTHER}");
    let fork_target = format!("/v1/forks/{TIMELINE}");
    let state = |target: &str, body: Value| get(target, answer(200, &body));
    let seen = outcome(
        &rules_value(),
        vec![
            state(&erasure_target, json!({"state": "submitted"})),
            state(&fork_target, json!({"state": "forking"})),
            export("k", receipt()),
            state(&export_target, json!({"state": "admitted"})),
            state(&format!("{export_target}?"), json!({"state": "exported"})),
            state(&fork_target, json!({"other": "member"})),
            // Another spelling of the same resource.
            state(
                &export_target.replacen("01J", "%301J", 1),
                json!({"state": "exported"}),
            ),
        ],
    )?;
    assert_eq!(
        seen["claims"],
        json!([
            {"operation": "getExport", "of": 0, "state": "exported"},
            {"operation": "getFork", "of": null, "state": "forking"},
            {"operation": "getErasure", "of": null, "state": "submitted"},
        ])
    );
    Ok(())
}

#[test]
fn reads_polling_and_generated_ids_keep_the_digest_and_results_change_it() -> TestResult {
    let mut case = rules_value();
    case["label"] = json!(["entity_id"]);
    let run = |id: &str, entity: &str, status: u16, value: u64, state: &str| {
        let target = format!("/v1/me/exports/{id}");
        let url = json!({"operation_url": target});
        let payload = json!({"entity_id": entity, "value": value});
        vec![
            export(id, answer(status, &url)),
            events("", page(&[event(id, 1, &payload)])),
            get(&target, answer(200, &json!({"state": state}))),
        ]
    };
    let base = outcome_bytes(&case, run(EXPORT, ACTOR, 202, 1, "exported"))?;
    let mut polled = run(TIMELINE, OTHER, 202, 1, "exported");
    polled.insert(0, health());
    polled.push(polled[2].clone());
    polled.push(polled[3].clone());
    assert_eq!(outcome_bytes(&case, polled)?, base);

    let mut extra = run(EXPORT, ACTOR, 202, 1, "exported");
    extra.push(timeline("mine", created()));
    for changed in [
        extra,
        run(EXPORT, ACTOR, 201, 1, "exported"),
        run(EXPORT, ACTOR, 202, 2, "exported"),
        run(EXPORT, ACTOR, 202, 1, "failed"),
    ] {
        assert_ne!(outcome_bytes(&case, changed)?, base);
    }
    let mut unread = run(EXPORT, ACTOR, 202, 1, "exported");
    unread.remove(1);
    assert_ne!(outcome_bytes(&case, unread)?, base);
    Ok(())
}

/// A contract of one served `POST /x/{id}` whose body has `schema`.
fn synthetic(schema: &Value) -> Value {
    json!({
        "components": {"schemas": {
            "named": {"$id": "urn:named", "type": "string"},
            "tree": {"$id": "urn:tree", "properties": {"next": {"$ref": "urn:tree"}}},
            "untitled": {"type": "null"},
        }},
        "paths": {"/x": {"post": {
            "operationId": "op",
            "x-pigloros-status": "served",
            "requestBody": {"content": {"application/json": {"schema": schema}}},
        }}},
    })
}

/// Whether `body` is valid under `schema`.
fn accepts(schema: &Value, body: &str) -> TestResult<bool> {
    accepts_under(&synthetic(schema), body)
}

fn accepts_under(description: &Value, body: &str) -> TestResult<bool> {
    let loaded = GatewayContractV1::parse(description.to_string().as_bytes())
        .map_err(|error| format!("{description}: {}", error.code()))?;
    let one = exchange("POST", "/x", None, body, answer(400, &json!({})));
    let bytes = transcript_value(vec![one]).to_string().into_bytes();
    let result = check_bytes(&loaded, &rules_value(), &bytes)?;
    match verdict_of(&result).0 {
        "pass" => Ok(true),
        INVALID => Ok(false),
        other => Err(other.into()),
    }
}

fn assert_schema(schema: &Value, valid: &[&str], invalid: &[&str]) -> TestResult {
    for body in valid {
        assert!(accepts(schema, body)?, "{schema} refused {body}");
    }
    for body in invalid {
        assert!(!accepts(schema, body)?, "{schema} admitted {body}");
    }
    Ok(())
}

#[test]
fn each_schema_keyword_is_applied() -> TestResult {
    let cases: [(Value, &[&str], &[&str]); 22] = [
        (json!(true), &["1"], &[]),
        (json!(false), &[], &["1"]),
        (json!({"type": "object"}), &["{}"], &["[]"]),
        (json!({"type": "array"}), &["[]"], &["{}"]),
        (json!({"type": "number"}), &["1.5"], &["true"]),
        (json!({"type": "integer"}), &["1", "1.0"], &["1.5", "\"1\""]),
        (json!({"type": "boolean"}), &["true"], &["null"]),
        (
            json!({"type": ["string", "null"]}),
            &["\"a\"", "null"],
            &["1"],
        ),
        (json!({"type": "other"}), &[], &["1"]),
        (json!({"const": 1, "description": "one"}), &["1"], &["2"]),
        (
            json!({"enum": ["a", "b"], "default": "a"}),
            &["\"b\""],
            &["\"c\""],
        ),
        (
            json!({"minimum": 2, "maximum": 3}),
            &["2", "3", "\"9\""],
            &["1.9", "3.1"],
        ),
        (
            json!({"minLength": 2, "maxLength": 3}),
            &["\"éé\"", "\"ééé\"", "1"],
            &["\"é\"", "\"éééé\""],
        ),
        (
            json!({"minItems": 1, "maxItems": 2}),
            &["[1]", "[1,2]", "1"],
            &["[]", "[1,2,3]"],
        ),
        (json!({"uniqueItems": true}), &["[1,2]"], &["[1,2,1]"]),
        (json!({"uniqueItems": false}), &["[1,1]"], &[]),
        (
            json!({"prefixItems": [{"type": "string"}], "items": {"type": "integer"}}),
            &["[\"a\",1]", "[]", "1"],
            &["[1]", "[\"a\",\"b\"]"],
        ),
        (json!({"not": {"const": 1}}), &["2"], &["1"]),
        (
            json!({"allOf": [{"minimum": 1}, {"maximum": 2}]}),
            &["1"],
            &["0", "3"],
        ),
        (
            json!({"required": ["a"], "properties": {"a": {"type": "string"}},
                "additionalProperties": false}),
            &["{\"a\":\"b\"}", "1"],
            &["{}", "{\"a\":1}", "{\"a\":\"b\",\"c\":1}"],
        ),
        (
            json!({"additionalProperties": {"type": "integer"}}),
            &["{\"c\":1}"],
            &["{\"c\":\"d\"}"],
        ),
        (
            json!({"$ref": "urn:named", "$id": "urn:here"}),
            &["\"a\""],
            &["1"],
        ),
    ];
    for (schema, valid, invalid) in cases {
        assert_schema(&schema, valid, invalid)?;
    }
    assert_schema(
        &json!({"$ref": "#/components/schemas/untitled"}),
        &["null"],
        &["1"],
    )?;
    assert_schema(
        &json!({"$ref": "urn:tree"}),
        &["{\"next\":{\"next\":1}}"],
        &[],
    )
}

#[test]
fn numbers_are_compared_by_value_and_integers_are_exact() -> TestResult {
    assert_schema(&json!({"const": 1}), &["1.0"], &["1.5", "\"1\""])?;
    assert_schema(
        &json!({"enum": [[1, {"a": 2}]]}),
        &["[1.0,{\"a\":2.0}]"],
        &[],
    )?;
    assert_schema(
        &json!({"const": [1, {"a": 2}]}),
        &[],
        &[
            "[1]",
            "[1,{\"b\":2}]",
            "[1,{\"a\":2,\"b\":2}]",
            "[1,{\"a\":3}]",
        ],
    )?;
    assert_schema(
        &json!({"uniqueItems": true}),
        &["[9007199254740992,9007199254740993]"],
        &["[1,1.0]", "[[{\"a\":1}],[{\"a\":1.0}]]"],
    )?;
    assert_schema(
        &json!({"type": "integer"}),
        &["-3", "18446744073709551615", "4503599627370495.0"],
        &["9007199254740991.4", "4503599627370496.0", "1e20"],
    )
}

#[test]
fn each_keyword_that_only_answers_use_is_applied() -> TestResult {
    let cases: [(Value, &[&str], &[&str]); 13] = [
        (
            json!({"anyOf": [{"const": 1}, {"minimum": 1}]}),
            &["1", "2"],
            &["0"],
        ),
        (
            json!({"oneOf": [{"const": 1}, {"minimum": 1}]}),
            &["2"],
            &["0", "1"],
        ),
        (
            json!({"if": {"type": "integer"}, "then": {"minimum": 2},
                "else": {"type": "string"}}),
            &["2", "\"a\""],
            &["1", "true"],
        ),
        (
            json!({"if": {"const": 1}, "contentMediaType": "application/cbor"}),
            &["1", "2"],
            &[],
        ),
        (json!({"contains": {"const": 1}}), &["[2,1]", "3"], &["[2]"]),
        (
            json!({"contains": {"const": 1}, "minContains": 2}),
            &["[1,1]"],
            &["[1]"],
        ),
        (
            json!({"propertyNames": {"pattern": "^[a-z][a-z_]{0,31}$"}}),
            &["{\"a_b\":1}", "1"],
            &["{\"A\":1}"],
        ),
        (
            json!({"minProperties": 1, "maxProperties": 2}),
            &["{\"a\":1}", "{\"a\":1,\"b\":1}"],
            &["{}", "{\"a\":1,\"b\":1,\"c\":1}"],
        ),
        (
            json!({"properties": {"a": true}, "unevaluatedProperties": false}),
            &["{\"a\":1}", "1"],
            &["{\"b\":1}"],
        ),
        (
            json!({"allOf": [{"$ref": "urn:tree"}], "unevaluatedProperties": false}),
            &["{\"next\":{}}"],
            &["{\"x\":1}"],
        ),
        (
            json!({"oneOf": [{"required": ["a"], "properties": {"a": true}},
                {"required": ["b"], "properties": {"b": true}}],
                "unevaluatedProperties": false}),
            &["{\"a\":1}", "{\"b\":1}"],
            &["{\"a\":1,\"c\":1}", "{\"a\":1,\"b\":1}"],
        ),
        (
            json!({"if": {"required": ["a"], "properties": {"a": true}},
                "then": {"properties": {"b": true}},
                "else": {"properties": {"c": true}},
                "unevaluatedProperties": false}),
            &["{\"a\":1,\"b\":1}", "{\"c\":1}"],
            &["{\"a\":1,\"c\":1}", "{\"b\":1}"],
        ),
        (
            json!({"anyOf": [{"additionalProperties": true}],
                "unevaluatedProperties": false}),
            &["{\"z\":1}"],
            &[],
        ),
    ];
    for (schema, valid, invalid) in cases {
        assert_schema(&schema, valid, invalid)?;
    }
    Ok(())
}

#[test]
fn each_pattern_of_the_contract_matches_as_written() -> TestResult {
    let digest = "0a".repeat(32);
    let cursor = |digest: &str, id: &str, sequence: &str| format!("v1.{digest}.{id}.{sequence}");
    let cases: [(&str, Vec<String>, Vec<String>); 12] = [
        (
            r"^[a-z][a-z0-9_.-]*$",
            vec!["a".into(), "a0_.-".into()],
            vec![String::new(), "0a".into(), "a:".into(), "aA".into()],
        ),
        (
            r"^[a-z][a-z0-9_.:-]*$",
            vec!["a0_.:-".into()],
            vec![":".into(), "a/".into()],
        ),
        (
            r"^[!-~]+$",
            vec!["!~".into()],
            vec![String::new(), " ".into(), "é".into()],
        ),
        (
            r"^[0-7][0-9A-HJKMNP-TV-Z]{25}$",
            vec![ACTOR.into(), format!("7{}", "Z".repeat(25))],
            vec![
                format!("8{}", "0".repeat(25)),
                "0".repeat(25),
                "0".repeat(27),
                format!("0I{}", "0".repeat(24)),
                format!("0L{}", "0".repeat(24)),
                format!("0O{}", "0".repeat(24)),
                format!("0U{}", "0".repeat(24)),
                format!("0a{}", "0".repeat(24)),
            ],
        ),
        (
            r"^v1\.[0-9a-f]{64}\.[0-7][0-9A-HJKMNP-TV-Z]{25}\.[1-9][0-9]*$",
            vec![cursor(&digest, ACTOR, "10")],
            vec![
                cursor("0a", ACTOR, "1"),
                cursor(&digest, "x", "1"),
                cursor(&digest, ACTOR, "0"),
                cursor(&digest, ACTOR, "01"),
                cursor(&digest, ACTOR, ""),
                cursor(&digest, ACTOR, "1a"),
                cursor(&digest, ACTOR, "1.1"),
                format!("v2.{digest}.{ACTOR}.1"),
            ],
        ),
        (
            r"^[^\u0000-\u001f\u007f-\u009f]+$",
            vec!["é ".into()],
            vec![String::new(), "\u{1f}".into(), "\u{85}".into()],
        ),
        (
            r"^[^\u0000-\u001f\u007f]+$",
            vec!["é\u{85}".into()],
            vec![String::new(), "\u{7f}".into()],
        ),
        (
            r"^gateway-mode-",
            vec!["gateway-mode-x".into()],
            vec!["x-gateway-mode-".into()],
        ),
        (
            r"^[a-z][a-z0-9]*(-[a-z0-9]+)*-v[1-9][0-9]*$",
            vec!["a-v1".into(), "a0-1b-v10".into(), "a-v1-v2".into()],
            vec![
                "a".into(),
                "-v1".into(),
                "0a-v1".into(),
                "a--v1".into(),
                "aA-v1".into(),
                "a-v0".into(),
                "a-v".into(),
            ],
        ),
        (
            r"^[0-9]+\.[0-9]+\.[0-9]+$",
            vec!["0.10.2".into()],
            vec![
                "1.2".into(),
                "1.2.3.4".into(),
                "1..3".into(),
                "1.2.x".into(),
            ],
        ),
        (
            r"^[0-9a-f]{64}$",
            vec![digest.clone()],
            vec!["0".repeat(63), "0".repeat(65), "A".repeat(64)],
        ),
        (
            r"^[0-9a-f]{128}$",
            vec!["0f".repeat(64)],
            vec!["0".repeat(127), "0".repeat(129), "A".repeat(128)],
        ),
    ];
    assert_patterns(&cases)
}

/// Each pattern admits its valid texts, refuses the others and leaves a number alone.
fn assert_patterns(cases: &[(&str, Vec<String>, Vec<String>)]) -> TestResult {
    for (pattern, valid, invalid) in cases {
        let schema = json!({"pattern": pattern});
        assert!(accepts(&schema, "1")?);
        for (texts, expected) in [(valid, true), (invalid, false)] {
            for text in texts {
                let body = json!(text).to_string();
                assert_eq!(accepts(&schema, &body)?, expected, "{pattern} {text:?}");
            }
        }
    }
    Ok(())
}

#[test]
fn each_pattern_of_an_answer_matches_as_written() -> TestResult {
    let digest = "0a".repeat(32);
    let cases: [(&str, Vec<String>, Vec<String>); 6] = [
        (
            r"^(?!0{32})[0-9a-f]{32}$",
            vec![digest[..32].into()],
            vec!["0".repeat(32), "a".repeat(31), "g".repeat(32)],
        ),
        (
            r"^([0-9a-f]{2})*$",
            vec![String::new(), "0af9".into()],
            vec!["0".into(), "0g".into()],
        ),
        (
            r"^(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$",
            vec!["0.10.123456789".into()],
            vec![
                "01.0.0".into(),
                "1.0".into(),
                "1.0.1234567890".into(),
                "1.0.x".into(),
            ],
        ),
        (
            r"^[a-z][a-z0-9]*(-[a-z0-9]+)*$",
            vec!["a0-1".into()],
            vec!["0a".into(), "a-".into(), "a--b".into(), "aA".into()],
        ),
        (
            r"^[a-z][a-z0-9-]*$",
            vec!["a--".into()],
            vec!["-a".into(), "a_".into()],
        ),
        (
            r"^[a-z][a-z0-9-]{0,47}$",
            vec!["a".repeat(48)],
            vec!["a".repeat(49), "0".into()],
        ),
    ];
    assert_patterns(&cases)
}

#[test]
fn each_short_pattern_of_an_answer_matches_as_written() -> TestResult {
    let cases: [(&str, Vec<String>, Vec<String>); 6] = [
        (
            r"^[a-z][a-z_]{0,31}$",
            vec!["a_".repeat(16)],
            vec!["a".repeat(33), "_a".into(), "a0".into()],
        ),
        (
            r"^gateway-mode-[a-z0-9]+(-[a-z0-9]+)*-v[1-9][0-9]*$",
            vec![
                "gateway-mode-local-v1".into(),
                "gateway-mode-0-a-v12".into(),
            ],
            vec![
                "local-v1".into(),
                "gateway-mode-local".into(),
                "gateway-mode--v1".into(),
                "gateway-mode-a-v0".into(),
            ],
        ),
        (
            r"^urn:pigloros:gateway:v1:schema:[a-z0-9-]+$",
            vec!["urn:pigloros:gateway:v1:schema:a-1".into()],
            vec![
                "urn:pigloros:gateway:v1:schema:".into(),
                "urn:pigloros:gateway:v1:schema:A".into(),
                "a".into(),
            ],
        ),
        (
            r"^urn:pigloros:gateway:v1:problem:[a-z-]+$",
            vec!["urn:pigloros:gateway:v1:problem:a-b".into()],
            vec![
                "urn:pigloros:gateway:v1:problem:".into(),
                "urn:pigloros:gateway:v1:problem:1".into(),
                "a".into(),
            ],
        ),
        (r"^/", vec!["/".into()], vec!["a/".into()]),
        (r"^/v1/", vec!["/v1/x".into()], vec!["/v2/".into()]),
    ];
    assert_patterns(&cases)
}

fn refused(contract: &Value) {
    let bytes = contract.to_string();
    assert_eq!(
        GatewayContractV1::parse(bytes.as_bytes()).map(|_| ()),
        Err(TranscriptSetupErrorV1::Contract),
        "{bytes}"
    );
}

#[test]
fn a_contract_the_checker_cannot_apply_is_refused() -> TestResult {
    for schema in [
        json!(1),
        json!({"format": "uuid"}),
        json!({"pattern": "^x$"}),
        json!({"pattern": 1}),
        json!({"$ref": 1}),
        json!({"$ref": "urn:absent"}),
        json!({"properties": 1}),
        json!({"properties": {"a": {"format": "x"}}}),
        json!({"items": {"format": "x"}}),
        json!({"allOf": 1}),
        json!({"anyOf": [{"format": "x"}]}),
        json!({"prefixItems": [{"format": "x"}]}),
    ] {
        refused(&synthetic(&schema));
    }
    let changed = |pointer: &str, value: Value| -> TestResult<Value> {
        let mut contract = synthetic(&json!(true));
        *contract.pointer_mut(pointer).ok_or("a member")? = value;
        Ok(contract)
    };
    let parameters = |parameter: Value| -> TestResult<Value> {
        let mut contract = synthetic(&json!(true));
        contract["paths"]["/x"]["post"]["parameters"] = json!([parameter]);
        Ok(contract)
    };
    for contract in [
        json!({}),
        changed("/components/schemas", json!(1))?,
        changed("/paths", json!(1))?,
        changed("/paths/~1x", json!(1))?,
        changed("/paths/~1x/post/operationId", json!(1))?,
        changed("/paths/~1x/post/requestBody", json!({}))?,
        json!({"components": {"schemas": {}}}),
        parameters(json!({"$ref": 1}))?,
        parameters(json!({"$ref": "#/absent"}))?,
        parameters(json!({"name": "a", "schema": true}))?,
        parameters(json!({"in": "query", "schema": true}))?,
        parameters(json!({"in": "query", "name": "a"}))?,
        parameters(json!({"in": "query", "name": "a", "schema": {"format": "x"}}))?,
    ] {
        refused(&contract);
    }
    let mut without_id = synthetic(&json!(true));
    without_id["paths"]["/x"]["post"]
        .as_object_mut()
        .ok_or("an operation")?
        .remove("operationId");
    refused(&without_id);
    assert!(GatewayContractV1::parse(b"{").is_err());

    // A Draft operation is not judged, so its schemas are not read.
    let mut draft = synthetic(&json!({"format": "x"}));
    draft["paths"]["/x"]["post"]["responses"] = json!({"200": {}});
    draft["paths"]["/x"]["post"]["x-pigloros-status"] = json!("draft");
    let loaded = GatewayContractV1::parse(draft.to_string().as_bytes());
    assert!(loaded.is_ok());
    Ok(())
}

#[test]
fn an_answer_description_the_checker_cannot_apply_is_refused() {
    // A reference that leads back to itself without going into the value never ends.
    for looped in [
        json!({"$id": "urn:loop", "$ref": "urn:loop"}),
        json!({"$id": "urn:loop", "allOf": [{"$ref": "urn:loop"}]}),
        json!({"$id": "urn:loop", "if": {"not": {"$ref": "urn:loop"}}}),
        json!({"$id": "urn:loop", "anyOf": [{"$ref": "urn:absent"}]}),
    ] {
        let mut contract = synthetic(&json!({"$ref": "urn:loop"}));
        contract["components"]["schemas"]["loop"] = looped;
        refused(&contract);
    }
    // The same through a second schema.
    let mut contract = synthetic(&json!({"$ref": "urn:loop"}));
    contract["components"]["schemas"]["loop"] = json!({"$id": "urn:loop", "$ref": "urn:back"});
    contract["components"]["schemas"]["back"] = json!({"$id": "urn:back", "$ref": "urn:loop"});
    refused(&contract);
    let responses = |response: Value| {
        let mut contract = synthetic(&json!(true));
        contract["paths"]["/x"]["post"]["responses"] = json!({"200": response});
        contract
    };
    let content = |schema: Value, headers: Value| {
        let content = json!({"application/json": {"schema": schema}});
        responses(json!({"content": content, "headers": headers}))
    };
    for contract in [
        responses(json!({"$ref": 1})),
        responses(json!({"$ref": "#/absent"})),
        responses(json!({})),
        responses(json!({"content": 1})),
        responses(json!({"content": {}})),
        responses(json!({"content": {"application/json": {}}})),
        content(json!({"format": "x"}), json!({})),
        content(json!(true), json!({"h": {"$ref": "#/absent"}})),
        content(json!(true), json!({"h": {}})),
        content(json!(true), json!({"h": {"schema": {"format": "x"}}})),
    ] {
        refused(&contract);
    }
}

#[test]
fn the_command_names_its_verdict_by_its_exit_code() -> TestResult {
    let directory = tempfile::tempdir()?;
    let file = |name: &str, bytes: &[u8]| -> TestResult<String> {
        let path = directory.path().join(name);
        fs::write(&path, bytes)?;
        Ok(path.to_str().ok_or("a UTF-8 path")?.to_owned())
    };
    let contract_file = file("contract.json", CONTRACT)?;
    let rules_file = file("rules.json", RULES)?;
    let passing = file("transcript.json", TRANSCRIPT)?;
    let failing = file("stand-in.json", RECORDED)?;
    let cut = file("cut.json", b"{")?;
    let bad = file("bad.json", b"1")?;
    let absent = format!("{bad}.absent");
    let written = format!("{bad}.outcome");
    let folder = directory.path().to_str().ok_or("a UTF-8 path")?;
    let run = |arguments: &[&str]| -> TestResult<(Option<i32>, String)> {
        let output = Command::new(env!("CARGO_BIN_EXE_pos-reference-transcript"))
            .args(arguments)
            .output()?;
        Ok((output.status.code(), String::from_utf8(output.stdout)?))
    };

    let digest = blake3::hash(OUTCOME).to_hex();
    let pinned = blake3::hash(CONTRACT).to_hex();
    assert_eq!(
        run(&[&contract_file, &rules_file, &passing, &written])?,
        (
            Some(0),
            format!("pass outcome {digest} contract {pinned}\n")
        )
    );
    assert_eq!(fs::read(&written)?, OUTCOME);

    let large = file("large.json", b"")?;
    fs::File::options()
        .write(true)
        .open(&large)?
        .set_len(MAX_TRANSCRIPT_BYTES as u64 + 2)?;

    let cases: [(&[&str], i32, &str); 9] = [
        (
            &[&contract_file, &rules_file, &large, &written],
            2,
            "unavailable transcript-over-limit",
        ),
        (&[], 3, "error arguments-invalid"),
        (
            &[&absent, &rules_file, &passing, &written],
            3,
            "error input-unreadable",
        ),
        (
            &[&bad, &rules_file, &passing, &written],
            3,
            "error contract-unsupported",
        ),
        (
            &[&contract_file, &absent, &passing, &written],
            3,
            "error input-unreadable",
        ),
        (
            &[&contract_file, &bad, &passing, &written],
            3,
            "error fixture-rules-invalid",
        ),
        (
            &[&contract_file, &rules_file, &absent, &written],
            2,
            "unavailable transcript-unreadable",
        ),
        (
            &[&contract_file, &rules_file, &cut, &written],
            2,
            "unavailable transcript-truncated",
        ),
        (
            &[&contract_file, &rules_file, &failing, &written],
            1,
            "fail peer-mismatch exchange 0",
        ),
    ];
    for (arguments, code, line) in cases {
        assert_eq!(run(arguments)?, (Some(code), format!("{line}\n")));
    }
    assert_eq!(
        run(&[&contract_file, &rules_file, &passing, folder])?,
        (Some(3), "error output-unwritable\n".to_owned())
    );
    Ok(())
}

#[test]
fn the_command_reads_each_input_of_exactly_its_largest_size() -> TestResult {
    let directory = tempfile::tempdir()?;
    let file = |name: &str, bytes: &[u8], length: usize| -> TestResult<_> {
        let path = directory.path().join(name);
        let mut padded = bytes.to_vec();
        padded.resize(length.max(bytes.len()), b' ');
        fs::write(&path, padded)?;
        Ok(path)
    };
    let contract = file("contract.json", CONTRACT, 0)?;
    let rules = file("rules.json", RULES, 0)?;
    let transcript = file("transcript.json", TRANSCRIPT, 0)?;
    let largest_contract = file("largest-contract.json", CONTRACT, 8_388_608)?;
    let largest_rules = file("largest-rules.json", RULES, 1_048_576)?;
    let largest_transcript = file("largest.json", TRANSCRIPT, MAX_TRANSCRIPT_BYTES)?;
    let written = directory.path().join("outcome");
    for inputs in [
        [&largest_contract, &rules, &transcript],
        [&contract, &largest_rules, &transcript],
        [&contract, &rules, &largest_transcript],
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_pos-reference-transcript"))
            .args(inputs)
            .arg(&written)
            .output()?;
        assert_eq!(output.status.code(), Some(0), "{inputs:?}");
    }
    Ok(())
}

//! What the evidence of a society ensemble lists.

use std::sync::Arc;

use axum::{body::Body, http::Request, http::StatusCode, Router};
use pos_core::{EntityId, Hash, Plugin};
use pos_plugin_society::{SocietyArea, SocietyAreaDriver, SocietyAreaPlugin};
use pos_runtime::{
    DomainImplementationKindV1, PluginAvailabilityV1, PluginIsolationV1, PluginPinV1,
    PluginRegistrationV1, PluginRegistry,
};
use serde_json::{json, Value};
use tower::ServiceExt;
use ulid::Ulid;

use super::lab::{
    fork_timeline, knowledge, lab, list, reactions, read_on, LabV1, PlanV1, TestResult,
};
use crate::{
    counterfactual_routes::tests::Installed, executor::decision_preview::tests::ACTOR,
    mode_profile::GatewayModeProfileIdV1, operation::ACTOR_ENTITY_HEADER,
};

/// The preference dimensions of the fixture preview.
const DIMENSIONS: [&str; 5] = ["nature", "quiet", "surf", "nightlife", "\"city\""];

fn assert_no_dimension(answer: &Value) {
    let text = answer.to_string();
    for dimension in DIMENSIONS {
        assert!(!text.contains(dimension), "{dimension} in {text}");
    }
}

fn assert_forks(answer: &Value, expected: [(&str, bool); 2]) {
    let forks: Vec<_> = list(&answer["forks"])
        .iter()
        .map(|fork| {
            (
                fork["fork_ordinal"].clone(),
                fork["state"].clone(),
                fork["included"].clone(),
            )
        })
        .collect();
    let expected: Vec<_> = (0..)
        .zip(expected)
        .map(|(ordinal, (state, included)): (u8, _)| {
            (json!(ordinal), json!(state), json!(included))
        })
        .collect();
    assert_eq!(forks, expected);
}

fn assert_members(lab: &LabV1, answer: &Value) {
    let consent = lab.consent.to_string();
    let preview = lab.preview_id.to_string();
    let expected = [
        (
            "schema_id",
            json!("urn:pigloros:gateway:v1:schema:preview-evidence"),
        ),
        ("id", json!(preview.clone())),
        ("preview_id", json!(preview)),
        ("ensemble_id", json!(lab.ensemble_id.to_string())),
        ("generation", json!(2)),
        (
            "availability",
            json!({"state": "available", "withheld": []}),
        ),
        (
            "authorization",
            json!([
                {"subject": "preview", "consent_refs": [consent]},
                {"subject": "ensemble", "consent_refs": [consent]},
            ]),
        ),
        ("uncertainty", json!({"status": "unavailable"})),
        (
            "calibration",
            json!({"status": "unavailable", "reason": "no-resolved-predictions"}),
        ),
        (
            "claims",
            json!({"replay_claim": "exact", "counterfactual_claim": "profile-recomputation"}),
        ),
        ("plugin_metadata", json!("disclosure-only")),
    ];
    for (member, value) in expected {
        assert_eq!(answer[member], value, "{member}");
    }
    assert_eq!(answer["execution_profile"]["state"], "installed");
    assert_eq!(answer["mode_profile"]["mode"], "local");
}

fn assert_plugins(answer: &Value) {
    let plugins = list(&answer["plugins"]);
    assert_eq!(plugins.len(), 3);
    for (plugin, area) in plugins.iter().zip(SocietyArea::all()) {
        assert_eq!(plugin["plugin_id"], area.plugin_name());
        assert_eq!(plugin["version"], "0.1.0");
        assert_eq!(plugin["release_digest"], Value::Null);
        assert_eq!(plugin["trust_state"], "admitted");
        assert!(plugin["capability_set_hash"].is_string());
        assert_eq!(plugin["may_write"], json!([area.event_type()]));
    }
}

/// Twenty Ticks of the three areas in each Fork, in Fork and then `Seq` order.
fn assert_reactions(lab: &LabV1, all: &[Value]) -> TestResult {
    assert_eq!(all.len(), 120);
    let order: Vec<_> = all
        .iter()
        .map(|reaction| (reaction["fork_ordinal"].as_u64(), reaction["seq"].as_u64()))
        .collect();
    assert!(order.windows(2).all(|pair| pair[0] < pair[1]), "{order:?}");
    assert!(all.iter().all(|reaction| {
        reaction["kind"] == "society-signal" && reaction["entity_id"] == lab.society.to_string()
    }));
    assert_eq!(all[0]["timeline_id"], fork_timeline(lab, 0)?.to_string());
    assert_eq!(all[60]["timeline_id"], fork_timeline(lab, 1)?.to_string());
    // Area B reacts to every area A Event before its Tick.
    let at_18 = all
        .iter()
        .find(|reaction| {
            reaction["event_schema_id"] == "society.signal.area_b" && reaction["tick"] == 18
        })
        .ok_or("area B at Tick 18")?;
    assert_eq!(at_18["inputs_total"], 17);
    let inputs = list(&at_18["inputs"]);
    assert_eq!(inputs.len(), 16);
    assert!(inputs.iter().all(|input| input["kind"] == "event"));
    Ok(())
}

/// One entry per area of each Fork, ordered by Fork and what the area writes.
fn assert_knowledge(lab: &LabV1, entries: &[Value]) {
    let writes: Vec<_> = entries
        .iter()
        .map(|entry| (entry["fork_ordinal"].clone(), entry["writes"].clone()))
        .collect();
    let expected: Vec<_> = [0, 1]
        .into_iter()
        .flat_map(|ordinal| {
            SocietyArea::all().map(|area| (json!(ordinal), json!([area.event_type()])))
        })
        .collect();
    assert_eq!(writes, expected);
    assert!(entries.iter().all(|entry| {
        entry["entity_id"] == lab.society.to_string() && entry["basis"] == "derived"
    }));
    assert_eq!(
        entries[1]["reads"],
        json!(["society.signal.area_a", "society.signal.area_c"])
    );
    assert_eq!(entries[0]["changes_total"], 1);
    assert_eq!(entries[0]["changes"][0]["field"], "signal_a");
    assert_eq!(entries[0]["changes"][0]["value_micro"], 500_000);
    assert_eq!(entries[1]["changes_total"], 0);
}

#[tokio::test]
async fn the_ensemble_evidence_lists_reactions_knowledge_and_plugins() -> TestResult {
    let lab = lab(PlanV1::default()).await?;
    let answer = lab.read(&lab.uri()).await?;
    assert_members(&lab, &answer);
    assert_forks(&answer, [("complete", true), ("complete", true)]);
    assert_plugins(&answer);
    // A page ends with its Fork.
    assert_eq!(list(&answer["reactions"]).len(), 60);
    assert!(answer["next_cursor"].is_string());
    assert_eq!(answer["knowledge_next_cursor"], Value::Null);
    let all = reactions(&lab.app, &lab.uri()).await?;
    assert_reactions(&lab, &all)?;
    assert_knowledge(&lab, list(&answer["knowledge"]));
    assert_no_dimension(&answer);
    assert_no_dimension(&json!(all));

    let alone = lab.read(&lab.alone()).await?;
    assert_eq!(alone["ensemble_id"], Value::Null);
    for empty in ["forks", "reactions", "knowledge"] {
        assert_eq!(alone[empty], json!([]), "{empty}");
    }
    assert_eq!(list(&alone["authorization"]).len(), 1);
    assert_eq!(alone["claims"]["counterfactual_claim"], Value::Null);
    assert_eq!(alone["next_cursor"], Value::Null);
    assert_eq!(alone["plugins"], answer["plugins"]);
    assert_ne!(alone["provenance"], answer["provenance"]);
    assert_no_dimension(&alone);
    drop(lab);
    Ok(())
}

/// `value` without what differs between two stores: identifiers, digests,
/// cursors and the bound profiles.
fn masked(value: &Value) -> Value {
    match value {
        Value::String(text) if identifies(text) => json!("*"),
        Value::Array(items) => items.iter().map(masked).collect(),
        Value::Object(members) => members
            .iter()
            .filter(|(name, _)| !["mode_profile", "execution_profile"].contains(&name.as_str()))
            .map(|(name, member)| (name.clone(), masked(member)))
            .collect::<serde_json::Map<_, _>>()
            .into(),
        other => other.clone(),
    }
}

fn identifies(text: &str) -> bool {
    let digest = text.len() == 64 && text.bytes().all(|byte| byte.is_ascii_hexdigit());
    digest || text.starts_with("er1.") || Ulid::from_string(text).is_ok()
}

/// The whole evidence of a new lab of `mode`, with `profile_id` removed.
async fn whole(mode: GatewayModeProfileIdV1) -> TestResult<Vec<Value>> {
    let lab = lab(PlanV1 {
        mode,
        ..PlanV1::default()
    })
    .await?;
    let mut answer = lab.read(&lab.uri()).await?;
    answer["reactions"] = json!(reactions(&lab.app, &lab.uri()).await?);
    drop(lab);
    Ok(vec![masked(&answer)])
}

#[tokio::test]
async fn the_same_ensemble_answers_alike_under_local_and_air_gapped() -> TestResult {
    let local = whole(GatewayModeProfileIdV1::Local).await?;
    let air_gapped = whole(GatewayModeProfileIdV1::AirGapped).await?;
    assert_eq!(local, air_gapped);
    Ok(())
}

#[tokio::test]
async fn a_failed_fork_is_listed_and_gives_no_reaction_or_knowledge() -> TestResult {
    let lab = lab(PlanV1 {
        run: Some(1),
        ..PlanV1::default()
    })
    .await?;
    let answer = lab.read(&lab.uri()).await?;
    assert_forks(&answer, [("complete", true), ("failed", false)]);
    let all = reactions(&lab.app, &lab.uri()).await?;
    assert_eq!(all.len(), 60);
    let entries = knowledge(&lab.app, &lab.uri()).await?;
    assert_eq!(entries.len(), 3);
    assert!(all
        .iter()
        .chain(&entries)
        .all(|item| item["fork_ordinal"] == 0));
    drop(lab);
    Ok(())
}

/// The status a client's signal to `timeline` is answered with.
async fn post_signal(app: &Router, timeline: &str) -> TestResult<StatusCode> {
    let signal = json!({"entity_id": ACTOR, "dimension": "trust", "value": 0.5});
    let request = Request::builder()
        .header("host", "localhost")
        .header("content-type", "application/json")
        .header(ACTOR_ENTITY_HEADER, ACTOR)
        .method("POST")
        .uri(format!("/v1/timelines/{timeline}/signals"))
        .body(Body::from(signal.to_string()))?;
    Ok(app.clone().oneshot(request).await?.status())
}

#[tokio::test]
async fn a_signal_posted_by_a_client_never_appears_as_a_reaction() -> TestResult {
    let lab = lab(PlanV1::default()).await?;
    let before = reactions(&lab.app, &lab.uri()).await?;
    let fork = fork_timeline(&lab, 0)?.to_string();
    let refused = post_signal(&lab.app, &fork).await?;
    assert!(!refused.is_success(), "{refused}");
    // The factual Timeline may take the signal; it is in no Fork.
    post_signal(&lab.app, &lab.parent.to_string()).await?;
    assert_eq!(reactions(&lab.app, &lab.uri()).await?, before);
    drop(lab);
    Ok(())
}

/// The `areas` registered under a pin, `revoked` among them revoked.
fn pinned_registry(
    society: EntityId,
    areas: &[SocietyArea],
    revoked: SocietyArea,
) -> TestResult<PluginRegistry> {
    let mut registry = PluginRegistry::new();
    for &area in areas {
        let plugin = SocietyAreaPlugin::new(area);
        let pin = PluginPinV1::try_new(
            DomainImplementationKindV1::Plugin,
            PluginIsolationV1::GovernedCommunity,
            Hash::from_bytes([9; 32]),
            vec!["role.probe".to_owned()],
        )?;
        let registration = PluginRegistrationV1::new(pin, PluginAvailabilityV1::Available);
        let driver = SocietyAreaDriver::new(area, society);
        registry.register_pinned_generated(&plugin, registration, None, Some(Box::new(driver)))?;
        if area == revoked {
            registry.set_availability(plugin.id(), PluginAvailabilityV1::Revoked)?;
        }
    }
    Ok(registry)
}

/// The `member` of every Plugin of `answer`.
fn plugin_members(answer: &Value, member: &str) -> Vec<Value> {
    list(&answer["plugins"])
        .iter()
        .map(|plugin| plugin[member].clone())
        .collect()
}

#[tokio::test]
async fn the_plugins_are_read_from_the_registry_installed_now() -> TestResult {
    let lab = lab(PlanV1::default()).await?;
    let nulls = vec![Value::Null; 3];

    let revoked = pinned_registry(lab.society, &SocietyArea::all(), SocietyArea::A)?;
    let app = lab.changed(|gateway| {
        gateway.counterfactual.evidence.registry = Some(Arc::new(revoked));
    });
    let answer = read_on(&app, &lab.uri()).await?;
    assert_eq!(
        plugin_members(&answer, "trust_state"),
        [json!("revoked"), json!("admitted"), json!("admitted")]
    );

    let two = [SocietyArea::A, SocietyArea::B];
    let without_c = pinned_registry(lab.society, &two, SocietyArea::A)?;
    let app = lab.changed(|gateway| {
        gateway.counterfactual.evidence.registry = Some(Arc::new(without_c));
    });
    let answer = read_on(&app, &lab.uri()).await?;
    assert_eq!(
        plugin_members(&answer, "trust_state"),
        [json!("revoked"), json!("admitted"), Value::Null]
    );
    assert_eq!(plugin_members(&answer, "capability_set_hash"), nulls);
    assert_eq!(plugin_members(&answer, "may_write"), nulls);
    assert_eq!(
        answer["availability"]["withheld"],
        json!([{"member": "/knowledge", "reason": "unavailable"}])
    );
    assert_eq!(answer["knowledge"], json!([]));
    assert_eq!(list(&answer["reactions"]).len(), 60);

    // The Gateway's own registry holds none of the three.
    let app = lab.changed(|gateway| gateway.counterfactual.evidence.registry = None);
    let answer = read_on(&app, &lab.uri()).await?;
    for member in ["trust_state", "capability_set_hash", "may_write"] {
        assert_eq!(plugin_members(&answer, member), nulls, "{member}");
    }
    drop(lab);
    Ok(())
}

#[tokio::test]
async fn an_installed_profile_other_than_the_forks_withholds_them() -> TestResult {
    let lab = lab(PlanV1::default()).await?;
    let mut changed_digest = lab.installed.clone();
    changed_digest.bindings.execution_profile.profile_digest = [0x55; 32];
    let mut not_installed = lab.installed.clone();
    not_installed.bindings.execution_profile.profile_id = "live-local-v1".to_owned();
    let mut no_targets = lab.installed.clone();
    no_targets.targets = Vec::new();
    for (installed, state) in [
        (changed_digest, "unavailable"),
        (not_installed, "unavailable"),
        (no_targets, "installed"),
    ] {
        let app = lab.changed(|gateway| {
            let port = Arc::new(Installed(installed));
            *gateway = gateway.clone().with_admission_inputs_for_test(port, true);
        });
        let answer = read_on(&app, &lab.uri()).await?;
        assert_eq!(
            answer["availability"]["withheld"],
            json!([
                {"member": "/reactions", "reason": "unavailable"},
                {"member": "/knowledge", "reason": "unavailable"},
            ])
        );
        assert_eq!(answer["execution_profile"]["state"], state);
        assert_eq!(answer["reactions"], json!([]));
        assert_eq!(answer["next_cursor"], Value::Null);
    }
    drop(lab);
    Ok(())
}

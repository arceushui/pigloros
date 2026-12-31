//! What the evidence of a society ensemble lists.

use std::sync::Arc;

use axum::{body::Body, http::Request, http::StatusCode, Router};
use pos_conformance::{
    counterfactual::plan::FrozenArtifactDescriptorV1, ReplayClaimV1, UnknownEdgePolicyV1,
};
use pos_core::{Capability, EntityId, Hash, Kind, Plugin, PluginId, TimelineId};
use pos_plugin_society::{SocietyArea, SocietyAreaDriver, SocietyAreaPlugin};
use pos_runtime::{
    driver::InterventionTargetV1, DomainImplementationKindV1, Driver, ObservationView,
    PluginAvailabilityV1, PluginIsolationV1, PluginPinV1, PluginRegistrationV1, PluginRegistry,
    RuntimeError, StepOutput,
};
use serde_json::{json, Value};
use tower::ServiceExt;
use ulid::Ulid;

use super::{
    super::provenance::{generations_digest, ForkLineV1},
    lab::{
        fork_timeline, knowledge, lab, list, profile_of, reactions, read_on, refusal_on, refused,
        trusted_read, LabV1, PlanV1, Profiles, TestResult,
    },
};
use crate::{
    counterfactual_routes::tests::{Installed, Panicking},
    decision_preview::{InstalledEpf1V1, InstalledProfilesV1},
    executor::{counterfactual::admission::InstalledAdmissionV1, decision_preview::tests::ACTOR},
    installed_profiles::ProfilePlanValuesV1,
    mode_profile::GatewayModeProfileIdV1,
    operation::ACTOR_ENTITY_HEADER,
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

/// The digest of the Fork generations `answer` lists.
fn generations_of(answer: &Value) -> String {
    let lines: Vec<_> = list(&answer["forks"])
        .iter()
        .map(|fork| ForkLineV1 {
            state: "complete",
            fork_generation: fork["fork_generation"].as_u64(),
            result: None,
        })
        .collect();
    generations_digest(&lines)
}

#[tokio::test]
async fn the_ensemble_evidence_lists_reactions_knowledge_and_plugins() -> TestResult {
    let lab = lab(PlanV1::default()).await?;
    let answer = lab.read(&lab.uri()).await?;
    assert_members(&lab, &answer);
    assert_forks(&answer, [("complete", true), ("complete", true)]);
    assert_plugins(&answer);
    // A page ends with its Fork, and the second Fork's page is the last.
    assert_eq!(list(&answer["reactions"]).len(), 60);
    let next = answer["next_cursor"].as_str().ok_or("a reaction cursor")?;
    let second = lab.read(&format!("{}&cursor={next}", lab.uri())).await?;
    assert_eq!(list(&second["reactions"]).len(), 60);
    assert_eq!(second["next_cursor"], Value::Null);
    // The cursor pins the generation of every Fork.
    assert_eq!(
        next.split('.').nth(3),
        Some(generations_of(&answer).as_str())
    );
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

/// The whole evidence of a new lab of `mode` over a `memory` or `SQLite`
/// store, masked.
async fn whole(mode: GatewayModeProfileIdV1, memory: bool) -> TestResult<Value> {
    let lab = lab(PlanV1 {
        mode,
        memory,
        ..PlanV1::default()
    })
    .await?;
    let mut answer = lab.read(&lab.uri()).await?;
    // What the comparison masks is the profiles each store is bound to.
    assert_eq!(answer["mode_profile"]["mode"], mode.mode());
    assert_eq!(answer["mode_profile"]["mode_profile_id"], mode.as_str());
    assert_eq!(answer["execution_profile"]["profile_id"], profile_of(mode));
    answer["reactions"] = json!(reactions(&lab.app, &lab.uri()).await?);
    drop(lab);
    Ok(masked(&answer))
}

#[tokio::test]
async fn the_same_ensemble_answers_alike_over_every_store_and_mode() -> TestResult {
    let local = whole(GatewayModeProfileIdV1::Local, false).await?;
    assert_eq!(list(&local["reactions"]).len(), 120);
    for (mode, memory) in [
        (GatewayModeProfileIdV1::AirGapped, false),
        (GatewayModeProfileIdV1::Local, true),
        (GatewayModeProfileIdV1::AirGapped, true),
    ] {
        let other = whole(mode, memory).await?;
        assert_eq!(other, local, "{mode:?}, memory: {memory}");
    }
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
    // The factual Timeline takes the signal; it is in no Fork.
    let posted = post_signal(&lab.app, &lab.parent.to_string()).await?;
    assert_eq!(posted, StatusCode::CREATED);
    assert_eq!(reactions(&lab.app, &lab.uri()).await?, before);
    drop(lab);
    Ok(())
}

#[tokio::test]
async fn an_incomplete_fork_is_listed_and_gives_no_reaction_or_knowledge() -> TestResult {
    let lab = lab(PlanV1 {
        cut_short: Some(1),
        ..PlanV1::default()
    })
    .await?;
    let answer = lab.read(&lab.uri()).await?;
    assert_forks(&answer, [("complete", true), ("incomplete", false)]);
    assert_ne!(answer["forks"][1]["replay_claim"], "exact");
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

/// `area`'s registration, pinned under a role of its own.
fn registration(area: SocietyArea) -> TestResult<PluginRegistrationV1> {
    let pin = PluginPinV1::try_new(
        DomainImplementationKindV1::Plugin,
        PluginIsolationV1::GovernedCommunity,
        Hash::from_bytes([9; 32]),
        vec![format!("role.{}", area.plugin_name())],
    )?;
    Ok(PluginRegistrationV1::new(
        pin,
        PluginAvailabilityV1::Available,
    ))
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
        let registration = registration(area)?;
        let driver = SocietyAreaDriver::new(area, society);
        registry.register_pinned_generated(&plugin, registration, None, Some(Box::new(driver)))?;
        if area == revoked {
            registry.set_availability(plugin.id(), PluginAvailabilityV1::Revoked)?;
        }
    }
    Ok(registry)
}

/// The society area C Plugin with one more Event type to write.
struct Widened(SocietyAreaPlugin);

impl Plugin for Widened {
    fn id(&self) -> PluginId {
        self.0.id()
    }

    fn name(&self) -> &'static str {
        self.0.name()
    }

    fn capability(&self) -> Capability {
        let mut capability = self.0.capability();
        let added = Kind::new("society.signal.area_c_added");
        capability.owned_event_types.push(added);
        capability
    }
}

/// Area C's Driver asking to see one Intervention field more.
struct Retargeted(SocietyAreaDriver);

impl Driver for Retargeted {
    fn name(&self) -> &'static str {
        self.0.name()
    }

    fn step(
        &mut self,
        timeline: TimelineId,
        observations: ObservationView<'_>,
    ) -> Result<StepOutput, RuntimeError> {
        self.0.step(timeline, observations)
    }

    fn event_subscriptions(&self) -> &[Kind] {
        self.0.event_subscriptions()
    }

    fn intervention_targets(&self) -> Vec<InterventionTargetV1> {
        let mut targets = self.0.intervention_targets();
        targets.push(InterventionTargetV1 {
            target_schema_id: SocietyArea::C.intervention_schema_id(),
            target_field: "signal_c_added".to_owned(),
        });
        targets
    }

    fn model_closure(&self) -> Option<pos_runtime::ModelClosureV1> {
        self.0.model_closure()
    }
}

/// The three areas as the room admitted them, but for what area C's Driver
/// asks to see.
fn retargeted_registry(society: EntityId) -> TestResult<PluginRegistry> {
    let others = [SocietyArea::A, SocietyArea::B];
    let mut registry = pinned_registry(society, &others, SocietyArea::C)?;
    let driver = Retargeted(SocietyAreaDriver::new(SocietyArea::C, society));
    register_area_c(
        &mut registry,
        &SocietyAreaPlugin::new(SocietyArea::C),
        driver,
    )?;
    Ok(registry)
}

/// Register `plugin`, which stands for area C, with `driver`.
fn register_area_c(
    registry: &mut PluginRegistry,
    plugin: &dyn Plugin,
    driver: impl Driver + 'static,
) -> TestResult {
    let registration = registration(SocietyArea::C)?;
    registry.register_pinned_generated(plugin, registration, None, Some(Box::new(driver)))?;
    Ok(())
}

/// The three areas, all admitted, area C writing more than the room admitted.
fn widened_registry(society: EntityId) -> TestResult<PluginRegistry> {
    let others = [SocietyArea::A, SocietyArea::B];
    let mut registry = pinned_registry(society, &others, SocietyArea::C)?;
    let plugin = Widened(SocietyAreaPlugin::new(SocietyArea::C));
    let driver = SocietyAreaDriver::new(SocietyArea::C, society);
    register_area_c(&mut registry, &plugin, driver)?;
    Ok(registry)
}

/// `answer` lists the first Fork's reactions, but not what a Driver could know.
fn assert_knowledge_withheld(answer: &Value) {
    assert_eq!(
        answer["availability"]["withheld"],
        json!([{"member": "/knowledge", "reason": "unavailable"}])
    );
    assert_eq!(answer["knowledge"], json!([]));
    assert_eq!(list(&answer["reactions"]).len(), 60);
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
    // A pinned or revoked Plugin is still the one the room admitted.
    let hashes = plugin_members(&answer, "capability_set_hash");
    assert!(hashes.iter().all(Value::is_string), "{hashes:?}");
    assert_eq!(answer["availability"]["withheld"], json!([]));
    assert_eq!(list(&answer["reactions"]).len(), 60);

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
    // A Plugin update withholds what a Driver could know, not what it wrote.
    assert_knowledge_withheld(&answer);

    // The Gateway's own registry holds none of the three.
    let app = lab.changed(|gateway| gateway.counterfactual.evidence.registry = None);
    let answer = read_on(&app, &lab.uri()).await?;
    for member in ["trust_state", "capability_set_hash", "may_write"] {
        assert_eq!(plugin_members(&answer, member), nulls, "{member}");
    }
    assert_knowledge_withheld(&answer);
    drop(lab);
    Ok(())
}

/// Every Plugin is installed, but what they may write, and so the installed
/// composition, is not what the room admitted.
#[tokio::test]
async fn another_composition_of_the_installed_plugins_hides_what_they_may_write() -> TestResult {
    let lab = lab(PlanV1::default()).await?;
    let widened = widened_registry(lab.society)?;
    let mut installed = lab.installed.clone();
    installed.bindings.plugin_composition_digest = [0x55; 32];
    let app = lab.changed(|gateway| {
        let port = Arc::new(Installed(installed));
        *gateway = gateway.clone().with_admission_inputs_for_test(port, true);
        gateway.counterfactual.evidence.registry = Some(Arc::new(widened));
    });
    let answer = read_on(&app, &lab.uri()).await?;
    let admitted = vec![json!("admitted"); 3];
    assert_eq!(plugin_members(&answer, "trust_state"), admitted);
    for member in ["capability_set_hash", "may_write"] {
        let nulls = vec![Value::Null; 3];
        assert_eq!(plugin_members(&answer, member), nulls, "{member}");
    }
    assert_knowledge_withheld(&answer);
    drop(lab);
    Ok(())
}

/// The `lab` reading with the installed composition `installed`.
pub(super) fn installed_app(lab: &LabV1, installed: InstalledAdmissionV1) -> Router {
    lab.changed(|gateway| {
        let port = Arc::new(Installed(installed));
        *gateway = gateway.clone().with_admission_inputs_for_test(port, true);
    })
}

/// The `lab` reading under the profile read `change` leaves.
pub(super) fn read_app(lab: &LabV1, change: impl FnOnce(&mut InstalledEpf1V1)) -> Router {
    let mut read = trusted_read(&lab.installed);
    change(&mut read);
    lab.changed(|gateway| {
        let port = Arc::new(Profiles(read));
        *gateway = gateway.clone().with_installed_profiles_for_test(port);
    })
}

/// The Forks still list their reactions: only what a Driver could know
/// depends on the Plugin composition.
#[tokio::test]
async fn another_admitted_composition_withholds_the_knowledge() -> TestResult {
    let lab = lab(PlanV1::default()).await?;
    let mut installed = lab.installed.clone();
    installed.bindings.plugin_composition_digest = [0x55; 32];
    let app = installed_app(&lab, installed);
    let answer = read_on(&app, &lab.uri()).await?;
    assert_knowledge_withheld(&answer);
    assert_eq!(answer["claims"]["replay_claim"], "exact");
    drop(lab);
    Ok(())
}

/// The port's answer once the trust policy no longer admits the EPF1.
struct Uninstalled;

impl InstalledProfilesV1 for Uninstalled {
    fn installed_epf1(&self, _: &str) -> Option<InstalledEpf1V1> {
        None
    }
}

#[tokio::test]
async fn a_preview_whose_profile_is_not_installed_is_an_incompatible_profile() -> TestResult {
    let lab = lab(PlanV1::default()).await?;
    let revoked = lab.changed(|gateway| {
        let profiles = Arc::new(Uninstalled);
        *gateway = gateway.clone().with_installed_profiles_for_test(profiles);
    });
    let portless = lab.changed(|gateway| gateway.decision_previews.installed = None);
    for app in [revoked, portless] {
        let answer = read_on(&app, &lab.alone()).await?;
        assert_eq!(answer["claims"]["replay_claim"], "incompatible-profile");
        assert_eq!(
            answer["execution_profile"],
            json!({"profile_kind": "epf1", "state": "unavailable", "reason": "not-installed"})
        );
        assert_eq!(answer["availability"]["withheld"], json!([]));
    }
    drop(lab);
    Ok(())
}

/// A trust policy read that does not finish says nothing about the EPF1.
#[tokio::test]
async fn a_trust_policy_read_that_panics_is_unavailable() -> TestResult {
    let lab = lab(PlanV1::default()).await?;
    let app = lab.changed(|gateway| {
        let profiles = Arc::new(Panicking);
        *gateway = gateway.clone().with_installed_profiles_for_test(profiles);
    });
    let unavailable = refused(
        StatusCode::SERVICE_UNAVAILABLE,
        "temporarily-unavailable",
        true,
    );
    for uri in [lab.alone(), lab.uri()] {
        let answer = refusal_on(&app, &uri).await?;
        assert_eq!(answer, unavailable, "{uri}");
    }
    drop(lab);
    Ok(())
}

/// A Driver that asks to see other Interventions than in the run changes what
/// it could have known, not what was recorded.
#[tokio::test]
async fn other_intervention_targets_withhold_only_the_knowledge() -> TestResult {
    let lab = lab(PlanV1::default()).await?;
    let retargeted = retargeted_registry(lab.society)?;
    let app = lab.changed(|gateway| {
        gateway.counterfactual.evidence.registry = Some(Arc::new(retargeted));
    });
    let answer = read_on(&app, &lab.uri()).await?;
    assert_knowledge_withheld(&answer);
    assert_eq!(answer["claims"]["replay_claim"], "exact");
    drop(lab);
    Ok(())
}

/// Nothing of the Forks can be checked, so none of it is listed.
fn assert_unchecked(answer: &Value) {
    assert_eq!(
        answer["availability"]["withheld"],
        json!([
            {"member": "/reactions", "reason": "unavailable"},
            {"member": "/knowledge", "reason": "unavailable"},
        ])
    );
    assert_eq!(answer["reactions"], json!([]));
    assert_eq!(answer["knowledge"], json!([]));
    assert_eq!(answer["next_cursor"], Value::Null);
    assert_eq!(answer["claims"]["replay_claim"], "incompatible-profile");
    for fork in list(&answer["forks"]) {
        assert_eq!(fork["replay_claim"], "incompatible-profile");
    }
}

#[tokio::test]
async fn an_epf1_other_than_the_forks_is_not_installed() -> TestResult {
    let lab = lab(PlanV1::default()).await?;
    let other_digest = read_app(&lab, |read| read.1 = [0x55; 32]);
    let mut other_id = lab.installed.clone();
    other_id.bindings.execution_profile.profile_id = "live-local-v1".to_owned();
    for app in [other_digest, installed_app(&lab, other_id)] {
        let answer = read_on(&app, &lab.uri()).await?;
        assert_unchecked(&answer);
        assert_eq!(
            answer["execution_profile"],
            json!({"profile_kind": "epf1", "state": "unavailable", "reason": "not-installed"})
        );
    }
    drop(lab);
    Ok(())
}

/// The plan binds each of these, so the host now derives another one, or none
/// at all. The trust policy, here its successor since the Forks ran, and the
/// EPF1's values come from the profile read; the fixed policies are the
/// composition's.
#[tokio::test]
async fn other_plan_bindings_withhold_the_forks() -> TestResult {
    let lab = lab(PlanV1::default()).await?;
    let changes: [fn(&mut ProfilePlanValuesV1); 5] = [
        |values| values.classification_bundle_digest = [0x55; 32],
        |values| values.scheduler_digest = [0x55; 32],
        |values| values.numeric_profile_digest = [0x55; 32],
        |values| values.budget_digest = [0x55; 32],
        |values| values.failure_policy_digest = [0x55; 32],
    ];
    let mut installed = lab.installed.clone();
    installed.bindings.fixed_policy_descriptors = vec![FrozenArtifactDescriptorV1 {
        schema_id: 1,
        artifact_digest: [0x55; 32],
        authorization_digest: [0x56; 32],
        provenance_digest: [0x57; 32],
    }];
    let successor = read_app(&lab, |read| read.3.epoch += 1);
    let mut apps = vec![installed_app(&lab, installed), successor];
    apps.extend(changes.map(|change| read_app(&lab, |read| read.4.iter_mut().for_each(change))));
    for app in apps {
        let answer = read_on(&app, &lab.uri()).await?;
        assert_unchecked(&answer);
        // The EPF1 itself is still installed.
        assert_eq!(answer["execution_profile"]["state"], "installed");
    }
    drop(lab);
    Ok(())
}

/// The read takes the unknown-edge policy from the Fork's plan digest.
#[tokio::test]
async fn another_installed_unknown_edge_policy_still_reads_the_forks() -> TestResult {
    let lab = lab(PlanV1::default()).await?;
    let app = read_app(&lab, |read| {
        let other = |values: &mut ProfilePlanValuesV1| {
            values.unknown_edge_policy = UnknownEdgePolicyV1::Reject;
        };
        read.4.iter_mut().for_each(other);
    });
    let answer = read_on(&app, &lab.uri()).await?;
    assert_eq!(answer["availability"]["withheld"], json!([]));
    assert_eq!(list(&answer["reactions"]).len(), 60);
    assert_eq!(answer["claims"]["replay_claim"], "exact");
    drop(lab);
    Ok(())
}

/// The trust policy judges the requested profile; the registration and the
/// live profile only gate new claims.
#[tokio::test]
async fn a_revoked_profile_reads_as_not_installed_but_no_other_refusal_does() -> TestResult {
    let lab = lab(PlanV1::default()).await?;
    let served = lab.read(&lab.uri()).await?;
    assert_eq!(served["execution_profile"]["state"], "installed");

    let revoked = lab.changed(|gateway| {
        let profiles = Arc::new(Uninstalled);
        *gateway = gateway.clone().with_installed_profiles_for_test(profiles);
    });
    let answer = read_on(&revoked, &lab.uri()).await?;
    assert_unchecked(&answer);
    assert_eq!(
        answer["execution_profile"],
        json!({"profile_kind": "epf1", "state": "unavailable", "reason": "not-installed"})
    );

    let unregistered = lab.changed(|gateway| {
        *gateway = gateway.clone().with_registration_for_test(false);
    });
    let live_revoked = read_app(&lab, |read| read.2 = false);
    for app in [unregistered, live_revoked] {
        let answer = read_on(&app, &lab.uri()).await?;
        assert_eq!(answer, served);
    }
    drop(lab);
    Ok(())
}

/// The read takes the Tick of the parent cut and the Replay claim from the
/// Fork's records.
#[tokio::test]
async fn another_installed_cut_tick_and_replay_claim_still_read_the_forks() -> TestResult {
    let lab = lab(PlanV1::default()).await?;
    let mut installed = lab.installed.clone();
    installed.bindings.parent_cut_tick = u64::MAX;
    installed.bindings.replay_claim = ReplayClaimV1::StructuralOnly;
    let app = installed_app(&lab, installed);
    let answer = read_on(&app, &lab.uri()).await?;
    assert_eq!(answer["availability"]["withheld"], json!([]));
    assert_eq!(list(&answer["reactions"]).len(), 60);
    assert_eq!(answer["claims"]["replay_claim"], "exact");
    drop(lab);
    Ok(())
}

/// The schema an installed composition now gives a target changes nothing the
/// generation recorded.
#[tokio::test]
async fn other_installed_target_schemas_still_read_the_recorded_forks() -> TestResult {
    let lab = lab(PlanV1::default()).await?;
    let mut installed = lab.installed.clone();
    installed.targets = Vec::new();
    let app = installed_app(&lab, installed);
    let answer = read_on(&app, &lab.uri()).await?;
    assert_eq!(answer["availability"]["withheld"], json!([]));
    assert_eq!(list(&answer["reactions"]).len(), 60);
    drop(lab);
    Ok(())
}

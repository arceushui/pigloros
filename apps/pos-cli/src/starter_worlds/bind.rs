//! Deterministic placeholder binding from `StarterWorldTemplateV1` + Gateway v1
//! `Session` and `AuthoringContext` snapshots into a schema-validated
//! `DraftBundleV1`.

use serde::Deserialize;
use serde_json::{json, Value as JsonValue};

use super::{
    draft_bundle::validate_draft_bundle,
    template::{StarterWorldTemplate, STARTER_SOURCE_KIND},
    StarterWorldError,
};

const PLUGIN_VERSION_PREFIX: &str = "$ADMITTED_PLUGIN_VERSION:";

/// Strict `SemVer` 2.0.0 core triple (no leading zeros) for numeric ordering.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct SemVerCore {
    major: u32,
    minor: u32,
    patch: u32,
}

fn parse_semver_component(segment: &str) -> Option<u32> {
    let bytes = segment.as_bytes();
    if bytes.is_empty() || bytes.len() > 9 || (bytes.len() > 1 && bytes[0] == b'0') {
        return None;
    }
    if !bytes.iter().all(u8::is_ascii_digit) {
        return None;
    }
    segment.parse::<u32>().ok()
}

fn parse_strict_semver(version: &str) -> Option<SemVerCore> {
    let mut parts = version.split('.');
    let major = parse_semver_component(parts.next()?)?;
    let minor = parse_semver_component(parts.next()?)?;
    let patch = parse_semver_component(parts.next()?)?;
    if parts.next().is_some() {
        return None;
    }
    Some(SemVerCore {
        major,
        minor,
        patch,
    })
}

/// One consent record extracted from `GET /v1/session`.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
pub(super) struct SessionConsent {
    pub(super) consent_ref: String,
    pub(super) state: String,
    pub(super) export_permitted: bool,
}

/// One admitted plugin record extracted from `GET /v1/authoring-context`.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
pub(super) struct AdmittedPlugin {
    pub(super) plugin_id: String,
    pub(super) version: String,
}

#[derive(Deserialize)]
struct SessionSnapshot {
    principal: SessionPrincipal,
    consents: Vec<SessionConsent>,
}

#[derive(Deserialize)]
struct SessionPrincipal {
    entity_ids: Vec<String>,
}

#[derive(Deserialize)]
struct AuthoringContextSnapshot {
    governance_record_id: Option<String>,
    admitted_plugins: Vec<AdmittedPlugin>,
    world_bodies: Vec<String>,
}

/// Authenticated read-only Gateway context used to bind starter templates.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct GatewayBindingContext {
    pub(super) actor_entity_ids: Vec<String>,
    pub(super) consents: Vec<SessionConsent>,
    pub(super) governance_record_id: Option<String>,
    pub(super) admitted_plugins: Vec<AdmittedPlugin>,
    pub(super) world_bodies: Vec<String>,
}

impl GatewayBindingContext {
    /// Parse a binding context from Gateway v1 `GET /v1/session` and
    /// `GET /v1/authoring-context` JSON payloads.
    ///
    /// # Errors
    /// Returns [`StarterWorldError`] if either JSON snapshot is malformed or
    /// missing required fields.
    pub(super) fn from_gateway_json(
        session_json: &[u8],
        authoring_context_json: &[u8],
    ) -> Result<Self, StarterWorldError> {
        let session: SessionSnapshot = serde_json::from_slice(session_json).map_err(|error| {
            StarterWorldError::new(
                "invalid-session-context",
                format!("failed to parse Session JSON: {error}"),
            )
        })?;
        let authoring: AuthoringContextSnapshot = serde_json::from_slice(authoring_context_json)
            .map_err(|error| {
                StarterWorldError::new(
                    "invalid-authoring-context",
                    format!("failed to parse AuthoringContext JSON: {error}"),
                )
            })?;
        Ok(Self {
            actor_entity_ids: session.principal.entity_ids,
            consents: session.consents,
            governance_record_id: authoring.governance_record_id,
            admitted_plugins: authoring.admitted_plugins,
            world_bodies: authoring.world_bodies,
        })
    }
}

/// Optional caller selections for deterministic placeholder disambiguation.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct BindOptions {
    pub(super) actor_entity_id: Option<String>,
    pub(super) consent_ref: Option<String>,
    pub(super) world_body_id: Option<String>,
    pub(super) require_export_permitted: bool,
    pub(super) strict_single_consent: bool,
}

fn resolve_actor(
    ctx: &GatewayBindingContext,
    options: &BindOptions,
) -> Result<String, StarterWorldError> {
    if let Some(selected) = options.actor_entity_id.as_deref() {
        if ctx.actor_entity_ids.iter().any(|id| id == selected) {
            return Ok(selected.to_owned());
        }
        return Err(StarterWorldError::new(
            "invalid-actor",
            format!("selected actor {selected} is not in Session.principal.entity_ids"),
        ));
    }
    match ctx.actor_entity_ids.as_slice() {
        [sole] => Ok(sole.clone()),
        [] => Err(StarterWorldError::new(
            "missing-actor",
            "Session.principal.entity_ids is empty",
        )),
        _ => Err(StarterWorldError::new(
            "ambiguous-actor",
            "multiple actors exist in Session; select one explicitly",
        )),
    }
}

fn resolve_governance(ctx: &GatewayBindingContext) -> Result<String, StarterWorldError> {
    ctx.governance_record_id.clone().ok_or_else(|| {
        StarterWorldError::new(
            "missing-governance-record",
            "AuthoringContext.governance_record_id is null",
        )
    })
}

fn resolve_consent(
    ctx: &GatewayBindingContext,
    options: &BindOptions,
) -> Result<String, StarterWorldError> {
    let mut matching: Vec<&str> = ctx
        .consents
        .iter()
        .filter(|consent| {
            consent.state == "granted"
                && (!options.require_export_permitted || consent.export_permitted)
        })
        .map(|consent| consent.consent_ref.as_str())
        .collect();
    if let Some(selected) = options.consent_ref.as_deref() {
        if matching.contains(&selected) {
            return Ok(selected.to_owned());
        }
        return Err(StarterWorldError::new(
            "missing-consent",
            format!("selected consent {selected} is not an active matching grant"),
        ));
    }
    if matching.len() > 1 && options.strict_single_consent {
        return Err(StarterWorldError::new(
            "ambiguous-consent",
            "multiple active granted consents exist; select one explicitly",
        ));
    }
    matching.sort_unstable();
    matching.pop().map(str::to_owned).ok_or_else(|| {
        StarterWorldError::new(
            "missing-consent",
            "no active granted consent matches in Session.consents",
        )
    })
}

fn resolve_world_body(
    ctx: &GatewayBindingContext,
    options: &BindOptions,
) -> Result<String, StarterWorldError> {
    if let Some(selected) = options.world_body_id.as_deref() {
        if ctx.world_bodies.iter().any(|id| id == selected) {
            return Ok(selected.to_owned());
        }
        return Err(StarterWorldError::new(
            "missing-world-body",
            format!("selected world body {selected} is not in AuthoringContext.world_bodies"),
        ));
    }
    match ctx.world_bodies.as_slice() {
        [sole] => Ok(sole.clone()),
        [] => Err(StarterWorldError::new(
            "missing-world-body",
            "AuthoringContext.world_bodies is empty",
        )),
        _ => Err(StarterWorldError::new(
            "ambiguous-world-body",
            "multiple world bodies exist in AuthoringContext; select one explicitly",
        )),
    }
}

fn resolve_plugin_version(
    plugin_id: &str,
    required_plugins: &[String],
    ctx: &GatewayBindingContext,
) -> Result<String, StarterWorldError> {
    if !required_plugins.iter().any(|entry| entry == plugin_id) {
        return Err(StarterWorldError::new(
            "undeclared-plugin-placeholder",
            format!("plugin {plugin_id} is not declared in body.required_plugins"),
        ));
    }
    let mut matches: Vec<(SemVerCore, &str)> = ctx
        .admitted_plugins
        .iter()
        .filter(|entry| entry.plugin_id == plugin_id)
        .filter_map(|entry| {
            parse_strict_semver(&entry.version).map(|semver| (semver, entry.version.as_str()))
        })
        .collect();
    matches.sort_by(|(left, _), (right, _)| left.cmp(right));
    matches
        .pop()
        .map(|(_, version)| version.to_owned())
        .ok_or_else(|| {
            StarterWorldError::new(
                "missing-required-plugin",
                format!("required plugin {plugin_id} is not admitted in AuthoringContext"),
            )
        })
}

fn resolve_placeholder_string(
    raw: &str,
    required_plugins: &[String],
    ctx: &GatewayBindingContext,
    options: &BindOptions,
) -> Result<String, StarterWorldError> {
    if !raw.contains('$') {
        return Ok(raw.to_owned());
    }
    if raw == "$ACTOR_ENTITY_ID" {
        return resolve_actor(ctx, options);
    }
    if raw == "$GOVERNANCE_REF" {
        return resolve_governance(ctx);
    }
    if raw == "$CONSENT_REF" {
        return resolve_consent(ctx, options);
    }
    if raw == "$WORLD_BODY_ID" {
        return resolve_world_body(ctx, options);
    }
    if let Some(plugin_id) = raw.strip_prefix(PLUGIN_VERSION_PREFIX) {
        return resolve_plugin_version(plugin_id, required_plugins, ctx);
    }
    Err(StarterWorldError::new(
        "unknown-placeholder",
        format!("unrecognized placeholder token in template string: {raw}"),
    ))
}

fn bind_value(
    value: &JsonValue,
    required_plugins: &[String],
    ctx: &GatewayBindingContext,
    options: &BindOptions,
) -> Result<JsonValue, StarterWorldError> {
    match value {
        JsonValue::Null | JsonValue::Bool(_) | JsonValue::Number(_) => Ok(value.clone()),
        JsonValue::String(text) => {
            resolve_placeholder_string(text, required_plugins, ctx, options).map(JsonValue::String)
        }
        JsonValue::Array(items) => items
            .iter()
            .map(|item| bind_value(item, required_plugins, ctx, options))
            .collect::<Result<Vec<_>, _>>()
            .map(JsonValue::Array),
        JsonValue::Object(entries) => {
            let mut bound = serde_json::Map::with_capacity(entries.len());
            for (key, val) in entries {
                bound.insert(
                    key.clone(),
                    bind_value(val, required_plugins, ctx, options)?,
                );
            }
            Ok(JsonValue::Object(bound))
        }
    }
}

/// Bind a verified [`StarterWorldTemplate`] against `ctx` and `options`,
/// returning a schema- and semantically-validated `DraftBundleV1` JSON object.
///
/// # Errors
/// Fails closed if any declared required plugin is absent, any placeholder
/// cannot be resolved unambiguously, or the bound bundle fails `DraftBundleV1`
/// JSON Schema 2020-12 validation.
pub(super) fn bind_template(
    template: &StarterWorldTemplate,
    ctx: &GatewayBindingContext,
    options: &BindOptions,
) -> Result<JsonValue, StarterWorldError> {
    for plugin_id in &template.body.required_plugins {
        resolve_plugin_version(plugin_id, &template.body.required_plugins, ctx)?;
    }
    let preference_draft = bind_value(
        &template.body.preference_template,
        &template.body.required_plugins,
        ctx,
        options,
    )?;
    let option_spec_drafts = template
        .body
        .option_spec_templates
        .iter()
        .map(|entry| bind_value(entry, &template.body.required_plugins, ctx, options))
        .collect::<Result<Vec<_>, _>>()?;
    let scenario_room_draft = bind_value(
        &template.body.scenario_room_template,
        &template.body.required_plugins,
        ctx,
        options,
    )?;
    let bundle = json!({
        "schema_version": 1,
        "source_kind": STARTER_SOURCE_KIND,
        "template_digest": template.header.template_digest,
        "preference_draft": preference_draft,
        "option_spec_drafts": option_spec_drafts,
        "scenario_room_draft": scenario_room_draft,
        "warnings": [],
    });
    validate_draft_bundle(&bundle, Some(ctx))?;
    Ok(bundle)
}

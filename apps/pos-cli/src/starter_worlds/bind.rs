//! Deterministic placeholder binding from `StarterWorldTemplateV1` + Gateway v1
//! `Session` and `AuthoringContext` snapshots into a schema-validated
//! `DraftBundleV1`.

use std::collections::BTreeSet;

use serde_json::{json, Value as JsonValue};

use super::{
    draft_bundle::{
        validate_authoring_context_snapshot, validate_draft_bundle, validate_session_snapshot,
    },
    template::{is_canonical_ulid, is_domain_key, StarterWorldTemplate, STARTER_SOURCE_KIND},
    StarterWorldError,
};

const PLUGIN_VERSION_PREFIX: &str = "$ADMITTED_PLUGIN_VERSION:";

/// Strict `SemVer` 2.0.0 core triple (no leading zeros) for numeric ordering.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(super) struct SemVerCore {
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

/// Parse a strict no-leading-zero `SemVer` 2.0.0 core triple (`major.minor.patch`).
#[must_use]
pub(super) fn parse_strict_semver(version: &str) -> Option<SemVerCore> {
    let (major_str, rest) = version.split_once('.')?;
    let (minor_str, patch_str) = rest.split_once('.')?;
    let major = parse_semver_component(major_str)?;
    let minor = parse_semver_component(minor_str)?;
    let patch = parse_semver_component(patch_str)?;
    Some(SemVerCore {
        major,
        minor,
        patch,
    })
}

/// One consent record extracted from `GET /v1/session`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct SessionConsent {
    pub(super) consent_ref: String,
    pub(super) state: String,
    pub(super) export_permitted: bool,
}

/// One admitted Plugin record extracted from `GET /v1/authoring-context`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct AdmittedPlugin {
    pub(super) plugin_id: String,
    pub(super) version: String,
}

/// Gateway v1 read-only context snapshot used to bind starter templates.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct GatewayBindingContext {
    pub(super) actor_entity_ids: Vec<String>,
    pub(super) consents: Vec<SessionConsent>,
    pub(super) governance_record_id: Option<String>,
    pub(super) admitted_plugins: Vec<AdmittedPlugin>,
    pub(super) world_bodies: Vec<String>,
}

fn string_array(value: &JsonValue) -> Vec<String> {
    value
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(JsonValue::as_str)
        .map(str::to_owned)
        .collect()
}

impl GatewayBindingContext {
    /// Parse and closed-schema-validate a binding context from Gateway v1
    /// `GET /v1/session` and `GET /v1/authoring-context` JSON payloads,
    /// requiring both snapshots to belong to the same Principal.
    ///
    /// # Errors
    /// Returns [`StarterWorldError`] if either JSON snapshot is malformed,
    /// violates its Gateway v1 `OpenAPI` schema, or names a different Principal.
    pub(crate) fn from_gateway_json(
        session_json: &[u8],
        authoring_context_json: &[u8],
    ) -> Result<Self, StarterWorldError> {
        let session_value: JsonValue = serde_json::from_slice(session_json).map_err(|error| {
            StarterWorldError::new(
                "invalid-session-context",
                format!("failed to parse Session JSON: {error}"),
            )
        })?;
        validate_session_snapshot(&session_value)?;
        let authoring_value: JsonValue =
            serde_json::from_slice(authoring_context_json).map_err(|error| {
                StarterWorldError::new(
                    "invalid-authoring-context",
                    format!("failed to parse AuthoringContext JSON: {error}"),
                )
            })?;
        validate_authoring_context_snapshot(&authoring_value)?;

        let session_id = session_value["id"].as_str().unwrap_or_default();
        let principal_id = session_value["principal"]["principal_id"]
            .as_str()
            .unwrap_or_default();
        if session_id != principal_id {
            return Err(StarterWorldError::new(
                "invalid-session-context",
                format!(
                    "Session id {session_id} does not match principal.principal_id {principal_id}"
                ),
            ));
        }
        let authoring_id = authoring_value["id"].as_str().unwrap_or_default();
        if session_id != authoring_id {
            return Err(StarterWorldError::new(
                "principal-mismatch",
                format!(
                    "Session Principal {session_id} does not match AuthoringContext Principal {authoring_id}"
                ),
            ));
        }

        let consents = session_value["consents"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|entry| SessionConsent {
                consent_ref: entry["consent_ref"].as_str().unwrap_or_default().to_owned(),
                state: entry["state"].as_str().unwrap_or_default().to_owned(),
                export_permitted: entry["export_permitted"].as_bool().unwrap_or(false),
            })
            .collect();
        let admitted_plugins = authoring_value["admitted_plugins"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|entry| AdmittedPlugin {
                plugin_id: entry["plugin_id"].as_str().unwrap_or_default().to_owned(),
                version: entry["version"].as_str().unwrap_or_default().to_owned(),
            })
            .collect();

        Ok(Self {
            actor_entity_ids: string_array(&session_value["principal"]["entity_ids"]),
            consents,
            governance_record_id: authoring_value["governance_record_id"]
                .as_str()
                .map(str::to_owned),
            admitted_plugins,
            world_bodies: string_array(&authoring_value["world_bodies"]),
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

struct IdSelectionCodes {
    invalid: &'static str,
    missing: &'static str,
    ambiguous: &'static str,
    label: &'static str,
}

fn select_single_id(
    selected: Option<&str>,
    available: &[String],
    codes: &IdSelectionCodes,
) -> Result<String, StarterWorldError> {
    let unique: BTreeSet<&str> = available.iter().map(String::as_str).collect();
    if let Some(chosen) = selected {
        if unique.contains(chosen) {
            return Ok(chosen.to_owned());
        }
        return Err(StarterWorldError::new(
            codes.invalid,
            format!("selected {} {chosen} is not available", codes.label),
        ));
    }
    let mut iter = unique.iter().copied();
    match (iter.next(), iter.next()) {
        (Some(sole), None) => Ok(sole.to_owned()),
        (None, _) => Err(StarterWorldError::new(
            codes.missing,
            format!("no {} is available in Gateway context", codes.label),
        )),
        (Some(_), Some(_)) => Err(StarterWorldError::new(
            codes.ambiguous,
            format!(
                "multiple {} entries exist; select one explicitly",
                codes.label
            ),
        )),
    }
}

struct Binder<'a> {
    required_plugins: &'a [String],
    ctx: &'a GatewayBindingContext,
    options: &'a BindOptions,
}

impl Binder<'_> {
    fn resolve_actor(&self) -> Result<String, StarterWorldError> {
        select_single_id(
            self.options.actor_entity_id.as_deref(),
            &self.ctx.actor_entity_ids,
            &IdSelectionCodes {
                invalid: "invalid-actor",
                missing: "missing-actor",
                ambiguous: "ambiguous-actor",
                label: "actor entity",
            },
        )
    }

    fn resolve_world_body(&self) -> Result<String, StarterWorldError> {
        select_single_id(
            self.options.world_body_id.as_deref(),
            &self.ctx.world_bodies,
            &IdSelectionCodes {
                invalid: "missing-world-body",
                missing: "missing-world-body",
                ambiguous: "ambiguous-world-body",
                label: "world body",
            },
        )
    }

    fn resolve_governance(&self) -> Result<String, StarterWorldError> {
        self.ctx.governance_record_id.clone().ok_or_else(|| {
            StarterWorldError::new(
                "missing-governance-record",
                "AuthoringContext.governance_record_id is null",
            )
        })
    }

    fn resolve_consent(&self) -> Result<String, StarterWorldError> {
        let revoked: BTreeSet<&str> = self
            .ctx
            .consents
            .iter()
            .filter(|consent| consent.state != "granted")
            .map(|consent| consent.consent_ref.as_str())
            .collect();
        let mut matching = BTreeSet::new();
        for consent in &self.ctx.consents {
            if consent.state == "granted"
                && !revoked.contains(consent.consent_ref.as_str())
                && (!self.options.require_export_permitted || consent.export_permitted)
            {
                if !is_canonical_ulid(&consent.consent_ref) {
                    return Err(StarterWorldError::new(
                        "invalid-session-context",
                        format!(
                            "consent_ref is not a canonical uppercase ULID: {}",
                            consent.consent_ref
                        ),
                    ));
                }
                matching.insert(consent.consent_ref.as_str());
            }
        }
        if let Some(selected) = self.options.consent_ref.as_deref() {
            if matching.contains(selected) {
                return Ok(selected.to_owned());
            }
            return Err(StarterWorldError::new(
                "missing-consent",
                format!("selected consent {selected} is not an active matching grant"),
            ));
        }
        if matching.len() > 1 && self.options.strict_single_consent {
            return Err(StarterWorldError::new(
                "ambiguous-consent",
                "multiple active granted consents exist; select one explicitly",
            ));
        }
        matching
            .iter()
            .next_back()
            .copied()
            .map(str::to_owned)
            .ok_or_else(|| {
                StarterWorldError::new(
                    "missing-consent",
                    "no active granted consent matches in Session.consents",
                )
            })
    }

    fn resolve_plugin_version(&self, plugin_id: &str) -> Result<String, StarterWorldError> {
        if !self.required_plugins.iter().any(|entry| entry == plugin_id) {
            return Err(StarterWorldError::new(
                "undeclared-plugin-placeholder",
                format!("Plugin {plugin_id} is not declared in body.required_plugins"),
            ));
        }
        let mut matches: Vec<(SemVerCore, &str)> = self
            .ctx
            .admitted_plugins
            .iter()
            .filter(|entry| entry.plugin_id == plugin_id)
            .filter_map(|entry| {
                parse_strict_semver(&entry.version).map(|semver| (semver, entry.version.as_str()))
            })
            .collect();
        matches.sort_by_key(|(semver, _)| *semver);
        matches
            .pop()
            .map(|(_, version)| version.to_owned())
            .ok_or_else(|| {
                StarterWorldError::new(
                    "missing-required-plugin",
                    format!("required Plugin {plugin_id} is not admitted in AuthoringContext"),
                )
            })
    }

    fn resolve_placeholder_string(&self, raw: &str) -> Result<String, StarterWorldError> {
        if !raw.contains('$') {
            return Ok(raw.to_owned());
        }
        if raw == "$ACTOR_ENTITY_ID" {
            return self.resolve_actor();
        }
        if raw == "$GOVERNANCE_REF" {
            return self.resolve_governance();
        }
        if raw == "$CONSENT_REF" {
            return self.resolve_consent();
        }
        if raw == "$WORLD_BODY_ID" {
            return self.resolve_world_body();
        }
        if let Some(plugin_id) = raw
            .strip_prefix(PLUGIN_VERSION_PREFIX)
            .filter(|id| is_domain_key(id))
        {
            return self.resolve_plugin_version(plugin_id);
        }
        Err(StarterWorldError::new(
            "unknown-placeholder",
            format!("unrecognized placeholder token in template string: {raw}"),
        ))
    }

    fn bind_value(&self, value: &JsonValue) -> Result<JsonValue, StarterWorldError> {
        match value {
            JsonValue::Null | JsonValue::Bool(_) | JsonValue::Number(_) => Ok(value.clone()),
            JsonValue::String(text) => self.resolve_placeholder_string(text).map(JsonValue::String),
            JsonValue::Array(items) => items
                .iter()
                .map(|item| self.bind_value(item))
                .collect::<Result<Vec<_>, _>>()
                .map(JsonValue::Array),
            JsonValue::Object(entries) => {
                let mut bound = serde_json::Map::with_capacity(entries.len());
                for (key, val) in entries {
                    if key.contains('$') {
                        return Err(StarterWorldError::new(
                            "unknown-placeholder",
                            format!("placeholder token is not allowed in object key: {key}"),
                        ));
                    }
                    bound.insert(key.clone(), self.bind_value(val)?);
                }
                Ok(JsonValue::Object(bound))
            }
        }
    }
}

fn check_bound_template_policy(
    bundle: &JsonValue,
    required_plugins: &[String],
    ctx: &GatewayBindingContext,
    options: &BindOptions,
) -> Result<(), StarterWorldError> {
    let descriptor = &bundle["scenario_room_draft"]["descriptor"];
    for plugin in descriptor["plugins"].as_array().into_iter().flatten() {
        let plugin_id = plugin["plugin_id"].as_str().unwrap_or_default();
        if !required_plugins
            .iter()
            .any(|declared| declared == plugin_id)
        {
            return Err(StarterWorldError::new(
                "undeclared-plugin-placeholder",
                format!("bound Plugin {plugin_id} is not declared in body.required_plugins"),
            ));
        }
    }
    if options.require_export_permitted {
        let consent = descriptor["privacy_export_ref"]
            .as_str()
            .unwrap_or_default();
        let export_ok = ctx.consents.iter().any(|entry| {
            entry.state == "granted" && entry.export_permitted && entry.consent_ref == consent
        });
        if !export_ok {
            return Err(StarterWorldError::new(
                "missing-consent",
                "bound privacy_export_ref does not grant export_permitted",
            ));
        }
    }
    Ok(())
}

/// Bind a verified [`StarterWorldTemplate`] against `ctx` and `options`,
/// returning a schema- and semantically-validated `DraftBundleV1` JSON object.
///
/// # Errors
/// Fails closed if any declared required Plugin is absent, any placeholder
/// cannot be resolved unambiguously, any bound Plugin is undeclared, or the
/// bound bundle fails `DraftBundleV1` JSON Schema 2020-12 validation.
pub(super) fn bind_template(
    template: &StarterWorldTemplate,
    ctx: &GatewayBindingContext,
    options: &BindOptions,
) -> Result<JsonValue, StarterWorldError> {
    let binder = Binder {
        required_plugins: &template.body.required_plugins,
        ctx,
        options,
    };
    for plugin_id in &template.body.required_plugins {
        binder.resolve_plugin_version(plugin_id)?;
    }
    let preference_draft = binder.bind_value(&template.body.preference_template)?;
    let option_spec_drafts = template
        .body
        .option_spec_templates
        .iter()
        .map(|entry| binder.bind_value(entry))
        .collect::<Result<Vec<_>, _>>()?;
    let scenario_room_draft = binder.bind_value(&template.body.scenario_room_template)?;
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
    check_bound_template_policy(&bundle, &template.body.required_plugins, ctx, options)?;
    Ok(bundle)
}

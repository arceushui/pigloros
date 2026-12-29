//! Closed JSON Schema 2020-12 and semantic validation for `DraftBundleV1`.

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::OnceLock,
};

use jsonschema::{Retrieve, Uri, Validator};
use serde_json::{json, Value as JsonValue};

use super::{
    bind::GatewayBindingContext,
    template::{is_hex64, STARTER_SOURCE_KIND},
    StarterWorldError,
};

/// Gateway v1 `OpenAPI` document compiled into the binary for zero-network
/// schema validation.
const GATEWAY_OPENAPI_JSON: &str = include_str!("../../../../contracts/gateway/v1/openapi.json");
/// Maximum UTF-8 byte length of a single deterministic warning string.
const MAX_WARNING_BYTES: usize = 256;

struct OpenApiSchemaRetriever {
    schemas: BTreeMap<String, JsonValue>,
}

impl Retrieve for OpenApiSchemaRetriever {
    fn retrieve(
        &self,
        uri: &Uri<String>,
    ) -> Result<JsonValue, Box<dyn std::error::Error + Send + Sync>> {
        self.schemas
            .get(uri.as_str())
            .cloned()
            .ok_or_else(|| std::io::Error::other("external schema retrieval is forbidden").into())
    }
}

fn draft_bundle_schema() -> JsonValue {
    json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": "urn:pigloros:authoring:v1:schema:draft-bundle",
        "type": "object",
        "additionalProperties": false,
        "required": [
            "schema_version",
            "source_kind",
            "template_digest",
            "preference_draft",
            "option_spec_drafts",
            "scenario_room_draft",
            "warnings"
        ],
        "properties": {
            "schema_version": { "const": 1 },
            "source_kind": { "enum": ["nl-draft", "starter-template", "manual"] },
            "template_digest": {
                "anyOf": [
                    { "$ref": "urn:pigloros:gateway:v1:schema:digest" },
                    { "type": "null" }
                ]
            },
            "preference_draft": { "$ref": "urn:pigloros:gateway:v1:schema:create-preference-request" },
            "option_spec_drafts": {
                "type": "array",
                "minItems": 1,
                "maxItems": 8,
                "items": { "$ref": "urn:pigloros:gateway:v1:schema:create-option-spec-request" }
            },
            "scenario_room_draft": { "$ref": "urn:pigloros:gateway:v1:schema:create-scenario-room-request" },
            "warnings": {
                "type": "array",
                "maxItems": 16,
                "items": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": 256
                }
            }
        }
    })
}

/// Compile a closed JSON Schema 2020-12 validator for `DraftBundleV1` using
/// schema definitions from `openapi_json`.
///
/// # Errors
/// Returns [`StarterWorldError`] if the `OpenAPI` document cannot be parsed or
/// does not contain the referenced Gateway v1 schemas.
pub(super) fn build_validator_from_openapi(
    openapi_json: &str,
) -> Result<Validator, StarterWorldError> {
    let document: JsonValue = serde_json::from_str(openapi_json).map_err(|error| {
        StarterWorldError::new(
            "schema-init-failed",
            format!("OpenAPI document is malformed: {error}"),
        )
    })?;
    let schemas_obj = document
        .pointer("/components/schemas")
        .and_then(JsonValue::as_object)
        .ok_or_else(|| {
            StarterWorldError::new(
                "schema-init-failed",
                "OpenAPI document is missing components.schemas",
            )
        })?;
    let mut schemas = BTreeMap::new();
    for schema in schemas_obj.values() {
        if let Some(id) = schema.get("$id").and_then(JsonValue::as_str) {
            schemas.insert(id.to_owned(), schema.clone());
        }
    }
    jsonschema::draft202012::options()
        .with_retriever(OpenApiSchemaRetriever { schemas })
        .build(&draft_bundle_schema())
        .map_err(|error| {
            StarterWorldError::new(
                "schema-init-failed",
                format!("failed to compile DraftBundleV1 schema: {error}"),
            )
        })
}

fn default_validator() -> Option<&'static Validator> {
    static VALIDATOR: OnceLock<Option<Validator>> = OnceLock::new();
    VALIDATOR
        .get_or_init(|| build_validator_from_openapi(GATEWAY_OPENAPI_JSON).ok())
        .as_ref()
}

/// Validate a `DraftBundleV1` JSON object against the closed JSON Schema
/// 2020-12 definition, deterministic semantic bounds, and optional live
/// Gateway session/authoring context.
///
/// # Errors
/// Returns [`StarterWorldError`] with code `schema-validation-failed` when any
/// structural, provenance, bitmask, byte-length, or context binding check fails.
pub(super) fn validate_draft_bundle(
    bundle: &JsonValue,
    context: Option<&GatewayBindingContext>,
) -> Result<(), StarterWorldError> {
    validate_draft_bundle_with(default_validator(), bundle, context)
}

pub(super) fn validate_draft_bundle_with(
    validator: Option<&Validator>,
    bundle: &JsonValue,
    context: Option<&GatewayBindingContext>,
) -> Result<(), StarterWorldError> {
    let validator = validator.ok_or_else(|| {
        StarterWorldError::new("schema-init-failed", "DraftBundleV1 validator unavailable")
    })?;
    validator.validate(bundle).map_err(|error| {
        StarterWorldError::new(
            "schema-validation-failed",
            format!("DraftBundleV1 schema violation: {error}"),
        )
    })?;
    check_provenance_and_warnings(bundle)?;
    check_scenario_room_semantics(bundle, context)
}

fn check_provenance_and_warnings(bundle: &JsonValue) -> Result<(), StarterWorldError> {
    let source_kind = bundle["source_kind"].as_str().unwrap_or_default();
    let template_digest = bundle["template_digest"].as_str();
    let digest_valid = if source_kind == STARTER_SOURCE_KIND {
        template_digest.is_some_and(is_hex64)
    } else {
        template_digest.is_none()
    };
    if !digest_valid {
        return Err(StarterWorldError::new(
            "schema-validation-failed",
            "template_digest must be a 64-hex digest for starter-template and null otherwise",
        ));
    }
    for warning in bundle["warnings"].as_array().into_iter().flatten() {
        if warning.as_str().map_or(0, str::len) > MAX_WARNING_BYTES {
            return Err(StarterWorldError::new(
                "schema-validation-failed",
                "warning entry exceeds 256 UTF-8 bytes",
            ));
        }
    }
    Ok(())
}

fn check_scenario_room_semantics(
    bundle: &JsonValue,
    context: Option<&GatewayBindingContext>,
) -> Result<(), StarterWorldError> {
    let descriptor = &bundle["scenario_room_draft"]["descriptor"];
    let policy = descriptor["intervention_policy"]
        .as_u64()
        .unwrap_or(u64::MAX);
    if (policy & !1) != 0 {
        return Err(StarterWorldError::new(
            "schema-validation-failed",
            "scenario_room_draft.descriptor.intervention_policy reserved bits 1..=7 must be 0",
        ));
    }
    let Some(ctx) = context else {
        return Ok(());
    };
    check_plugins_admitted(descriptor, ctx)?;
    check_authority_refs(descriptor, ctx)
}

fn check_plugins_admitted(
    descriptor: &JsonValue,
    ctx: &GatewayBindingContext,
) -> Result<(), StarterWorldError> {
    let admitted: BTreeSet<(&str, &str)> = ctx
        .admitted_plugins
        .iter()
        .map(|plugin| (plugin.plugin_id.as_str(), plugin.version.as_str()))
        .collect();
    for plugin in descriptor["plugins"].as_array().into_iter().flatten() {
        let pair = (
            plugin["plugin_id"].as_str().unwrap_or_default(),
            plugin["version"].as_str().unwrap_or_default(),
        );
        if !admitted.contains(&pair) {
            return Err(StarterWorldError::new(
                "schema-validation-failed",
                format!(
                    "plugin {} {} is not admitted by AuthoringContext",
                    pair.0, pair.1
                ),
            ));
        }
    }
    Ok(())
}

fn check_authority_refs(
    descriptor: &JsonValue,
    ctx: &GatewayBindingContext,
) -> Result<(), StarterWorldError> {
    let governance = descriptor["governance_ref"].as_str().unwrap_or_default();
    if ctx.governance_record_id.as_deref() != Some(governance) {
        return Err(StarterWorldError::new(
            "schema-validation-failed",
            "governance_ref does not match AuthoringContext.governance_record_id",
        ));
    }
    let consent = descriptor["privacy_export_ref"]
        .as_str()
        .unwrap_or_default();
    let consent_granted = ctx
        .consents
        .iter()
        .any(|entry| entry.state == "granted" && entry.consent_ref == consent);
    if !consent_granted {
        return Err(StarterWorldError::new(
            "schema-validation-failed",
            "privacy_export_ref is not an active granted consent in Session.consents",
        ));
    }
    for participant in descriptor["participants"].as_array().into_iter().flatten() {
        let kind = participant["kind"].as_str().unwrap_or_default();
        let entity_id = participant["entity_id"].as_str().unwrap_or_default();
        if kind == "persona" && !ctx.actor_entity_ids.iter().any(|id| id == entity_id) {
            return Err(StarterWorldError::new(
                "schema-validation-failed",
                "persona participant entity_id is not authorized in Session.principal.entity_ids",
            ));
        }
        if kind == "world-body" && !ctx.world_bodies.iter().any(|id| id == entity_id) {
            return Err(StarterWorldError::new(
                "schema-validation-failed",
                "world-body participant entity_id is not present in AuthoringContext.world_bodies",
            ));
        }
    }
    Ok(())
}

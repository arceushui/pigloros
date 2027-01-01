//! Closed JSON Schema 2020-12 and semantic validation for `DraftBundleV1` and
//! Gateway v1 `Session` / `AuthoringContext` snapshots.

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Arc, OnceLock},
};

use jsonschema::{Retrieve, Uri, Validator};
use pos_runtime::MAX_ROOM_DESCRIPTOR_BYTES_V1;
use serde_json::{json, Value as JsonValue};

use super::{
    bind::{parse_strict_semver, GatewayBindingContext},
    template::STARTER_SOURCE_KIND,
    StarterWorldError,
};

/// Gateway v1 `OpenAPI` document compiled into the binary for zero-network
/// schema validation.
pub(super) const GATEWAY_OPENAPI_JSON: &str =
    include_str!("../../../../contracts/gateway/v1/openapi.json");
/// Schema `$id` for Gateway v1 `Session`.
const SESSION_SCHEMA_ID: &str = "urn:pigloros:gateway:v1:schema:session";
/// Schema `$id` for Gateway v1 `AuthoringContext`.
const AUTHORING_CONTEXT_SCHEMA_ID: &str = "urn:pigloros:gateway:v1:schema:authoring-context";
/// Maximum UTF-8 byte length of a single deterministic warning string.
const MAX_WARNING_BYTES: usize = 256;
/// Maximum UTF-8 byte length of a participant-authored display label.
const MAX_LABEL_BYTES: usize = 128;

#[derive(Clone)]
struct OpenApiSchemaRetriever {
    schemas: Arc<BTreeMap<String, JsonValue>>,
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

/// Compiled closed JSON Schema 2020-12 validators derived from the bundled
/// Gateway v1 `OpenAPI` contract.
pub(super) struct OpenApiValidators {
    draft_bundle: Validator,
    session: Validator,
    authoring_context: Validator,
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

fn compile_schema(
    retriever: OpenApiSchemaRetriever,
    schema: &JsonValue,
) -> Result<Validator, StarterWorldError> {
    jsonschema::draft202012::options()
        .with_retriever(retriever)
        .build(schema)
        .map_err(|error| {
            StarterWorldError::new(
                "schema-init-failed",
                format!("failed to compile Gateway v1 schema: {error}"),
            )
        })
}

/// Compile closed JSON Schema 2020-12 validators for `DraftBundleV1`,
/// `Session`, and `AuthoringContext` using schema definitions from
/// `openapi_json`.
///
/// # Errors
/// Returns [`StarterWorldError`] with code `schema-init-failed` if the
/// `OpenAPI` document cannot be parsed or does not contain the referenced
/// Gateway v1 schemas.
pub(super) fn build_validators_from_openapi(
    openapi_json: &str,
) -> Result<OpenApiValidators, StarterWorldError> {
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
    let retriever = OpenApiSchemaRetriever {
        schemas: Arc::new(schemas),
    };
    let draft_bundle = compile_schema(retriever.clone(), &draft_bundle_schema())?;
    let session = compile_schema(retriever.clone(), &json!({ "$ref": SESSION_SCHEMA_ID }))?;
    let authoring_context =
        compile_schema(retriever, &json!({ "$ref": AUTHORING_CONTEXT_SCHEMA_ID }))?;
    Ok(OpenApiValidators {
        draft_bundle,
        session,
        authoring_context,
    })
}

fn default_validators() -> Option<&'static OpenApiValidators> {
    static VALIDATORS: OnceLock<Option<OpenApiValidators>> = OnceLock::new();
    VALIDATORS
        .get_or_init(|| build_validators_from_openapi(GATEWAY_OPENAPI_JSON).ok())
        .as_ref()
}

fn require_validators(
    validators: Option<&OpenApiValidators>,
) -> Result<&OpenApiValidators, StarterWorldError> {
    validators.ok_or_else(|| {
        StarterWorldError::new("schema-init-failed", "Gateway v1 validator unavailable")
    })
}

fn validate_with(
    validators: Option<&OpenApiValidators>,
    select: fn(&OpenApiValidators) -> &Validator,
    value: &JsonValue,
    code: &'static str,
    label: &str,
) -> Result<(), StarterWorldError> {
    let validators = require_validators(validators)?;
    select(validators)
        .validate(value)
        .map_err(|error| StarterWorldError::new(code, format!("{label} schema violation: {error}")))
}

/// Validate a Gateway v1 `Session` JSON snapshot against the compiled-in
/// closed `OpenAPI` schema.
///
/// # Errors
/// Returns [`StarterWorldError`] with code `invalid-session-context` or
/// `schema-init-failed`.
pub(super) fn validate_session_snapshot(value: &JsonValue) -> Result<(), StarterWorldError> {
    validate_with(
        default_validators(),
        |validators| &validators.session,
        value,
        "invalid-session-context",
        "Session",
    )
}

/// Validate a Gateway v1 `AuthoringContext` JSON snapshot against the
/// compiled-in closed `OpenAPI` schema.
///
/// # Errors
/// Returns [`StarterWorldError`] with code `invalid-authoring-context` or
/// `schema-init-failed`.
pub(super) fn validate_authoring_context_snapshot(
    value: &JsonValue,
) -> Result<(), StarterWorldError> {
    validate_with(
        default_validators(),
        |validators| &validators.authoring_context,
        value,
        "invalid-authoring-context",
        "AuthoringContext",
    )
}

/// Validate a `DraftBundleV1` JSON object against the closed JSON Schema
/// 2020-12 definition, Gateway v1 admission invariants, and optional live
/// Gateway session/authoring context.
///
/// # Errors
/// Returns [`StarterWorldError`] with code `schema-init-failed` if the bundled
/// schema validator is unavailable, or `schema-validation-failed` when any
/// structural, provenance, bitmask, byte-length, admission, or context binding
/// check fails.
pub(crate) fn validate_draft_bundle(
    bundle: &JsonValue,
    context: Option<&GatewayBindingContext>,
) -> Result<(), StarterWorldError> {
    validate_draft_bundle_with(default_validators(), bundle, context)
}

pub(super) fn validate_draft_bundle_with(
    validators: Option<&OpenApiValidators>,
    bundle: &JsonValue,
    context: Option<&GatewayBindingContext>,
) -> Result<(), StarterWorldError> {
    validate_with(
        validators,
        |validators| &validators.draft_bundle,
        bundle,
        "schema-validation-failed",
        "DraftBundleV1",
    )?;
    check_provenance_and_warnings(bundle)?;
    check_preference_and_options_admission(bundle)?;
    check_scenario_room_semantics(bundle, context)
}

fn check_provenance_and_warnings(bundle: &JsonValue) -> Result<(), StarterWorldError> {
    let source_kind = bundle["source_kind"].as_str().unwrap_or_default();
    let template_digest = bundle["template_digest"].as_str();
    let digest_valid = if source_kind == STARTER_SOURCE_KIND {
        template_digest.is_some()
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

fn check_preference_and_options_admission(bundle: &JsonValue) -> Result<(), StarterWorldError> {
    let mut dimensions = BTreeSet::new();
    for weight in bundle["preference_draft"]["weights"]
        .as_array()
        .into_iter()
        .flatten()
    {
        let dimension = weight["dimension"].as_str().unwrap_or_default();
        if !dimensions.insert(dimension) {
            return Err(StarterWorldError::new(
                "schema-validation-failed",
                format!("duplicate Preference weight dimension: {dimension}"),
            ));
        }
    }
    for option_spec in bundle["option_spec_drafts"]
        .as_array()
        .into_iter()
        .flatten()
    {
        let mut keys = BTreeSet::new();
        for option in option_spec["options"].as_array().into_iter().flatten() {
            let key = option["key"].as_str().unwrap_or_default();
            if !keys.insert(key) {
                return Err(StarterWorldError::new(
                    "schema-validation-failed",
                    format!("duplicate OptionSpec option key: {key}"),
                ));
            }
            let label = option["label"].as_str().unwrap_or_default();
            if label.len() > MAX_LABEL_BYTES {
                return Err(StarterWorldError::new(
                    "schema-validation-failed",
                    "OptionSpec option label exceeds 128 UTF-8 bytes",
                ));
            }
            if label.chars().any(char::is_control) {
                return Err(StarterWorldError::new(
                    "schema-validation-failed",
                    "OptionSpec option label contains control characters",
                ));
            }
        }
    }
    Ok(())
}

fn check_descriptor_plugins_and_rules(descriptor: &JsonValue) -> Result<(), StarterWorldError> {
    let mut plugin_ids = BTreeSet::new();
    for plugin in descriptor["plugins"].as_array().into_iter().flatten() {
        let plugin_id = plugin["plugin_id"].as_str().unwrap_or_default();
        let version = plugin["version"].as_str().unwrap_or_default();
        if plugin_id.contains('.') || !plugin_ids.insert(plugin_id) {
            return Err(StarterWorldError::new(
                "schema-validation-failed",
                format!("invalid or duplicate Plugin identifier in descriptor: {plugin_id}"),
            ));
        }
        if parse_strict_semver(version).is_none() {
            return Err(StarterWorldError::new(
                "schema-validation-failed",
                format!("Plugin {plugin_id} version {version} is not strict SemVer"),
            ));
        }
    }
    let mut rule_ids = BTreeSet::new();
    for rule in descriptor["rules"].as_array().into_iter().flatten() {
        let rule_id = rule["rule_id"].as_str().unwrap_or_default();
        let owner = rule_id.split('.').next().unwrap_or_default();
        if !rule_ids.insert(rule_id) || !plugin_ids.contains(owner) {
            return Err(StarterWorldError::new(
                "schema-validation-failed",
                format!("invalid or duplicate rule_id in descriptor: {rule_id}"),
            ));
        }
    }
    Ok(())
}

fn check_descriptor_participants_and_conditions(
    descriptor: &JsonValue,
) -> Result<(), StarterWorldError> {
    let mut participants = BTreeSet::new();
    for participant in descriptor["participants"].as_array().into_iter().flatten() {
        let entity_id = participant["entity_id"].as_str().unwrap_or_default();
        if !participants.insert(entity_id) {
            return Err(StarterWorldError::new(
                "schema-validation-failed",
                format!("duplicate participant entity_id in descriptor: {entity_id}"),
            ));
        }
    }
    let mut conditions = BTreeSet::new();
    for condition in descriptor["initial_conditions"]
        .as_array()
        .into_iter()
        .flatten()
    {
        let entity_id = condition["entity_id"].as_str().unwrap_or_default();
        let dimension = condition["dimension"].as_str().unwrap_or_default();
        if !participants.contains(entity_id) || !conditions.insert((entity_id, dimension)) {
            return Err(StarterWorldError::new(
                "schema-validation-failed",
                format!("invalid or duplicate initial condition ({entity_id}, {dimension})"),
            ));
        }
    }
    Ok(())
}

fn check_descriptor_byte_limit(descriptor: &JsonValue) -> Result<(), StarterWorldError> {
    const ZERO_DIGEST: &str = "0000000000000000000000000000000000000000000000000000000000000000";
    let mut wire = descriptor.clone();
    wire["room_id"] = json!("00000000000000000000000000");
    wire["revision"] = json!(1);
    wire["correlation_id"] = json!("00000000000000000000000000000000");
    wire["plugin_composition_hash"] = json!(ZERO_DIGEST);
    wire["rule_set_hash"] = json!(ZERO_DIGEST);
    wire["descriptor_hash"] = json!(ZERO_DIGEST);
    let encoded_len = serde_json::to_string(&wire).unwrap_or_default().len();
    if encoded_len > MAX_ROOM_DESCRIPTOR_BYTES_V1 {
        return Err(StarterWorldError::new(
            "schema-validation-failed",
            format!(
                "canonical Scenario Room descriptor length {encoded_len} exceeds {MAX_ROOM_DESCRIPTOR_BYTES_V1} bytes"
            ),
        ));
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
    check_descriptor_plugins_and_rules(descriptor)?;
    check_descriptor_participants_and_conditions(descriptor)?;
    check_descriptor_byte_limit(descriptor)?;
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
                    "Plugin {} {} is not admitted by AuthoringContext",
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
        .any(|entry| entry.state == "granted" && entry.consent_ref == consent)
        && !ctx
            .consents
            .iter()
            .any(|entry| entry.state != "granted" && entry.consent_ref == consent);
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

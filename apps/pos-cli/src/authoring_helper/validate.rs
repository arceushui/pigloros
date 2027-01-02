//! Strict parsing and closed `DraftBundleV1` validation for untrusted
//! natural-language model output.

use serde_json::Value as JsonValue;

use crate::starter_worlds::{
    bind::GatewayBindingContext, cbor::parse_strict_json, draft_bundle::validate_draft_bundle,
};

use super::AuthoringError;

/// Maximum UTF-8 byte length accepted for a model completion payload (128 KiB).
pub(crate) const MAX_MODEL_OUTPUT_BYTES: usize = 131_072;

const NL_DRAFT_SOURCE_KIND: &str = "nl-draft";

/// Parse untrusted model output bytes strictly (rejecting floats, exponents,
/// `-0`, duplicate keys, and JSON nesting depth `> 16`), enforce `nl-draft`
/// provenance, replace `warnings` with deterministic validator warnings only,
/// and validate the complete `DraftBundleV1` against `contracts/gateway/v1/`
/// schemas and the live `GatewayBindingContext`.
///
/// # Errors
/// Returns [`AuthoringError`] with `model-output-too-large`, `invalid-json`,
/// or `schema-validation-failed`.
pub(crate) fn parse_and_validate_nl_draft(
    raw_model_output: &[u8],
    context: &GatewayBindingContext,
    sanitizer_warnings: &[String],
) -> Result<JsonValue, AuthoringError> {
    if raw_model_output.len() > MAX_MODEL_OUTPUT_BYTES {
        return Err(AuthoringError::new(
            "model-output-too-large",
            format!("model output exceeds maximum {MAX_MODEL_OUTPUT_BYTES} UTF-8 bytes"),
        ));
    }
    let parsed = parse_strict_json(raw_model_output)
        .map_err(|error| AuthoringError::new("invalid-json", error.detail()))?;
    let mut bundle = parsed.to_serde_value();
    let Some(object) = bundle.as_object_mut() else {
        return Err(AuthoringError::new(
            "schema-validation-failed",
            "DraftBundleV1 root must be a JSON object",
        ));
    };
    if object.get("source_kind").and_then(JsonValue::as_str) != Some(NL_DRAFT_SOURCE_KIND) {
        return Err(AuthoringError::new(
            "schema-validation-failed",
            "nl-draft response must set source_kind to \"nl-draft\"",
        ));
    }
    if object.get("template_digest") != Some(&JsonValue::Null) {
        return Err(AuthoringError::new(
            "schema-validation-failed",
            "nl-draft response must set template_digest to null",
        ));
    }
    if !object.get("warnings").is_some_and(JsonValue::is_array) {
        return Err(AuthoringError::new(
            "schema-validation-failed",
            "nl-draft response must include a warnings array",
        ));
    }
    // Never propagate untrusted model-authored prose in `warnings`.
    let warnings = sanitizer_warnings
        .iter()
        .cloned()
        .map(JsonValue::String)
        .collect();
    object.insert("warnings".to_owned(), JsonValue::Array(warnings));

    validate_draft_bundle(&bundle, Some(context))
        .map_err(|error| AuthoringError::new(error.code(), error.detail()))?;
    Ok(bundle)
}

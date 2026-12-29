//! Closed validation and digest verification for `StarterWorldTemplateV1`.

use std::collections::BTreeMap;

use serde_json::Value as JsonValue;

use super::{
    cbor::{parse_strict_json, template_body_digest, StrictJsonValue},
    StarterWorldError,
};

/// Maximum serialized byte size of a starter-world template file (128 KiB).
pub(super) const MAX_TEMPLATE_BYTES: usize = 131_072;
/// Required schema version for starter-world templates.
pub(super) const TEMPLATE_SCHEMA_VERSION: i64 = 1;
/// Required `source_kind` constant for starter-world templates.
pub(super) const STARTER_SOURCE_KIND: &str = "starter-template";
/// Maximum entries in `body.required_plugins`.
pub(super) const MAX_REQUIRED_PLUGINS: usize = 32;
/// Maximum entries in `body.option_spec_templates`.
pub(super) const MAX_OPTION_SPEC_TEMPLATES: usize = 8;
/// Maximum byte length of a domain key identifier.
const MAX_DOMAIN_KEY_BYTES: usize = 128;
/// Maximum byte length of a `template_id`.
const MAX_TEMPLATE_ID_BYTES: usize = 64;

/// Verified `header` section of a starter-world template.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct TemplateHeader {
    pub(super) template_id: String,
    pub(super) source_kind: String,
    pub(super) template_digest: String,
}

/// Verified `body` section of a starter-world template.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct TemplateBody {
    pub(super) required_plugins: Vec<String>,
    pub(super) preference_template: JsonValue,
    pub(super) option_spec_templates: Vec<JsonValue>,
    pub(super) scenario_room_template: JsonValue,
}

/// A parsed, schema-checked, digest-verified `StarterWorldTemplateV1`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct StarterWorldTemplate {
    pub(super) header: TemplateHeader,
    pub(super) body: TemplateBody,
}

/// Check whether `value` matches the Gateway `DomainKey` syntax
/// (`^[a-z][a-z0-9_.-]*$`, 1..=128 bytes).
#[must_use]
pub(super) fn is_domain_key(value: &str) -> bool {
    let bytes = value.as_bytes();
    let Some((&first, rest)) = bytes.split_first() else {
        return false;
    };
    bytes.len() <= MAX_DOMAIN_KEY_BYTES
        && first.is_ascii_lowercase()
        && rest.iter().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'_' | b'.' | b'-')
        })
}

/// Check whether `value` is a canonical uppercase Crockford base32 ULID
/// (`^[0-7][0-9A-HJKMNP-TV-Z]{25}$`).
#[must_use]
pub(super) fn is_canonical_ulid(value: &str) -> bool {
    let bytes = value.as_bytes();
    let Some((&first, rest)) = bytes.split_first() else {
        return false;
    };
    bytes.len() == 26
        && (b'0'..=b'7').contains(&first)
        && rest.iter().all(|byte| {
            byte.is_ascii_digit()
                || matches!(
                    byte,
                    b'A'..=b'H' | b'J' | b'K' | b'M' | b'N' | b'P'..=b'T' | b'V'..=b'Z'
                )
        })
}

/// Check whether `value` is a lowercase 64-character hexadecimal BLAKE3 digest.
#[must_use]
pub(super) fn is_hex64(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn is_template_id(value: &str) -> bool {
    let bytes = value.as_bytes();
    let Some((&first, rest)) = bytes.split_first() else {
        return false;
    };
    bytes.len() <= MAX_TEMPLATE_ID_BYTES
        && (first.is_ascii_lowercase() || first.is_ascii_digit())
        && rest
            .iter()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'-')
}

fn expect_exact_object<'a>(
    value: &'a StrictJsonValue,
    expected_keys: &[&str],
    context: &str,
) -> Result<&'a BTreeMap<String, StrictJsonValue>, StarterWorldError> {
    let StrictJsonValue::Object(map) = value else {
        return Err(StarterWorldError::new(
            "invalid-template",
            format!("{context} must be a JSON object"),
        ));
    };
    if map.len() != expected_keys.len() || !expected_keys.iter().all(|key| map.contains_key(*key)) {
        return Err(StarterWorldError::new(
            "invalid-template",
            format!("{context} must contain exactly the required closed fields"),
        ));
    }
    Ok(map)
}

fn expect_string<'a>(
    map: &'a BTreeMap<String, StrictJsonValue>,
    key: &str,
    context: &str,
) -> Result<&'a str, StarterWorldError> {
    match map.get(key) {
        Some(StrictJsonValue::String(text)) => Ok(text.as_str()),
        _ => Err(StarterWorldError::new(
            "invalid-template",
            format!("{context}.{key} must be a string"),
        )),
    }
}

fn parse_header(
    value: &StrictJsonValue,
    computed_digest: &str,
) -> Result<TemplateHeader, StarterWorldError> {
    let header = expect_exact_object(
        value,
        &[
            "schema_version",
            "template_id",
            "source_kind",
            "template_digest",
        ],
        "header",
    )?;
    if header.get("schema_version") != Some(&StrictJsonValue::Int(TEMPLATE_SCHEMA_VERSION)) {
        return Err(StarterWorldError::new(
            "unsupported-template-version",
            "header.schema_version must be 1",
        ));
    }
    let template_id = expect_string(header, "template_id", "header")?;
    if !is_template_id(template_id) {
        return Err(StarterWorldError::new(
            "invalid-template",
            "header.template_id must match ^[a-z0-9][a-z0-9-]{0,63}$",
        ));
    }
    let source_kind = expect_string(header, "source_kind", "header")?;
    if source_kind != STARTER_SOURCE_KIND {
        return Err(StarterWorldError::new(
            "invalid-template",
            "header.source_kind must be \"starter-template\"",
        ));
    }
    let declared_digest = expect_string(header, "template_digest", "header")?;
    if !is_hex64(declared_digest) {
        return Err(StarterWorldError::new(
            "invalid-template",
            "header.template_digest must be a 64-character lowercase hex digest",
        ));
    }
    if declared_digest != computed_digest {
        return Err(StarterWorldError::new(
            "template-digest-mismatch",
            format!("declared digest {declared_digest} does not match computed {computed_digest}"),
        ));
    }
    Ok(TemplateHeader {
        template_id: template_id.to_owned(),
        source_kind: source_kind.to_owned(),
        template_digest: declared_digest.to_owned(),
    })
}

fn parse_required_plugins(value: &StrictJsonValue) -> Result<Vec<String>, StarterWorldError> {
    let StrictJsonValue::Array(items) = value else {
        return Err(StarterWorldError::new(
            "invalid-template",
            "body.required_plugins must be an array",
        ));
    };
    if items.is_empty() || items.len() > MAX_REQUIRED_PLUGINS {
        return Err(StarterWorldError::new(
            "invalid-template",
            "body.required_plugins must contain between 1 and 32 Plugin identifiers",
        ));
    }
    let mut plugins = Vec::with_capacity(items.len());
    for item in items {
        let StrictJsonValue::String(plugin_id) = item else {
            return Err(StarterWorldError::new(
                "invalid-template",
                "body.required_plugins entries must be strings",
            ));
        };
        if !is_domain_key(plugin_id) {
            return Err(StarterWorldError::new(
                "invalid-template",
                format!("body.required_plugins contains invalid domain key {plugin_id}"),
            ));
        }
        if plugins
            .last()
            .is_some_and(|prev: &String| prev.as_bytes() >= plugin_id.as_bytes())
        {
            return Err(StarterWorldError::new(
                "invalid-template",
                "body.required_plugins must be unique and sorted strictly ascending by UTF-8 bytes",
            ));
        }
        plugins.push(plugin_id.clone());
    }
    Ok(plugins)
}

fn parse_option_spec_templates(
    value: &StrictJsonValue,
) -> Result<Vec<JsonValue>, StarterWorldError> {
    let StrictJsonValue::Array(items) = value else {
        return Err(StarterWorldError::new(
            "invalid-template",
            "body.option_spec_templates must be an array",
        ));
    };
    if items.is_empty() || items.len() > MAX_OPTION_SPEC_TEMPLATES {
        return Err(StarterWorldError::new(
            "invalid-template",
            "body.option_spec_templates must contain between 1 and 8 objects",
        ));
    }
    let mut result = Vec::with_capacity(items.len());
    for item in items {
        if !matches!(item, StrictJsonValue::Object(_)) {
            return Err(StarterWorldError::new(
                "invalid-template",
                "body.option_spec_templates entries must be JSON objects",
            ));
        }
        result.push(item.to_serde_value());
    }
    Ok(result)
}

fn expect_json_object(
    value: &StrictJsonValue,
    context: &str,
) -> Result<JsonValue, StarterWorldError> {
    if !matches!(value, StrictJsonValue::Object(_)) {
        return Err(StarterWorldError::new(
            "invalid-template",
            format!("{context} must be a JSON object"),
        ));
    }
    Ok(value.to_serde_value())
}

/// Parse, validate, and digest-verify raw `StarterWorldTemplateV1` JSON bytes.
///
/// # Errors
/// Returns [`StarterWorldError`] if the input exceeds [`MAX_TEMPLATE_BYTES`],
/// fails strict JSON-safe integer parsing, violates the closed template
/// structure, or fails canonical CBOR BLAKE3 digest verification.
pub(super) fn parse_and_verify_template(
    bytes: &[u8],
) -> Result<StarterWorldTemplate, StarterWorldError> {
    if bytes.len() > MAX_TEMPLATE_BYTES {
        return Err(StarterWorldError::new(
            "template-too-large",
            format!(
                "template size {} exceeds maximum {} bytes",
                bytes.len(),
                MAX_TEMPLATE_BYTES
            ),
        ));
    }
    let root_value = parse_strict_json(bytes)?;
    let root = expect_exact_object(&root_value, &["header", "body"], "template")?;
    let body_value = &root["body"];
    let body_map = expect_exact_object(
        body_value,
        &[
            "required_plugins",
            "preference_template",
            "option_spec_templates",
            "scenario_room_template",
        ],
        "body",
    )?;
    let required_plugins = parse_required_plugins(&body_map["required_plugins"])?;
    let preference_template =
        expect_json_object(&body_map["preference_template"], "body.preference_template")?;
    let option_spec_templates = parse_option_spec_templates(&body_map["option_spec_templates"])?;
    let scenario_room_template = expect_json_object(
        &body_map["scenario_room_template"],
        "body.scenario_room_template",
    )?;
    let computed_digest = template_body_digest(body_value);
    let header = parse_header(&root["header"], &computed_digest)?;
    Ok(StarterWorldTemplate {
        header,
        body: TemplateBody {
            required_plugins,
            preference_template,
            option_spec_templates,
            scenario_room_template,
        },
    })
}

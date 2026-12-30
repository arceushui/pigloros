//! The response normalization of the requirements text (section 4).
//!
//! A text value equal to a value the sub-case captured becomes its slot literal (`{consent}`,
//! `{room}`, `{erasure}`), so an echo of a captured consent, room or erasure is pinned. The
//! contract fixes neither Timeline, Event and erasure IDs, nor cursors, nor problem detail text,
//! nor a room's correlation ID and the hashes that cover it, nor the digests that cover a
//! store's own erasure identity, so they are permitted nondeterministic operational fields: a
//! ULID `id`, `consent_ref`, `timeline_id`, `event_id`, `request_id` or `operation_id` member,
//! a `next_cursor` member that is a well-formed cursor, a `correlation_id` or `descriptor_hash`
//! of lowercase hex digits that are not all zero, such a provenance digest of a Scenario Room
//! revision or an erasure and such a `trust` bound input of an admission receipt, and every
//! problem `detail` text member are replaced by placeholders, and every ULID segment of a
//! problem `instance` or an `operation_url` path becomes `<ulid>`. A `blind` hash and the
//! run-local digests of the keyed resources are masked too. Every other value stays as
//! it is, so a malformed ID, cursor or hash, or an echo of another consent or room, cannot
//! match.

use serde_json::{json, Map, Value};

/// The Crockford base-32 alphabet of a ULID.
const CROCKFORD: &[u8] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// The observation of one sent exchange: `{"status", "body"}`.
///
/// The body is `{"json": <the normalized value>}` when the response bytes parsed as one JSON value,
/// else `"non-json"`. When the response carries a `cache-control` field, `cache_control` is every
/// value of it, as [`cache_control_v1`] joins them, and the observation also has `"headers":
/// {"cache-control": <that text>}` (#1407); no other header is observed.
#[must_use]
pub fn observation_v1(status: u16, cache_control: Option<&str>, parsed: Option<Value>) -> Value {
    let body = parsed.map_or_else(
        || Value::from("non-json"),
        |value| json!({"json": normalize_response_v1(value)}),
    );
    let mut observation = Map::new();
    observation.insert("status".to_owned(), Value::from(status));
    observation.extend(
        cache_control.map(|value| ("headers".to_owned(), json!({ "cache-control": value }))),
    );
    observation.insert("body".to_owned(), body);
    Value::Object(observation)
}

/// The observed `cache-control` text of a response whose field lines are `values`.
///
/// The `values` are taken in order, each as lossy UTF-8, joined with `", "` as one combined field
/// value (RFC 9110 §5.3), or `None` without any. A duplicated or weakening second value is thus
/// observed and cannot match a single expected directive (#1407).
#[must_use]
pub fn cache_control_v1<'a>(values: impl IntoIterator<Item = &'a [u8]>) -> Option<String> {
    let lines = values
        .into_iter()
        .map(String::from_utf8_lossy)
        .collect::<Vec<_>>();
    (!lines.is_empty()).then(|| lines.join(", "))
}

/// The `(schema_id, member, field)` rows of the run-local digests of an object.
///
/// A placeholder replaces each in an object of
/// that schema, or in each item of an array member: a Scenario Room revision's provenance covers
/// its run-local descriptor hash and Event ID, an erasure's ERS1 state digest and an admission
/// receipt's bundle digest cover the store's own erasure identity, a Projection's provenance
/// covers its run-local Timeline ID, and an export's digests and references, and its receipt's
/// cut and consent digests, cover run-local export, Timeline and consent IDs. The digests of a
/// Preference, `OptionSpec`, Decision Preview, Fork and Ensemble, of their receipts and of the
/// fixture execution profile cover run-local IDs, random blinds or the profile's bytes.
const MASKED_DIGESTS: [(&str, &str, &str); 21] = [
    (
        "urn:pigloros:gateway:v1:schema:scenario-room-revision",
        "provenance",
        "digest",
    ),
    (
        "urn:pigloros:gateway:v1:schema:projection",
        "provenance",
        "digest",
    ),
    (
        "urn:pigloros:gateway:v1:schema:erasure",
        "provenance",
        "digest",
    ),
    (
        "urn:pigloros:gateway:v1:schema:admission-receipt",
        "bound_inputs",
        "trust",
    ),
    (
        "urn:pigloros:gateway:v1:schema:admission-receipt",
        "bound_inputs",
        "cut",
    ),
    (
        "urn:pigloros:gateway:v1:schema:admission-receipt",
        "bound_inputs",
        "consent",
    ),
    (
        "urn:pigloros:gateway:v1:schema:export",
        "repro_manifest",
        "digest",
    ),
    (
        "urn:pigloros:gateway:v1:schema:export",
        "provenance",
        "digest",
    ),
    ("urn:pigloros:gateway:v1:schema:export", "members", "digest"),
    ("urn:pigloros:gateway:v1:schema:export", "members", "ref"),
    (
        "urn:pigloros:gateway:v1:schema:preference-revision",
        "provenance",
        "digest",
    ),
    (
        "urn:pigloros:gateway:v1:schema:option-spec-revision",
        "provenance",
        "digest",
    ),
    (
        "urn:pigloros:gateway:v1:schema:decision-preview",
        "provenance",
        "digest",
    ),
    (
        "urn:pigloros:gateway:v1:schema:decision-preview",
        "execution_profile",
        "profile_digest",
    ),
    (
        "urn:pigloros:gateway:v1:schema:fork",
        "provenance",
        "digest",
    ),
    (
        "urn:pigloros:gateway:v1:schema:fork",
        "execution_profile",
        "profile_digest",
    ),
    (
        "urn:pigloros:gateway:v1:schema:ensemble",
        "provenance",
        "digest",
    ),
    (
        "urn:pigloros:gateway:v1:schema:ensemble",
        "execution_profile",
        "profile_digest",
    ),
    (
        "urn:pigloros:gateway:v1:schema:admission-receipt",
        "bound_inputs",
        "execution_profile",
    ),
    (
        "urn:pigloros:gateway:v1:schema:admission-receipt",
        "bound_inputs",
        "preview",
    ),
    (
        "urn:pigloros:gateway:v1:schema:admission-receipt",
        "bound_inputs",
        "request",
    ),
];

/// Normalize one parsed JSON response value.
#[must_use]
pub fn normalize_response_v1(value: Value) -> Value {
    normalize(value, None)
}

/// Replace every text value of `value` equal to a captured value by its slot literal:
/// `captured` holds `(slot, captured value)` pairs, such as `("{room}", <the room ID>)`.
#[must_use]
pub fn substitute_captured_v1(value: Value, captured: &[(&str, &str)]) -> Value {
    match value {
        Value::Object(members) => Value::Object(
            members
                .into_iter()
                .map(|(name, member)| (name, substitute_captured_v1(member, captured)))
                .collect(),
        ),
        Value::Array(items) => Value::Array(
            items
                .into_iter()
                .map(|item| substitute_captured_v1(item, captured))
                .collect(),
        ),
        Value::String(text) => Value::String(
            captured
                .iter()
                .find(|(_, value)| *value == text)
                .map_or(text, |(slot, _)| (*slot).to_owned()),
        ),
        other => other,
    }
}

fn normalize(value: Value, key: Option<&str>) -> Value {
    match value {
        Value::Object(members) => {
            let schema = members
                .get("schema_id")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            Value::Object(
                members
                    .into_iter()
                    .map(|(name, member)| {
                        let mut normalized = normalize(member, Some(&name));
                        for (_, _, field) in MASKED_DIGESTS
                            .iter()
                            .filter(|(id, member, _)| *id == schema && *member == name)
                        {
                            mask_digest(&mut normalized, field);
                        }
                        (name, normalized)
                    })
                    .collect(),
            )
        }
        Value::Array(items) => Value::Array(
            items
                .into_iter()
                .map(|item| normalize(item, None))
                .collect(),
        ),
        Value::String(text) => Value::String(normalize_text(key, text)),
        other => other,
    }
}

/// One `(member, whether a value of it is masked, placeholder)` row.
type TextMask = (&'static str, fn(&str) -> bool, &'static str);

/// The rows of the operational text members that a placeholder replaces whole.
const TEXT_MASKS: [TextMask; 6] = [
    ("blind", is_hash, "<hash>"),
    ("next_cursor", is_cursor, "<cursor>"),
    ("next_cursor", is_export_cursor, "<cursor>"),
    ("correlation_id", is_correlation, "<correlation>"),
    ("descriptor_hash", is_hash, "<hash>"),
    ("detail", is_text, "<message>"),
];

fn normalize_text(key: Option<&str>, text: String) -> String {
    match key {
        Some(
            "id" | "instance" | "consent_ref" | "timeline_id" | "event_id" | "request_id"
            | "operation_id" | "operation_url",
        ) => normalize_ulid_segments(&text),
        _ => TEXT_MASKS
            .iter()
            .find(|(member, masked, _)| key == Some(*member) && masked(&text))
            .map_or(text, |(_, _, placeholder)| (*placeholder).to_owned()),
    }
}

/// Every problem `detail` text is masked.
const fn is_text(_: &str) -> bool {
    true
}

/// A correlation ID: 32 lowercase hex digits that are not all zero.
fn is_correlation(text: &str) -> bool {
    is_nonzero_hex(text, 32)
}

/// A hash: 64 lowercase hex digits that are not all zero.
fn is_hash(text: &str) -> bool {
    is_nonzero_hex(text, 64)
}

/// Every `/`-separated segment of a ULID member or a problem `instance` that is a ULID becomes
/// `<ulid>`; a member that is one ULID becomes `<ulid>`, any other value keeps its other bytes.
fn normalize_ulid_segments(path: &str) -> String {
    path.split('/')
        .map(|segment| if is_ulid(segment) { "<ulid>" } else { segment })
        .collect::<Vec<_>>()
        .join("/")
}

/// A canonical (upper-case) ULID: 26 Crockford characters, the first at most `7`.
fn is_ulid(text: &str) -> bool {
    let bytes = text.as_bytes();
    bytes.len() == 26 && bytes[0] <= b'7' && bytes.iter().all(|byte| CROCKFORD.contains(byte))
}

/// `v1.<64 lowercase hex>.<ULID>.<positive integer without a leading zero>`.
fn is_cursor(text: &str) -> bool {
    let parts: Vec<&str> = text.split('.').collect();
    match parts.as_slice() {
        ["v1", generation, timeline, position] => {
            is_hex(generation, 64) && is_ulid(timeline) && is_position(position)
        }
        _ => false,
    }
}

/// An export page cursor: `e1.<export ID>.<generation>.<next member index>`.
fn is_export_cursor(text: &str) -> bool {
    let parts: Vec<&str> = text.split('.').collect();
    match parts.as_slice() {
        ["e1", export, generation, index] => {
            is_ulid(export) && is_generation(generation) && is_position(index)
        }
        _ => false,
    }
}

/// A redaction generation: `0` or a positive decimal integer.
fn is_generation(text: &str) -> bool {
    text == "0" || is_position(text)
}

/// The `field` of a masked member, or of each item of a masked array member, becomes `<hash>`
/// when it is a hash.
fn mask_digest(member: &mut Value, field: &str) {
    if let Some(digest) = member
        .get_mut(field)
        .filter(|digest| digest.as_str().is_some_and(is_hash))
    {
        *digest = Value::from("<hash>");
    }
    member
        .as_array_mut()
        .into_iter()
        .flatten()
        .for_each(|item| mask_digest(item, field));
}

/// `length` lowercase hex digits that are not all zero, as the contract's hash and
/// correlation ID patterns require.
fn is_nonzero_hex(text: &str, length: usize) -> bool {
    is_hex(text, length) && text.bytes().any(|byte| byte != b'0')
}

/// `length` lowercase hex digits.
fn is_hex(text: &str, length: usize) -> bool {
    text.len() == length
        && text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn is_position(text: &str) -> bool {
    !text.is_empty() && !text.starts_with('0') && text.bytes().all(|byte| byte.is_ascii_digit())
}

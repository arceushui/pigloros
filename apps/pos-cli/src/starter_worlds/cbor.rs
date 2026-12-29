//! Strict JSON-safe integer decoding and RFC 8949 section 4.2.1 core
//! deterministic CBOR encoding for starter-world template digests.

use std::{collections::BTreeMap, fmt};

use serde::de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde_json::{Map as JsonMap, Number as JsonNumber, Value as JsonValue};

use super::StarterWorldError;

/// I-JSON safe integer magnitude bound (`2^53 - 1`).
pub(super) const MAX_SAFE_JSON_INT: i64 = 9_007_199_254_740_991;
/// Maximum JSON container nesting depth accepted by the strict template parser.
pub(super) const MAX_JSON_DEPTH: usize = 16;
/// Domain separation prefix for `StarterWorldTemplateV1` body digests.
const TEMPLATE_DIGEST_DOMAIN: &[u8] = b"PiglorOS.StarterWorldTemplate.v1\0";

/// A JSON value whose numbers are strictly JSON-safe integers and whose
/// objects contain unique keys.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum StrictJsonValue {
    Null,
    Bool(bool),
    Int(i64),
    String(String),
    Array(Vec<Self>),
    Object(BTreeMap<String, Self>),
}

impl StrictJsonValue {
    /// Convert this validated strict JSON value into a `serde_json::Value`.
    #[must_use]
    pub(super) fn to_serde_value(&self) -> JsonValue {
        match self {
            Self::Null => JsonValue::Null,
            Self::Bool(flag) => JsonValue::Bool(*flag),
            Self::Int(number) => JsonValue::Number(JsonNumber::from(*number)),
            Self::String(text) => JsonValue::String(text.clone()),
            Self::Array(items) => {
                JsonValue::Array(items.iter().map(Self::to_serde_value).collect())
            }
            Self::Object(entries) => {
                let mut map = JsonMap::with_capacity(entries.len());
                for (key, value) in entries {
                    map.insert(key.clone(), value.to_serde_value());
                }
                JsonValue::Object(map)
            }
        }
    }
}

#[derive(Clone, Copy)]
enum ParseFailure {
    DepthExceeded,
    NonSafeNumber,
    DuplicateKey,
}

#[derive(Default)]
struct ParseState {
    failure: Option<ParseFailure>,
}

impl ParseState {
    const fn record(&mut self, failure: ParseFailure) {
        self.failure = Some(failure);
    }
}

struct StrictNode<'a> {
    state: &'a mut ParseState,
    depth: usize,
}

impl<'de> DeserializeSeed<'de> for StrictNode<'_> {
    type Value = StrictJsonValue;

    fn deserialize<D: de::Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for StrictNode<'_> {
    type Value = StrictJsonValue;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("strict integer-only JSON")
    }

    fn visit_bool<E: de::Error>(self, value: bool) -> Result<Self::Value, E> {
        Ok(StrictJsonValue::Bool(value))
    }

    fn visit_i64<E: de::Error>(self, value: i64) -> Result<Self::Value, E> {
        if (-MAX_SAFE_JSON_INT..=MAX_SAFE_JSON_INT).contains(&value) {
            Ok(StrictJsonValue::Int(value))
        } else {
            self.state.record(ParseFailure::NonSafeNumber);
            Err(de::Error::custom("integer outside JSON-safe range"))
        }
    }

    fn visit_u64<E: de::Error>(self, value: u64) -> Result<Self::Value, E> {
        i64::try_from(value)
            .ok()
            .filter(|&number| number <= MAX_SAFE_JSON_INT)
            .map_or_else(
                || {
                    self.state.record(ParseFailure::NonSafeNumber);
                    Err(de::Error::custom("integer outside JSON-safe range"))
                },
                |number| Ok(StrictJsonValue::Int(number)),
            )
    }

    fn visit_f64<E: de::Error>(self, _value: f64) -> Result<Self::Value, E> {
        self.state.record(ParseFailure::NonSafeNumber);
        Err(de::Error::custom(
            "fractional numbers, exponents, and negative zero are forbidden",
        ))
    }

    fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
        Ok(StrictJsonValue::String(value.to_owned()))
    }

    fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
        Ok(StrictJsonValue::Null)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        if self.depth == MAX_JSON_DEPTH {
            self.state.record(ParseFailure::DepthExceeded);
            return Err(de::Error::custom("JSON nesting depth exceeded"));
        }
        let mut items = Vec::new();
        while let Some(item) = seq.next_element_seed(StrictNode {
            state: self.state,
            depth: self.depth + 1,
        })? {
            items.push(item);
        }
        Ok(StrictJsonValue::Array(items))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        if self.depth == MAX_JSON_DEPTH {
            self.state.record(ParseFailure::DepthExceeded);
            return Err(de::Error::custom("JSON nesting depth exceeded"));
        }
        let mut entries = BTreeMap::new();
        while let Some(key) = map.next_key::<String>()? {
            let value = map.next_value_seed(StrictNode {
                state: self.state,
                depth: self.depth + 1,
            })?;
            if entries.insert(key, value).is_some() {
                self.state.record(ParseFailure::DuplicateKey);
                return Err(de::Error::custom("duplicate JSON object key"));
            }
        }
        Ok(StrictJsonValue::Object(entries))
    }
}

/// Parse UTF-8 JSON bytes into a [`StrictJsonValue`], rejecting floats,
/// exponents, negative zero, integers outside `[-(2^53 - 1), 2^53 - 1]`,
/// duplicate object keys, and nesting depth above [`MAX_JSON_DEPTH`].
///
/// # Errors
/// Returns [`StarterWorldError`] when parsing or strict numeric/structural
/// rules fail.
pub(super) fn parse_strict_json(bytes: &[u8]) -> Result<StrictJsonValue, StarterWorldError> {
    let mut state = ParseState::default();
    let mut deserializer = serde_json::Deserializer::from_slice(bytes);
    let parsed = StrictNode {
        state: &mut state,
        depth: 0,
    }
    .deserialize(&mut deserializer)
    .and_then(|value| deserializer.end().map(|()| value));
    parsed.map_err(|error| match state.failure {
        Some(ParseFailure::DepthExceeded) => StarterWorldError::new(
            "json-depth-exceeded",
            "JSON nesting depth exceeds the allowed limit of 16",
        ),
        Some(ParseFailure::NonSafeNumber) => StarterWorldError::new(
            "non-safe-integer",
            "numbers must be JSON-safe integers without fractional parts, exponents, or -0",
        ),
        Some(ParseFailure::DuplicateKey) => {
            StarterWorldError::new("duplicate-json-key", "JSON object contains a duplicate key")
        }
        None => StarterWorldError::new("invalid-json", format!("malformed JSON: {error}")),
    })
}

fn write_head(out: &mut Vec<u8>, major: u8, value: u64) {
    let prefix = major << 5;
    match u8::try_from(value) {
        Ok(small) if small < 24 => out.push(prefix | small),
        Ok(byte) => out.extend_from_slice(&[prefix | 0x18, byte]),
        Err(_) => match u16::try_from(value) {
            Ok(short) => {
                out.push(prefix | 0x19);
                out.extend_from_slice(&short.to_be_bytes());
            }
            Err(_) => {
                if let Ok(word) = u32::try_from(value) {
                    out.push(prefix | 0x1a);
                    out.extend_from_slice(&word.to_be_bytes());
                } else {
                    out.push(prefix | 0x1b);
                    out.extend_from_slice(&value.to_be_bytes());
                }
            }
        },
    }
}

fn encode_tstr(out: &mut Vec<u8>, text: &str) {
    write_head(out, 3, u64::try_from(text.len()).unwrap_or(u64::MAX));
    out.extend_from_slice(text.as_bytes());
}

fn encode_value(out: &mut Vec<u8>, value: &StrictJsonValue) {
    match value {
        StrictJsonValue::Null => out.push(0xf6),
        StrictJsonValue::Bool(false) => out.push(0xf4),
        StrictJsonValue::Bool(true) => out.push(0xf5),
        StrictJsonValue::Int(number) => {
            if *number >= 0 {
                write_head(out, 0, number.unsigned_abs());
            } else {
                write_head(out, 1, (-1_i64 - *number).unsigned_abs());
            }
        }
        StrictJsonValue::String(text) => encode_tstr(out, text),
        StrictJsonValue::Array(items) => {
            write_head(out, 4, u64::try_from(items.len()).unwrap_or(u64::MAX));
            for item in items {
                encode_value(out, item);
            }
        }
        StrictJsonValue::Object(entries) => {
            let mut encoded_entries: Vec<(Vec<u8>, &StrictJsonValue)> = entries
                .iter()
                .map(|(key, val)| {
                    let mut key_cbor = Vec::with_capacity(key.len() + 9);
                    encode_tstr(&mut key_cbor, key);
                    (key_cbor, val)
                })
                .collect();
            encoded_entries.sort_by(|(left, _), (right, _)| left.cmp(right));
            write_head(
                out,
                5,
                u64::try_from(encoded_entries.len()).unwrap_or(u64::MAX),
            );
            for (key_cbor, val) in encoded_entries {
                out.extend_from_slice(&key_cbor);
                encode_value(out, val);
            }
        }
    }
}

/// Encode a [`StrictJsonValue`] into RFC 8949 section 4.2.1 core deterministic
/// CBOR bytes.
#[must_use]
pub(super) fn encode_canonical_cbor(value: &StrictJsonValue) -> Vec<u8> {
    let mut out = Vec::new();
    encode_value(&mut out, value);
    out
}

/// Compute the lowercase hex BLAKE3 digest of a starter-world template `body`.
#[must_use]
pub(super) fn template_body_digest(body: &StrictJsonValue) -> String {
    let canonical = encode_canonical_cbor(body);
    let mut hasher = blake3::Hasher::new();
    hasher.update(TEMPLATE_DIGEST_DOMAIN);
    hasher.update(&canonical);
    hasher.finalize().to_hex().to_string()
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod cbor_tests {
    use std::fmt;

    use serde::de::Visitor as _;

    use super::{ParseState, StrictNode};

    struct Expected<'a>(&'a StrictNode<'a>);

    impl fmt::Display for Expected<'_> {
        fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            self.0.expecting(formatter)
        }
    }

    #[test]
    fn strict_node_visitor_reports_expected_description() {
        let mut state = ParseState::default();
        let node = StrictNode {
            state: &mut state,
            depth: 0,
        };
        assert_eq!(Expected(&node).to_string(), "strict integer-only JSON");
    }
}

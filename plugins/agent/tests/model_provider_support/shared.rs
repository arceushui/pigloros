// Fixtures shared by the `model_provider_records` and `model_provider_bytes`
// binaries, which both use every item here.
//
// Each binary `include!`s this file, so the helpers are private items at its
// crate root. Paths are fully qualified so the including file's imports never
// clash.

trait TestValueExt<T> {
    fn test_ok(self) -> T;
}

impl<T, E: std::fmt::Debug> TestValueExt<T> for Result<T, E> {
    fn test_ok(self) -> T {
        self.unwrap_or_else(|error| {
            std::panic::resume_unwind(Box::new(format!("unexpected fixture error: {error:?}")))
        })
    }
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut text, byte| {
        write!(text, "{byte:02x}").test_ok();
        text
    })
}

/// The vectors the independent Python encoder wrote.
fn golden() -> std::collections::BTreeMap<String, String> {
    serde_json::from_str(include_str!("../vectors/model_provider/vectors.json")).test_ok()
}

fn assert_golden(name: &str, bytes: &[u8]) {
    assert_eq!(golden().get(name), Some(&hex(bytes)), "{name}");
}

fn golden_bytes(name: &str) -> Vec<u8> {
    golden()
        .get(name)
        .map_or("", String::as_str)
        .as_bytes()
        .chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).test_ok(), 16).test_ok())
        .collect()
}

fn golden_digest(name: &str) -> [u8; 32] {
    golden_bytes(name).try_into().unwrap_or_default()
}

fn to_cbor(value: &ciborium::value::Value) -> Vec<u8> {
    let mut output = Vec::new();
    ciborium::ser::into_writer(value, &mut output).test_ok();
    output
}

fn from_cbor(bytes: &[u8]) -> ciborium::value::Value {
    ciborium::de::from_reader(bytes).test_ok()
}

/// The record with the element at `path` replaced.
fn patched(bytes: &[u8], path: &[usize], value: ciborium::value::Value) -> Vec<u8> {
    let mut tree = from_cbor(bytes);
    let mut node = &mut tree;
    for &index in path {
        if let ciborium::value::Value::Array(items) = node {
            node = &mut items[index];
        }
    }
    *node = value;
    to_cbor(&tree)
}

fn span(start: u8) -> [u8; 16] {
    std::array::from_fn(|index| start + u8::try_from(index).test_ok())
}

fn entity(start: u8) -> pos_core::ids::EntityId {
    pos_core::ids::EntityId::from_ulid(ulid::Ulid::from(span(start)))
}

fn resident() -> pos_core::ids::EntityId {
    entity(0x10)
}

fn friend() -> pos_core::ids::EntityId {
    entity(0x30)
}

fn place() -> pos_core::ids::EntityId {
    entity(0x40)
}

/// The value with one node at a time replaced by a float.
fn with_a_float(value: &ciborium::value::Value) -> Vec<ciborium::value::Value> {
    let mut variants = vec![ciborium::value::Value::Float(1.5)];
    if let ciborium::value::Value::Array(items) = value {
        for (index, item) in items.iter().enumerate() {
            for variant in with_a_float(item) {
                let mut changed = items.clone();
                changed[index] = variant;
                variants.push(ciborium::value::Value::Array(changed));
            }
        }
    }
    variants
}

/// The value with one array at a time cut to a shorter length.
fn cut_short(value: &ciborium::value::Value) -> Vec<ciborium::value::Value> {
    let mut variants = Vec::new();
    if let ciborium::value::Value::Array(items) = value {
        for length in 0..items.len() {
            variants.push(ciborium::value::Value::Array(items[..length].to_vec()));
        }
        for (index, item) in items.iter().enumerate() {
            for variant in cut_short(item) {
                let mut changed = items.clone();
                changed[index] = variant;
                variants.push(ciborium::value::Value::Array(changed));
            }
        }
    }
    variants
}

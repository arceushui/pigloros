//! Canonical CBOR reading, writing and hashing shared by the model provider records.

use super::{decode_array, write_array, write_bytes, write_header, write_text, AgentDecisionError};
use ciborium::value::Value;
use pos_core::ids::EntityId;
use ulid::Ulid;

/// The outcome of reading one wire value.
pub(super) type Decoded<T> = Result<T, AgentDecisionError>;

const MALFORMED: AgentDecisionError = AgentDecisionError::MalformedWire;

/// The elements of one decoded array, read in order.
///
/// Elements left unread, the magic and the version are checked by comparing the
/// input with the canonical encoding of what was read, see [`canonical`].
pub(super) struct Fields(std::vec::IntoIter<Value>);

impl Fields {
    pub(super) fn open(input: &[u8], limit: usize) -> Decoded<Self> {
        decode_array(input, limit).map(Self::over)
    }

    pub(super) fn of(value: Value) -> Decoded<Self> {
        array_of(value).map(Self::over)
    }

    fn over(values: Vec<Value>) -> Self {
        Self(values.into_iter())
    }

    pub(super) fn value(&mut self) -> Decoded<Value> {
        self.0.next().ok_or(MALFORMED)
    }

    /// Consumes the magic and the version.
    pub(super) fn header(&mut self) -> Decoded<()> {
        self.value()?;
        self.value().map(drop)
    }

    pub(super) fn int<T: TryFrom<i128>>(&mut self) -> Decoded<T> {
        self.value().and_then(int_of)
    }

    pub(super) fn bytes<const N: usize>(&mut self) -> Decoded<[u8; N]> {
        self.value().and_then(bytes_of)
    }

    pub(super) fn entity(&mut self) -> Decoded<EntityId> {
        self.value().and_then(entity_of)
    }

    pub(super) fn text(&mut self) -> Decoded<String> {
        self.value().and_then(text_of)
    }

    pub(super) fn list<T>(&mut self, read: impl FnMut(Value) -> Decoded<T>) -> Decoded<Vec<T>> {
        self.value()
            .and_then(Self::of)
            .and_then(|mut items| items.rest(read))
    }

    /// Reads every element not yet read.
    pub(super) fn rest<T>(&mut self, read: impl FnMut(Value) -> Decoded<T>) -> Decoded<Vec<T>> {
        self.0.by_ref().map(read).collect()
    }

    pub(super) fn optional<T>(
        &mut self,
        read: impl FnOnce(Value) -> Decoded<T>,
    ) -> Decoded<Option<T>> {
        let value = self.value()?;
        let present = !value.is_null();
        present.then(|| read(value)).transpose()
    }
}

pub(super) fn array_of(value: Value) -> Decoded<Vec<Value>> {
    value.into_array().map_err(|_| MALFORMED)
}

pub(super) fn int_of<T: TryFrom<i128>>(value: Value) -> Decoded<T> {
    value
        .into_integer()
        .ok()
        .and_then(|integer| T::try_from(i128::from(integer)).ok())
        .ok_or(MALFORMED)
}

pub(super) fn bytes_of<const N: usize>(value: Value) -> Decoded<[u8; N]> {
    value
        .into_bytes()
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or(MALFORMED)
}

pub(super) fn entity_of(value: Value) -> Decoded<EntityId> {
    bytes_of::<16>(value).map(|bytes| EntityId::from_ulid(Ulid::from(bytes)))
}

pub(super) fn bool_of(value: Value) -> Decoded<bool> {
    value.into_bool().map_err(|_| MALFORMED)
}

pub(super) fn text_of(value: Value) -> Decoded<String> {
    value.into_text().map_err(|_| MALFORMED)
}

/// Accepts a decoded value only when its canonical encoding is the input itself.
pub(super) fn canonical<T>(
    input: &[u8],
    value: T,
    encode: impl FnOnce(&T) -> Vec<u8>,
) -> Decoded<T> {
    let exact = encode(&value) == input;
    exact.then_some(value).ok_or(MALFORMED)
}

/// Starts one record: its array header, magic and version.
pub(super) fn record_start(length: usize, magic: [u8; 4], version: u64) -> Vec<u8> {
    let mut output = Vec::new();
    write_array(&mut output, length);
    write_bytes(&mut output, &magic);
    write_header(&mut output, 0, version);
    output
}

/// The bytes one writer produces on its own.
pub(super) fn encoded(write: impl FnOnce(&mut Vec<u8>)) -> Vec<u8> {
    let mut output = Vec::new();
    write(&mut output);
    output
}

/// Whether the items are ascending by the encoded bytes `write` gives each,
/// without duplicates.
pub(super) fn is_ascending<T>(items: &[T], write: impl Fn(&T, &mut Vec<u8>)) -> bool {
    let encodings: Vec<_> = items
        .iter()
        .map(|item| encoded(|output| write(item, output)))
        .collect();
    encodings.windows(2).all(|pair| pair[0] < pair[1])
}

pub(super) fn write_null(output: &mut Vec<u8>) {
    output.push(0xf6);
}

pub(super) fn write_bool(output: &mut Vec<u8>, value: bool) {
    output.push(0xf4 + u8::from(value));
}

pub(super) fn write_int(output: &mut Vec<u8>, value: i128) {
    let major = u8::from(value < 0);
    let magnitude = if value < 0 { !value } else { value };
    write_header(output, major, u64::try_from(magnitude).unwrap_or(u64::MAX));
}

pub(super) fn write_optional_digest(output: &mut Vec<u8>, digest: Option<[u8; 32]>) {
    write_optional(output, digest, |digest, output| {
        write_bytes(output, &digest);
    });
}

pub(super) fn write_entity(output: &mut Vec<u8>, entity: EntityId) {
    write_bytes(output, &entity.inner().to_bytes());
}

pub(super) fn write_optional<T>(
    output: &mut Vec<u8>,
    value: Option<T>,
    write: impl FnOnce(T, &mut Vec<u8>),
) {
    let Some(value) = value else {
        write_null(output);
        return;
    };
    write(value, output);
}

pub(super) fn write_list<T>(output: &mut Vec<u8>, items: &[T], write: fn(&T, &mut Vec<u8>)) {
    write_array(output, items.len());
    for item in items {
        write(item, output);
    }
}

pub(super) fn write_digests(output: &mut Vec<u8>, digests: &[[u8; 32]]) {
    write_array(output, digests.len());
    for digest in digests {
        write_bytes(output, digest);
    }
}

/// Re-encodes a value of the types these records use, at most `depth` arrays deep.
pub(super) fn write_value(output: &mut Vec<u8>, value: &Value, depth: usize) -> Decoded<()> {
    match value {
        Value::Null => write_null(output),
        Value::Bool(value) => write_bool(output, *value),
        Value::Integer(integer) => write_int(output, i128::from(*integer)),
        Value::Bytes(bytes) => write_bytes(output, bytes),
        Value::Text(text) => write_text(output, text),
        Value::Array(items) => {
            let inner = depth.checked_sub(1).ok_or(MALFORMED)?;
            write_array(output, items.len());
            for item in items {
                write_value(output, item, inner)?;
            }
        }
        _ => return Err(MALFORMED),
    }
    Ok(())
}

pub(super) fn domain_hash(domain: &[u8], bytes: &[u8]) -> [u8; 32] {
    finish_hash(blake3::Hasher::new(), domain, bytes)
}

pub(super) fn keyed_domain_hash(key: &[u8; 32], domain: &[u8], bytes: &[u8]) -> [u8; 32] {
    finish_hash(blake3::Hasher::new_keyed(key), domain, bytes)
}

fn finish_hash(mut hasher: blake3::Hasher, domain: &[u8], bytes: &[u8]) -> [u8; 32] {
    hasher.update(domain).update(bytes);
    hasher.finalize().into()
}

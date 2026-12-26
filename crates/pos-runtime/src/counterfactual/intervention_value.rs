//! The canonical bytes of an integer Intervention value.
//!
//! It builds on every platform, so a Driver can decode a delivered value anywhere.

use crate::community_plugin_host::cbor;

const CBOR_NEGATIVE_MAJOR: u8 = 1 << 5;
const CBOR_ARGUMENT_MASK: u8 = 0b0001_1111;

/// The canonical CBOR bytes of an Intervention value, as the content Event carries them.
#[must_use]
pub fn intervention_value_cbor_v1(value_micro: i64) -> Vec<u8> {
    let argument = (value_micro ^ (value_micro >> 63)).cast_unsigned();
    let major = u8::from(value_micro < 0) * CBOR_NEGATIVE_MAJOR;
    let mut out = Vec::new();
    cbor::unsigned(&mut out, argument);
    out.first_mut()
        .into_iter()
        .for_each(|head| *head = head.wrapping_add(major));
    out
}

/// The value behind the canonical CBOR bytes of an Intervention value.
///
/// Returns `None` for any bytes that [`intervention_value_cbor_v1`] does not
/// produce, including non-canonical heads and trailing bytes.
#[must_use]
pub fn intervention_value_micro_from_cbor_v1(bytes: &[u8]) -> Option<i64> {
    let (&head, tail) = bytes.split_first()?;
    let mut argument = [0; 8];
    argument[7] = head & CBOR_ARGUMENT_MASK;
    let start = argument.len().checked_sub(tail.len())?;
    argument[start..].copy_from_slice(tail);
    let magnitude = i64::try_from(u64::from_be_bytes(argument)).ok()?;
    let value = if head & CBOR_NEGATIVE_MAJOR == 0 {
        magnitude
    } else {
        !magnitude
    };
    (intervention_value_cbor_v1(value) == bytes).then_some(value)
}

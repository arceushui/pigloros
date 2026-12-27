//! Small contract items that the library and the build script both compile.
//!
//! The build script checks a release table with the library's own rules, so the
//! items those rules use live here instead of at the crate root.

use serde::{Deserialize, Serialize};

#[must_use]
pub fn strictly_ordered<T: Ord>(values: &[T]) -> bool {
    values.windows(2).all(|pair| pair[0] < pair[1])
}

#[must_use]
pub fn domain_digest(domain: &[u8], value: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(domain);
    hasher.update(&[0]);
    hasher.update(value);
    *hasher.finalize().as_bytes()
}

/// Decode a fixed-width hexadecimal 256-bit digest.
///
/// Digest fields in the CPF1 and CFB1 wire representations use exactly 64
/// lowercase hexadecimal characters.
#[must_use]
pub fn decode_hex_digest(value: &str) -> Option<[u8; 32]> {
    let encoded = value.as_bytes();
    if encoded.len() != 64
        || !encoded
            .iter()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    {
        return None;
    }
    let mut digest = [0_u8; 32];
    for (index, pair) in encoded.chunks_exact(2).enumerate() {
        digest[index] = (lowercase_hex_nibble(pair[0]) << 4) + lowercase_hex_nibble(pair[1]);
    }
    Some(digest)
}

const fn lowercase_hex_nibble(byte: u8) -> u8 {
    if byte.is_ascii_digit() {
        byte - b'0'
    } else {
        byte - b'a' + 10
    }
}

/// The reproducibility claim made by a proof artifact.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReproducibilityClassV1 {
    /// Fold committed history without executing Drivers.
    RecordedReplay,
    /// Recompute from the complete frozen input closure.
    ProfileRecomputation,
    /// Compare two named profiles against one expected fixture.
    CrossProfileConformance,
    /// A live run with no deterministic-future claim.
    LiveUnverified,
}

/// What a suffix does with a dependency edge it does not know.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnknownEdgePolicyV1 {
    Reject = 0,
    FullSuffixFromCut = 1,
}

/// Deterministic resource limits required by every fixture execution.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DeterministicBudgetV1 {
    pub memory_bytes: u64,
    pub cpu_fuel: u64,
    pub host_calls: u64,
    pub event_count: u64,
    pub output_bytes: u64,
    pub storage_bytes: u64,
    pub execution_steps: u64,
    pub simulation_time_ns: u64,
}

/// Compiled evaluator ceilings for every deterministic fixture budget.
///
/// Profiles may select lower limits, but no current CPF1 fixture may exceed
/// these values. The watchdog remains a separate operational limit.
pub const DETERMINISTIC_BUDGET_HARD_CAPS_V1: DeterministicBudgetV1 = DeterministicBudgetV1 {
    memory_bytes: 1024 * 1024 * 1024,
    cpu_fuel: 1_000_000_000,
    host_calls: 1_000_000,
    event_count: 1_000_000,
    output_bytes: 64 * 1024 * 1024,
    storage_bytes: 1024 * 1024 * 1024,
    execution_steps: 1_000_000_000,
    simulation_time_ns: 86_400_000_000_000,
};

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::{decode_hex_digest, domain_digest, strictly_ordered};

    #[test]
    fn order_is_strict() {
        assert!(strictly_ordered::<u8>(&[]));
        assert!(strictly_ordered(&[1, 2, 3]));
        assert!(!strictly_ordered(&[1, 1]));
        assert!(!strictly_ordered(&[2, 1]));
    }

    #[test]
    fn one_zero_byte_separates_the_domain() {
        assert_eq!(
            domain_digest(b"ab", b"c"),
            *blake3::hash(b"ab\0c").as_bytes()
        );
    }

    #[test]
    fn a_hex_digest_is_64_lower_case_characters() {
        let text = "0123456789abcdef".repeat(4);
        let bytes = [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef].repeat(4);
        assert_eq!(decode_hex_digest(&text).map(Vec::from), Some(bytes));
        assert_eq!(decode_hex_digest(&text[1..]), None);
        assert_eq!(decode_hex_digest(&format!("{text}0")), None);
        assert_eq!(decode_hex_digest(&text.to_uppercase()), None);
        assert_eq!(decode_hex_digest(&"g".repeat(64)), None);
    }
}

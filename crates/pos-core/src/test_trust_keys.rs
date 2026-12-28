//! The public keys whose private halves are in this repository.
//!
//! A release table and the release trust credential refuse every one of them,
//! in every build.

/// The public test keys of this repository, in lower-case hex.
///
/// They are the keys of the trust fixture seeds and of the Draft authority.
pub const TEST_TRUST_KEYS_V1: [&str; 7] = [
    // report-signing
    "d04ab232742bb4ab3a1368bd4615e4e6d0224ab71a016baf8520a332c9778737",
    // evaluator-release
    "a09aa5f47a6759802ff955f8dc2d2a14a5c99d23be97f864127ff9383455a4f0",
    // history-signing
    "d759793bbc13a2819a827c76adb6fba8a49aee007f49f2d0992d99b825ad2c48",
    // trap-reproduction
    "c6822637c7d310ec57627be00ba259d253749f4aaf644470cffbe53a35f73242",
    // ni-evidence
    "34b4d9043156cb6dcf0beb0a2949b7559c940d2bcb6dbe8c53a9b30278e3a746",
    // operator
    "17cb79fb2b4120f2b1ec65e4198d6e08b28e813feb01e4a400839b85e18080ce",
    // the Draft authority
    "ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c",
];

/// Whether `key` is one of [`TEST_TRUST_KEYS_V1`].
#[must_use]
pub fn is_test_trust_key_v1(key: &[u8; 32]) -> bool {
    let hex = blake3::Hash::from_bytes(*key).to_hex();
    TEST_TRUST_KEYS_V1.contains(&hex.as_str())
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;

    #[test]
    fn only_the_listed_keys_are_test_keys() {
        for listed in TEST_TRUST_KEYS_V1 {
            let key = std::array::from_fn(|index| {
                u8::from_str_radix(&listed[2 * index..2 * index + 2], 16).unwrap_or_default()
            });
            assert!(is_test_trust_key_v1(&key), "{listed}");
        }
        assert!(!is_test_trust_key_v1(&[0; 32]));
    }
}

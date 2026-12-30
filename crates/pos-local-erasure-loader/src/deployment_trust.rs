#[cfg(target_os = "linux")]
use std::path::Path;

#[cfg(target_os = "linux")]
use pos_core::test_trust_keys::is_test_trust_key_v1;
#[cfg(target_os = "linux")]
use pos_store::trust_policy_registry::{
    CurrentTrustPolicyV1, DeploymentClockV1, DeploymentTrustPolicyRegistryV1,
    OperatorReleaseTrustV1, TrustPolicyRegistryErrorV1,
};
#[cfg(target_os = "linux")]
use serde::Deserialize;
#[cfg(target_os = "linux")]
use thiserror::Error;

pub const RELEASE_TRUST_CREDENTIAL_NAME: &str = "pigloros.release-trust";

pub const MAX_RELEASE_TRUST_CREDENTIAL_BYTES: usize = 4_096;

pub const DEPLOYMENT_TRUST_STATE_PATH: &str = "/var/lib/pigloros/trust-state.db";

/// The largest clock error an Air-Gapped deployment allows, in seconds.
///
/// It is fixed: the release trust credential states it and no other value.
pub const AIR_GAPPED_DRIFT_MARGIN_SECONDS: u64 = 86_400;

#[cfg(target_os = "linux")]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Error)]
pub enum DeploymentTrustErrorV1 {
    #[error("the release trust credential is invalid")]
    ReleaseTrustInvalid,
    #[error("deployment trust is unavailable: {0}")]
    TrustState(TrustPolicyRegistryErrorV1),
}

#[cfg(target_os = "linux")]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReleaseTrustDocumentV1 {
    policy_id: String,
    operator_public_key: String,
    genesis_digest: String,
    deployment_scope: ReleaseScopeV1,
    drift_margin_seconds: Option<u64>,
}

#[cfg(target_os = "linux")]
#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
enum ReleaseScopeV1 {
    Local,
    AirGapped,
}

#[cfg(target_os = "linux")]
impl ReleaseTrustDocumentV1 {
    const fn clock(&self) -> Option<DeploymentClockV1> {
        match (&self.deployment_scope, self.drift_margin_seconds) {
            (ReleaseScopeV1::Local, None) => Some(DeploymentClockV1::Local),
            (ReleaseScopeV1::AirGapped, Some(AIR_GAPPED_DRIFT_MARGIN_SECONDS)) => {
                Some(DeploymentClockV1::AirGapped {
                    drift_margin_seconds: AIR_GAPPED_DRIFT_MARGIN_SECONDS,
                })
            }
            _ => None,
        }
    }
}

#[cfg(target_os = "linux")]
/// # Errors
/// Returns [`DeploymentTrustErrorV1::ReleaseTrustInvalid`] for anything but
/// UTF-8 TOML with exactly the documented fields, each key and digest 64
/// lowercase hex characters, the operator key none of the public test keys of
/// this repository, and, for the Air-Gapped scope only, a drift margin of
/// [`AIR_GAPPED_DRIFT_MARGIN_SECONDS`].
pub fn release_trust_from_credential(
    bytes: &[u8],
) -> Result<OperatorReleaseTrustV1, DeploymentTrustErrorV1> {
    std::str::from_utf8(bytes)
        .ok()
        .and_then(|text| toml::from_str::<ReleaseTrustDocumentV1>(text).ok())
        .and_then(|document| {
            lower_hex_32(&document.operator_public_key)
                .filter(|key| !is_test_trust_key_v1(key))
                .zip(lower_hex_32(&document.genesis_digest))
                .zip(document.clock())
                .map(|((operator_public_key, genesis_digest), clock)| {
                    OperatorReleaseTrustV1::new(
                        document.policy_id,
                        operator_public_key,
                        genesis_digest,
                        clock,
                    )
                })
        })
        .ok_or(DeploymentTrustErrorV1::ReleaseTrustInvalid)
}

#[cfg(target_os = "linux")]
/// # Errors
/// Returns [`DeploymentTrustErrorV1::TrustState`] when the store is
/// missing, corrupt, replaced, or holds a TPS1 the anchor does not
/// authenticate.
pub fn load_deployment_trust_v1(
    state_path: &Path,
    release: OperatorReleaseTrustV1,
) -> Result<CurrentTrustPolicyV1, DeploymentTrustErrorV1> {
    DeploymentTrustPolicyRegistryV1::open_current(state_path, release)
        .and_then(|registry| registry.current_trust_policy())
        .map_err(DeploymentTrustErrorV1::TrustState)
}

#[cfg(target_os = "linux")]
fn lower_hex_32(text: &str) -> Option<[u8; 32]> {
    let nibbles = text
        .bytes()
        .map(|byte| match byte {
            b'0'..=b'9' => Some(byte - b'0'),
            b'a'..=b'f' => Some(byte - b'a' + 10),
            _ => None,
        })
        .collect::<Option<Vec<u8>>>()?;
    (nibbles.len() == 64)
        .then(|| std::array::from_fn(|index| nibbles[2 * index] * 16 + nibbles[2 * index + 1]))
}

#[cfg(target_os = "linux")]
#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;

    type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

    fn document(key: &str, digest: &str) -> String {
        format!(
            "policy_id = \"pigloros-local\"\noperator_public_key = \"{key}\"\ngenesis_digest = \"{digest}\"\ndeployment_scope = \"local\"\n"
        )
    }

    #[test]
    fn the_release_trust_is_exactly_the_documented_toml() {
        let key = "0123456789abcdef".repeat(4);
        let digest = "fe".repeat(32);
        assert!(release_trust_from_credential(document(&key, &digest).as_bytes()).is_ok());
        for invalid in [
            vec![0xff, 0xfe],
            b"policy_id = ".to_vec(),
            format!("{}extra = 1\n", document(&key, &digest)).into_bytes(),
            document(&key.to_uppercase(), &digest).into_bytes(),
            document(&key, &digest[..62]).into_bytes(),
            document(&format!("{key}00"), &digest).into_bytes(),
            document("g".repeat(64).as_str(), &digest).into_bytes(),
        ] {
            assert_eq!(
                release_trust_from_credential(&invalid).err(),
                Some(DeploymentTrustErrorV1::ReleaseTrustInvalid)
            );
        }
    }

    #[test]
    fn the_release_trust_states_its_scope_and_an_air_gapped_margin() {
        let local = document(&"01".repeat(32), &"fe".repeat(32));
        let air_gapped = local.replace("\"local\"", "\"air-gapped\"");
        let accepted = |text: String| release_trust_from_credential(text.as_bytes()).is_ok();
        let with_margin = format!("{air_gapped}drift_margin_seconds = 86400\n");
        let clock = |text: &str| {
            toml::from_str::<ReleaseTrustDocumentV1>(text)
                .ok()
                .and_then(|document| document.clock())
        };
        assert_eq!(clock(&local), Some(DeploymentClockV1::Local));
        assert_eq!(
            clock(&with_margin),
            Some(DeploymentClockV1::AirGapped {
                drift_margin_seconds: 86_400
            })
        );
        assert!(accepted(with_margin));
        for other in [0, 86_399, 86_401] {
            assert!(!accepted(format!(
                "{air_gapped}drift_margin_seconds = {other}\n"
            )));
        }
        assert!(!accepted(air_gapped));
        assert!(!accepted(format!("{local}drift_margin_seconds = 86400\n")));
        assert!(!accepted(
            local.replace("deployment_scope = \"local\"\n", "")
        ));
        assert!(!accepted(local.replace("\"local\"", "\"other\"")));
    }

    #[test]
    fn the_release_trust_never_names_a_public_test_key() {
        let digest = "fe".repeat(32);
        assert_eq!(pos_core::test_trust_keys::TEST_TRUST_KEYS_V1.len(), 7);
        for key in pos_core::test_trust_keys::TEST_TRUST_KEYS_V1 {
            assert_eq!(
                release_trust_from_credential(document(key, &digest).as_bytes()).err(),
                Some(DeploymentTrustErrorV1::ReleaseTrustInvalid),
                "{key}"
            );
        }
    }

    #[test]
    fn lower_hex_decodes_each_byte_from_its_high_and_low_nibble() {
        let key = "0123456789abcdef".repeat(4);
        let expected: [u8; 32] = std::array::from_fn(|index| {
            [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef][index % 8]
        });
        assert_eq!(lower_hex_32(&key), Some(expected));
        assert_eq!(lower_hex_32(&"fe".repeat(32)), Some([0xfe; 32]));
    }

    #[test]
    fn a_missing_trust_state_store_is_unavailable() -> TestResult {
        let directory = tempfile::tempdir()?;
        let release = OperatorReleaseTrustV1::new(
            "pigloros-local".to_owned(),
            [1; 32],
            [2; 32],
            DeploymentClockV1::Local,
        );
        let error = load_deployment_trust_v1(&directory.path().join("absent.db"), release)
            .err()
            .ok_or("an absent store has no trust")?;
        assert_eq!(
            error,
            DeploymentTrustErrorV1::TrustState(TrustPolicyRegistryErrorV1::MissingState)
        );
        assert!(error.to_string().contains("not provisioned"));
        assert_eq!(
            DeploymentTrustErrorV1::ReleaseTrustInvalid.to_string(),
            "the release trust credential is invalid"
        );
        Ok(())
    }
}

//! Signed SIC1 installation fixture shared by unit tests and, through the
//! `test-support` feature, by privileged public-seam tests in other crates.
//!
//! Every record is signed with fixed test-only keys. Nothing here is release
//! or runtime authority, and deployable dependency graphs never enable the
//! feature (`scripts/check_test_support_features.py`).

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use ciborium::value::Value;
use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256};

use super::authority::AdmittedSelectorProvider;
#[cfg(test)]
use super::ResolvedInstalledCase;
use super::{
    hex_name, manifest_digest, HeldInstallationArtifact, InstallationManifest, InstallationObject,
    InstallationObjectKind, InstalledSelectorState, MANIFEST_NAME,
};
use crate::evaluator_protocol::{
    encode, EvaluationRequest, ProtocolError, RequiredProviderCapability, SandboxRequirement,
};
use crate::provider_admission::test_support::StagedLimits;
use crate::sandbox_provider_protocol::{
    PartitionDescriptor, PartitionRole, SandboxArchitecture, SandboxSyscallSet,
};

pub(crate) type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

pub(crate) const ROOT_SELECTOR_CAPABILITY: &str = "read-public-bundle";
const PLUGIN_SELECTOR_CAPABILITIES: [&str; 5] = [
    "mutate-subject",
    "read-public-bundle",
    "consume-execution-steps",
    "redact-synthetic-subject",
    "verify-release-admission",
];

fn provider_capability_values(include_plugin_capabilities: bool) -> Vec<Value> {
    let ids: &[&str] = if include_plugin_capabilities {
        &PLUGIN_SELECTOR_CAPABILITIES
    } else {
        &[ROOT_SELECTOR_CAPABILITY]
    };
    ids.iter()
        .map(|id| Value::Array(vec![Value::Text((*id).to_owned()), integer(1), integer(1)]))
        .collect()
}

pub(crate) fn integer(value: u64) -> Value {
    Value::Integer(value.into())
}

pub(crate) fn digest(value: [u8; 32]) -> Value {
    Value::Bytes(value.to_vec())
}

pub(crate) fn encode_manifest(fields: Vec<Value>) -> Result<Vec<u8>, ProtocolError> {
    let unsigned = Value::Array(fields);
    let digest = manifest_digest(&unsigned)?;
    encode(&Value::Array(vec![unsigned, Value::Bytes(digest.to_vec())]))
}

pub(crate) fn sign_record(
    magic: &str,
    unsigned: Value,
    signer: &SigningKey,
) -> TestResult<Vec<u8>> {
    let mut digest = blake3::Hasher::new();
    digest.update(format!("PiglorOS.{magic}.v1\0").as_bytes());
    digest.update(&encode(&unsigned)?);
    let digest = digest.finalize();
    let mut message = format!("PiglorOS.{magic}.Signature.v1\0").into_bytes();
    message.extend_from_slice(digest.as_bytes());
    Ok(encode(&Value::Array(vec![
        unsigned,
        Value::Bytes(digest.as_bytes().to_vec()),
        Value::Bytes(signer.sign(&message).to_bytes().to_vec()),
    ]))?)
}

pub(crate) fn signed_record_digest(bytes: &[u8]) -> TestResult<[u8; 32]> {
    let value: Value = ciborium::from_reader(bytes)?;
    let Value::Array(wrapper) = value else {
        return Err("signed record wrapper is not an array".into());
    };
    let Value::Bytes(digest) = wrapper.get(1).ok_or("signed record digest missing")? else {
        return Err("signed record digest is not bytes".into());
    };
    Ok(digest.as_slice().try_into()?)
}

pub(crate) fn held_artifact(
    kind: u8,
    identity: [u8; 32],
    bytes: &[u8],
) -> TestResult<HeldInstallationArtifact> {
    let mut file = tempfile::NamedTempFile::new()?;
    file.write_all(bytes)?;
    Ok(HeldInstallationArtifact {
        file: file.into_file(),
        object: InstallationObject {
            kind: InstallationObjectKind::from_code(kind)?,
            identity,
            content_digest: *blake3::hash(bytes).as_bytes(),
            byte_length: bytes.len().try_into()?,
        },
    })
}

/// The seed of the fixture's runtime-attestation key (TRS1 role 3): the key
/// that signs AGR1 grants and that a staged provider's key file holds.
pub(crate) const RUNTIME_KEY_SEED: [u8; 32] = [4; 32];

/// The TRS1 key identifier of the dev/test fixture reviewer whose key a revoked installation uses.
const FIXTURE_REVIEWER_ID: &str = "fixture-reviewer";

/// A way in which a staged installation is made unfit for admission.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProviderDefect {
    /// The installation is fit for admission.
    None,
    /// The PCR1 is signed by the fixture reviewer with `seed`, and the RVS1 revokes that key.
    RevokedReviewer([u8; 32]),
    /// The HCP1 reports one required host feature as failed.
    HostFeatureFailed,
}

/// What a [`ProviderDefect`] changes in the installation it is staged into.
pub(crate) struct DefectProfile {
    reviewer_id: &'static str,
    reviewer_seed: [u8; 32],
    revoked_keys: Vec<Value>,
    failed_feature: Option<&'static str>,
    pub(crate) refused: bool,
}

impl ProviderDefect {
    pub(crate) fn profile(self) -> DefectProfile {
        let plain = DefectProfile {
            reviewer_id: "reviewer",
            reviewer_seed: [5; 32],
            revoked_keys: Vec::new(),
            failed_feature: None,
            refused: true,
        };
        match self {
            Self::None => DefectProfile {
                refused: false,
                ..plain
            },
            Self::RevokedReviewer(seed) => DefectProfile {
                reviewer_id: FIXTURE_REVIEWER_ID,
                reviewer_seed: seed,
                revoked_keys: vec![Value::Text(FIXTURE_REVIEWER_ID.to_owned())],
                ..plain
            },
            Self::HostFeatureFailed => DefectProfile {
                failed_feature: Some(crate::sandbox_provider_protocol::REQUIRED_HOST_FEATURES[0]),
                ..plain
            },
        }
    }

    /// The defect of a PCR1 signed by the fixture reviewer with the seed written in `seed_hex`.
    ///
    /// The seed is 64 hexadecimal digits, trailing white space aside.
    ///
    /// # Errors
    /// `seed_hex` is not 64 hexadecimal digits.
    pub fn revoked_reviewer(seed_hex: &str) -> TestResult<Self> {
        hex_digest(seed_hex.trim_end().as_bytes()).map(Self::RevokedReviewer)
    }
}

struct ProviderAuthority {
    root: SigningKey,
    policy: SigningKey,
    release: SigningKey,
    runtime: SigningKey,
    reviewer_id: &'static str,
    reviewer: SigningKey,
    image: SigningKey,
    operator: SigningKey,
}

fn provider_authority(defect: &DefectProfile) -> ProviderAuthority {
    ProviderAuthority {
        root: SigningKey::from_bytes(&[1; 32]),
        policy: SigningKey::from_bytes(&[2; 32]),
        release: SigningKey::from_bytes(&[3; 32]),
        runtime: SigningKey::from_bytes(&RUNTIME_KEY_SEED),
        reviewer_id: defect.reviewer_id,
        reviewer: SigningKey::from_bytes(&defect.reviewer_seed),
        image: SigningKey::from_bytes(&[6; 32]),
        operator: SigningKey::from_bytes(&[12; 32]),
    }
}

fn ordered(values: Vec<Value>) -> TestResult<Vec<Value>> {
    let mut encoded = values
        .into_iter()
        .map(|value| encode(&value).map(|bytes| (bytes, value)))
        .collect::<Result<Vec<_>, _>>()?;
    encoded.sort_by(|left, right| left.0.cmp(&right.0));
    Ok(encoded.into_iter().map(|(_, value)| value).collect())
}

fn trust_key(id: &str, role: u64, key: &SigningKey) -> Value {
    Value::Array(vec![
        Value::Text(id.to_owned()),
        integer(role),
        Value::Bytes(key.verifying_key().to_bytes().to_vec()),
        integer(2),
    ])
}

/// Decode the producer's recorded 64 hexadecimal digits; nothing is computed.
fn hex_digest(text: &[u8]) -> TestResult<[u8; 32]> {
    let text = std::str::from_utf8(text)?;
    (0..text.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(text.get(index..index + 2).unwrap_or(""), 16))
        .collect::<Result<Vec<u8>, _>>()?
        .try_into()
        .map_err(|_| "recorded digest is not 32 bytes".into())
}

fn provider_trust(authority: &ProviderAuthority, signing: &ImageSigning) -> TestResult<Vec<u8>> {
    let keys = ordered(vec![
        trust_key("policy", 1, &authority.policy),
        trust_key("release", 2, &authority.release),
        trust_key("runtime", 3, &authority.runtime),
        trust_key(authority.reviewer_id, 4, &authority.reviewer),
        trust_key("image", 5, &authority.image),
        trust_key("operator", 6, &authority.operator),
    ])?;
    sign_record(
        "TRS1",
        Value::Array(vec![
            Value::Text("TRS1".to_owned()),
            integer(1),
            integer(2),
            Value::Array(keys),
            Value::Array(vec![Value::Array(vec![
                digest(Sha256::digest(&signing.certificate).into()),
                Value::Text(signing.key_description.clone()),
                integer(2),
            ])]),
            Value::Text("root".to_owned()),
        ]),
        &authority.root,
    )
}

/// A signed RVS1 of `epoch` over `trust_digest` that revokes the given keys and SPM1 digests.
fn revocation_record(
    authority: &ProviderAuthority,
    (trust_digest, epoch): ([u8; 32], u64),
    (revoked_keys, revoked_manifests): (Vec<Value>, Vec<Value>),
) -> TestResult<Vec<u8>> {
    sign_record(
        "RVS1",
        Value::Array(vec![
            Value::Text("RVS1".to_owned()),
            integer(1),
            digest(trust_digest),
            integer(epoch),
            Value::Array(revoked_keys),
            Value::Array(revoked_manifests),
            Value::Array(Vec::new()),
            Value::Text("policy".to_owned()),
        ]),
        &authority.policy,
    )
}

fn provider_revocation(
    authority: &ProviderAuthority,
    trust_digest: [u8; 32],
    revoked_keys: Vec<Value>,
) -> TestResult<Vec<u8>> {
    revocation_record(authority, (trust_digest, 3), (revoked_keys, Vec::new()))
}

/// An RCU1 of the next RVS1 epoch that revokes the SPM1 of the admitted provider, signed by the
/// fixture's administrator policy key.
pub(crate) fn provider_revocation_update(
    admitted: &AdmittedSelectorProvider,
) -> TestResult<Vec<u8>> {
    let authority = provider_authority(&ProviderDefect::None.profile());
    let bootstrap = admitted.bootstrap();
    let next = revocation_record(
        &authority,
        (
            bootstrap.trust().snapshot_digest(),
            bootstrap.revocation().revocation_epoch() + 1,
        ),
        (
            Vec::new(),
            vec![digest(admitted.provider().manifest().manifest_digest)],
        ),
    )?;
    let next_digest = signed_record_digest(&next)?;
    sign_record(
        "RCU1",
        Value::Array(vec![
            Value::Text("RCU1".to_owned()),
            integer(1),
            Value::Bytes(revocation_fixture_id(b"request").to_vec()),
            digest(bootstrap.revocation().snapshot_digest()),
            Value::Bytes(next),
            digest(next_digest),
            Value::Bytes(revocation_fixture_id(b"nonce").to_vec()),
            Value::Text("policy".to_owned()),
        ]),
        &authority.policy,
    )
}

/// The RCA1 that the fixture's runtime-attestation key signs for the given identities.
pub(crate) fn runtime_acknowledgement(
    request_id: [u8; 16],
    identities: [[u8; 32]; 3],
    cancelled: &[[u8; 16]],
) -> TestResult<Vec<u8>> {
    let [revocation_digest, sir1_digest, previous_binding_digest] = identities;
    sign_record(
        "RCA1",
        Value::Array(vec![
            Value::Text("RCA1".to_owned()),
            integer(1),
            Value::Bytes(request_id.to_vec()),
            digest(revocation_digest),
            digest(sir1_digest),
            digest(previous_binding_digest),
            Value::Array(
                cancelled
                    .iter()
                    .map(|attempt| Value::Bytes(attempt.to_vec()))
                    .collect(),
            ),
            integer(0),
            Value::Text("runtime".to_owned()),
        ]),
        &SigningKey::from_bytes(&RUNTIME_KEY_SEED),
    )
}

/// A 16 byte identity derived from `label`, so that no literal reaches a request.
fn revocation_fixture_id(label: &[u8]) -> [u8; 16] {
    let derived = blake3::derive_key("PiglorOS.GuestRevocationFixture.v1", label);
    std::array::from_fn(|index| derived[index])
}

fn feature_digest(features: &[String]) -> TestResult<[u8; 32]> {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"PiglorOS.RequiredHostFeatureSet.v1\0");
    hasher.update(&encode(&Value::Array(
        features
            .iter()
            .map(|feature| Value::Text(feature.clone()))
            .collect(),
    ))?);
    Ok(*hasher.finalize().as_bytes())
}

/// The protocol code every architecture-qualified record carries. This is
/// deliberately an independent encoding, not the production `code()`.
const fn architecture_code(architecture: SandboxArchitecture) -> u64 {
    match architecture {
        SandboxArchitecture::X86_64 => 0,
        SandboxArchitecture::Aarch64 => 1,
    }
}

fn provider_manifest(
    authority: &ProviderAuthority,
    binary_digest: [u8; 32],
    features_digest: [u8; 32],
    architecture: SandboxArchitecture,
    include_plugin_capabilities: bool,
) -> TestResult<Vec<u8>> {
    sign_record(
        "SPM1",
        Value::Array(vec![
            Value::Text("SPM1".to_owned()),
            integer(1),
            Value::Text("provider".to_owned()),
            digest([10; 32]),
            digest([11; 32]),
            digest(binary_digest),
            digest([12; 32]),
            Value::Text("runtime".to_owned()),
            Value::Array(provider_capability_values(include_plugin_capabilities)),
            Value::Array(vec![integer(architecture_code(architecture))]),
            digest([13; 32]),
            digest([14; 32]),
            digest([15; 32]),
            digest([16; 32]),
            integer(2),
            digest([17; 32]),
            digest(features_digest),
            Value::Text("release".to_owned()),
        ]),
        &authority.release,
    )
}

/// Which SCS1 allow-list an installation fixture selects.
#[derive(Clone, Copy)]
pub(crate) enum SyscallPolicy {
    /// The single `read` of every unit-test fixture.
    Fixture,
    /// What the launcher, the static evidence adapter and systemd's executor need to run in the
    /// packaged evidence guest.
    Guest,
}

// The guest allow-lists are the data files `guest-syscalls-*.txt` (the requested names; see the
// implicit readback additions below). Each is exactly the union of three reviewed sets, which the
// test `the_guest_allow_lists_are_exactly_the_reviewed_sets` enforces in both directions:
//
// - the trace: the names a real attempt used in the evidence lane, per architecture. The raw
//   `guest-syscall-audit-*.txt` is `guest/daemon/start/audit-syscalls` of hosted run 45975880285,
//   artifacts
//   `qemu-closure-diagnostics-x86_64-ca2943d9624dba131da2b7762b1cdd33aba0232c` and
//   `qemu-closure-diagnostics-aarch64-ca2943d9624dba131da2b7762b1cdd33aba0232c`. It is resolved to
//   `guest-syscall-trace-*.txt` by `derive-guest-syscall-trace.py` against the kernel's syscall
//   tables, committed as `syscall-table-*.txt` (sources: `syscall-table-sources.txt`);
// - systemd's default sets (`guest-syscalls-systemd-default.txt`);
// - the extras `guest-syscalls-extras-*.txt`, one justification per name (what code path needs it,
//   or that it is untrimmed pending a lane trial);
// They are an allow-list of names, not code. The call families that create threads or processes,
// `ioctl`, `prctl` and the socket family are included in this test-only guest policy. SCS1 lists
// syscall names and carries no argument predicates.
const GUEST_SYSCALLS_X86_64: &str = include_str!("guest-syscalls-x86_64.txt");
const GUEST_SYSCALLS_AARCH64: &str = include_str!("guest-syscalls-aarch64.txt");

// The checked-in production SCS1 records (systemd v260.2, libseccomp v2.6.1). systemd adds its
// `@default` and `@sandbox` sets to every allow-list, and reads the union back; the names of those
// sets that the target does not resolve natively are the production records' implicit readback
// additions, so the guest records take theirs from there instead of keeping a second copy.
const PRODUCTION_SCS1_X86_64: &[u8] = include_bytes!(
    "../../../../pos-conformance/vectors/systemd-provider-v260.2/systemd-v260.2-x86_64.scs1.cbor"
);
const PRODUCTION_SCS1_AARCH64: &[u8] = include_bytes!(
    "../../../../pos-conformance/vectors/systemd-provider-v260.2/systemd-v260.2-aarch64.scs1.cbor"
);

/// The allow-list names, one per line in the data files (the process-creation scan of the provider
/// sources reads Rust source only, and these are syscall names, not code).
fn syscall_names(architecture: SandboxArchitecture, policy: SyscallPolicy) -> Vec<&'static str> {
    match (policy, architecture) {
        (SyscallPolicy::Fixture, _) => vec!["read"],
        (SyscallPolicy::Guest, SandboxArchitecture::X86_64) => {
            GUEST_SYSCALLS_X86_64.lines().collect()
        }
        (SyscallPolicy::Guest, SandboxArchitecture::Aarch64) => {
            GUEST_SYSCALLS_AARCH64.lines().collect()
        }
    }
}

/// The names that systemd's allow-list setter adds to the readback on top of the requested ones for
/// this architecture: the production record's `expected-effective-names` without its
/// `requested-names`.
fn implicit_readback_names(architecture: SandboxArchitecture) -> TestResult<Vec<String>> {
    let production = SandboxSyscallSet::from_canonical_cbor(match architecture {
        SandboxArchitecture::X86_64 => PRODUCTION_SCS1_X86_64,
        SandboxArchitecture::Aarch64 => PRODUCTION_SCS1_AARCH64,
    })?;
    Ok(production
        .expected_effective_names
        .into_iter()
        .filter(|name| !production.requested_names.contains(name))
        .collect())
}

/// What systemd reads back for the requested names: the same for the unit-test fixture, and the
/// requested names plus the implicit additions, sorted, for the guest.
fn expected_names(
    architecture: SandboxArchitecture,
    policy: SyscallPolicy,
) -> TestResult<Vec<String>> {
    let mut names: Vec<String> = syscall_names(architecture, policy)
        .into_iter()
        .map(str::to_owned)
        .collect();
    if matches!(policy, SyscallPolicy::Guest) {
        names.extend(implicit_readback_names(architecture)?);
        names.sort_unstable();
        names.dedup();
    }
    Ok(names)
}

fn syscall_record(architecture: SandboxArchitecture, policy: SyscallPolicy) -> TestResult<Vec<u8>> {
    let array = |names: Vec<String>| Value::Array(names.into_iter().map(Value::Text).collect());
    let requested = syscall_names(architecture, policy)
        .into_iter()
        .map(str::to_owned)
        .collect();
    let unsigned = Value::Array(vec![
        Value::Text("SCS1".to_owned()),
        integer(1),
        integer(architecture_code(architecture)),
        array(requested),
        array(expected_names(architecture, policy)?),
    ]);
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"PiglorOS.SCS1.v1\0");
    hasher.update(&encode(&unsigned)?);
    Ok(encode(&Value::Array(vec![
        unsigned,
        digest(*hasher.finalize().as_bytes()),
    ]))?)
}

fn host_profile(
    authority: &ProviderAuthority,
    architecture: SandboxArchitecture,
    failed_feature: Option<&str>,
) -> TestResult<Vec<u8>> {
    let proofs = ordered(
        crate::sandbox_provider_protocol::REQUIRED_HOST_FEATURES
            .iter()
            .map(|feature| {
                Value::Array(vec![
                    Value::Text((*feature).to_owned()),
                    integer(u64::from(failed_feature != Some(*feature))),
                    digest([18; 32]),
                ])
            })
            .collect(),
    )?;
    sign_record(
        "HCP1",
        Value::Array(vec![
            Value::Text("HCP1".to_owned()),
            integer(1),
            integer(architecture_code(architecture)),
            Value::Text("6.12.0".to_owned()),
            Value::Array(proofs),
            digest([19; 32]),
            digest([20; 32]),
            digest([21; 32]),
            Value::Text("runtime".to_owned()),
        ]),
        &authority.runtime,
    )
}

fn conformance_report(
    authority: &ProviderAuthority,
    binary_digest: [u8; 32],
    features_digest: [u8; 32],
    host_profile_digest: [u8; 32],
    architecture: SandboxArchitecture,
    include_plugin_capabilities: bool,
) -> TestResult<Vec<u8>> {
    let capabilities = provider_capability_values(include_plugin_capabilities);
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"PiglorOS.ProviderCapabilitySet.v1\0");
    hasher.update(&encode(&Value::Array(capabilities))?);
    sign_record(
        "PCR1",
        Value::Array(vec![
            Value::Text("PCR1".to_owned()),
            integer(1),
            digest([17; 32]),
            digest(binary_digest),
            digest([12; 32]),
            digest(*hasher.finalize().as_bytes()),
            digest(features_digest),
            integer(architecture_code(architecture)),
            digest(host_profile_digest),
            integer(0),
            Value::Text(authority.reviewer_id.to_owned()),
        ]),
        &authority.reviewer,
    )
}

struct ProviderPolicySelection {
    provider_manifest: [u8; 32],
    provider_binary: [u8; 32],
    hard_caps: [u8; 32],
    conformance_report: [u8; 32],
    syscall_set: [u8; 32],
    launch_policy: [u8; 32],
    image_manifest: [u8; 32],
}

fn provider_policy(
    authority: &ProviderAuthority,
    trust_digest: [u8; 32],
    revocation_digest: [u8; 32],
    selection: &ProviderPolicySelection,
) -> TestResult<Vec<u8>> {
    sign_record(
        "APT1",
        Value::Array(vec![
            Value::Text("APT1".to_owned()),
            integer(1),
            integer(4),
            digest(selection.provider_manifest),
            digest(selection.provider_binary),
            Value::Array(vec![digest(selection.launch_policy)]),
            Value::Array(vec![digest(selection.image_manifest)]),
            digest(selection.hard_caps),
            digest([17; 32]),
            digest(selection.conformance_report),
            digest(trust_digest),
            digest(revocation_digest),
            integer(2),
            integer(3),
            digest(selection.syscall_set),
            Value::Text("policy".to_owned()),
        ]),
        &authority.policy,
    )
}

fn image_manifest(
    authority: &ProviderAuthority,
    root_image: &[u8],
    executable: &[u8],
    descriptors: &[PartitionDescriptor; 3],
    signing: &ImageSigning,
    salt: [u8; 32],
    arguments: &[String],
) -> TestResult<Vec<u8>> {
    let der = signing.proof.as_slice();
    let partitions = descriptors
        .iter()
        .enumerate()
        .map(|(index, partition)| {
            Ok(Value::Array(vec![
                integer(u64::try_from(index)?),
                Value::Bytes(partition.partition_type_uuid.to_vec()),
                Value::Bytes(partition.partition_instance_uuid.to_vec()),
                integer(partition.start_bytes),
                integer(partition.length_bytes),
                digest(partition.content_blake3_digest),
            ]))
        })
        .collect::<TestResult<Vec<_>>>()?;
    sign_record(
        "SIM1",
        Value::Array(vec![
            Value::Text("SIM1".to_owned()),
            integer(1),
            Value::Text("image".to_owned()),
            integer(architecture_code(signing.architecture)),
            integer(u64::try_from(root_image.len())?),
            digest(*blake3::hash(root_image).as_bytes()),
            Value::Array(partitions),
            digest(signing.root_hash),
            integer(4096),
            integer(4096),
            integer(1),
            digest(salt),
            Value::Array(vec![
                integer(u64::try_from(der.len())?),
                Value::Bytes(Sha256::digest(der).to_vec()),
                Value::Bytes(der.to_vec()),
            ]),
            digest(Sha256::digest(&signing.certificate).into()),
            Value::Text(signing.key_description.clone()),
            Value::Text("/adapter".to_owned()),
            digest(*blake3::hash(executable).as_bytes()),
            Value::Array(arguments.iter().cloned().map(Value::Text).collect()),
            integer(2),
            Value::Text("image".to_owned()),
        ]),
        &authority.image,
    )
}

fn launch_policy(
    image_manifest: [u8; 32],
    limits: &[u64; LIMIT_COUNT],
    mode: u64,
) -> TestResult<Vec<u8>> {
    let mode_label = match mode {
        0 => "local",
        1 => "air-gapped",
        _ => return Err("unsupported execution mode".into()),
    };
    let unsigned = Value::Array(vec![
        Value::Text("LPS1".to_owned()),
        integer(1),
        Value::Text(mode_label.to_owned()),
        integer(mode),
        digest(image_manifest),
        Value::Array(limit_values(limits)),
        Value::Array(Vec::new()),
    ]);
    let encoded = encode(&unsigned)?;
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"PiglorOS.LPS1.v1\0");
    hasher.update(&encoded);
    Ok(encode(&Value::Array(vec![
        unsigned,
        digest(*hasher.finalize().as_bytes()),
    ]))?)
}

/// The ELM1 limit count.
pub(crate) const LIMIT_COUNT: usize = 17;

/// The value of every operating limit of the default fixture, but for limit
/// 13 (the concurrent attempts), which is 256.
pub(crate) const DEFAULT_LIMITS: [u64; LIMIT_COUNT] = {
    let mut limits = [2_000; LIMIT_COUNT];
    limits[13] = 256;
    limits
};

fn limit_values(limits: &[u64; LIMIT_COUNT]) -> Vec<Value> {
    (0..)
        .zip(limits)
        .map(|(limit_id, value)| Value::Array(vec![integer(limit_id), integer(*value)]))
        .collect()
}

fn broker_hard_caps(limits: &[u64; LIMIT_COUNT]) -> Result<Vec<u8>, ProtocolError> {
    encode(&Value::Array(vec![
        Value::Text("BHC1".to_owned()),
        integer(1),
        Value::Array(limit_values(limits)),
    ]))
}

/// Expanded systemd-repart DDI and its independently described partitions.
pub(crate) fn ddi_fixture(architecture: &str) -> TestResult<(Vec<u8>, [PartitionDescriptor; 3])> {
    macro_rules! vector {
        ($architecture:literal) => {
            (
                include_bytes!(concat!(
                    "../../../tests/vectors/sim1-ddi/",
                    $architecture,
                    "/image.raw.gz"
                ))
                .as_slice(),
                include_bytes!(concat!(
                    "../../../tests/vectors/sim1-ddi/",
                    $architecture,
                    "/partitions.json"
                ))
                .as_slice(),
            )
        };
    }
    let (compressed, sidecar) = match architecture {
        "x86-64" => vector!("x86-64"),
        "arm64" => vector!("arm64"),
        _ => return Err("unknown DDI fixture".into()),
    };
    let mut image = Vec::new();
    flate2::read::GzDecoder::new(compressed).read_to_end(&mut image)?;
    let partitions = sidecar_partitions(sidecar, &image)?;
    Ok((image, partitions))
}

pub(crate) fn sidecar_partitions(
    sidecar: &[u8],
    image: &[u8],
) -> TestResult<[PartitionDescriptor; 3]> {
    let declared: [([u8; 16], [u8; 16], u64, u64); 3] = serde_json::from_slice(sidecar)?;
    let mut partitions = Vec::new();
    for (role, (partition_type_uuid, partition_instance_uuid, start_bytes, length_bytes)) in [
        PartitionRole::RootData,
        PartitionRole::RootVerity,
        PartitionRole::RootVeritySignature,
    ]
    .into_iter()
    .zip(declared)
    {
        let start = usize::try_from(start_bytes)?;
        let end = usize::try_from(start_bytes + length_bytes)?;
        let bytes = image.get(start..end).ok_or("fixture extent missing")?;
        partitions.push(PartitionDescriptor {
            role,
            partition_type_uuid,
            partition_instance_uuid,
            start_bytes,
            length_bytes,
            content_blake3_digest: *blake3::hash(bytes).as_bytes(),
        });
    }
    partitions
        .try_into()
        .map_err(|_| "fixture partition count".into())
}

/// The 32-byte verity salt systemd-repart wrote into a DDI fixture.
pub(crate) fn ddi_salt(architecture: &str) -> TestResult<[u8; 32]> {
    let verity: &[u8] = match architecture {
        "x86-64" => include_bytes!("../../../tests/vectors/sim1-ddi/x86-64/verity.json"),
        "arm64" => include_bytes!("../../../tests/vectors/sim1-ddi/arm64/verity.json"),
        _ => return Err("unknown DDI fixture".into()),
    };
    let verity: serde_json::Value = serde_json::from_slice(verity)?;
    let text = verity["salt"].as_str().ok_or("DDI salt is not text")?;
    // Decode the producer's recorded salt; no salt value is written here.
    (0..text.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(text.get(index..index + 2).unwrap_or(""), 16))
        .collect::<Result<Vec<u8>, _>>()?
        .try_into()
        .map_err(|_| "DDI salt is not 32 bytes".into())
}

/// The real x86-64 systemd-repart image with its partitions, verity salt,
/// root hash, proof and signer.
pub(crate) fn admitted_state() -> TestResult<InstalledSelectorState> {
    let (image, partitions) = ddi_fixture("x86-64")?;
    admitted_state_with_arguments(
        &image,
        b"adapter",
        &partitions,
        &ImageSigning::ddi("x86-64")?,
        ddi_salt("x86-64")?,
        &[],
    )
}

/// The provider binary the fixture installs unless a caller supplies one.
const FIXTURE_PROVIDER_BINARY: &[u8] = b"exact provider binary";

pub(crate) fn admitted_state_with_arguments(
    root_image: &[u8],
    executable: &[u8],
    partitions: &[PartitionDescriptor; 3],
    signing: &ImageSigning,
    salt: [u8; 32],
    arguments: &[String],
) -> TestResult<InstalledSelectorState> {
    admitted_state_with_provider_binary(
        root_image,
        executable,
        partitions,
        signing,
        salt,
        arguments,
        FIXTURE_PROVIDER_BINARY,
    )
}

/// [`admitted_state_with_arguments`] with `provider_binary` as the bytes of
/// the installed kind-11 provider executable, whose BLAKE3 digest the SPM1,
/// PCR1 and APT1 records then bind.
pub(crate) fn admitted_state_with_provider_binary(
    root_image: &[u8],
    executable: &[u8],
    partitions: &[PartitionDescriptor; 3],
    signing: &ImageSigning,
    salt: [u8; 32],
    arguments: &[String],
    provider_binary: &[u8],
) -> TestResult<InstalledSelectorState> {
    admitted_state_with_limits(
        root_image,
        executable,
        partitions,
        signing,
        salt,
        arguments,
        ProviderFixture {
            binary: provider_binary,
            limits: &StagedLimits::DEFAULT,
            syscalls: SyscallPolicy::Fixture,
            defect: ProviderDefect::None,
            execution_mode: 1,
            include_plugin_capabilities: false,
        },
    )
}

/// What a provider-binary fixture varies besides the image: the provider executable's bytes, the
/// operating limits, the SCS1 allow-list, the launch policy execution mode, and whether SPM1
/// exposes the full plugin-conformance capability set.
#[derive(Clone, Copy)]
pub(crate) struct ProviderFixture<'a> {
    pub(crate) binary: &'a [u8],
    pub(crate) limits: &'a StagedLimits,
    pub(crate) syscalls: SyscallPolicy,
    pub(crate) defect: ProviderDefect,
    pub(crate) execution_mode: u64,
    pub(crate) include_plugin_capabilities: bool,
}

/// [`admitted_state_with_provider_binary`] with the broker hard caps and the
/// launch policy of `provider.limits`, and the SCS1 of `provider.syscalls`, in place of the
/// default fixture's.
pub(crate) fn admitted_state_with_limits(
    root_image: &[u8],
    executable: &[u8],
    partitions: &[PartitionDescriptor; 3],
    signing: &ImageSigning,
    salt: [u8; 32],
    arguments: &[String],
    provider: ProviderFixture<'_>,
) -> TestResult<InstalledSelectorState> {
    let (provider_binary, limits) = (provider.binary, provider.limits);
    let defect = provider.defect.profile();
    let authority = provider_authority(&defect);
    let architecture = signing.architecture;
    let trust = provider_trust(&authority, signing)?;
    let trust_digest = signed_record_digest(&trust)?;
    let revocation = provider_revocation(&authority, trust_digest, defect.revoked_keys)?;
    let revocation_digest = signed_record_digest(&revocation)?;
    let features = crate::sandbox_provider_protocol::REQUIRED_HOST_FEATURES
        .map(str::to_owned)
        .to_vec();
    let features_digest = feature_digest(&features)?;
    let provider_binary_digest = *blake3::hash(provider_binary).as_bytes();
    let hard_caps = broker_hard_caps(&limits.broker)?;
    let hard_caps_digest = *blake3::hash(&hard_caps).as_bytes();
    let manifest = provider_manifest(
        &authority,
        provider_binary_digest,
        features_digest,
        architecture,
        provider.include_plugin_capabilities,
    )?;
    let manifest_digest = signed_record_digest(&manifest)?;
    let syscall = syscall_record(architecture, provider.syscalls)?;
    let syscall_digest = signed_record_digest(&syscall)?;
    let host = host_profile(&authority, architecture, defect.failed_feature)?;
    let host_digest = signed_record_digest(&host)?;
    let report = conformance_report(
        &authority,
        provider_binary_digest,
        features_digest,
        host_digest,
        architecture,
        provider.include_plugin_capabilities,
    )?;
    let report_digest = signed_record_digest(&report)?;
    let image = image_manifest(
        &authority, root_image, executable, partitions, signing, salt, arguments,
    )?;
    let image_digest = signed_record_digest(&image)?;
    let launch = launch_policy(image_digest, &limits.launch, provider.execution_mode)?;
    let launch_digest = signed_record_digest(&launch)?;
    let policy = provider_policy(
        &authority,
        trust_digest,
        revocation_digest,
        &ProviderPolicySelection {
            provider_manifest: manifest_digest,
            provider_binary: provider_binary_digest,
            hard_caps: hard_caps_digest,
            conformance_report: report_digest,
            syscall_set: syscall_digest,
            launch_policy: launch_digest,
            image_manifest: image_digest,
        },
    )?;
    let policy_digest = signed_record_digest(&policy)?;
    let artifacts = [
        (0, trust_digest, trust.as_slice()),
        (1, revocation_digest, revocation.as_slice()),
        (2, policy_digest, policy.as_slice()),
        (3, manifest_digest, manifest.as_slice()),
        (4, report_digest, report.as_slice()),
        (5, [17; 32], b"conformance-profile".as_slice()),
        (6, host_digest, host.as_slice()),
        (7, syscall_digest, syscall.as_slice()),
        (8, launch_digest, launch.as_slice()),
        (9, image_digest, image.as_slice()),
        (10, hard_caps_digest, hard_caps.as_slice()),
        (11, provider_binary_digest, provider_binary),
        (12, *blake3::hash(root_image).as_bytes(), root_image),
        (13, *blake3::hash(executable).as_bytes(), executable),
    ];
    let mut installed = BTreeMap::new();
    for (kind, identity, bytes) in artifacts {
        let artifact = held_artifact(kind, identity, bytes)?;
        installed.insert((artifact.object.kind, artifact.object.identity), artifact);
    }
    let objects = installed
        .values()
        .map(|artifact| artifact.object.clone())
        .collect();
    Ok(InstalledSelectorState {
        root: tempfile::tempdir().and_then(|directory| File::open(directory.path()))?,
        manifest_bytes: Vec::new(),
        manifest: InstallationManifest {
            root_key_id: "root".to_owned(),
            root_public_key: authority.root.verifying_key().to_bytes(),
            trust_digest,
            revocation_digest,
            policy_digest,
            execute_socket: "/run/pigloros/provider-execute.sock".to_owned(),
            control_socket: "/run/pigloros/provider-control.sock".to_owned(),
            required_features: features,
            objects,
            digest: [1; 32],
        },
        artifacts: installed,
    })
}

/// The release signing material one fixture's SIM1 and TRS1 bind, and the
/// architecture its SIM1 and every provider record select.
pub(crate) struct ImageSigning {
    pub(crate) architecture: SandboxArchitecture,
    pub(crate) root_hash: [u8; 32],
    pub(crate) proof: Vec<u8>,
    pub(crate) certificate: Vec<u8>,
    pub(crate) key_description: String,
}

impl ImageSigning {
    /// A DDI fixture's own systemd-repart root hash, proof and signer,
    /// as its root-verity-sig partition embeds them.
    pub(crate) fn ddi(architecture: &str) -> TestResult<Self> {
        // The kernel's x509 descriptions of each signer.der: CN, then SKID.
        let (architecture, root_hash, proof, certificate, key_description): (
            _,
            &[u8],
            &[u8],
            _,
            _,
        ) = match architecture {
            "x86-64" => (
                SandboxArchitecture::X86_64,
                include_bytes!("../../../tests/vectors/sim1-ddi/x86-64/root-hash.txt"),
                include_bytes!("../../../tests/vectors/sim1-ddi/x86-64/proof.der"),
                include_bytes!("../../../tests/vectors/sim1-ddi/x86-64/signer.der").as_slice(),
                "PiglorOS SIM1 DDI fixture x86-64: \
                 e0b3c91db94dc506da3652b0ace1603e49009f3e",
            ),
            "arm64" => (
                SandboxArchitecture::Aarch64,
                include_bytes!("../../../tests/vectors/sim1-ddi/arm64/root-hash.txt"),
                include_bytes!("../../../tests/vectors/sim1-ddi/arm64/proof.der"),
                include_bytes!("../../../tests/vectors/sim1-ddi/arm64/signer.der").as_slice(),
                "PiglorOS SIM1 DDI fixture arm64: \
                 cee4947773692d91c1a7e728a9b98d6223ec099d",
            ),
            _ => return Err("unknown DDI fixture".into()),
        };
        Ok(Self {
            architecture,
            root_hash: hex_digest(root_hash)?,
            proof: proof.to_vec(),
            certificate: certificate.to_vec(),
            key_description: key_description.to_owned(),
        })
    }
}

pub(crate) fn materialize_state(
    root: &Path,
    state: InstalledSelectorState,
) -> TestResult<AdmittedSelectorProvider> {
    let admitted = state.authenticate_bootstrap()?.admit_provider()?;
    write_installation(root, admitted.bootstrap().installed())?;
    Ok(admitted)
}

/// Write the installation of `state` below `root` although provider admission may refuse it.
pub(crate) fn materialize_refused_state(root: &Path, state: InstalledSelectorState) -> TestResult {
    let bootstrap = state.authenticate_bootstrap()?;
    write_installation(root, bootstrap.installed())
}

fn write_installation(root: &Path, installed: &InstalledSelectorState) -> TestResult {
    for directory in ["authority", "providers", "images"] {
        let path = root.join(directory);
        fs::create_dir(&path)?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    for object in installed.manifest().objects() {
        let artifact = installed.artifact(object.kind(), object.identity())?;
        let bytes = artifact.read_control(object.byte_length())?;
        let path = root
            .join(object.kind().directory())
            .join(hex_name(object.content_digest()));
        fs::write(&path, bytes)?;
        fs::set_permissions(
            path,
            fs::Permissions::from_mode(object.kind().required_mode()),
        )?;
    }

    let manifest = installed.manifest();
    let (root_key_id, root_public_key) = manifest.offline_root();
    let authority = manifest.authority_digests();
    let (execute_socket, control_socket) = manifest.provider_sockets();
    let objects = manifest
        .objects()
        .iter()
        .map(|object| {
            Value::Array(vec![
                integer(u64::from(object.kind().code())),
                digest(object.identity()),
                digest(object.content_digest()),
                integer(object.byte_length()),
            ])
        })
        .collect();
    let manifest_bytes = encode_manifest(vec![
        Value::Text("SIC1".to_owned()),
        integer(1),
        Value::Text(root_key_id.to_owned()),
        digest(root_public_key),
        digest(authority[0]),
        digest(authority[1]),
        digest(authority[2]),
        Value::Text(execute_socket.to_string_lossy().into_owned()),
        Value::Text(control_socket.to_string_lossy().into_owned()),
        Value::Array(
            manifest
                .required_features()
                .iter()
                .cloned()
                .map(Value::Text)
                .collect(),
        ),
        Value::Array(objects),
    ])?;
    let manifest_path = root.join(MANIFEST_NAME);
    fs::write(&manifest_path, manifest_bytes)?;
    fs::set_permissions(manifest_path, fs::Permissions::from_mode(0o400))?;
    Ok(())
}

/// Where `materialize_state` wrote the installed provider executable below
/// `root`.
pub(crate) fn provider_executable_path(
    root: &Path,
    admitted: &AdmittedSelectorProvider,
) -> TestResult<std::path::PathBuf> {
    let kind = InstallationObjectKind::PROVIDER_EXECUTABLE;
    let object = admitted
        .bootstrap()
        .installed()
        .manifest()
        .objects()
        .iter()
        .find(|object| object.kind() == kind)
        .ok_or("the installation holds no provider executable")?;
    Ok(root
        .join(kind.directory())
        .join(hex_name(object.content_digest())))
}

fn retain_case_artifact(
    state: &mut InstalledSelectorState,
    kind: u8,
    identity: [u8; 32],
    bytes: &[u8],
) -> TestResult {
    let artifact = held_artifact(kind, identity, bytes)?;
    let key = (artifact.object.kind, artifact.object.identity);
    state.manifest.objects.push(artifact.object.clone());
    state
        .manifest
        .objects
        .sort_by_key(|object| (object.kind, object.identity));
    state.artifacts.insert(key, artifact);
    Ok(())
}

#[cfg(test)]
pub(crate) fn root_selector_fixture_from_corpus(
    state: InstalledSelectorState,
    corpus: &crate::selector_test_support::Corpus,
) -> TestResult<(
    EvaluationRequest,
    AdmittedSelectorProvider,
    ResolvedInstalledCase,
)> {
    let (request, state) = execution_state(state, corpus)?;
    let admitted = state.authenticate_bootstrap()?.admit_provider()?;
    let resolved = admitted.bootstrap().resolve_installed_case(&request, 0)?;
    Ok((request, admitted, resolved))
}

pub(crate) fn execution_state(
    state: InstalledSelectorState,
    corpus: &crate::selector_test_support::Corpus,
) -> TestResult<(EvaluationRequest, InstalledSelectorState)> {
    execution_state_for_subject(state, corpus, false)
}

pub(crate) fn execution_state_for_subject(
    mut state: InstalledSelectorState,
    corpus: &crate::selector_test_support::Corpus,
    bind_subject_to_sim1: bool,
) -> TestResult<(EvaluationRequest, InstalledSelectorState)> {
    let mut request = EvaluationRequest::from_canonical_cbor(&corpus.request)?;
    let object_identity = |kind| {
        state
            .manifest
            .objects()
            .iter()
            .find(|object| object.kind().code() == kind)
            .map(InstallationObject::identity)
            .ok_or("root selector fixture object missing")
    };
    let sim1_digest = object_identity(9)?;
    if bind_subject_to_sim1 {
        request.subject_artifact_digest = sim1_digest;
    }
    request.sandbox_requirement = Some(SandboxRequirement {
        lps1_digest: object_identity(8)?,
        sim1_digest,
        required_provider_capability: RequiredProviderCapability {
            capability_id: ROOT_SELECTOR_CAPABILITY.to_owned(),
            capability_version: 1,
            minimum_strength: 1,
        },
        apt1_digest: state.manifest.policy_digest,
        policy_epoch: 4,
    });
    request.request_id[14..].copy_from_slice(&0_u16.to_be_bytes());
    request.output_capability.capability_digest = request.expected_output_capability_digest()?;
    request.request_digest = request.digest()?;
    retain_case_artifact(
        &mut state,
        14,
        request.fixture_bundle_digest,
        &corpus.archive,
    )?;
    retain_case_artifact(
        &mut state,
        15,
        request.trust_policy_snapshot_digest,
        &corpus.trust_policy,
    )?;
    Ok((request, state))
}

/// The EVR1 of attempt `slot` of a concurrent run: the execution fixture's request under the
/// request identity that differs from it in one byte per slot, so that every slot names its own
/// request and attempt. Slot 0 is `request` itself.
pub(crate) fn slot_evaluation(
    request: &EvaluationRequest,
    slot: u8,
) -> TestResult<EvaluationRequest> {
    let mut slotted = request.clone();
    slotted.request_id[13] = slotted.request_id[13].wrapping_add(slot);
    slotted.output_capability.capability_digest = slotted.expected_output_capability_digest()?;
    slotted.request_digest = slotted.digest()?;
    Ok(slotted)
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;

    use super::*;

    #[test]
    fn every_syscall_policy_is_a_valid_canonical_scs1() -> TestResult {
        for architecture in [SandboxArchitecture::X86_64, SandboxArchitecture::Aarch64] {
            for policy in [SyscallPolicy::Fixture, SyscallPolicy::Guest] {
                let record = syscall_record(architecture, policy)?;
                let set = SandboxSyscallSet::from_canonical_cbor(&record)?;
                assert_eq!(set.architecture, architecture);
                assert_eq!(set.requested_names, syscall_names(architecture, policy));
                assert_eq!(
                    set.expected_effective_names,
                    expected_names(architecture, policy)?
                );
                assert!(set
                    .requested_names
                    .iter()
                    .all(|name| set.expected_effective_names.contains(name)));
            }
        }
        // The guest list must let a process start and run: the launcher is entered with execve
        // and ends with exit_group, and both lists keep them.
        for architecture in [SandboxArchitecture::X86_64, SandboxArchitecture::Aarch64] {
            let names = syscall_names(architecture, SyscallPolicy::Guest);
            for needed in ["execve", "exit_group", "read", "write", "socket"] {
                assert!(names.contains(&needed), "{needed}");
            }
        }
        // The whole of each list is pinned, so that any growth is a reviewed change: the count and
        // the SHA-256 of the sorted names, one per line.
        for (text, count, digest) in [
            (
                GUEST_SYSCALLS_X86_64,
                140,
                "e5c6a308948e24ccc2c7afa09f3aa562c6579fc201978160a2e1db1f293df5cf",
            ),
            (
                GUEST_SYSCALLS_AARCH64,
                121,
                "3836fd84fa58d8b610c19d0dfec55fa5cbd906a21708c9fef4b971b7fdd82297",
            ),
        ] {
            // The sorted names are hashed, so that a reorder alone is no failure but any addition
            // or removal is.
            let mut sorted: Vec<&str> = text.lines().collect();
            sorted.sort_unstable();
            let joined = format!("{}\n", sorted.join("\n"));
            assert_eq!(sorted.len(), count);
            let mut hex = String::new();
            for byte in Sha256::digest(joined.as_bytes()) {
                write!(hex, "{byte:02x}")?;
            }
            assert_eq!(hex, digest);
        }
        Ok(())
    }

    /// systemd adds its `@default` and `@sandbox` sets to every allow-list it is given and reads the
    /// union back sorted; the SCS1 `expected-effective-names` is compared with that readback
    /// exactly. `guest-syscalls-systemd-default.txt` holds those 70 names (identical in systemd
    /// v260.2, the production pin, and v260.5, the version the guest runs: `seccomp-util.c`
    /// `@default` and `@sandbox`). Each guest list names the native ones itself, and the rest are
    /// exactly the production records' implicit readback additions.
    #[test]
    fn the_guest_readback_is_the_requested_names_plus_the_systemd_default_sets() -> TestResult {
        let defaults: Vec<&str> = include_str!("guest-syscalls-systemd-default.txt")
            .lines()
            .collect();
        assert_eq!(defaults.len(), 70);
        // The file is data from systemd's `seccomp-util.c`, so it is pinned whole.
        let mut hex = String::new();
        for byte in Sha256::digest(include_bytes!("guest-syscalls-systemd-default.txt")) {
            write!(hex, "{byte:02x}")?;
        }
        assert_eq!(
            hex,
            "77b7a6defe8229519a0aa1c351dbb29072285441e006990fb8a2ee8a2206de5b"
        );
        for architecture in [SandboxArchitecture::X86_64, SandboxArchitecture::Aarch64] {
            let requested = syscall_names(architecture, SyscallPolicy::Guest);
            let implicit = implicit_readback_names(architecture)?;
            let mut sorted = requested.clone();
            sorted.sort_unstable();
            sorted.dedup();
            assert_eq!(
                requested, sorted,
                "sorted and unique, as systemd reads them back"
            );
            for name in &implicit {
                assert!(defaults.contains(&name.as_str()), "{name} is not a default");
                assert!(!requested.contains(&name.as_str()), "{name} is native");
            }
            for name in &defaults {
                assert!(
                    requested.contains(name) || implicit.iter().any(|other| other == name),
                    "{name}"
                );
            }
            let mut union: Vec<String> = requested.iter().map(|name| (*name).to_owned()).collect();
            union.extend(defaults.iter().map(|name| (*name).to_owned()));
            union.sort_unstable();
            union.dedup();
            assert_eq!(expected_names(architecture, SyscallPolicy::Guest)?, union);
        }
        Ok(())
    }
}

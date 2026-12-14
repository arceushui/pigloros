//! Independent CFB1 closure and signature validation.
//!
//! This verifier re-derives member roles, descriptor closure, and expected
//! result bindings from the archive bytes instead of reusing the CPF1 profile
//! validator in `profile`. The two validators cross-check each other, so their
//! overlapping relationship checks are an independence control and must not be
//! merged. Only closed vocabularies (`evaluator_domain`) and lexical grammars
//! (`evaluator_protocol`) are shared, because divergence there is accidental.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{Cursor, Read, Seek, SeekFrom, Write};
use std::ops::Range;

use ciborium::value::Value;
use ciborium_ll::{Decoder, Header};
use ed25519_dalek::Verifier;

use crate::evaluator_domain::{ClaimLayer, ExecutionMode, MemberRole};
use crate::evaluator_protocol::{
    array, array_values, decode_canonical, decode_canonical_with_limit, encode, fixed_bytes,
    preflight_cbor, text, uint, valid_identifier, valid_semantic_version, EvaluationRequest,
    ProtocolError,
};
use crate::profile::EvaluatorHardCaps;

const MAX_ARCHIVE_BYTES: usize = 1024 * 1024 * 1024;
const MAX_MANIFEST_BYTES: usize = 64 * 1024 * 1024;
const MAX_MEMBER_BYTES: usize = 64 * 1024 * 1024;
const MAX_PROFILE_BYTES: usize = 16 * 1024 * 1024;
const MAX_MEMBERS: usize = 65_536;
const MAX_PATH_BYTES: usize = 256;
const PROFILE_PATH: &str = "profile/CPF1.cbor";
const TRUST_POLICY_PATH: &str = "authority/trust-policy-snapshot.tps1";

trait ArchiveReader: Read + Seek {}

impl<T: Read + Seek> ArchiveReader for T {}

/// CFB1 verification failures that remain safe to expose to an operator.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum BundleError {
    #[error("archive encoding is invalid")]
    InvalidEncoding,
    #[error("archive or member exceeds its bound")]
    FieldOutOfBounds,
    #[error("archive records are not in canonical order")]
    NonCanonicalOrder,
    #[error("archive closure is incomplete")]
    ClosureIncomplete,
    #[error("archive member digest is invalid")]
    DigestMismatch,
    #[error("archive signature is invalid")]
    SignatureInvalid,
    #[error("trusted policy does not match the request")]
    TrustPolicyMismatch,
    #[error("archive contains prohibited secret material")]
    ProhibitedMaterial,
    #[error("private archive snapshot is unavailable")]
    SnapshotUnavailable,
    #[error("trust-policy operator anchor is invalid")]
    OperatorAnchorInvalid,
}

impl From<ProtocolError> for BundleError {
    fn from(value: ProtocolError) -> Self {
        match value {
            ProtocolError::FieldOutOfBounds => Self::FieldOutOfBounds,
            ProtocolError::NonCanonicalOrder => Self::NonCanonicalOrder,
            ProtocolError::DigestMismatch => Self::DigestMismatch,
            ProtocolError::InvalidEncoding | ProtocolError::UnsupportedVersion => {
                Self::InvalidEncoding
            }
        }
    }
}

trait InvalidEncodingResult<T> {
    fn map_invalid_encoding(self) -> Result<T, BundleError>;
}

fn snapshot_unavailable(_: std::io::Error) -> BundleError {
    BundleError::SnapshotUnavailable
}

impl<T, E> InvalidEncodingResult<T> for Result<T, E> {
    fn map_invalid_encoding(self) -> Result<T, BundleError> {
        self.map_err(|_| BundleError::InvalidEncoding)
    }
}

/// The only TPS1 operator role (ADR-103, ADR-062 R8, ADR-069 R8). Defined
/// here independently of pos-conformance.
pub const DEPLOYMENT_OPERATOR_ROLE: &str = "deployment-operator";

const OPERATOR_SIGNATURE_DOMAIN: &[u8] = b"PiglorOS.TPS1.operator-signature.v1\0";

/// The pinned deployment-operator key that alone authenticates a TPS1
/// operator signature.
///
/// It is supplied by the caller (the standalone evaluator) or by the
/// root-authenticated TRS1 (the root selector), never read from the TPS1's
/// own trust roots, EVR1, or CFB1.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TrustPolicyOperatorAnchor {
    key: ed25519_dalek::VerifyingKey,
}

impl TrustPolicyOperatorAnchor {
    /// Pin a deployment-operator key for TPS1 authentication.
    ///
    /// # Errors
    /// Returns [`BundleError::OperatorAnchorInvalid`] for any role other than
    /// [`DEPLOYMENT_OPERATOR_ROLE`] or bytes that are not an Ed25519
    /// verifying key.
    pub fn new(role: &str, public_key: [u8; 32]) -> Result<Self, BundleError> {
        if role != DEPLOYMENT_OPERATOR_ROLE {
            return Err(BundleError::OperatorAnchorInvalid);
        }
        ed25519_dalek::VerifyingKey::from_bytes(&public_key)
            .map(|key| Self { key })
            .map_err(|_| BundleError::OperatorAnchorInvalid)
    }

    /// Pin the TRS1 deployment-operator key authenticated by the SIC1
    /// offline root; its role is fixed by TRS1 role 6.
    pub(crate) const fn from_trusted_registry(key: ed25519_dalek::VerifyingKey) -> Self {
        Self { key }
    }

    /// Strictly verify an Ed25519 signature against this caller-pinned operator key.
    pub(crate) fn verify_strict(&self, message: &[u8], signature: &[u8; 64]) -> bool {
        let signature = ed25519_dalek::Signature::from_bytes(signature);
        self.key.verify_strict(message, &signature).is_ok()
    }
}

/// A verified immutable member. Bytes are exposed read-only after closure and
/// signature validation have completed.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedMember {
    pub role: MemberRole,
    pub digest: [u8; 32],
    pub bytes: Vec<u8>,
}

/// An expected result selected by case, claim layer, execution profile, and
/// execution mode.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct ExpectedResultKey {
    pub case_id: String,
    pub claim_layer: ClaimLayer,
    pub execution_profile_digest: [u8; 32],
    pub mode: ExecutionMode,
}

/// Validated CFB1 content available to the evaluator implementation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedBundle {
    pub mode: ExecutionMode,
    pub profile_digest: [u8; 32],
    pub archive_digest: [u8; 32],
    pub members: BTreeMap<String, VerifiedMember>,
    pub expected_results: BTreeMap<ExpectedResultKey, String>,
    pub(crate) authority_key_id: String,
    pub(crate) authority_verifying_key: ed25519_dalek::VerifyingKey,
}

/// Selected archive limits authenticated by the requested CPF1 profile.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SelectedBundleCaps {
    pub max_profile_bytes: u64,
    pub max_bundle_members: u64,
    pub max_member_path_bytes: u64,
    pub max_member_bytes: u64,
    pub max_total_bundle_bytes: u64,
}

impl From<EvaluatorHardCaps> for SelectedBundleCaps {
    fn from(caps: EvaluatorHardCaps) -> Self {
        Self {
            max_profile_bytes: caps.max_profile_bytes,
            max_bundle_members: caps.max_bundle_members,
            max_member_path_bytes: caps.max_member_path_bytes,
            max_member_bytes: caps.max_member_bytes,
            max_total_bundle_bytes: caps.max_total_bundle_bytes,
        }
    }
}

/// The archive closure measured by a staged scan, compared against selected caps in one place.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ClosureMeasurements {
    profile_bytes: u64,
    member_count: u64,
    maximum_path_bytes: u64,
    maximum_member_bytes: u64,
    total_member_bytes: u64,
}

impl ClosureMeasurements {
    fn measure(members: &[ScannedMember], profile_bytes: &[u8]) -> Self {
        Self {
            profile_bytes: profile_bytes.len() as u64,
            member_count: members.len() as u64,
            maximum_path_bytes: members
                .iter()
                .map(|member| member.path.len() as u64)
                .fold(0_u64, u64::max),
            maximum_member_bytes: members
                .iter()
                .map(|member| member.size)
                .fold(0_u64, u64::max),
            total_member_bytes: members.iter().map(|member| member.size).sum(),
        }
    }

    const fn enforce(self, caps: SelectedBundleCaps) -> Result<(), BundleError> {
        if self.profile_bytes > caps.max_profile_bytes
            || self.member_count > caps.max_bundle_members
            || self.maximum_path_bytes > caps.max_member_path_bytes
            || self.maximum_member_bytes > caps.max_member_bytes
            || self.total_member_bytes > caps.max_total_bundle_bytes
        {
            Err(BundleError::FieldOutOfBounds)
        } else {
            Ok(())
        }
    }
}

/// Authenticated CFB1 metadata inspected without retaining non-profile member bodies.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuthenticatedBundlePreflight {
    profile_bytes: Vec<u8>,
    measurements: ClosureMeasurements,
}

impl AuthenticatedBundlePreflight {
    /// Return the digest-checked CPF1 member selected by the signed manifest.
    #[must_use]
    pub fn profile_bytes(&self) -> &[u8] {
        &self.profile_bytes
    }

    /// Apply authenticated CPF1 archive limits before any archive-wide allocation.
    ///
    /// # Errors
    /// Returns a bound failure when the indexed closure exceeds a selected cap.
    pub const fn enforce_selected_caps(&self, caps: SelectedBundleCaps) -> Result<(), BundleError> {
        self.measurements.enforce(caps)
    }
}

impl VerifiedBundle {
    /// Obtain the canonical CPF1 bytes only after complete CFB1 verification.
    #[must_use]
    pub fn profile_bytes(&self) -> &[u8] {
        self.members
            .get(PROFILE_PATH)
            .map_or(&[], |member| member.bytes.as_slice())
    }

    /// Obtain one verified archive member by its canonical path.
    #[must_use]
    pub fn member(&self, path: &str) -> Option<&VerifiedMember> {
        self.members.get(path)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct Descriptor {
    path: String,
    size: u64,
    digest: [u8; 32],
    role: MemberRole,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct ExpectedResult {
    key: ExpectedResultKey,
    path: String,
    digest: [u8; 32],
}

#[derive(Clone)]
struct TrustRoot {
    key_id: String,
    public_key: [u8; 32],
}

struct TrustPolicy {
    roots: Vec<TrustRoot>,
    revoked_key_ids: BTreeSet<String>,
    revoked_artifact_digests: BTreeSet<[u8; 32]>,
}

struct DecodedArchive {
    mode: ExecutionMode,
    profile_digest: [u8; 32],
    descriptors: Vec<Descriptor>,
    expected: Vec<ExpectedResult>,
    members: BTreeMap<String, VerifiedMember>,
    signer_key: [u8; 32],
    signature: [u8; 64],
    manifest_bytes: Vec<u8>,
}

struct DecodedManifest {
    mode: ExecutionMode,
    profile_digest: [u8; 32],
    descriptors: Vec<Descriptor>,
    expected: Vec<ExpectedResult>,
    manifest_bytes: Vec<u8>,
}

struct ScannedMember {
    path: String,
    size: u64,
    role: MemberRole,
}

struct ScannedArchive {
    manifest_range: Range<usize>,
    members: Vec<ScannedMember>,
    profile_bytes: Vec<u8>,
    signer_key: [u8; 32],
    signature: [u8; 64],
}

impl TrustPolicy {
    fn authority_for(&self, public_key: [u8; 32]) -> Option<&TrustRoot> {
        self.roots.iter().find(|root| {
            root.public_key == public_key && !self.revoked_key_ids.contains(&root.key_id)
        })
    }

    fn artifact_is_revoked(&self, digest: &[u8; 32]) -> bool {
        self.revoked_artifact_digests.contains(digest)
    }
}

/// Verify exact CFB1 bytes against an externally selected, immutable TPS1
/// snapshot and the authority identities carried by EVR1.
///
/// The TPS1 operator signature is authenticated only by `operator`, over the
/// `PiglorOS.TPS1.operator-signature.v1` domain; the snapshot's own trust roots
/// authorize only the CFB1 signer.
///
/// # Errors
/// Returns a closed failure before exposing any member when encoding,
/// signature, trust, closure, ordering, digest, or size validation fails.
pub fn verify_signed_bundle(
    archive_bytes: &[u8],
    trust_policy_bytes: &[u8],
    operator: &TrustPolicyOperatorAnchor,
    request: &EvaluationRequest,
) -> Result<VerifiedBundle, BundleError> {
    let (trust_policy, archive_digest) =
        validate_requested_artifacts(archive_bytes, trust_policy_bytes, operator, request)?;
    let decoded = decode_archive(archive_bytes, request)?;
    validate_archive_closure(&decoded, &trust_policy)?;
    let (authority, authority_verifying_key) = verify_archive_signature(&decoded, &trust_policy)?;
    if decoded
        .members
        .values()
        .any(|member| prohibited_secret_material(&member.bytes))
    {
        return Err(BundleError::ProhibitedMaterial);
    }
    let expected_results = decoded
        .expected
        .into_iter()
        .map(|result| (result.key, result.path))
        .collect();
    Ok(VerifiedBundle {
        mode: decoded.mode,
        profile_digest: decoded.profile_digest,
        archive_digest,
        members: decoded.members,
        expected_results,
        authority_key_id: authority.key_id,
        authority_verifying_key,
    })
}

/// Authenticate and measure a seekable CFB1 archive without retaining non-profile member bodies.
///
/// The input is copied once into private immutable storage while its requested
/// archive digest and compiled size bound are checked. The staged scan then
/// authenticates the signed manifest, trust policy, CPF1 bytes, and closure
/// measurements needed for selected-cap enforcement. Complete canonical CFB1
/// and member-body validation remains the responsibility of [`verify_signed_bundle`].
///
/// # Errors
/// Returns a closed failure when the archive identity, canonical structure, signed manifest,
/// trust policy, closure metadata, or authenticated CPF1 member is invalid.
pub fn preflight_signed_bundle<R: Read + Seek>(
    archive: &mut R,
    trust_policy_bytes: &[u8],
    operator: &TrustPolicyOperatorAnchor,
    request: &EvaluationRequest,
) -> Result<AuthenticatedBundlePreflight, BundleError> {
    let (mut snapshot, archive_length) =
        authenticated_snapshot(archive, request.fixture_bundle_digest)?;
    preflight_archive(
        &mut snapshot,
        archive_length,
        trust_policy_bytes,
        operator,
        request,
    )
}

/// Authenticate and measure an immutable retained CFB1 descriptor without
/// staging an archive-sized copy.
///
/// The root selector uses this private path before it materializes a verified
/// closure. The caller must apply the authenticated CPF1 bounds before calling
/// [`verify_signed_bundle_reader`].
///
/// # Errors
/// Returns a closed failure when the retained descriptor, CFB1 manifest, TPS1,
/// CPF1, or measured closure is invalid.
pub(crate) fn preflight_signed_bundle_reader<R: Read + Seek>(
    archive: &mut R,
    trust_policy_bytes: &[u8],
    operator: &TrustPolicyOperatorAnchor,
    request: &EvaluationRequest,
) -> Result<AuthenticatedBundlePreflight, BundleError> {
    let archive_length = authenticate_reader(archive, request.fixture_bundle_digest)?;
    preflight_archive(
        archive,
        archive_length,
        trust_policy_bytes,
        operator,
        request,
    )
}

/// Fully validate a CFB1 closure from an immutable retained descriptor.
///
/// This private selector path never accepts caller-owned archive bytes or
/// paths. It retains only member bodies needed for the verified closure.
///
/// # Errors
/// Returns a closed failure when CFB1 encoding, signature, TPS1, member body,
/// or closure validation fails.
pub(crate) fn verify_signed_bundle_reader<R: Read + Seek>(
    archive: &mut R,
    trust_policy_bytes: &[u8],
    operator: &TrustPolicyOperatorAnchor,
    request: &EvaluationRequest,
) -> Result<VerifiedBundle, BundleError> {
    authenticate_reader(archive, request.fixture_bundle_digest)
        .and_then(|archive_length| {
            scan_archive(archive, archive_length).map(|scanned| (archive_length, scanned))
        })
        .and_then(|(archive_length, scanned)| {
            read_range(archive, scanned.manifest_range.clone())
                .and_then(|bytes| decode_manifest_bytes(bytes, request))
                .map(|manifest| (archive_length, scanned, manifest))
        })
        .and_then(|(archive_length, scanned, manifest)| {
            verified_trust_policy(trust_policy_bytes, operator, request)
                .map(|trust_policy| (archive_length, scanned, manifest, trust_policy))
        })
        .and_then(|(archive_length, scanned, manifest, trust_policy)| {
            verify_signature(
                &manifest.manifest_bytes,
                scanned.signer_key,
                scanned.signature,
                &trust_policy,
            )
            .map(|_| (archive_length, scanned, manifest, trust_policy))
        })
        .and_then(|state| {
            archive
                .seek(SeekFrom::Start(0))
                .map_err(snapshot_unavailable)
                .map(|_| state)
        })
        .and_then(|(archive_length, scanned, manifest, trust_policy)| {
            read_verified_members(archive, archive_length).and_then(
                |(members, signer_key, signature)| {
                    if signer_key != scanned.signer_key || signature != scanned.signature {
                        return Err(BundleError::InvalidEncoding);
                    }
                    Ok((
                        DecodedArchive {
                            mode: manifest.mode,
                            profile_digest: manifest.profile_digest,
                            descriptors: manifest.descriptors,
                            expected: manifest.expected,
                            members,
                            signer_key,
                            signature,
                            manifest_bytes: manifest.manifest_bytes,
                        },
                        trust_policy,
                    ))
                },
            )
        })
        .and_then(|(decoded, trust_policy)| {
            validate_archive_closure(&decoded, &trust_policy).map(|()| (decoded, trust_policy))
        })
        .and_then(|(decoded, trust_policy)| {
            verify_archive_signature(&decoded, &trust_policy).map(|authority| (decoded, authority))
        })
        .and_then(|(decoded, (authority, authority_verifying_key))| {
            if decoded
                .members
                .values()
                .any(|member| prohibited_secret_material(&member.bytes))
            {
                return Err(BundleError::ProhibitedMaterial);
            }
            let expected_results = decoded
                .expected
                .into_iter()
                .map(|result| (result.key, result.path))
                .collect();
            Ok(VerifiedBundle {
                mode: decoded.mode,
                profile_digest: decoded.profile_digest,
                archive_digest: request.fixture_bundle_digest,
                members: decoded.members,
                expected_results,
                authority_key_id: authority.key_id,
                authority_verifying_key,
            })
        })
}

pub(crate) fn preflight_signed_bundle_bytes(
    archive_bytes: &[u8],
    trust_policy_bytes: &[u8],
    operator: &TrustPolicyOperatorAnchor,
    request: &EvaluationRequest,
) -> Result<AuthenticatedBundlePreflight, BundleError> {
    if archive_bytes.is_empty() || archive_bytes.len() > MAX_ARCHIVE_BYTES {
        return Err(BundleError::FieldOutOfBounds);
    }
    if *blake3::hash(archive_bytes).as_bytes() != request.fixture_bundle_digest {
        return Err(BundleError::DigestMismatch);
    }
    let archive_length = archive_bytes.len() as u64;
    preflight_archive(
        &mut Cursor::new(archive_bytes),
        archive_length,
        trust_policy_bytes,
        operator,
        request,
    )
}

fn preflight_archive(
    archive: &mut dyn ArchiveReader,
    archive_length: u64,
    trust_policy_bytes: &[u8],
    operator: &TrustPolicyOperatorAnchor,
    request: &EvaluationRequest,
) -> Result<AuthenticatedBundlePreflight, BundleError> {
    let scanned = scan_archive(archive, archive_length)?;
    let manifest = read_range(archive, scanned.manifest_range.clone())
        .and_then(|manifest_bytes| decode_manifest_bytes(manifest_bytes, request))?;
    let trust_policy = verified_trust_policy(trust_policy_bytes, operator, request)?;
    verify_signature(
        &manifest.manifest_bytes,
        scanned.signer_key,
        scanned.signature,
        &trust_policy,
    )?;
    validate_scanned_closure(
        &manifest,
        &scanned.members,
        &scanned.profile_bytes,
        &trust_policy,
    )?;
    Ok(AuthenticatedBundlePreflight {
        measurements: ClosureMeasurements::measure(&scanned.members, &scanned.profile_bytes),
        profile_bytes: scanned.profile_bytes,
    })
}

fn authenticated_snapshot<R: Read + Seek>(
    archive: &mut R,
    expected: [u8; 32],
) -> Result<(File, u64), BundleError> {
    let length = archive
        .seek(SeekFrom::End(0))
        .map_err(snapshot_unavailable)?;
    if length == 0 || length > MAX_ARCHIVE_BYTES as u64 {
        return Err(BundleError::FieldOutOfBounds);
    }
    archive
        .seek(SeekFrom::Start(0))
        .map_err(snapshot_unavailable)?;
    tempfile::tempfile()
        .map_err(snapshot_unavailable)
        .and_then(|snapshot| copy_authenticated_snapshot(archive, snapshot, length, expected))
}

fn authenticate_reader<R: Read + Seek>(
    archive: &mut R,
    expected: [u8; 32],
) -> Result<u64, BundleError> {
    let length = archive
        .seek(SeekFrom::End(0))
        .map_err(snapshot_unavailable)?;
    if length == 0 || length > MAX_ARCHIVE_BYTES as u64 {
        return Err(BundleError::FieldOutOfBounds);
    }
    archive
        .seek(SeekFrom::Start(0))
        .map_err(snapshot_unavailable)?;
    let mut hasher = blake3::Hasher::new();
    let mut copied = 0_u64;
    let mut buffer = [0_u8; 8192];
    let mut bounded = archive.take(length + 1);
    loop {
        let read = bounded.read(&mut buffer).map_err(snapshot_unavailable)?;
        if read == 0 {
            break;
        }
        copied += read as u64;
        hasher.update(&buffer[..read]);
    }
    if copied != length || *hasher.finalize().as_bytes() != expected {
        return Err(BundleError::DigestMismatch);
    }
    archive
        .seek(SeekFrom::Start(0))
        .map_err(snapshot_unavailable)?;
    verify_canonical_archive(archive)?;
    archive
        .seek(SeekFrom::Start(0))
        .map_err(snapshot_unavailable)
        .map(|_| length)
}

fn verify_canonical_archive<R: Read + ?Sized>(archive: &mut R) -> Result<(), BundleError> {
    verify_canonical_item(archive, 0).and_then(|()| {
        let mut trailing = [0_u8; 1];
        archive
            .read(&mut trailing)
            .map_err(snapshot_unavailable)
            .and_then(|read| {
                (read == 0)
                    .then_some(())
                    .ok_or(BundleError::InvalidEncoding)
            })
    })
}

fn verify_canonical_item<R: Read + ?Sized>(
    archive: &mut R,
    depth: usize,
) -> Result<(), BundleError> {
    if depth > 32 {
        return Err(BundleError::FieldOutOfBounds);
    }
    let mut initial = [0_u8; 1];
    archive
        .read_exact(&mut initial)
        .map_err(snapshot_unavailable)
        .and_then(|()| canonical_argument(archive, initial[0] & 0x1f))
        .and_then(|argument| match initial[0] >> 5 {
            0 => Ok(()),
            2 | 3 => drain_exact(archive, argument),
            4 if argument <= MAX_MEMBERS as u64 => {
                (0..argument).try_for_each(|_| verify_canonical_item(archive, depth + 1))
            }
            4 => Err(BundleError::FieldOutOfBounds),
            7 if matches!(argument, 20..=22) => Ok(()),
            _ => Err(BundleError::InvalidEncoding),
        })
}

fn canonical_argument<R: Read + ?Sized>(
    archive: &mut R,
    additional: u8,
) -> Result<u64, BundleError> {
    let (width, minimum) = match additional {
        value @ 0..=23 => return Ok(u64::from(value)),
        24 => (1, 24),
        25 => (2, 256),
        26 => (4, 65_536),
        27 => (8, 4_294_967_296),
        _ => return Err(BundleError::InvalidEncoding),
    };
    let mut encoded = [0_u8; 8];
    archive
        .read_exact(&mut encoded[8 - width..])
        .map_err(snapshot_unavailable)
        .and_then(|()| {
            let value = u64::from_be_bytes(encoded);
            (value >= minimum)
                .then_some(value)
                .ok_or(BundleError::InvalidEncoding)
        })
}

fn drain_exact<R: Read + ?Sized>(archive: &mut R, mut length: u64) -> Result<(), BundleError> {
    let mut buffer = [0_u8; 8192];
    while length != 0 {
        let take = usize::try_from(length.min(buffer.len() as u64)).unwrap_or(buffer.len());
        archive
            .read_exact(&mut buffer[..take])
            .map_err(snapshot_unavailable)?;
        length -= take as u64;
    }
    Ok(())
}

type VerifiedArchiveMembers = (BTreeMap<String, VerifiedMember>, [u8; 32], [u8; 64]);

fn read_verified_members<R: Read + ?Sized>(
    archive: &mut R,
    archive_length: u64,
) -> Result<VerifiedArchiveMembers, BundleError> {
    let mut decoder = Decoder::from(&mut *archive);
    expect_array(&mut decoder, 4)?;
    skip_cbor_value(&mut decoder, 0)?;
    let count = array_length(&mut decoder)?;
    if count == 0 || count > MAX_MEMBERS {
        return Err(BundleError::FieldOutOfBounds);
    }
    let mut members = BTreeMap::new();
    let mut previous_path = None;
    let mut total = 0_u64;
    for _ in 0..count {
        expect_array(&mut decoder, 3)?;
        let path = validated_path(&read_text(&mut decoder, MAX_PATH_BYTES)?)?;
        if previous_path
            .as_ref()
            .is_some_and(|previous: &String| previous.as_bytes() >= path.as_bytes())
        {
            return Err(BundleError::NonCanonicalOrder);
        }
        let length = bytes_length(&mut decoder)?;
        let bytes = read_bytes(&mut decoder, length, MAX_MEMBER_BYTES)?;
        let role = member_role(positive(&mut decoder)?)?;
        total = total.saturating_add(length as u64);
        if total > MAX_ARCHIVE_BYTES as u64 {
            return Err(BundleError::FieldOutOfBounds);
        }
        previous_path = Some(path.clone());
        members.insert(
            path,
            VerifiedMember {
                role,
                digest: *blake3::hash(&bytes).as_bytes(),
                bytes,
            },
        );
    }
    let signer_key = read_fixed_bytes(&mut decoder)?;
    let signature = read_fixed_bytes(&mut decoder)?;
    if decoder.offset() as u64 != archive_length {
        return Err(BundleError::InvalidEncoding);
    }
    Ok((members, signer_key, signature))
}

fn copy_authenticated_snapshot<R: Read + ?Sized>(
    archive: &mut R,
    mut snapshot: File,
    length: u64,
    expected: [u8; 32],
) -> Result<(File, u64), BundleError> {
    let mut hasher = blake3::Hasher::new();
    let mut copied = 0_u64;
    let mut buffer = [0_u8; 8192];
    let mut bounded = archive.take(length + 1);
    loop {
        let read = bounded.read(&mut buffer).map_err(snapshot_unavailable)?;
        if read == 0 {
            break;
        }
        copied += read as u64;
        hasher.update(&buffer[..read]);
        snapshot
            .write_all(&buffer[..read])
            .map_err(snapshot_unavailable)?;
    }
    if copied != length || *hasher.finalize().as_bytes() != expected {
        return Err(BundleError::DigestMismatch);
    }
    snapshot
        .seek(SeekFrom::Start(0))
        .map_err(snapshot_unavailable)
        .map(|_| (snapshot, length))
}

fn scan_archive<R: Read + ?Sized>(
    archive: &mut R,
    archive_length: u64,
) -> Result<ScannedArchive, BundleError> {
    let mut decoder = Decoder::from(&mut *archive);
    expect_array(&mut decoder, 4)?;
    let manifest_start = decoder.offset();
    skip_cbor_value(&mut decoder, 0)?;
    let manifest_end = decoder.offset();
    if manifest_end.saturating_sub(manifest_start) > MAX_MANIFEST_BYTES {
        return Err(BundleError::FieldOutOfBounds);
    }
    let (members, profile_bytes) = scan_members(&mut decoder)?;
    let signer_key = read_fixed_bytes(&mut decoder)?;
    let signature = read_fixed_bytes(&mut decoder)?;
    if decoder.offset() as u64 != archive_length {
        return Err(BundleError::InvalidEncoding);
    }
    Ok(ScannedArchive {
        manifest_range: manifest_start..manifest_end,
        members,
        profile_bytes: profile_bytes.ok_or(BundleError::ClosureIncomplete)?,
        signer_key,
        signature,
    })
}

fn scan_members<R: Read + ?Sized>(
    decoder: &mut Decoder<&mut R>,
) -> Result<(Vec<ScannedMember>, Option<Vec<u8>>), BundleError> {
    let count = array_length(decoder)?;
    if count == 0 || count > MAX_MEMBERS {
        return Err(BundleError::FieldOutOfBounds);
    }
    let mut members = Vec::with_capacity(count);
    let mut profile_bytes = None;
    for _ in 0..count {
        expect_array(decoder, 3)?;
        let path = validated_path(&read_text(decoder, MAX_PATH_BYTES)?)?;
        if members
            .last()
            .is_some_and(|member: &ScannedMember| member.path.as_bytes() >= path.as_bytes())
        {
            return Err(BundleError::NonCanonicalOrder);
        }
        let size = bytes_length(decoder)?;
        if size > MAX_MEMBER_BYTES {
            return Err(BundleError::FieldOutOfBounds);
        }
        let bytes = if path == PROFILE_PATH {
            Some(read_bytes(decoder, size, MAX_PROFILE_BYTES)?)
        } else {
            drain_bytes(decoder, size)?;
            None
        };
        let role = member_role(positive(decoder)?)?;
        if let Some(bytes) = bytes {
            profile_bytes = Some(bytes);
        }
        members.push(ScannedMember {
            path,
            size: size as u64,
            role,
        });
    }
    Ok((members, profile_bytes))
}

fn skip_cbor_value<R: Read + ?Sized>(
    decoder: &mut Decoder<&mut R>,
    depth: usize,
) -> Result<(), BundleError> {
    if depth > 32 {
        return Err(BundleError::FieldOutOfBounds);
    }
    match decoder.pull().map_invalid_encoding()? {
        Header::Positive(_) | Header::Simple(20..=22) => Ok(()),
        Header::Bytes(Some(length)) => drain_bytes(decoder, length),
        Header::Text(Some(length)) => drain_text(decoder, length),
        Header::Array(Some(length)) if length <= MAX_MEMBERS => {
            (0..length).try_for_each(|_| skip_cbor_value(decoder, depth + 1))
        }
        Header::Array(Some(_)) => Err(BundleError::FieldOutOfBounds),
        _ => Err(BundleError::InvalidEncoding),
    }
}

fn expect_array<R: Read + ?Sized>(
    decoder: &mut Decoder<&mut R>,
    expected: usize,
) -> Result<(), BundleError> {
    if decoder.pull().map_invalid_encoding()? == Header::Array(Some(expected)) {
        Ok(())
    } else {
        Err(BundleError::InvalidEncoding)
    }
}

fn array_length<R: Read + ?Sized>(decoder: &mut Decoder<&mut R>) -> Result<usize, BundleError> {
    match decoder.pull().map_invalid_encoding()? {
        Header::Array(Some(length)) => Ok(length),
        _ => Err(BundleError::InvalidEncoding),
    }
}

fn bytes_length<R: Read + ?Sized>(decoder: &mut Decoder<&mut R>) -> Result<usize, BundleError> {
    match decoder.pull().map_invalid_encoding()? {
        Header::Bytes(Some(length)) => Ok(length),
        _ => Err(BundleError::InvalidEncoding),
    }
}

fn positive<R: Read + ?Sized>(decoder: &mut Decoder<&mut R>) -> Result<u64, BundleError> {
    match decoder.pull().map_invalid_encoding()? {
        Header::Positive(value) => Ok(value),
        _ => Err(BundleError::InvalidEncoding),
    }
}

fn read_fixed_bytes<const N: usize, R: Read + ?Sized>(
    decoder: &mut Decoder<&mut R>,
) -> Result<[u8; N], BundleError> {
    let length = bytes_length(decoder)?;
    let bytes = read_bytes(decoder, length, N)?;
    bytes.try_into().map_invalid_encoding()
}

fn read_text<R: Read + ?Sized>(
    decoder: &mut Decoder<&mut R>,
    maximum: usize,
) -> Result<String, BundleError> {
    let length = match decoder.pull().map_invalid_encoding()? {
        Header::Text(Some(length)) if length <= maximum => length,
        Header::Text(Some(_)) => return Err(BundleError::FieldOutOfBounds),
        _ => return Err(BundleError::InvalidEncoding),
    };
    let mut output = String::with_capacity(length);
    let mut segments = decoder.text(Some(length));
    while let Some(mut segment) = segments.pull().map_invalid_encoding()? {
        let mut buffer = [0_u8; 256];
        while let Some(chunk) = segment.pull(&mut buffer).map_invalid_encoding()? {
            output.push_str(chunk);
        }
    }
    Ok(output)
}

fn read_bytes<R: Read + ?Sized>(
    decoder: &mut Decoder<&mut R>,
    length: usize,
    maximum: usize,
) -> Result<Vec<u8>, BundleError> {
    if length > maximum {
        return Err(BundleError::FieldOutOfBounds);
    }
    let mut output = Vec::with_capacity(length);
    let mut segments = decoder.bytes(Some(length));
    while let Some(mut segment) = segments.pull().map_invalid_encoding()? {
        let mut buffer = [0_u8; 8192];
        while let Some(chunk) = segment.pull(&mut buffer).map_invalid_encoding()? {
            output.extend_from_slice(chunk);
        }
    }
    Ok(output)
}

fn drain_bytes<R: Read + ?Sized>(
    decoder: &mut Decoder<&mut R>,
    length: usize,
) -> Result<(), BundleError> {
    let mut segments = decoder.bytes(Some(length));
    while let Some(mut segment) = segments.pull().map_invalid_encoding()? {
        let mut buffer = [0_u8; 8192];
        while segment.pull(&mut buffer).map_invalid_encoding()?.is_some() {}
    }
    Ok(())
}

fn drain_text<R: Read + ?Sized>(
    decoder: &mut Decoder<&mut R>,
    length: usize,
) -> Result<(), BundleError> {
    let mut segments = decoder.text(Some(length));
    while let Some(mut segment) = segments.pull().map_invalid_encoding()? {
        let mut buffer = [0_u8; 8192];
        while segment.pull(&mut buffer).map_invalid_encoding()?.is_some() {}
    }
    Ok(())
}

fn read_range<R: Read + Seek + ?Sized>(
    archive: &mut R,
    range: Range<usize>,
) -> Result<Vec<u8>, BundleError> {
    let length = range.end - range.start;
    archive
        .seek(SeekFrom::Start(range.start as u64))
        .map_invalid_encoding()?;
    let mut bytes = vec![0_u8; length];
    archive.read_exact(&mut bytes).map_invalid_encoding()?;
    Ok(bytes)
}

fn verified_trust_policy(
    trust_policy_bytes: &[u8],
    operator: &TrustPolicyOperatorAnchor,
    request: &EvaluationRequest,
) -> Result<TrustPolicy, BundleError> {
    if *blake3::hash(trust_policy_bytes).as_bytes() != request.trust_policy_snapshot_digest {
        return Err(BundleError::TrustPolicyMismatch);
    }
    decode_trust_policy(trust_policy_bytes, operator)
}

fn validate_scanned_closure(
    manifest: &DecodedManifest,
    members: &[ScannedMember],
    profile_bytes: &[u8],
    trust_policy: &TrustPolicy,
) -> Result<(), BundleError> {
    if manifest.descriptors.len() != members.len() {
        return Err(BundleError::ClosureIncomplete);
    }
    for (descriptor, member) in manifest.descriptors.iter().zip(members) {
        if descriptor.path != member.path
            || descriptor.size != member.size
            || descriptor.role != member.role
        {
            return Err(BundleError::DigestMismatch);
        }
        if descriptor.path == PROFILE_PATH
            && (profile_bytes.len() as u64 != descriptor.size
                || *blake3::hash(profile_bytes).as_bytes() != descriptor.digest)
        {
            return Err(BundleError::DigestMismatch);
        }
        if trust_policy.artifact_is_revoked(&descriptor.digest) {
            return Err(BundleError::TrustPolicyMismatch);
        }
    }
    for expected in &manifest.expected {
        let descriptor = manifest
            .descriptors
            .iter()
            .find(|descriptor| descriptor.path == expected.path)
            .ok_or(BundleError::ClosureIncomplete)?;
        if descriptor.digest != expected.digest {
            return Err(BundleError::DigestMismatch);
        }
    }
    Ok(())
}

fn validate_requested_artifacts(
    archive_bytes: &[u8],
    trust_policy_bytes: &[u8],
    operator: &TrustPolicyOperatorAnchor,
    request: &EvaluationRequest,
) -> Result<(TrustPolicy, [u8; 32]), BundleError> {
    if archive_bytes.is_empty() || archive_bytes.len() > MAX_ARCHIVE_BYTES {
        return Err(BundleError::FieldOutOfBounds);
    }
    let trust_digest = *blake3::hash(trust_policy_bytes).as_bytes();
    if trust_digest != request.trust_policy_snapshot_digest {
        return Err(BundleError::TrustPolicyMismatch);
    }
    let trust_policy = decode_trust_policy(trust_policy_bytes, operator)?;
    let archive_digest = *blake3::hash(archive_bytes).as_bytes();
    if archive_digest != request.fixture_bundle_digest {
        return Err(BundleError::DigestMismatch);
    }
    Ok((trust_policy, archive_digest))
}

fn decode_archive(
    archive_bytes: &[u8],
    request: &EvaluationRequest,
) -> Result<DecodedArchive, BundleError> {
    let root = decode_canonical_with_limit(archive_bytes, MAX_ARCHIVE_BYTES)?;
    let [manifest_value, members_value, signer_key_value, signature_value] = into_array::<4>(root)?;
    let manifest = encode(&manifest_value)
        .map_err(BundleError::from)
        .and_then(|manifest_bytes| {
            decode_manifest_value(manifest_value, manifest_bytes, request)
        })?;
    Ok(DecodedArchive {
        mode: manifest.mode,
        profile_digest: manifest.profile_digest,
        descriptors: manifest.descriptors,
        expected: manifest.expected,
        members: decode_members(members_value)?,
        signer_key: fixed_bytes(&signer_key_value)?,
        signature: fixed_bytes(&signature_value)?,
        manifest_bytes: manifest.manifest_bytes,
    })
}

fn decode_manifest_bytes(
    manifest_bytes: Vec<u8>,
    request: &EvaluationRequest,
) -> Result<DecodedManifest, BundleError> {
    let value = decode_canonical_with_limit(&manifest_bytes, MAX_MANIFEST_BYTES)?;
    decode_manifest_value(value, manifest_bytes, request)
}

fn decode_manifest_value(
    manifest_value: Value,
    manifest_bytes: Vec<u8>,
    request: &EvaluationRequest,
) -> Result<DecodedManifest, BundleError> {
    let [magic, version, mode, profile, descriptors, expected] = into_array::<6>(manifest_value)?;
    if text(&magic)? != "CFB1" || uint(&version)? != 0 {
        return Err(BundleError::InvalidEncoding);
    }
    let mode = closed_code(&mode, ExecutionMode::archive_from_code)?;
    let profile_digest = fixed_bytes(&profile)?;
    if profile_digest != request.profile_digest {
        return Err(BundleError::DigestMismatch);
    }
    Ok(DecodedManifest {
        mode,
        profile_digest,
        descriptors: decode_descriptors(descriptors)?,
        expected: decode_expected_results(expected)?,
        manifest_bytes,
    })
}

fn into_array<const WIDTH: usize>(value: Value) -> Result<[Value; WIDTH], BundleError> {
    match value {
        Value::Array(values) => values.try_into().map_invalid_encoding(),
        _ => Err(BundleError::InvalidEncoding),
    }
}

fn validate_archive_closure(
    archive: &DecodedArchive,
    trust_policy: &TrustPolicy,
) -> Result<(), BundleError> {
    validate_closure(&archive.descriptors, &archive.members, &archive.expected)?;
    if trust_policy.artifact_is_revoked(&archive.profile_digest)
        || archive
            .members
            .values()
            .any(|member| trust_policy.artifact_is_revoked(&member.digest))
    {
        Err(BundleError::TrustPolicyMismatch)
    } else {
        Ok(())
    }
}

fn verify_archive_signature(
    archive: &DecodedArchive,
    trust_policy: &TrustPolicy,
) -> Result<(TrustRoot, ed25519_dalek::VerifyingKey), BundleError> {
    verify_signature(
        &archive.manifest_bytes,
        archive.signer_key,
        archive.signature,
        trust_policy,
    )
}

fn verify_signature(
    manifest_bytes: &[u8],
    signer_key: [u8; 32],
    signature: [u8; 64],
    trust_policy: &TrustPolicy,
) -> Result<(TrustRoot, ed25519_dalek::VerifyingKey), BundleError> {
    let trusted_authority = trust_policy
        .authority_for(signer_key)
        .ok_or(BundleError::SignatureInvalid)?;
    ed25519_dalek::VerifyingKey::from_bytes(&signer_key)
        .map_err(|_| BundleError::SignatureInvalid)
        .and_then(|key| {
            key.verify(
                manifest_bytes,
                &ed25519_dalek::Signature::from_bytes(&signature),
            )
            .map_err(|_| BundleError::SignatureInvalid)
            .map(|()| (trusted_authority.clone(), key))
        })
}

fn sensitive_name(value: &str) -> bool {
    matches!(
        value,
        "api_key"
            | "apikey"
            | "password"
            | "credential"
            | "credentials"
            | "access_token"
            | "refresh_token"
            | "authorization"
            | "bearer_token"
            | "client_secret"
            | "subject_secret"
            | "private_key"
            | "privatekey"
            | "secret"
            | "token"
    )
}

fn sensitive_key(value: &str) -> (bool, bool) {
    let normalized = value.to_ascii_lowercase().replace('-', "_");
    normalized.strip_suffix("_digest").map_or_else(
        || (sensitive_name(&normalized), false),
        |name| (sensitive_name(name), true),
    )
}

fn json_secret(value: &serde_json::Value) -> bool {
    match value {
        serde_json::Value::Object(fields) => fields.iter().any(|(key, value)| {
            let (sensitive, digest) = sensitive_key(key);
            (sensitive && (digest || !value.is_null() && value.as_str() != Some("")))
                || json_secret(value)
        }),
        serde_json::Value::Array(values) => values.iter().any(json_secret),
        _ => false,
    }
}

const fn cbor_empty(value: &Value) -> bool {
    match value {
        Value::Null => true,
        Value::Text(text) => text.is_empty(),
        Value::Bytes(bytes) => bytes.is_empty(),
        _ => false,
    }
}

fn cbor_secret(value: &Value) -> bool {
    match value {
        Value::Map(fields) => fields.iter().any(|(key, value)| {
            let sensitive = key.as_text().map(sensitive_key);
            sensitive.is_some_and(|(sensitive, digest)| sensitive && (digest || !cbor_empty(value)))
                || cbor_secret(value)
        }),
        Value::Array(values) => values.iter().any(cbor_secret),
        Value::Tag(_, value) => cbor_secret(value),
        _ => false,
    }
}

fn prohibited_secret_material(bytes: &[u8]) -> bool {
    const TOKEN_PREFIXES: &[(&str, usize)] = &[
        ("bearer ", 16),
        ("basic ", 16),
        ("akia", 16),
        ("asia", 16),
        ("ghp_", 16),
        ("gho_", 16),
        ("ghu_", 16),
        ("ghs_", 16),
        ("ghr_", 16),
        ("github_pat_", 16),
        ("glpat-", 16),
        ("xoxb-", 16),
        ("xoxa-", 16),
        ("xoxp-", 16),
        ("xoxr-", 16),
        ("xoxs-", 16),
        ("sk_live_", 16),
        ("sk_test_", 16),
        ("aiza", 16),
        ("eyj", 20),
    ];
    if serde_json::from_slice(bytes).is_ok_and(|value| json_secret(&value)) {
        return true;
    }
    let mut cursor = std::io::Cursor::new(bytes);
    let cbor = preflight_cbor(bytes, bytes.len(), true)
        .and_then(|()| {
            ciborium::from_reader::<Value, _>(&mut cursor)
                .map_err(|_| ProtocolError::InvalidEncoding)
        })
        .ok();
    if cursor.position() == bytes.len() as u64 && cbor.is_some_and(|value| cbor_secret(&value)) {
        return true;
    }
    let lowercase = bytes.iter().map(u8::to_ascii_lowercase).collect::<Vec<_>>();
    let text = String::from_utf8_lossy(&lowercase);
    if text.contains("-----begin") && text.contains("private key-----") {
        return true;
    }
    TOKEN_PREFIXES.iter().any(|(prefix, minimum)| {
        text.match_indices(prefix).any(|(offset, _)| {
            text[offset + prefix.len()..]
                .bytes()
                .take_while(|byte| byte.is_ascii_alphanumeric() || b"._~+/=-".contains(byte))
                .take(*minimum)
                .count()
                == *minimum
        })
    })
}

fn decode_trust_policy(
    bytes: &[u8],
    operator: &TrustPolicyOperatorAnchor,
) -> Result<TrustPolicy, BundleError> {
    let value = decode_canonical(bytes)?;
    let fields = array(&value, 12)?;
    if text(&fields[0])? != "TPS1" || uint(&fields[1])? != 1 {
        return Err(BundleError::TrustPolicyMismatch);
    }
    if !valid_identifier(text(&fields[2])?) || uint(&fields[3])? == 0 {
        return Err(BundleError::TrustPolicyMismatch);
    }
    uint(&fields[4])?;
    let roots = decode_trust_roots(&fields[5])?;
    let revoked_key_ids = decode_revoked_key_ids(&fields[6])?;
    let revoked_artifact_digests = decode_revoked_artifact_digests(&fields[7])?;
    validate_nullable_digest(&fields[10])?;
    if !valid_minimum_versions(&fields[8])? || !valid_expiry(text(&fields[9])?) {
        return Err(BundleError::TrustPolicyMismatch);
    }
    let signature = ed25519_dalek::Signature::from_bytes(&fixed_bytes(&fields[11])?);
    encode(&Value::Array(fields[..11].to_vec()))
        .map_err(BundleError::from)
        .and_then(|unsigned| {
            // Only the caller-pinned deployment-operator key authenticates TPS1;
            // the snapshot's own trust roots never authorize their own policy.
            let message = [OPERATOR_SIGNATURE_DOMAIN, unsigned.as_slice()].concat();
            operator
                .key
                .verify_strict(&message, &signature)
                .map_err(|_| BundleError::TrustPolicyMismatch)
        })
        .map(|()| TrustPolicy {
            roots,
            revoked_key_ids,
            revoked_artifact_digests,
        })
}

fn decode_trust_roots(value: &Value) -> Result<Vec<TrustRoot>, BundleError> {
    let values = array_values(value)?;
    if values.is_empty() || values.len() > 64 {
        return Err(BundleError::TrustPolicyMismatch);
    }
    let mut roots = Vec::with_capacity(values.len());
    let mut public_keys = BTreeSet::new();
    let mut previous: Option<&str> = None;
    for value in values {
        let fields = array(value, 4)?;
        let key_id = text(&fields[0])?;
        let public_key = fixed_bytes(&fields[3])?;
        if !valid_identifier(key_id)
            || previous.is_some_and(|old| old.as_bytes() >= key_id.as_bytes())
            || uint(&fields[1])? == 0
            || text(&fields[2])? != "Ed25519"
            || !public_keys.insert(public_key)
        {
            return Err(BundleError::TrustPolicyMismatch);
        }
        roots.push(TrustRoot {
            key_id: key_id.to_owned(),
            public_key,
        });
        previous = Some(key_id);
    }
    Ok(roots)
}

fn decode_revoked_key_ids(value: &Value) -> Result<BTreeSet<String>, BundleError> {
    let values = array_values(value)?;
    if values.len() > 4_096 {
        return Err(BundleError::TrustPolicyMismatch);
    }
    let mut ids = BTreeSet::new();
    let mut previous: Option<&str> = None;
    for value in values {
        let key_id = text(value)?;
        if !valid_identifier(key_id)
            || previous.is_some_and(|old| old.as_bytes() >= key_id.as_bytes())
        {
            return Err(BundleError::TrustPolicyMismatch);
        }
        ids.insert(key_id.to_owned());
        previous = Some(key_id);
    }
    Ok(ids)
}

fn decode_revoked_artifact_digests(value: &Value) -> Result<BTreeSet<[u8; 32]>, BundleError> {
    let values = array_values(value)?;
    if values.len() > 4_096 {
        return Err(BundleError::TrustPolicyMismatch);
    }
    let mut digests = BTreeSet::new();
    let mut previous: Option<[u8; 32]> = None;
    for value in values {
        let digest = fixed_bytes(value)?;
        if previous.is_some_and(|old| old >= digest) {
            return Err(BundleError::TrustPolicyMismatch);
        }
        digests.insert(digest);
        previous = Some(digest);
    }
    Ok(digests)
}

fn validate_nullable_digest(value: &Value) -> Result<(), BundleError> {
    match value {
        Value::Null => Ok(()),
        _ => fixed_bytes::<32>(value).map(|_| ()).map_err(Into::into),
    }
}

fn valid_minimum_versions(value: &Value) -> Result<bool, BundleError> {
    let values = array_values(value)?;
    if values.len() > 256 {
        return Ok(false);
    }
    let mut previous: Option<&str> = None;
    for value in values {
        let fields = array(value, 2)?;
        let kind = text(&fields[0])?;
        let version = text(&fields[1])?;
        if !valid_identifier(kind)
            || !valid_semantic_version(version, None)
            || previous.is_some_and(|old| old.as_bytes() >= kind.as_bytes())
        {
            return Ok(false);
        }
        previous = Some(kind);
    }
    Ok(true)
}

fn valid_expiry(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value.is_ascii()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b':' | b'.' | b'Z'))
}

fn member_role(code: u64) -> Result<MemberRole, BundleError> {
    let code = u8::try_from(code).map_invalid_encoding()?;
    MemberRole::from_code(code).ok_or(BundleError::FieldOutOfBounds)
}

fn closed_code<T>(value: &Value, from_code: fn(u8) -> Option<T>) -> Result<T, BundleError> {
    u8::try_from(uint(value)?)
        .ok()
        .and_then(from_code)
        .ok_or(BundleError::InvalidEncoding)
}

fn decode_descriptors(value: Value) -> Result<Vec<Descriptor>, BundleError> {
    let Value::Array(values) = value else {
        return Err(BundleError::InvalidEncoding);
    };
    if values.is_empty() || values.len() > MAX_MEMBERS {
        return Err(BundleError::FieldOutOfBounds);
    }
    let descriptors = values
        .iter()
        .map(|value| {
            let fields = array(value, 4)?;
            let path = validated_path(text(&fields[0])?)?;
            let size = uint(&fields[1])?;
            let digest = fixed_bytes(&fields[2])?;
            let role = member_role(uint(&fields[3])?)?;
            if size > 64 * 1024 * 1024 {
                return Err(BundleError::FieldOutOfBounds);
            }
            Ok(Descriptor {
                path,
                size,
                digest,
                role,
            })
        })
        .collect::<Result<Vec<_>, BundleError>>()?;
    if descriptors
        .windows(2)
        .any(|pair| pair[0].path.as_bytes() >= pair[1].path.as_bytes())
    {
        return Err(BundleError::NonCanonicalOrder);
    }
    Ok(descriptors)
}

fn decode_members(value: Value) -> Result<BTreeMap<String, VerifiedMember>, BundleError> {
    let Value::Array(values) = value else {
        return Err(BundleError::InvalidEncoding);
    };
    if values.is_empty() || values.len() > MAX_MEMBERS {
        return Err(BundleError::FieldOutOfBounds);
    }
    let mut members = BTreeMap::new();
    let mut total = 0_usize;
    let mut previous_path: Option<String> = None;
    for value in values {
        let [path_value, raw_value, role_value] = into_array::<3>(value)?;
        let Value::Text(path_value) = path_value else {
            return Err(BundleError::InvalidEncoding);
        };
        let path = validated_path(&path_value)?;
        if previous_path
            .as_ref()
            .is_some_and(|previous| previous.as_bytes() >= path.as_bytes())
        {
            return Err(BundleError::NonCanonicalOrder);
        }
        let Value::Bytes(raw) = raw_value else {
            return Err(BundleError::InvalidEncoding);
        };
        let role = member_role(uint(&role_value)?)?;
        total += raw.len();
        if raw.len() > MAX_MEMBER_BYTES || total > MAX_ARCHIVE_BYTES {
            return Err(BundleError::FieldOutOfBounds);
        }
        let member = VerifiedMember {
            role,
            digest: *blake3::hash(&raw).as_bytes(),
            bytes: raw,
        };
        previous_path = Some(path.clone());
        members.insert(path, member);
    }
    Ok(members)
}

fn decode_expected_results(value: Value) -> Result<Vec<ExpectedResult>, BundleError> {
    let Value::Array(values) = value else {
        return Err(BundleError::InvalidEncoding);
    };
    let results = values
        .iter()
        .map(|value| {
            let fields = array(value, 6)?;
            let case_id = text(&fields[0])?.to_owned();
            if case_id.is_empty() || case_id.len() > 128 {
                return Err(BundleError::FieldOutOfBounds);
            }
            let claim_layer = closed_code(&fields[1], ClaimLayer::from_code)?;
            let mode = closed_code(&fields[3], ExecutionMode::archive_from_code)?;
            Ok(ExpectedResult {
                key: ExpectedResultKey {
                    case_id,
                    claim_layer,
                    execution_profile_digest: fixed_bytes(&fields[2])?,
                    mode,
                },
                path: validated_path(text(&fields[4])?)?,
                digest: fixed_bytes(&fields[5])?,
            })
        })
        .collect::<Result<Vec<_>, BundleError>>()?;
    if !results.windows(2).all(|pair| pair[0].key < pair[1].key) {
        return Err(BundleError::NonCanonicalOrder);
    }
    Ok(results)
}

fn validate_closure(
    descriptors: &[Descriptor],
    members: &BTreeMap<String, VerifiedMember>,
    expected: &[ExpectedResult],
) -> Result<(), BundleError> {
    if descriptors.len() != members.len()
        || !members.contains_key(PROFILE_PATH)
        || !members.contains_key(TRUST_POLICY_PATH)
    {
        return Err(BundleError::ClosureIncomplete);
    }
    for descriptor in descriptors {
        let member = members
            .get(&descriptor.path)
            .ok_or(BundleError::ClosureIncomplete)?;
        if descriptor.size != member.bytes.len() as u64
            || descriptor.digest != member.digest
            || descriptor.role != member.role
        {
            return Err(BundleError::DigestMismatch);
        }
    }
    for result in expected {
        let member = members
            .get(&result.path)
            .ok_or(BundleError::ClosureIncomplete)?;
        if member.digest != result.digest {
            return Err(BundleError::DigestMismatch);
        }
    }
    Ok(())
}

fn validated_path(path: &str) -> Result<String, BundleError> {
    if path.is_empty()
        || path.len() > MAX_PATH_BYTES
        || !path.is_ascii()
        || path.starts_with('/')
        || path.ends_with('/')
        || path
            .split('/')
            .any(|segment| segment.is_empty() || segment == "." || segment == "..")
    {
        Err(BundleError::FieldOutOfBounds)
    } else {
        Ok(path.to_owned())
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::io::{Cursor, Error, Read, Seek, SeekFrom};

    use super::*;

    type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

    struct FailingArchive {
        inner: Cursor<Vec<u8>>,
        seek_calls: usize,
        fail_seek_at: Option<usize>,
        fail_read: bool,
    }

    impl FailingArchive {
        fn new(bytes: Vec<u8>, fail_seek_at: Option<usize>, fail_read: bool) -> Self {
            Self {
                inner: Cursor::new(bytes),
                seek_calls: 0,
                fail_seek_at,
                fail_read,
            }
        }
    }

    impl Read for FailingArchive {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            if self.fail_read {
                Err(Error::other("injected read failure"))
            } else {
                self.inner.read(buffer)
            }
        }
    }

    impl Seek for FailingArchive {
        fn seek(&mut self, position: SeekFrom) -> std::io::Result<u64> {
            let call = self.seek_calls;
            self.seek_calls += 1;
            if self.fail_seek_at == Some(call) {
                Err(Error::other("injected seek failure"))
            } else {
                self.inner.seek(position)
            }
        }
    }

    fn archive_fields(
        manifest: Value,
        members: Value,
        signer_key: Value,
        signature: Value,
        trailing: bool,
    ) -> TestResult<Vec<u8>> {
        let value = Value::Array(vec![manifest, members, signer_key, signature]);
        let mut bytes = Vec::new();
        ciborium::into_writer(&value, &mut bytes)?;
        if trailing {
            bytes.push(0);
        }
        Ok(bytes)
    }

    fn archive(members: Vec<Value>, trailing: bool) -> TestResult<Vec<u8>> {
        archive_fields(
            Value::Null,
            Value::Array(members),
            Value::Bytes(vec![1; 32]),
            Value::Bytes(vec![2; 64]),
            trailing,
        )
    }

    fn archive_member(path: Value, bytes: Value, role: Value) -> Value {
        Value::Array(vec![path, bytes, role])
    }

    fn member(path: &str, role: u8) -> Value {
        archive_member(
            Value::Text(path.to_owned()),
            Value::Bytes(vec![1]),
            Value::Integer(role.into()),
        )
    }

    #[test]
    fn retained_reader_verifies_valid_archives_and_rejects_signed_attacks() -> TestResult {
        let corpus = crate::selector_test_support::corpus()?;
        let request = EvaluationRequest::from_canonical_cbor(&corpus.request)?;
        let preflight = preflight_signed_bundle_reader(
            &mut Cursor::new(&corpus.archive),
            &corpus.trust_policy,
            &crate::selector_test_support::trust_policy_operator()?,
            &request,
        )?;
        assert!(!preflight.profile_bytes().is_empty());
        let verified = verify_signed_bundle_reader(
            &mut Cursor::new(&corpus.archive),
            &corpus.trust_policy,
            &crate::selector_test_support::trust_policy_operator()?,
            &request,
        )?;
        assert_eq!(verified.archive_digest, request.fixture_bundle_digest);

        let mut foreign_request = request;
        foreign_request.fixture_bundle_digest = [99; 32];
        assert!(preflight_signed_bundle_reader(
            &mut Cursor::new(&corpus.archive),
            &corpus.trust_policy,
            &crate::selector_test_support::trust_policy_operator()?,
            &foreign_request,
        )
        .is_err());

        let secret = crate::selector_test_support::corpus_with_secret(
            b"-----BEGIN PRIVATE KEY-----\nvalue\n-----END PRIVATE KEY-----",
        )?;
        let request = EvaluationRequest::from_canonical_cbor(&secret.request)?;
        assert_eq!(
            verify_signed_bundle_reader(
                &mut Cursor::new(&secret.archive),
                &secret.trust_policy,
                &crate::selector_test_support::trust_policy_operator()?,
                &request,
            ),
            Err(BundleError::ProhibitedMaterial)
        );

        let invalid = crate::selector_test_support::corpus_with_bundle_mutation(
            crate::selector_test_support::BundleMutation::Signature,
        )?;
        let request = EvaluationRequest::from_canonical_cbor(&invalid.request)?;
        assert!(verify_signed_bundle_reader(
            &mut Cursor::new(&invalid.archive),
            &invalid.trust_policy,
            &crate::selector_test_support::trust_policy_operator()?,
            &request,
        )
        .is_err());
        Ok(())
    }

    #[test]
    fn canonical_archive_reader_covers_each_supported_major_type_and_width() {
        for bytes in [
            vec![0x00],
            vec![0x18, 0x18],
            vec![0x19, 0x01, 0x00],
            vec![0x1a, 0x00, 0x01, 0x00, 0x00],
            vec![0x1b, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00],
            vec![0x41, b'x'],
            vec![0x61, b'x'],
            vec![0x81, 0x00],
            vec![0xf4],
            vec![0xf5],
            vec![0xf6],
        ] {
            assert_eq!(verify_canonical_archive(&mut Cursor::new(bytes)), Ok(()));
        }
    }

    #[test]
    fn canonical_archive_reader_rejects_depth_bounds_noncanonical_widths_and_trailing_data() {
        assert_eq!(
            verify_canonical_item(&mut Cursor::new(vec![0]), 33),
            Err(BundleError::FieldOutOfBounds)
        );
        for bytes in [
            vec![0xa0],
            vec![0x9f],
            vec![0x18, 23],
            vec![0x19, 0, 255],
            vec![0x1a, 0, 0, 255, 255],
            vec![0x1b, 0, 0, 0, 0, 255, 255, 255, 255],
            vec![0x9a, 0x00, 0x01, 0x00, 0x01],
        ] {
            assert!(verify_canonical_archive(&mut Cursor::new(bytes)).is_err());
        }
        assert_eq!(
            verify_canonical_archive(&mut Cursor::new(vec![0, 0])),
            Err(BundleError::InvalidEncoding)
        );
    }

    #[test]
    fn authenticated_reader_rejects_empty_and_digest_substituted_archives() {
        assert_eq!(
            authenticate_reader(&mut Cursor::new(Vec::<u8>::new()), [0; 32]),
            Err(BundleError::FieldOutOfBounds)
        );
        let mut cursor = Cursor::new(vec![0]);
        assert_eq!(
            authenticate_reader(&mut cursor, [0; 32]),
            Err(BundleError::DigestMismatch)
        );
        let mut bytes = Cursor::new(vec![1, 2, 3]);
        assert_eq!(drain_exact(&mut bytes, 3), Ok(()));
        assert_eq!(
            drain_exact(&mut bytes, 1),
            Err(BundleError::SnapshotUnavailable)
        );

        let valid = vec![0];
        let digest = *blake3::hash(&valid).as_bytes();
        assert_eq!(authenticate_reader(&mut Cursor::new(valid), digest), Ok(1));

        let invalid = vec![0xa0];
        let digest = *blake3::hash(&invalid).as_bytes();
        assert_eq!(
            authenticate_reader(&mut Cursor::new(invalid), digest),
            Err(BundleError::InvalidEncoding)
        );

        let digest = *blake3::hash(&[0]).as_bytes();
        for seek in 0..=3 {
            assert_eq!(
                authenticate_reader(&mut FailingArchive::new(vec![0], Some(seek), false), digest,),
                Err(BundleError::SnapshotUnavailable)
            );
        }
        assert_eq!(
            authenticate_reader(&mut FailingArchive::new(vec![0], None, true), digest),
            Err(BundleError::SnapshotUnavailable)
        );
    }

    #[test]
    fn verified_member_reader_rejects_cardinality_order_role_and_trailing_bytes(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let mut not_an_archive = Vec::new();
        ciborium::into_writer(&Value::Null, &mut not_an_archive)?;
        for bytes in [
            not_an_archive,
            archive(Vec::new(), false)?,
            archive(vec![member("a", 20)], false)?,
            archive(vec![member("b", 1), member("a", 1)], false)?,
            archive(vec![member("a", 1)], true)?,
            archive_fields(
                Value::Null,
                Value::Null,
                Value::Bytes(vec![1; 32]),
                Value::Bytes(vec![2; 64]),
                false,
            )?,
            archive_fields(
                Value::Map(Vec::new()),
                Value::Array(vec![member("a", 1)]),
                Value::Bytes(vec![1; 32]),
                Value::Bytes(vec![2; 64]),
                false,
            )?,
            archive(vec![Value::Null], false)?,
            archive(
                vec![archive_member(
                    Value::Integer(1_u8.into()),
                    Value::Bytes(vec![1]),
                    Value::Integer(1_u8.into()),
                )],
                false,
            )?,
            archive(vec![member("/unsafe", 1)], false)?,
            archive(
                vec![archive_member(
                    Value::Text("a".to_owned()),
                    Value::Integer(1_u8.into()),
                    Value::Integer(1_u8.into()),
                )],
                false,
            )?,
            archive(
                vec![archive_member(
                    Value::Text("a".to_owned()),
                    Value::Bytes(vec![1]),
                    Value::Integer((-1_i8).into()),
                )],
                false,
            )?,
            archive(
                vec![archive_member(
                    Value::Text("a".to_owned()),
                    Value::Bytes(vec![1]),
                    Value::Integer(256_u16.into()),
                )],
                false,
            )?,
            archive_fields(
                Value::Null,
                Value::Array(vec![member("a", 1)]),
                Value::Null,
                Value::Bytes(vec![2; 64]),
                false,
            )?,
            archive_fields(
                Value::Null,
                Value::Array(vec![member("a", 1)]),
                Value::Bytes(vec![1; 32]),
                Value::Bytes(vec![2; 63]),
                false,
            )?,
        ] {
            let length = bytes.len() as u64;
            assert!(read_verified_members(&mut Cursor::new(bytes), length).is_err());
        }
        Ok(())
    }

    #[test]
    fn member_paths_reject_every_ambiguous_or_unsafe_shape() {
        let oversized = "a".repeat(MAX_PATH_BYTES + 1);
        for path in [
            "",
            oversized.as_str(),
            "café",
            "/absolute",
            "trailing/",
            "double//segment",
            "dot/./segment",
            "parent/../segment",
        ] {
            assert_eq!(validated_path(path), Err(BundleError::FieldOutOfBounds));
        }
        assert_eq!(validated_path("safe/member"), Ok("safe/member".to_owned()));
    }
}

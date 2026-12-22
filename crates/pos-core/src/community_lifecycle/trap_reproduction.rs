//! Trap coordinate, its salted commitment and the reproduction lookup port.
//!
//! A decoded coordinate or a finding grants nothing by itself: the admitting
//! owner still re-executes the retained input before it records anything.

use super::failure::{read_trap, trap_code};
use super::{
    read_hash, read_head, CheckpointHighWaterV1, CommunityLifecycleErrorV1 as Error,
    ComponentTrapClassV1, Result, TrapPublicationPinV1,
};
use crate::{encode_hash, encode_head, CborCursor, Hash};
use zeroize::Zeroizing;

/// Exact length of every canonical coordinate encoding.
pub const TRAP_COORDINATE_BYTES_V1: usize = 106;

const DRIVE_EXPORT_CODE: u64 = 0;

/// The closed set of host architectures a trap coordinate can name.
///
/// A new architecture is a change to this set, never an open code.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum HostArchitectureV1 {
    /// Code 0.
    X86_64 = 0,
    /// Code 1.
    Aarch64 = 1,
}

impl HostArchitectureV1 {
    /// The stable wire code.
    #[must_use]
    pub const fn code(self) -> u8 {
        self as u8
    }

    /// The architecture with this wire code.
    ///
    /// # Errors
    /// Returns `InvalidEncoding` for any code outside the closed set.
    pub const fn from_code(code: u64) -> Result<Self> {
        match code {
            0 => Ok(Self::X86_64),
            1 => Ok(Self::Aarch64),
            _ => Err(Error::InvalidEncoding),
        }
    }
}

/// Untrusted coordinate fields. The export is always `drive`.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct TrapCoordinateInputV1 {
    /// Release of the trapping implementation.
    pub release_digest: Hash,
    /// Mode-free execution profile digest.
    pub execution_profile_digest: Hash,
    /// Architecture of the host that ran the trapped pass.
    pub host_architecture: HostArchitectureV1,
    /// CIN1 digest of the trapped invocation.
    pub prepared_invocation_digest: Hash,
    /// Canonical trap class.
    pub trap_class: ComponentTrapClassV1,
}

/// The exact identity of one trap.
///
/// Owner-internal only: outside the owner's encrypted records it appears
/// solely as its salted commitment.
// No Debug/Serde implementation: the invocation digest is potentially personal.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct TrapCoordinateV1(TrapCoordinateInputV1);

impl TrapCoordinateV1 {
    /// Check that every digest is present.
    ///
    /// # Errors
    /// Returns `InvalidBinding` for a zero digest.
    pub fn new(input: TrapCoordinateInputV1) -> Result<Self> {
        if [
            input.release_digest,
            input.execution_profile_digest,
            input.prepared_invocation_digest,
        ]
        .contains(&Hash::zero())
        {
            Err(Error::InvalidBinding)
        } else {
            Ok(Self(input))
        }
    }

    /// Borrow the structural fields without authenticating them.
    #[must_use]
    pub const fn as_input(&self) -> &TrapCoordinateInputV1 {
        &self.0
    }

    /// Encode the exact six-element array, without a tag or magic.
    #[must_use]
    pub fn to_canonical_cbor(&self) -> Zeroizing<Vec<u8>> {
        let input = self.as_input();
        let mut out = Zeroizing::new(Vec::with_capacity(TRAP_COORDINATE_BYTES_V1));
        encode_head(&mut out, 4, 6);
        encode_hash(&mut out, input.release_digest);
        encode_hash(&mut out, input.execution_profile_digest);
        encode_head(&mut out, 0, u64::from(input.host_architecture.code()));
        encode_hash(&mut out, input.prepared_invocation_digest);
        encode_head(&mut out, 0, DRIVE_EXPORT_CODE);
        encode_head(&mut out, 0, u64::from(trap_code(input.trap_class)));
        out
    }

    /// Decode one whole preferred coordinate.
    ///
    /// # Errors
    /// Rejects malformed, nonpreferred or trailing bytes, any length other
    /// than 106, unknown codes and zero digests.
    pub fn from_canonical_cbor(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != TRAP_COORDINATE_BYTES_V1 {
            return Err(Error::InvalidEncoding);
        }
        let mut cursor = CborCursor::new(bytes);
        cursor.fixed(&[0x86])?;
        let release_digest = read_hash(&mut cursor)?;
        let execution_profile_digest = read_hash(&mut cursor)?;
        let host_architecture = HostArchitectureV1::from_code(read_head(&mut cursor, 0)?)?;
        let prepared_invocation_digest = read_hash(&mut cursor)?;
        if read_head(&mut cursor, 0)? != DRIVE_EXPORT_CODE {
            return Err(Error::InvalidEncoding);
        }
        // Every field above is fixed width, so the length check already
        // excludes trailing bytes.
        let trap_class = read_trap(&mut cursor)?;
        Self::new(TrapCoordinateInputV1 {
            release_digest,
            execution_profile_digest,
            host_architecture,
            prepared_invocation_digest,
            trap_class,
        })
    }
}

/// The salted commitment that stands for a coordinate outside the owner store.
///
/// It is BLAKE3 keyed with the per-trap salt, so it cannot be tested against a
/// guessed input once the salt is destroyed.
#[must_use]
pub fn trap_coordinate_commitment_v1(coordinate: &TrapCoordinateV1, salt: &[u8; 32]) -> Hash {
    let mut hasher = Zeroizing::new(blake3::Hasher::new_keyed(salt));
    hasher.update(b"PiglorOS.TrapCoordinateCommitment.v1\0");
    hasher.update(&coordinate.to_canonical_cbor());
    Hash::from_bytes(*hasher.finalize().as_bytes())
}

/// The CFI1 being adjudicated, as its record digest.
pub type Cfi1Digest = Hash;

/// The owner-held trust a lookup is checked against.
///
/// It crosses the port as bytes and digests; the adapter parses them.
pub struct LookupTrustV1<'a> {
    /// The owner-local publication pin.
    pub pin: &'a TrapPublicationPinV1,
    /// The highest checkpoint seen, absent before it is first raised.
    pub high_water: Option<&'a CheckpointHighWaterV1>,
    /// The offline owner operator's Ed25519 public key.
    pub operator_public_key: [u8; 32],
    /// Epoch of the pinned owner-local trust policy anchor.
    pub anchor_epoch: u64,
    /// BLAKE3 of the pinned anchor policy's exact bytes.
    pub anchor_policy_digest: Hash,
    /// Exact bytes of the host's current admitted trust policy snapshot.
    pub current_trust_snapshot: &'a [u8],
    /// Trusted UTC second.
    pub trusted_utc_second: i64,
}

/// The attestation check that refused a candidate, in verification order.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum AttestationStepV1 {
    /// Code 0: the bounded envelope parse.
    BoundedParse = 0,
    /// Code 1: the envelope payload type.
    PayloadType = 1,
    /// Code 2: admission of the signing key.
    KeyAdmission = 2,
    /// Code 3: the signature.
    Signature = 3,
    /// Code 4: the Statement and predicate shape.
    StatementShape = 4,
    /// Code 5: a subject digest.
    SubjectDigest = 5,
    /// Code 6: the strict decode of the embedded result.
    EmbeddedResult = 6,
    /// Code 7: the binding of a subject to its result field.
    SubjectBinding = 7,
    /// Code 8: a predicate copy.
    PredicateMismatch = 8,
}

impl AttestationStepV1 {
    /// The diagnostic code, never stored.
    #[must_use]
    pub const fn code(self) -> u8 {
        self as u8
    }
}

/// The first result field that differs from the coordinate.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum TrapMatchFieldV1 {
    /// Code 0: the coordinate commitment.
    Commitment = 0,
    /// Code 1: the release digest.
    Release = 1,
    /// Code 2: the execution profile digest.
    Profile = 2,
    /// Code 3: the host architecture.
    Architecture = 3,
    /// Code 4: the export.
    Export = 4,
    /// Code 5: the trap class.
    TrapClass = 5,
    /// Code 6: the result does not claim a reproduction.
    NotReproduced = 6,
    /// Code 7: the order of the two modes.
    ModeOrder = 7,
    /// Code 8: a mode did not trap with the class.
    ModeOutcome = 8,
}

impl TrapMatchFieldV1 {
    /// The diagnostic code, never stored.
    #[must_use]
    pub const fn code(self) -> u8 {
        self as u8
    }
}

/// What revoked the evidence, in the order it is checked.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum TrapRevocationBasisV1 {
    /// Code 0: the release artifact.
    ReleaseArtifact = 0,
    /// Code 1: the release publisher key.
    ReleasePublisherKey = 1,
    /// Code 2: an operator denial of the release.
    ReleaseOperatorDenial = 2,
    /// Code 3: the attestation signer key.
    SignerKey = 3,
    /// Code 4: the evaluator release.
    EvaluatorRelease = 4,
    /// Code 5: the subject adapter.
    SubjectAdapter = 5,
}

impl TrapRevocationBasisV1 {
    /// The diagnostic code, never stored.
    #[must_use]
    pub const fn code(self) -> u8 {
        self as u8
    }
}

/// The closed reason a lookup found no admissible reproduction.
///
/// It carries no inner error, so the reported reason is deterministic.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TrapLookupMissV1 {
    /// The coordinate is not usable.
    InvalidCoordinate,
    /// The publication store cannot be read.
    StoreUnavailable,
    /// The checkpoint chain does not verify.
    CheckpointInvalid,
    /// The newest checkpoint is past its validity.
    CheckpointExpired,
    /// The chain does not extend the owner pin.
    NotExtendingPin,
    /// The chain is below the highest checkpoint seen.
    CheckpointRolledBack,
    /// No result is indexed for the commitment.
    NoEvidence,
    /// Results exist but the checkpoint covers none.
    NotCheckpointed,
    /// A required object is missing.
    ObjectMissing,
    /// A required object does not match its digest.
    ObjectDigestMismatch,
    /// A required object was removed.
    ObjectRemoved,
    /// The attestation did not verify.
    AttestationInvalid(AttestationStepV1),
    /// The evaluator release did not verify.
    EvaluatorReleaseInvalid,
    /// The evaluator protocol is below the trust policy minimum.
    EvaluatorProtocolTooOld,
    /// The result names another evaluator protocol than the release.
    EvaluatorProtocolMismatch,
    /// The result differs from the coordinate.
    Mismatch(TrapMatchFieldV1),
    /// The evidence is revoked.
    Revoked(TrapRevocationBasisV1),
    /// The attestation was withdrawn.
    Withdrawn,
    /// The limitations text is not the shipped one.
    LimitationsMismatch,
}

impl TrapLookupMissV1 {
    /// The diagnostic code, never stored.
    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            Self::InvalidCoordinate => 0,
            Self::StoreUnavailable => 1,
            Self::CheckpointInvalid => 2,
            Self::CheckpointExpired => 3,
            Self::NotExtendingPin => 4,
            Self::CheckpointRolledBack => 5,
            Self::NoEvidence => 6,
            Self::NotCheckpointed => 7,
            Self::ObjectMissing => 8,
            Self::ObjectDigestMismatch => 9,
            Self::ObjectRemoved => 10,
            Self::AttestationInvalid(_) => 11,
            Self::EvaluatorReleaseInvalid => 12,
            Self::EvaluatorProtocolTooOld => 13,
            Self::EvaluatorProtocolMismatch => 14,
            Self::Mismatch(_) => 15,
            Self::Revoked(_) => 16,
            Self::Withdrawn => 17,
            Self::LimitationsMismatch => 18,
        }
    }
}

/// The result of one lookup. A miss never fails a pass.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TrapReproductionFindingV1 {
    /// An exact, verified reproduction is published.
    Reproduced {
        /// The attestation envelope.
        attestation_digest: Hash,
        /// The reproduction result it embeds.
        result_digest: Hash,
        /// Sequence of the covering checkpoint.
        checkpoint_sequence: u64,
        /// Digest of the covering checkpoint.
        checkpoint_digest: Hash,
    },
    /// No admissible reproduction, with the deterministic reason.
    Unverified(TrapLookupMissV1),
}

/// Looks up published reproduction evidence for one trap.
pub trait TrapReproductionLookupPortV1 {
    /// Find evidence for exactly this coordinate under the owner's trust.
    fn lookup(
        &self,
        coordinate: &TrapCoordinateV1,
        salt: &[u8; 32],
        failure: Cfi1Digest,
        trust: &LookupTrustV1<'_>,
    ) -> TrapReproductionFindingV1;
}

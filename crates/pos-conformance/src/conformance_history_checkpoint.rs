//! The CHC1 signed checkpoint of the publication store's history.
//!
//! A CHC1 record is the exact deterministic-CBOR array
//!
//! ```text
//! [ "CHC1", 1, store_id, store_nonce, sequence, previous_checkpoint_digest / null,
//!   manifest_root / null, current_trust_policy_object, trust_snapshot_object,
//!   issued_at, offline_valid_through, record_digest ]
//! ```
//!
//! It is the payload of one DSSE envelope signed by a `ConformanceHistorySigning` key that the
//! trust admission holds as a history-signing root. The previous checkpoint digest is the BLAKE3
//! digest of that checkpoint's exact envelope bytes, and is null only at sequence 1. The two
//! trust objects are the BLAKE3 digests of the CTP1 policy and of the TPS1 snapshot it binds.
//! Times are exact `YYYY-MM-DDTHH:MM:SSZ` UTC text and the window is at most 90 days.
//!
//! One envelope is signed and verified here. The store, the walk over earlier checkpoints, the
//! pinned `store_id` and `store_nonce` and the manifest belong to the caller.

use crate::conformance_trust_admission::{
    ConformanceKeyRefusalV1, ConformanceTrustAdmissionPortV1, ConformanceTrustAdmissionV1,
    ConformanceTrustRoleV1,
};
use crate::conformance_trust_policy::ConformanceTrustPolicyV1;
use crate::{ConformanceGovernanceErrorV1, GovernanceEncoder, GovernanceRecordV1};
use ciborium::value::Value;
use ed25519_dalek::VerifyingKey;
use pos_core::{KeyIdentityV1, KeyRegistryErrorV1, KeyRegistrySigningPortV1, KeyRoleV1};
use pos_crypto::dsse::{DsseEnvelopeV1, DsseParseErrorV1, DsseSignatureErrorV1};
use pos_crypto::key_roles::{sign_dsse_for_registered_role, SigningKeyMaterial};

/// Magic of the CHC1 history checkpoint record.
pub const CONFORMANCE_HISTORY_CHECKPOINT_MAGIC_V1: &str = "CHC1";
/// The DSSE `payloadType` of a history checkpoint envelope.
pub const HISTORY_CHECKPOINT_PAYLOAD_TYPE_V1: &str =
    "application/vnd.pigloros.conformance.history-checkpoint.v1+cbor";
/// Largest history checkpoint envelope (64 KiB, inclusive).
pub const MAX_HISTORY_CHECKPOINT_BYTES_V1: usize = 64 * 1024;
/// Longest time from `issued_at` to `offline_valid_through`: 90 days.
pub const MAX_HISTORY_CHECKPOINT_VALIDITY_SECONDS_V1: i64 = 90 * SECONDS_PER_DAY;

const SECONDS_PER_DAY: i64 = 86_400;

/// One CHC1 history checkpoint record.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConformanceHistoryCheckpointV1 {
    pub store_id: String,
    pub store_nonce: [u8; 32],
    /// 1 at genesis, then one more for each checkpoint.
    pub sequence: u64,
    /// BLAKE3 of the previous checkpoint's envelope bytes; `None` only at sequence 1.
    pub previous_checkpoint_digest: Option<[u8; 32]>,
    /// The root of the store manifest; `None` when the manifest is empty.
    pub manifest_root: Option<[u8; 32]>,
    pub current_trust_policy_object: [u8; 32],
    pub trust_snapshot_object: [u8; 32],
    pub issued_at: String,
    pub offline_valid_through: String,
    pub record_digest: [u8; 32],
}

impl ConformanceHistoryCheckpointV1 {
    /// The record digest recomputed over every field before it.
    #[must_use]
    pub fn computed_record_digest(&self) -> [u8; 32] {
        crate::governance_record_digest(self)
    }

    /// Validate every field rule, the validity window and the record digest.
    ///
    /// # Errors
    /// Returns the closed error of the first violation.
    pub fn validate(&self) -> Result<(), ConformanceGovernanceErrorV1> {
        crate::governance_validate(self)
    }

    /// Encode the checkpoint as its canonical CHC1 bytes.
    ///
    /// # Errors
    /// Returns the validation error when the record is invalid.
    pub fn to_canonical_cbor(&self) -> Result<Vec<u8>, ConformanceGovernanceErrorV1> {
        crate::governance_encode(self)
    }

    /// Decode and validate exact canonical CHC1 bytes.
    ///
    /// # Errors
    /// Returns the closed error for oversized, malformed, non-canonical or invalid records.
    pub fn from_canonical_cbor(bytes: &[u8]) -> Result<Self, ConformanceGovernanceErrorV1> {
        crate::governance_decode(bytes)
    }
}

impl GovernanceRecordV1 for ConformanceHistoryCheckpointV1 {
    const MAGIC: &'static str = CONFORMANCE_HISTORY_CHECKPOINT_MAGIC_V1;
    const DOMAIN: &'static [u8] = b"PiglorOS.ConformanceHistoryCheckpoint.v1";
    const BODY_FIELDS: u64 = 9;

    fn encode_body(&self, encoder: &mut GovernanceEncoder) {
        encoder.text(&self.store_id);
        encoder.bytes(&self.store_nonce);
        encoder.uint(self.sequence);
        for digest in [self.previous_checkpoint_digest, self.manifest_root] {
            encoder.optional(digest, |item, digest| item.bytes(&digest));
        }
        encoder.bytes(&self.current_trust_policy_object);
        encoder.bytes(&self.trust_snapshot_object);
        encoder.text(&self.issued_at);
        encoder.text(&self.offline_valid_through);
    }

    fn decode_body(
        body: Vec<Value>,
        record_digest: [u8; 32],
    ) -> Result<Self, ConformanceGovernanceErrorV1> {
        let [store_id, store_nonce, sequence, previous, root, policy, snapshot, issued, until] =
            crate::governance_fields::<9>(body)?;
        let optional = |value| crate::governance_optional(value, crate::governance_fixed);
        Ok(Self {
            store_id: crate::governance_text(store_id)?,
            store_nonce: crate::governance_fixed(store_nonce)?,
            sequence: crate::governance_uint(&sequence)?,
            previous_checkpoint_digest: optional(previous)?,
            manifest_root: optional(root)?,
            current_trust_policy_object: crate::governance_fixed(policy)?,
            trust_snapshot_object: crate::governance_fixed(snapshot)?,
            issued_at: crate::governance_text(issued)?,
            offline_valid_through: crate::governance_text(until)?,
            record_digest,
        })
    }

    fn stored_record_digest(&self) -> [u8; 32] {
        self.record_digest
    }

    fn check(&self) -> Result<(), ConformanceGovernanceErrorV1> {
        if crate::governance_identifier(&self.store_id)
            && self.sequence != 0
            && (self.sequence == 1) == self.previous_checkpoint_digest.is_none()
            && is_window(&self.issued_at, &self.offline_valid_through)
        {
            Ok(())
        } else {
            Err(ConformanceGovernanceErrorV1::FieldOutOfBounds)
        }
    }
}

/// Why a history checkpoint was not signed or not accepted.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum ConformanceHistoryCheckpointErrorV1 {
    /// The envelope is oversized or not one canonical single-signature envelope.
    #[error("history checkpoint envelope is invalid: {0}")]
    Envelope(DsseParseErrorV1),
    /// The `payloadType` is not [`HISTORY_CHECKPOINT_PAYLOAD_TYPE_V1`].
    #[error("history checkpoint payloadType is wrong")]
    PayloadType,
    /// The record is not a valid canonical CHC1 record.
    #[error("history checkpoint record is invalid: {0}")]
    Record(ConformanceGovernanceErrorV1),
    /// The named CTP1 policy is not on the chain of the trust admission.
    #[error("history checkpoint trust policy is not on the trust chain")]
    TrustPolicyNotOnChain,
    /// The named TPS1 snapshot is not the one the named CTP1 policy binds.
    #[error("history checkpoint trust snapshot is not the one its trust policy binds")]
    SnapshotBinding,
    /// The key is not admitted for history signing.
    #[error("history checkpoint signer was not admitted: {0:?}")]
    SignerNotAdmitted(ConformanceKeyRefusalV1),
    /// The signature does not verify with the admitted key.
    #[error("history checkpoint signature refused: {0}")]
    Signature(DsseSignatureErrorV1),
    /// The revocation set cannot be read for the checkpoint digest.
    #[error("history checkpoint revocation could not be checked: {0:?}")]
    RevocationLookup(ConformanceKeyRefusalV1),
    /// The current revocation set lists the checkpoint.
    #[error("history checkpoint is revoked")]
    Revoked,
    /// The checkpoint stays valid for longer than its CTP1 policy.
    #[error("history checkpoint outlives its trust policy")]
    BeyondTrustPolicy,
    /// Reader mode: the checkpoint was issued after the trusted second.
    #[error("history checkpoint was issued in the future")]
    IssuedInFuture,
    /// Reader mode: the checkpoint is past `offline_valid_through`.
    #[error("history checkpoint is stale")]
    Stale,
    /// Signing: the validity window of the new checkpoint breaks a rule.
    #[error("history checkpoint validity window is refused")]
    Validity,
    /// Signing: the identity or the key registry refused.
    #[error("history checkpoint signing was refused: {0}")]
    Signing(KeyRegistryErrorV1),
}

type Error = ConformanceHistoryCheckpointErrorV1;

/// Whether the checkpoint is read as current state or built upon by a writer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConformanceHistoryReadModeV1 {
    /// The checkpoint must be current at the trusted second.
    Reader,
    /// An expired checkpoint is accepted, so that it can be renewed.
    Writer,
}

/// A checkpoint together with the envelope bytes that carry it.
///
/// Only [`sign_history_checkpoint_v1`] and [`verify_history_checkpoint_v1`] make one.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConformanceSignedHistoryCheckpointV1 {
    checkpoint: ConformanceHistoryCheckpointV1,
    envelope: Vec<u8>,
}

impl ConformanceSignedHistoryCheckpointV1 {
    /// The checkpoint record.
    #[must_use]
    pub const fn checkpoint(&self) -> &ConformanceHistoryCheckpointV1 {
        &self.checkpoint
    }

    /// The canonical envelope bytes.
    #[must_use]
    pub const fn envelope(&self) -> &[u8] {
        self.envelope.as_slice()
    }

    /// BLAKE3 of the envelope bytes: the digest the next checkpoint and an anchor name.
    #[must_use]
    pub fn digest(&self) -> [u8; 32] {
        *blake3::hash(&self.envelope).as_bytes()
    }
}

/// What a new checkpoint follows.
#[derive(Clone, Copy, Debug)]
pub enum ConformanceHistoryPredecessorV1<'a> {
    /// The store has no checkpoint yet; the new one has sequence 1.
    Genesis {
        store_id: &'a str,
        store_nonce: [u8; 32],
    },
    /// The new checkpoint keeps the store of this one and has the next sequence.
    After(&'a ConformanceSignedHistoryCheckpointV1),
}

/// What the caller chooses for a new checkpoint.
#[derive(Clone, Copy, Debug)]
pub struct ConformanceHistoryCheckpointRequestV1<'a> {
    pub predecessor: ConformanceHistoryPredecessorV1<'a>,
    pub manifest_root: Option<[u8; 32]>,
    pub offline_valid_through: &'a str,
}

/// The registered key that signs a checkpoint.
pub struct HistorySignerV1<'a, R: KeyRegistrySigningPortV1> {
    pub registry: &'a mut R,
    pub key: &'a SigningKeyMaterial,
    /// Must have the role [`KeyRoleV1::ConformanceHistorySigning`].
    pub identity: KeyIdentityV1,
}

/// Sign the checkpoint of `request`, issued at `trusted_second` under the current policy of
/// `admission`.
///
/// The signer is admitted and every rule is checked before anything is signed. The admission
/// must still stand at `trusted_second`, and a predecessor must pass
/// [`verify_history_checkpoint_v1`] against it in writer mode.
///
/// # Errors
/// Returns [`ConformanceHistoryCheckpointErrorV1::Signing`] for an identity of another role or a
/// refusing registry, `SignerNotAdmitted` for a key that is not a history root or an admission
/// that does not stand, `Validity` for a window that breaks a rule, `Record` for an invalid
/// `store_id` or an exhausted sequence, and the error of [`verify_history_checkpoint_v1`] for a
/// predecessor it refuses.
pub fn sign_history_checkpoint_v1<R: KeyRegistrySigningPortV1>(
    request: ConformanceHistoryCheckpointRequestV1<'_>,
    admission: &ConformanceTrustAdmissionV1<'_>,
    trusted_second: i64,
    signer: &mut HistorySignerV1<'_, R>,
) -> Result<ConformanceSignedHistoryCheckpointV1, Error> {
    admit_signer(admission, trusted_second, signer.identity, signer.key)?;
    let link = link(request.predecessor, admission, trusted_second)?;
    let issued_at = utc_instant(trusted_second);
    check_validity(&request, admission, &issued_at)?;
    let checkpoint = next_checkpoint(&request, admission, link, issued_at);
    let payload = checkpoint.to_canonical_cbor().map_err(Error::Record)?;
    sign_dsse_for_registered_role(
        signer.registry,
        signer.key,
        signer.identity,
        HISTORY_CHECKPOINT_PAYLOAD_TYPE_V1,
        payload,
    )
    .map(|envelope| ConformanceSignedHistoryCheckpointV1 {
        checkpoint,
        envelope: envelope.to_canonical_json(),
    })
    .map_err(Error::Signing)
}

fn admit_signer(
    admission: &ConformanceTrustAdmissionV1<'_>,
    trusted_second: i64,
    identity: KeyIdentityV1,
    key: &SigningKeyMaterial,
) -> Result<(), Error> {
    if identity.role != KeyRoleV1::ConformanceHistorySigning {
        return Err(Error::Signing(KeyRegistryErrorV1::SigningPurposeMismatch));
    }
    let key_id = *blake3::hash(key.public_verification_key().as_bytes()).as_bytes();
    history_key(admission, trusted_second, &key_id).map(drop)
}

/// The admitted history-signing key, under a chain that stands at `trusted_second`.
fn history_key(
    admission: &ConformanceTrustAdmissionV1<'_>,
    trusted_second: i64,
    key_id: &[u8; 32],
) -> Result<VerifyingKey, Error> {
    admission
        .check_standing_at(trusted_second)
        .and_then(|()| admission.admit_key(ConformanceTrustRoleV1::HistorySigning, key_id))
        .map_err(Error::SignerNotAdmitted)
}

/// The window rules of a new checkpoint against its predecessor and the current policy.
fn check_validity(
    request: &ConformanceHistoryCheckpointRequestV1<'_>,
    admission: &ConformanceTrustAdmissionV1<'_>,
    issued_at: &str,
) -> Result<(), Error> {
    let until = request.offline_valid_through;
    // The fixed-width instants order as their text.
    let not_before_predecessor = match request.predecessor {
        ConformanceHistoryPredecessorV1::Genesis { .. } => true,
        ConformanceHistoryPredecessorV1::After(previous) => {
            previous.checkpoint.issued_at.as_str() <= issued_at
        }
    };
    if is_window(issued_at, until)
        && until <= admission.policy().offline_valid_through.as_str()
        && not_before_predecessor
    {
        Ok(())
    } else {
        Err(Error::Validity)
    }
}

fn next_checkpoint(
    request: &ConformanceHistoryCheckpointRequestV1<'_>,
    admission: &ConformanceTrustAdmissionV1<'_>,
    (store_id, store_nonce, sequence, previous): Link,
    issued_at: String,
) -> ConformanceHistoryCheckpointV1 {
    let mut checkpoint = ConformanceHistoryCheckpointV1 {
        store_id,
        store_nonce,
        sequence,
        previous_checkpoint_digest: previous,
        manifest_root: request.manifest_root,
        current_trust_policy_object: admission.policy_digest(),
        trust_snapshot_object: admission.policy().trust_policy_snapshot_digest,
        issued_at,
        offline_valid_through: request.offline_valid_through.to_owned(),
        record_digest: [0; 32],
    };
    checkpoint.record_digest = checkpoint.computed_record_digest();
    checkpoint
}

/// The store id, nonce, sequence and previous digest that follow `predecessor`.
type Link = (String, [u8; 32], u64, Option<[u8; 32]>);

fn link(
    predecessor: ConformanceHistoryPredecessorV1<'_>,
    admission: &ConformanceTrustAdmissionV1<'_>,
    trusted_second: i64,
) -> Result<Link, Error> {
    match predecessor {
        ConformanceHistoryPredecessorV1::Genesis {
            store_id,
            store_nonce,
        } => Ok((store_id.to_owned(), store_nonce, 1, None)),
        ConformanceHistoryPredecessorV1::After(previous) => {
            // The predecessor may have been verified against another admission.
            verify_history_checkpoint_v1(
                &previous.envelope,
                admission,
                trusted_second,
                ConformanceHistoryReadModeV1::Writer,
            )?;
            let checkpoint = &previous.checkpoint;
            let sequence = checkpoint.sequence.checked_add(1).ok_or(Error::Record(
                ConformanceGovernanceErrorV1::FieldOutOfBounds,
            ))?;
            Ok((
                checkpoint.store_id.clone(),
                checkpoint.store_nonce,
                sequence,
                Some(previous.digest()),
            ))
        }
    }
}

/// Verify one checkpoint envelope against `admission` at `trusted_second`.
///
/// The admission must still stand at `trusted_second`; the signer and the revocations are those
/// of its current policy, and the CTP1 policy the checkpoint names must be on its chain. Writer
/// mode skips only the reader's two checks of the checkpoint's own window.
///
/// The record is decoded before the signature is checked, so a malformed record is `Record`
/// whoever signed it.
///
/// # Errors
/// Returns the closed [`ConformanceHistoryCheckpointErrorV1`] of the first failing check.
pub fn verify_history_checkpoint_v1(
    envelope: &[u8],
    admission: &ConformanceTrustAdmissionV1<'_>,
    trusted_second: i64,
    mode: ConformanceHistoryReadModeV1,
) -> Result<ConformanceSignedHistoryCheckpointV1, Error> {
    let parsed = DsseEnvelopeV1::from_canonical_json(envelope, MAX_HISTORY_CHECKPOINT_BYTES_V1)
        .map_err(Error::Envelope)?;
    if !parsed.has_payload_type(HISTORY_CHECKPOINT_PAYLOAD_TYPE_V1) {
        return Err(Error::PayloadType);
    }
    let checkpoint = ConformanceHistoryCheckpointV1::from_canonical_cbor(parsed.payload())
        .map_err(Error::Record)?;
    check_signature(&parsed, admission, trusted_second)?;
    let policy = named_policy(&checkpoint, admission)?;
    let signed = ConformanceSignedHistoryCheckpointV1 {
        checkpoint,
        envelope: envelope.to_vec(),
    };
    check_revocation(&signed, admission)?;
    if signed.checkpoint.offline_valid_through > policy.offline_valid_through {
        return Err(Error::BeyondTrustPolicy);
    }
    if mode == ConformanceHistoryReadModeV1::Reader {
        check_current(&signed.checkpoint, trusted_second)?;
    }
    Ok(signed)
}

/// The CTP1 policy `checkpoint` names, which must bind the snapshot it names.
fn named_policy<'a>(
    checkpoint: &ConformanceHistoryCheckpointV1,
    admission: &'a ConformanceTrustAdmissionV1<'_>,
) -> Result<&'a ConformanceTrustPolicyV1, Error> {
    let policy = admission
        .policy_at(&checkpoint.current_trust_policy_object)
        .ok_or(Error::TrustPolicyNotOnChain)?;
    if policy.trust_policy_snapshot_digest == checkpoint.trust_snapshot_object {
        Ok(policy)
    } else {
        Err(Error::SnapshotBinding)
    }
}

fn check_signature(
    envelope: &DsseEnvelopeV1,
    admission: &ConformanceTrustAdmissionV1<'_>,
    trusted_second: i64,
) -> Result<(), Error> {
    let key = history_key(admission, trusted_second, envelope.key_id())?;
    envelope.verify(&key).map_err(Error::Signature)
}

fn check_revocation(
    signed: &ConformanceSignedHistoryCheckpointV1,
    admission: &ConformanceTrustAdmissionV1<'_>,
) -> Result<(), Error> {
    if admission
        .is_checkpoint_revoked(&signed.digest())
        .map_err(Error::RevocationLookup)?
    {
        Err(Error::Revoked)
    } else {
        Ok(())
    }
}

/// The reader rules: issued at or before the trusted second, which is before the end.
fn check_current(
    checkpoint: &ConformanceHistoryCheckpointV1,
    trusted_second: i64,
) -> Result<(), Error> {
    if instant(&checkpoint.issued_at).is_none_or(|issued| issued > trusted_second) {
        return Err(Error::IssuedInFuture);
    }
    if instant(&checkpoint.offline_valid_through).is_some_and(|until| trusted_second < until) {
        Ok(())
    } else {
        Err(Error::Stale)
    }
}

fn instant(value: &str) -> Option<i64> {
    crate::parse_offline_valid_through_v1(value).ok()
}

/// Whether both instants are exact UTC text, in order and at most the maximum apart.
fn is_window(issued_at: &str, valid_through: &str) -> bool {
    instant(issued_at)
        .zip(instant(valid_through))
        .is_some_and(|(issued, until)| {
            issued < until && until - issued <= MAX_HISTORY_CHECKPOINT_VALIDITY_SECONDS_V1
        })
}

/// `YYYY-MM-DDTHH:MM:SSZ` of a UTC second. A second outside the years 0000 to 9999 gives text
/// that is no instant, so the window check refuses it.
fn utc_instant(second: i64) -> String {
    // Howard Hinnant's `civil_from_days`, with years that start in March.
    let days = second.div_euclid(SECONDS_PER_DAY) + 719_468;
    let era = days.div_euclid(146_097);
    let day_of_era = days.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted_month = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * shifted_month + 2) / 5 + 1;
    let month = (shifted_month + 2) % 12 + 1;
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    let of_day = second.rem_euclid(SECONDS_PER_DAY);
    let (hour, minute, second) = (of_day / 3_600, of_day % 3_600 / 60, of_day % 60);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

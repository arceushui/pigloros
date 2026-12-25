//! Owner-store trap records: the retained input and its encrypted plaintext,
//! adjudication, withdrawal, export and checkpoint marks.
//!
//! A decoded record proves only its wire shape. The owner store authorizes
//! every write and verifies every link.

use super::failure::{read_trap, trap_code};
use super::{
    bounded_bytes, bounded_text, canonical_end, digest, encode_coordinates, fixed_bytes,
    read_coordinates, read_hash, read_hashes, read_head, record_cursor, record_prefix,
    validate_coordinates, validate_horizon, CommunityLifecycleErrorV1 as Error,
    ComponentTrapClassV1, Result, TrapCoordinateV1, MAX_COMMUNITY_PREPARED_INVOCATION_BYTES_V1,
    TRAP_COORDINATE_BYTES_V1,
};
use crate::{encode_bytes, encode_hash, encode_head, CborCursor, Hash, TimelineId};
use zeroize::Zeroizing;

const MAX_RETAINED_INPUT_BYTES: usize = 640;
const MAX_RETAINED_PLAINTEXT_BYTES: usize = 2_101_504;
const MAX_ADJUDICATION_BYTES: usize = 1024;
const MAX_WITHDRAWAL_BYTES: usize = 256;
const MAX_EXPORT_BYTES: usize = 512;
const MAX_CHECKPOINT_MARK_BYTES: usize = 256;
const MAX_STORE_ID_BYTES: usize = 128;
const MAX_DESTINATION_LABEL_BYTES: usize = 128;
const ISSUED_AT_BYTES: usize = 20;

/// Untrusted TRN1 fields.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct RetainedTrapInputFieldsV1 {
    /// Timeline of the aborted pass.
    pub timeline: TimelineId,
    /// Envelope and key generation.
    pub generation: [u8; 16],
    /// The CFI1 of the trapped invocation.
    pub invocation_failure_digest: Hash,
    /// CMB1 of the trapping member.
    pub member_binding_digest: Hash,
    /// Salted commitment to the trap coordinate.
    pub coordinate_commitment: Hash,
    /// Names the key that only this retained input uses.
    pub retention_id: [u8; 16],
    /// Scope cover the aborted pass was admitted under.
    pub scope_cover_digest: Hash,
    /// Artifact digest of the encrypted envelope.
    pub envelope_artifact_digest: Hash,
    /// Exact length of the encrypted TRP1 plaintext.
    pub plaintext_length: u64,
    /// Evidence horizon copied from the CFI1.
    pub evidence_not_after_micros: u64,
}

/// TRN1, the clear index record of one retained trap input.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct RetainedTrapInputV1(RetainedTrapInputFieldsV1);

impl RetainedTrapInputV1 {
    /// Check the coordinates, links, retention id, length and horizon.
    ///
    /// # Errors
    /// Returns `InvalidBinding` for a zero coordinate, digest or retention id;
    /// `BoundsExceeded` for a plaintext length of zero or above the TRP1 bound,
    /// or an out-of-range horizon.
    pub fn new(input: RetainedTrapInputFieldsV1) -> Result<Self> {
        validate_coordinates(input.timeline, input.generation)?;
        require_digests(&[
            input.invocation_failure_digest,
            input.member_binding_digest,
            input.coordinate_commitment,
            input.scope_cover_digest,
            input.envelope_artifact_digest,
        ])?;
        if input.retention_id == [0; 16] {
            return Err(Error::InvalidBinding);
        }
        if !(1..=MAX_RETAINED_PLAINTEXT_BYTES as u64).contains(&input.plaintext_length) {
            return Err(Error::BoundsExceeded);
        }
        validate_horizon(input.evidence_not_after_micros).map(|()| Self(input))
    }

    /// Borrow the fields without authenticating their sources.
    #[must_use]
    pub const fn as_input(&self) -> &RetainedTrapInputFieldsV1 {
        &self.0
    }

    /// Encode the exact twelve-field TRN1.
    #[must_use]
    pub fn to_canonical_cbor(&self) -> Zeroizing<Vec<u8>> {
        let input = self.as_input();
        let mut out = Zeroizing::new(Vec::with_capacity(MAX_RETAINED_INPUT_BYTES));
        record_prefix(&mut out, 12, *b"TRN1");
        encode_coordinates(&mut out, input.timeline, input.generation);
        encode_hash(&mut out, input.invocation_failure_digest);
        encode_hash(&mut out, input.member_binding_digest);
        encode_hash(&mut out, input.coordinate_commitment);
        encode_bytes(&mut out, &input.retention_id, 2);
        encode_hash(&mut out, input.scope_cover_digest);
        encode_hash(&mut out, input.envelope_artifact_digest);
        encode_head(&mut out, 0, input.plaintext_length);
        encode_head(&mut out, 0, input.evidence_not_after_micros);
        out
    }

    /// Protected TRN1 identity.
    #[must_use]
    pub fn digest(&self) -> Hash {
        digest(b"PiglorOS.Community.TRN1.v1\0", &self.to_canonical_cbor())
    }

    /// Decode one whole preferred TRN1.
    ///
    /// # Errors
    /// Rejects malformed, nonpreferred, trailing, versioned, oversized or
    /// locally invalid records.
    pub fn from_canonical_cbor(bytes: &[u8]) -> Result<Self> {
        decode(bytes, MAX_RETAINED_INPUT_BYTES, 12, *b"TRN1", |cursor| {
            let (timeline, generation) = read_coordinates(cursor)?;
            let [invocation_failure_digest, member_binding_digest, coordinate_commitment] =
                read_hashes::<3>(cursor)?;
            let retention_id = fixed_bytes(cursor)?;
            let [scope_cover_digest, envelope_artifact_digest] = read_hashes::<2>(cursor)?;
            let plaintext_length = read_head(cursor, 0)?;
            let evidence_not_after_micros = read_head(cursor, 0)?;
            Self::new(RetainedTrapInputFieldsV1 {
                timeline,
                generation,
                invocation_failure_digest,
                member_binding_digest,
                coordinate_commitment,
                retention_id,
                scope_cover_digest,
                envelope_artifact_digest,
                plaintext_length,
                evidence_not_after_micros,
            })
        })
    }
}

/// TRP1, the private plaintext of one retained trap input.
///
/// It is stored only inside its encrypted envelope.
// No Debug/Serde implementation: the invocation and salt are private.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct RetainedTrapPlaintextV1<'a> {
    cin1: &'a [u8],
    salt: &'a [u8; 32],
    coordinate: TrapCoordinateV1,
}

impl<'a> RetainedTrapPlaintextV1<'a> {
    /// Bound the invocation bytes without decoding or authenticating them.
    ///
    /// Neither this nor decoding compares the invocation with the coordinate:
    /// admission must check that the CIN1 digest equals the coordinate's
    /// `prepared_invocation_digest`.
    ///
    /// # Errors
    /// Returns `InvalidBinding` for empty invocation bytes and
    /// `BoundsExceeded` above the CIN1 bound.
    pub const fn new(
        cin1: &'a [u8],
        salt: &'a [u8; 32],
        coordinate: TrapCoordinateV1,
    ) -> Result<Self> {
        if cin1.is_empty() {
            Err(Error::InvalidBinding)
        } else if cin1.len() > MAX_COMMUNITY_PREPARED_INVOCATION_BYTES_V1 {
            Err(Error::BoundsExceeded)
        } else {
            Ok(Self {
                cin1,
                salt,
                coordinate,
            })
        }
    }

    /// Borrow the exact CIN1 bytes.
    #[must_use]
    pub const fn cin1(&self) -> &'a [u8] {
        self.cin1
    }

    /// Borrow the salt of the coordinate commitment.
    #[must_use]
    pub const fn salt(&self) -> &'a [u8; 32] {
        self.salt
    }

    /// Borrow the trap coordinate.
    #[must_use]
    pub const fn coordinate(&self) -> &TrapCoordinateV1 {
        &self.coordinate
    }

    /// Encode the exact five-field TRP1 into one pre-sized zeroizing buffer.
    #[must_use]
    pub fn to_canonical_cbor(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::with_capacity(MAX_RETAINED_PLAINTEXT_BYTES));
        record_prefix(&mut out, 5, *b"TRP1");
        encode_bytes(&mut out, self.cin1, 2);
        encode_bytes(&mut out, self.salt, 2);
        out.extend_from_slice(&self.coordinate.to_canonical_cbor());
        out
    }

    /// Decode one whole preferred TRP1, borrowing its invocation and salt.
    ///
    /// # Errors
    /// Rejects malformed, nonpreferred, trailing, versioned or oversized
    /// records and an invalid coordinate.
    pub fn from_canonical_cbor(bytes: &'a [u8]) -> Result<Self> {
        let mut cursor = record_cursor(bytes, MAX_RETAINED_PLAINTEXT_BYTES, 5, *b"TRP1")?;
        let cin1 = bounded_bytes(&mut cursor, MAX_COMMUNITY_PREPARED_INVOCATION_BYTES_V1)?;
        let salt = bounded_bytes(&mut cursor, 32)
            .and_then(|salt| <&[u8; 32]>::try_from(salt).map_err(|_| Error::InvalidEncoding))?;
        let coordinate =
            TrapCoordinateV1::from_canonical_cbor(cursor.take(TRAP_COORDINATE_BYTES_V1)?)?;
        canonical_end(&cursor)?;
        Self::new(cin1, salt, coordinate)
    }
}

/// Untrusted CTJ1 fields.
#[derive(Clone, Eq, PartialEq)]
pub struct CommunityTrapAdjudicationInputV1 {
    /// The adjudicated CFI1.
    pub invocation_failure_digest: Hash,
    /// CQK1 digest of the quarantined implementation.
    pub quarantine_key_digest: Hash,
    /// CQR1 whose active set holds the trap from this CFI1.
    pub quarantine_revision_digest: Hash,
    /// Salted commitment to the trap coordinate.
    pub coordinate_commitment: Hash,
    /// The admitted attestation envelope.
    pub attestation_digest: Hash,
    /// The reproduction result it embeds.
    pub result_digest: Hash,
    /// Publication store identifier.
    pub publication_store_id: String,
    /// Publication store nonce.
    pub store_nonce: [u8; 32],
    /// Sequence of the covering checkpoint.
    pub checkpoint_sequence: u64,
    /// Digest of the covering checkpoint.
    pub checkpoint_digest: Hash,
    /// Trap class the owner's own re-execution produced.
    ///
    /// The record holds only the coordinate's commitment, so comparing this
    /// with the coordinate's class is the admitting owner's check, not the
    /// decoder's.
    pub reexecution_trap_class: ComponentTrapClassV1,
    /// Trust policy snapshot the re-execution was gated under.
    pub current_tps1_digest: Hash,
    /// Retained input that was re-executed.
    pub trn1_digest: Hash,
    /// Trusted UTC second of the admission, not negative.
    pub trusted_second: u64,
    /// Fixed admitted evidence horizon.
    pub evidence_not_after_micros: u64,
}

/// CTJ1, the admitted adjudication of one trapped invocation.
#[derive(Clone, Eq, PartialEq)]
pub struct CommunityTrapAdjudicationV1(CommunityTrapAdjudicationInputV1);

impl CommunityTrapAdjudicationV1 {
    /// Check links, store identity, checkpoint, second and horizon.
    ///
    /// # Errors
    /// Returns `InvalidBinding` for a zero digest, a bad store identifier or a
    /// zero sequence; `BoundsExceeded` for an over-long store identifier or an
    /// out-of-range second or horizon.
    pub fn new(input: CommunityTrapAdjudicationInputV1) -> Result<Self> {
        require_digests(&[
            input.invocation_failure_digest,
            input.quarantine_key_digest,
            input.quarantine_revision_digest,
            input.coordinate_commitment,
            input.attestation_digest,
            input.result_digest,
            input.checkpoint_digest,
            input.current_tps1_digest,
            input.trn1_digest,
        ])?;
        require_store_id(&input.publication_store_id)?;
        require_sequence(input.checkpoint_sequence)?;
        if i64::try_from(input.trusted_second).is_err() {
            return Err(Error::BoundsExceeded);
        }
        validate_horizon(input.evidence_not_after_micros).map(|()| Self(input))
    }

    /// Borrow the fields without authenticating their sources.
    #[must_use]
    pub const fn as_input(&self) -> &CommunityTrapAdjudicationInputV1 {
        &self.0
    }

    /// Encode the exact seventeen-field CTJ1.
    #[must_use]
    pub fn to_canonical_cbor(&self) -> Zeroizing<Vec<u8>> {
        let input = self.as_input();
        let mut out = Zeroizing::new(Vec::with_capacity(MAX_ADJUDICATION_BYTES));
        record_prefix(&mut out, 17, *b"CTJ1");
        for hash in [
            input.invocation_failure_digest,
            input.quarantine_key_digest,
            input.quarantine_revision_digest,
            input.coordinate_commitment,
            input.attestation_digest,
            input.result_digest,
        ] {
            encode_hash(&mut out, hash);
        }
        encode_store(&mut out, &input.publication_store_id, &input.store_nonce);
        encode_head(&mut out, 0, input.checkpoint_sequence);
        encode_hash(&mut out, input.checkpoint_digest);
        encode_head(
            &mut out,
            0,
            u64::from(trap_code(input.reexecution_trap_class)),
        );
        encode_hash(&mut out, input.current_tps1_digest);
        encode_hash(&mut out, input.trn1_digest);
        encode_head(&mut out, 0, input.trusted_second);
        encode_head(&mut out, 0, input.evidence_not_after_micros);
        out
    }

    /// Protected CTJ1 identity.
    #[must_use]
    pub fn digest(&self) -> Hash {
        digest(b"PiglorOS.Community.CTJ1.v1\0", &self.to_canonical_cbor())
    }

    /// Decode one whole preferred CTJ1.
    ///
    /// # Errors
    /// Rejects malformed, nonpreferred, trailing, versioned, oversized or
    /// locally invalid records.
    pub fn from_canonical_cbor(bytes: &[u8]) -> Result<Self> {
        decode(bytes, MAX_ADJUDICATION_BYTES, 17, *b"CTJ1", |cursor| {
            let [invocation_failure_digest, quarantine_key_digest, quarantine_revision_digest, coordinate_commitment, attestation_digest, result_digest] =
                read_hashes::<6>(cursor)?;
            let (publication_store_id, store_nonce) = read_store(cursor)?;
            let checkpoint_sequence = read_head(cursor, 0)?;
            let checkpoint_digest = read_hash(cursor)?;
            let reexecution_trap_class = read_trap(cursor)?;
            let [current_tps1_digest, trn1_digest] = read_hashes::<2>(cursor)?;
            let trusted_second = read_head(cursor, 0)?;
            let evidence_not_after_micros = read_head(cursor, 0)?;
            Self::new(CommunityTrapAdjudicationInputV1 {
                invocation_failure_digest,
                quarantine_key_digest,
                quarantine_revision_digest,
                coordinate_commitment,
                attestation_digest,
                result_digest,
                publication_store_id,
                store_nonce,
                checkpoint_sequence,
                checkpoint_digest,
                reexecution_trap_class,
                current_tps1_digest,
                trn1_digest,
                trusted_second,
                evidence_not_after_micros,
            })
        })
    }
}

/// The published withdrawal a marker records.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct TrapWithdrawalPublicationV1 {
    /// The withdrawn attestation.
    pub attestation_digest: Hash,
    /// The published withdrawal record.
    pub ctw1_digest: Hash,
    /// Sequence of the checkpoint that covers it.
    pub checkpoint_sequence: u64,
    /// Digest of that checkpoint.
    pub checkpoint_digest: Hash,
}

/// Why evidence was withdrawn.
///
/// Erasure marks the whole commitment before anything is published; the other
/// bases refuse one attestation that is already published as withdrawn.
#[derive(Clone, Copy, Eq, PartialEq)]
pub enum TrapWithdrawalV1 {
    /// Code 0.
    OwnerWithdrawal(TrapWithdrawalPublicationV1),
    /// Code 1.
    Erasure,
    /// Code 2.
    EvaluatorDefect(TrapWithdrawalPublicationV1),
}

/// TWM1, the owner-store withdrawal marker. It is never rewritten.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct TrapWithdrawalMarkerV1 {
    coordinate_commitment: Hash,
    withdrawal: TrapWithdrawalV1,
}

impl TrapWithdrawalMarkerV1 {
    /// Check the commitment and any published links.
    ///
    /// # Errors
    /// Returns `InvalidBinding` for a zero digest or checkpoint sequence.
    pub fn new(coordinate_commitment: Hash, withdrawal: TrapWithdrawalV1) -> Result<Self> {
        require_digests(&[coordinate_commitment])?;
        match withdrawal {
            TrapWithdrawalV1::Erasure => Ok(()),
            TrapWithdrawalV1::OwnerWithdrawal(publication)
            | TrapWithdrawalV1::EvaluatorDefect(publication) => require_publication(publication),
        }
        .map(|()| Self {
            coordinate_commitment,
            withdrawal,
        })
    }

    /// The commitment this marker is about.
    #[must_use]
    pub const fn coordinate_commitment(&self) -> Hash {
        self.coordinate_commitment
    }

    /// The basis and, except for erasure, the published withdrawal.
    #[must_use]
    pub const fn withdrawal(&self) -> TrapWithdrawalV1 {
        self.withdrawal
    }

    /// Encode the exact seven-field TWM1.
    #[must_use]
    pub fn to_canonical_cbor(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::with_capacity(MAX_WITHDRAWAL_BYTES));
        record_prefix(&mut out, 7, *b"TWM1");
        encode_hash(&mut out, self.coordinate_commitment);
        match self.withdrawal {
            TrapWithdrawalV1::OwnerWithdrawal(publication) => {
                encode_publication(&mut out, 0, publication);
            }
            TrapWithdrawalV1::Erasure => out.extend_from_slice(&[0xf6, 0xf6, 1, 0xf6]),
            TrapWithdrawalV1::EvaluatorDefect(publication) => {
                encode_publication(&mut out, 2, publication);
            }
        }
        out
    }

    /// Protected TWM1 identity.
    #[must_use]
    pub fn digest(&self) -> Hash {
        digest(b"PiglorOS.Community.TWM1.v1\0", &self.to_canonical_cbor())
    }

    /// Decode one whole preferred TWM1.
    ///
    /// # Errors
    /// Rejects malformed or invalid records, including nulls that do not match
    /// the basis.
    pub fn from_canonical_cbor(bytes: &[u8]) -> Result<Self> {
        decode(bytes, MAX_WITHDRAWAL_BYTES, 7, *b"TWM1", |cursor| {
            let coordinate_commitment = read_hash(cursor)?;
            let withdrawal = if cursor.consume_if(0xf6) {
                read_erasure(cursor)?
            } else {
                read_published(cursor)?
            };
            Self::new(coordinate_commitment, withdrawal)
        })
    }
}

/// Untrusted TWF1 fields.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct TrapWithdrawalCompletionInputV1 {
    /// The erasure marker being completed.
    pub twm1_digest: Hash,
    /// The published withdrawal record.
    pub ctw1_digest: Hash,
    /// Sequence of the checkpoint that covers it.
    pub checkpoint_sequence: u64,
    /// Digest of that checkpoint.
    pub checkpoint_digest: Hash,
}

/// TWF1, the later publication that completes an erasure marker.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct TrapWithdrawalCompletionV1(TrapWithdrawalCompletionInputV1);

impl TrapWithdrawalCompletionV1 {
    /// Check the links and checkpoint.
    ///
    /// # Errors
    /// Returns `InvalidBinding` for a zero digest or sequence.
    pub fn new(input: TrapWithdrawalCompletionInputV1) -> Result<Self> {
        require_digests(&[
            input.twm1_digest,
            input.ctw1_digest,
            input.checkpoint_digest,
        ])?;
        require_sequence(input.checkpoint_sequence).map(|()| Self(input))
    }

    /// Borrow the fields without authenticating their sources.
    #[must_use]
    pub const fn as_input(&self) -> &TrapWithdrawalCompletionInputV1 {
        &self.0
    }

    /// Encode the exact six-field TWF1.
    #[must_use]
    pub fn to_canonical_cbor(&self) -> Zeroizing<Vec<u8>> {
        let input = self.as_input();
        let mut out = Zeroizing::new(Vec::with_capacity(MAX_WITHDRAWAL_BYTES));
        record_prefix(&mut out, 6, *b"TWF1");
        encode_hash(&mut out, input.twm1_digest);
        encode_hash(&mut out, input.ctw1_digest);
        encode_head(&mut out, 0, input.checkpoint_sequence);
        encode_hash(&mut out, input.checkpoint_digest);
        out
    }

    /// Protected TWF1 identity.
    #[must_use]
    pub fn digest(&self) -> Hash {
        digest(b"PiglorOS.Community.TWF1.v1\0", &self.to_canonical_cbor())
    }

    /// Decode one whole preferred TWF1.
    ///
    /// # Errors
    /// Rejects malformed, nonpreferred, trailing or invalid records.
    pub fn from_canonical_cbor(bytes: &[u8]) -> Result<Self> {
        decode(bytes, MAX_WITHDRAWAL_BYTES, 6, *b"TWF1", |cursor| {
            let [twm1_digest, ctw1_digest] = read_hashes::<2>(cursor)?;
            let checkpoint_sequence = read_head(cursor, 0)?;
            let checkpoint_digest = read_hash(cursor)?;
            Self::new(TrapWithdrawalCompletionInputV1 {
                twm1_digest,
                ctw1_digest,
                checkpoint_sequence,
                checkpoint_digest,
            })
        })
    }
}

/// Untrusted TRE1 fields.
#[derive(Clone, Eq, PartialEq)]
pub struct TrapCaptureExportInputV1 {
    /// Commitment of the captured trap.
    pub coordinate_commitment: Hash,
    /// Retained input the capture was made from.
    pub trn1_digest: Hash,
    /// BLAKE3 of the exact capture file bytes.
    pub trc1_digest: Hash,
    /// Operator-supplied destination name; never a path or subject data.
    pub destination_label: String,
    /// Trusted second of the export.
    pub exported_at_second: u64,
}

/// TRE1, the record that a capture left the owner store.
#[derive(Clone, Eq, PartialEq)]
pub struct TrapCaptureExportV1(TrapCaptureExportInputV1);

impl TrapCaptureExportV1 {
    /// Check the links and the destination label.
    ///
    /// # Errors
    /// Returns `InvalidBinding` for a zero digest, or a label that is empty or
    /// holds a control character; `BoundsExceeded` for a label longer than 128
    /// bytes.
    pub fn new(input: TrapCaptureExportInputV1) -> Result<Self> {
        require_digests(&[
            input.coordinate_commitment,
            input.trn1_digest,
            input.trc1_digest,
        ])?;
        let label = input.destination_label.as_str();
        let control = |c| matches!(c, '\0'..='\u{1f}' | '\u{80}'..='\u{9f}');
        require_length(label, MAX_DESTINATION_LABEL_BYTES)?;
        if label.is_empty() || label.contains(control) {
            return Err(Error::InvalidBinding);
        }
        Ok(Self(input))
    }

    /// Borrow the fields without authenticating their sources.
    #[must_use]
    pub const fn as_input(&self) -> &TrapCaptureExportInputV1 {
        &self.0
    }

    /// Encode the exact seven-field TRE1.
    #[must_use]
    pub fn to_canonical_cbor(&self) -> Zeroizing<Vec<u8>> {
        let input = self.as_input();
        let mut out = Zeroizing::new(Vec::with_capacity(MAX_EXPORT_BYTES));
        record_prefix(&mut out, 7, *b"TRE1");
        encode_hash(&mut out, input.coordinate_commitment);
        encode_hash(&mut out, input.trn1_digest);
        encode_hash(&mut out, input.trc1_digest);
        encode_bytes(&mut out, input.destination_label.as_bytes(), 3);
        encode_head(&mut out, 0, input.exported_at_second);
        out
    }

    /// Protected TRE1 identity.
    #[must_use]
    pub fn digest(&self) -> Hash {
        digest(b"PiglorOS.Community.TRE1.v1\0", &self.to_canonical_cbor())
    }

    /// Decode one whole preferred TRE1.
    ///
    /// # Errors
    /// Rejects malformed, nonpreferred, trailing or invalid records.
    pub fn from_canonical_cbor(bytes: &[u8]) -> Result<Self> {
        decode(bytes, MAX_EXPORT_BYTES, 7, *b"TRE1", |cursor| {
            let [coordinate_commitment, retained_input, capture_file] = read_hashes::<3>(cursor)?;
            let destination_label = bounded_text(cursor, MAX_DESTINATION_LABEL_BYTES)?.to_owned();
            let exported_at_second = read_head(cursor, 0)?;
            Self::new(TrapCaptureExportInputV1 {
                coordinate_commitment,
                trn1_digest: retained_input,
                trc1_digest: capture_file,
                destination_label,
                exported_at_second,
            })
        })
    }
}

/// Untrusted TPN1 fields.
#[derive(Clone, Eq, PartialEq)]
pub struct TrapPublicationPinInputV1 {
    /// Publication store identifier.
    pub publication_store_id: String,
    /// Publication store nonce.
    pub store_nonce: [u8; 32],
    /// Pinned checkpoint sequence.
    pub sequence: u64,
    /// BLAKE3 of the pinned checkpoint envelope bytes.
    pub checkpoint_digest: Hash,
    /// The pinned checkpoint's own `issued_at`, `YYYY-MM-DDTHH:MM:SSZ`.
    pub checkpoint_issued_at: String,
}

/// TPN1, the owner-held pin of a publication store.
#[derive(Clone, Eq, PartialEq)]
pub struct TrapPublicationPinV1(TrapPublicationPinInputV1);

impl TrapPublicationPinV1 {
    /// Check the store identity, checkpoint and issue time.
    ///
    /// # Errors
    /// Returns `InvalidBinding` for a bad store identifier, zero sequence or
    /// digest, or a time that is not an exact UTC calendar second;
    /// `BoundsExceeded` for an over-long identifier or time.
    pub fn new(input: TrapPublicationPinInputV1) -> Result<Self> {
        require_store_id(&input.publication_store_id)?;
        require_sequence(input.sequence)?;
        require_digests(&[input.checkpoint_digest])?;
        require_length(&input.checkpoint_issued_at, ISSUED_AT_BYTES)?;
        if !is_utc_second(&input.checkpoint_issued_at) {
            return Err(Error::InvalidBinding);
        }
        Ok(Self(input))
    }

    /// Borrow the fields without authenticating their sources.
    #[must_use]
    pub const fn as_input(&self) -> &TrapPublicationPinInputV1 {
        &self.0
    }

    /// Encode the exact seven-field TPN1.
    #[must_use]
    pub fn to_canonical_cbor(&self) -> Zeroizing<Vec<u8>> {
        let input = self.as_input();
        let mut out = Zeroizing::new(Vec::with_capacity(MAX_CHECKPOINT_MARK_BYTES));
        record_prefix(&mut out, 7, *b"TPN1");
        encode_store(&mut out, &input.publication_store_id, &input.store_nonce);
        encode_head(&mut out, 0, input.sequence);
        encode_hash(&mut out, input.checkpoint_digest);
        encode_bytes(&mut out, input.checkpoint_issued_at.as_bytes(), 3);
        out
    }

    /// Protected TPN1 identity.
    #[must_use]
    pub fn digest(&self) -> Hash {
        digest(b"PiglorOS.Community.TPN1.v1\0", &self.to_canonical_cbor())
    }

    /// Decode one whole preferred TPN1.
    ///
    /// # Errors
    /// Rejects malformed, nonpreferred, trailing or invalid records.
    pub fn from_canonical_cbor(bytes: &[u8]) -> Result<Self> {
        decode(bytes, MAX_CHECKPOINT_MARK_BYTES, 7, *b"TPN1", |cursor| {
            let (publication_store_id, store_nonce) = read_store(cursor)?;
            let sequence = read_head(cursor, 0)?;
            let checkpoint_digest = read_hash(cursor)?;
            let checkpoint_issued_at = bounded_text(cursor, ISSUED_AT_BYTES)?.to_owned();
            Self::new(TrapPublicationPinInputV1 {
                publication_store_id,
                store_nonce,
                sequence,
                checkpoint_digest,
                checkpoint_issued_at,
            })
        })
    }
}

/// Untrusted CHW1 fields.
#[derive(Clone, Eq, PartialEq)]
pub struct CheckpointHighWaterInputV1 {
    /// Publication store identifier.
    pub publication_store_id: String,
    /// Publication store nonce.
    pub store_nonce: [u8; 32],
    /// Highest checkpoint sequence seen.
    pub sequence: u64,
    /// Digest of that checkpoint.
    pub checkpoint_digest: Hash,
}

/// CHW1, the highest checkpoint the owner has seen for a publication store.
#[derive(Clone, Eq, PartialEq)]
pub struct CheckpointHighWaterV1(CheckpointHighWaterInputV1);

impl CheckpointHighWaterV1 {
    /// Check the store identity and checkpoint.
    ///
    /// # Errors
    /// Returns `InvalidBinding` for a bad store identifier or a zero sequence
    /// or digest; `BoundsExceeded` for an over-long identifier.
    pub fn new(input: CheckpointHighWaterInputV1) -> Result<Self> {
        require_store_id(&input.publication_store_id)?;
        require_sequence(input.sequence)?;
        require_digests(&[input.checkpoint_digest]).map(|()| Self(input))
    }

    /// Borrow the fields without authenticating their sources.
    #[must_use]
    pub const fn as_input(&self) -> &CheckpointHighWaterInputV1 {
        &self.0
    }

    /// Encode the exact six-field CHW1.
    #[must_use]
    pub fn to_canonical_cbor(&self) -> Zeroizing<Vec<u8>> {
        let input = self.as_input();
        let mut out = Zeroizing::new(Vec::with_capacity(MAX_CHECKPOINT_MARK_BYTES));
        record_prefix(&mut out, 6, *b"CHW1");
        encode_store(&mut out, &input.publication_store_id, &input.store_nonce);
        encode_head(&mut out, 0, input.sequence);
        encode_hash(&mut out, input.checkpoint_digest);
        out
    }

    /// Protected CHW1 identity.
    #[must_use]
    pub fn digest(&self) -> Hash {
        digest(b"PiglorOS.Community.CHW1.v1\0", &self.to_canonical_cbor())
    }

    /// Decode one whole preferred CHW1.
    ///
    /// # Errors
    /// Rejects malformed, nonpreferred, trailing or invalid records.
    pub fn from_canonical_cbor(bytes: &[u8]) -> Result<Self> {
        decode(bytes, MAX_CHECKPOINT_MARK_BYTES, 6, *b"CHW1", |cursor| {
            let (publication_store_id, store_nonce) = read_store(cursor)?;
            let sequence = read_head(cursor, 0)?;
            let checkpoint_digest = read_hash(cursor)?;
            Self::new(CheckpointHighWaterInputV1 {
                publication_store_id,
                store_nonce,
                sequence,
                checkpoint_digest,
            })
        })
    }
}

fn decode<T>(
    bytes: &[u8],
    maximum: usize,
    fields: u64,
    magic: [u8; 4],
    read: impl FnOnce(&mut CborCursor<'_>) -> Result<T>,
) -> Result<T> {
    let mut cursor = record_cursor(bytes, maximum, fields, magic)?;
    let record = read(&mut cursor)?;
    canonical_end(&cursor).map(|()| record)
}

fn require_digests(digests: &[Hash]) -> Result<()> {
    if digests.contains(&Hash::zero()) {
        Err(Error::InvalidBinding)
    } else {
        Ok(())
    }
}

const fn require_sequence(sequence: u64) -> Result<()> {
    if sequence == 0 {
        Err(Error::InvalidBinding)
    } else {
        Ok(())
    }
}

/// Over-long text is the same error whether it is built or decoded.
const fn require_length(text: &str, maximum: usize) -> Result<()> {
    if text.len() > maximum {
        Err(Error::BoundsExceeded)
    } else {
        Ok(())
    }
}

/// The publication store identifier rule: 1 to 128 bytes of `[a-z0-9._/-]`,
/// starting with a letter or digit.
fn require_store_id(id: &str) -> Result<()> {
    let plain = |byte: u8| byte.is_ascii_lowercase() || byte.is_ascii_digit();
    require_length(id, MAX_STORE_ID_BYTES)?;
    if id.bytes().next().is_some_and(plain)
        && id
            .bytes()
            .all(|byte| plain(byte) || b"._/-".contains(&byte))
    {
        Ok(())
    } else {
        Err(Error::InvalidBinding)
    }
}

/// Whether `text` is an exact `YYYY-MM-DDTHH:MM:SSZ` Gregorian UTC second.
fn is_utc_second(text: &str) -> bool {
    let bytes = text.as_bytes();
    let shaped = bytes.len() == ISSUED_AT_BYTES
        && bytes
            .iter()
            .zip(b"0000-00-00T00:00:00Z")
            .all(|(&byte, &shape)| {
                if shape == b'0' {
                    byte.is_ascii_digit()
                } else {
                    byte == shape
                }
            });
    if !shaped {
        return false;
    }
    let number = |start: usize, end: usize| {
        bytes[start..end]
            .iter()
            .fold(0_u32, |value, &digit| value * 10 + u32::from(digit - b'0'))
    };
    let (year, month) = (number(0, 4), number(5, 7));
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days = match month {
        2 if leap => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    };
    (1..=12).contains(&month)
        && (1..=days).contains(&number(8, 10))
        && number(11, 13) <= 23
        && number(14, 16) <= 59
        && number(17, 19) <= 59
}

fn require_publication(publication: TrapWithdrawalPublicationV1) -> Result<()> {
    require_digests(&[
        publication.attestation_digest,
        publication.ctw1_digest,
        publication.checkpoint_digest,
    ])?;
    require_sequence(publication.checkpoint_sequence)
}

fn encode_publication(out: &mut Vec<u8>, basis: u8, publication: TrapWithdrawalPublicationV1) {
    encode_hash(out, publication.attestation_digest);
    encode_hash(out, publication.ctw1_digest);
    out.extend_from_slice(&[basis, 0x82]);
    encode_head(out, 0, publication.checkpoint_sequence);
    encode_hash(out, publication.checkpoint_digest);
}

/// The rest of an erasure marker after its first null.
fn read_erasure(cursor: &mut CborCursor<'_>) -> Result<TrapWithdrawalV1> {
    cursor.fixed(&[0xf6, 1, 0xf6])?;
    Ok(TrapWithdrawalV1::Erasure)
}

fn read_published(cursor: &mut CborCursor<'_>) -> Result<TrapWithdrawalV1> {
    let [attestation_digest, ctw1_digest] = read_hashes::<2>(cursor)?;
    let basis = read_head(cursor, 0)?;
    cursor.fixed(&[0x82])?;
    let checkpoint_sequence = read_head(cursor, 0)?;
    let checkpoint_digest = read_hash(cursor)?;
    let publication = TrapWithdrawalPublicationV1 {
        attestation_digest,
        ctw1_digest,
        checkpoint_sequence,
        checkpoint_digest,
    };
    match basis {
        0 => Ok(TrapWithdrawalV1::OwnerWithdrawal(publication)),
        2 => Ok(TrapWithdrawalV1::EvaluatorDefect(publication)),
        _ => Err(Error::InvalidEncoding),
    }
}

fn encode_store(out: &mut Vec<u8>, store_id: &str, nonce: &[u8; 32]) {
    encode_bytes(out, store_id.as_bytes(), 3);
    encode_bytes(out, nonce, 2);
}

fn read_store(cursor: &mut CborCursor<'_>) -> Result<(String, [u8; 32])> {
    let store_id = bounded_text(cursor, MAX_STORE_ID_BYTES)?.to_owned();
    fixed_bytes(cursor).map(|nonce| (store_id, nonce))
}

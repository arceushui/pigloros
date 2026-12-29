//! The wire records of a Replay: its claim, its request content and its result.
//!
//! - `RRQ1`, the claim ([`ReplayClaimRecordV1`]);
//! - `RRC1`, the request content ([`ReplayContentV1`]) with the request array
//!   the digest covers ([`ReplayRequestV1`]);
//! - `RRS1`, the result ([`ReplayResultRecordV1`]), which carries the exact
//!   bytes of a `VRR1` and, when the results differ, of its `DVR1`.
//!
//! The rules of the other counterfactual records apply.

use pos_conformance::{DivergenceReportV1, VerificationResultV1};
use pos_runtime::community_plugin_host::cbor;
use ulid::Ulid;

use super::{
    all, decode, digest_of, encode, put_digest, put_header, put_null, put_opt, put_ulid,
    request_preimage, EventRefV1, FailureV1, Named, Reader, Record, RecordErrorV1,
    RequestedClaimV1, Wire, MAX_RECORD_BYTES,
};

/// The largest payload of a Replay result record.
pub const MAX_REPLAY_RESULT_BYTES: usize = 8_192;

/// The one reproducibility class a Replay is admitted with.
const REPLAY_CLASS: &str = "recorded-replay";
const REPLAY_REQUEST_TAG: u8 = 0x03;
const COMPLETE: &str = "complete";
const FAILED: &str = "failed";

fn replay_class(reader: &mut Reader<'_>) {
    let class = reader.text();
    reader.require(class == REPLAY_CLASS);
}

/// A minimum claim a request may ask for: every one but `incompatible-profile`.
fn minimum_claim(reader: &mut Reader<'_>) -> RequestedClaimV1 {
    let claim = reader.choice();
    reader.require(claim != RequestedClaimV1::IncompatibleProfile);
    claim
}

/// The claim of an export record, which is one of the two exact ones.
fn record_claim(reader: &mut Reader<'_>) -> RequestedClaimV1 {
    let claim = reader.choice();
    reader.require(matches!(
        claim,
        RequestedClaimV1::Exact | RequestedClaimV1::ExactAuthoritativeWithRedactedViews
    ));
    claim
}

fn byte_string(reader: &mut Reader<'_>) -> Vec<u8> {
    let length = reader.head(2);
    reader
        .take(usize::try_from(length).unwrap_or(usize::MAX))
        .to_vec()
}

/// The host claim record of a Replay, `RRQ1`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReplayClaimRecordV1 {
    /// The requesting Principal.
    pub principal_id: Ulid,
    /// The actor entity.
    pub actor_entity_id: Ulid,
    /// The source export.
    pub export_id: Ulid,
    /// The execution profile identifier.
    pub profile_id: String,
    /// The raw digest of the installed EPF1.
    pub profile_digest: [u8; 32],
    /// The weakest claim the request accepts.
    pub minimum_replay_claim: RequestedClaimV1,
    /// The consent of the source export.
    pub consent_ref: Ulid,
    /// The execution-mode profile digest.
    pub mode_profile_digest: [u8; 32],
    /// The request content Event on the actor root.
    pub request_content_ref: EventRefV1,
    /// The Timeline of the export the Replay runs.
    pub timeline_id: Ulid,
}

impl Wire for ReplayClaimRecordV1 {
    fn read(reader: &mut Reader<'_>) -> Self {
        reader.array(13);
        reader.magic("RRQ1");
        let (principal_id, actor_entity_id, export_id) =
            (reader.ulid(), reader.ulid(), reader.ulid());
        replay_class(reader);
        let profile_id = reader.profile_id();
        let profile_digest = reader.digest();
        let minimum_replay_claim = minimum_claim(reader);
        let consent_ref = reader.ulid();
        let mode_profile_digest = reader.digest();
        let request_content_ref = EventRefV1::read(reader);
        let timeline_id = reader.ulid();
        Self {
            principal_id,
            actor_entity_id,
            export_id,
            profile_id,
            profile_digest,
            minimum_replay_claim,
            consent_ref,
            mode_profile_digest,
            request_content_ref,
            timeline_id,
        }
    }

    fn write(&self, out: &mut Vec<u8>) {
        put_header(out, "RRQ1", 13);
        put_ulid(out, &self.principal_id);
        put_ulid(out, &self.actor_entity_id);
        put_ulid(out, &self.export_id);
        cbor::text(out, REPLAY_CLASS);
        cbor::text(out, &self.profile_id);
        put_digest(out, &self.profile_digest);
        cbor::text(out, self.minimum_replay_claim.name());
        put_ulid(out, &self.consent_ref);
        put_digest(out, &self.mode_profile_digest);
        self.request_content_ref.write(out);
        put_ulid(out, &self.timeline_id);
    }
}

impl Record for ReplayClaimRecordV1 {
    const MAX_BYTES: usize = MAX_RECORD_BYTES;
}

payload_methods!(ReplayClaimRecordV1);

/// The canonical request array of a Replay.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReplayRequestV1 {
    /// The source export.
    pub export_id: Ulid,
    /// The manifest digest the client expects the export to have.
    pub expected_manifest_digest: [u8; 32],
    /// The Timeline of the export to replay.
    pub timeline_id: Ulid,
    /// The execution profile identifier.
    pub profile_id: String,
    /// The weakest claim the request accepts.
    pub minimum_replay_claim: RequestedClaimV1,
}

impl Wire for ReplayRequestV1 {
    fn read(reader: &mut Reader<'_>) -> Self {
        reader.array(6);
        let export_id = reader.ulid();
        let expected_manifest_digest = reader.digest();
        let timeline_id = reader.ulid();
        replay_class(reader);
        let profile_id = reader.profile_id();
        let minimum_replay_claim = minimum_claim(reader);
        Self {
            export_id,
            expected_manifest_digest,
            timeline_id,
            profile_id,
            minimum_replay_claim,
        }
    }

    fn write(&self, out: &mut Vec<u8>) {
        cbor::array(out, 6);
        put_ulid(out, &self.export_id);
        put_digest(out, &self.expected_manifest_digest);
        put_ulid(out, &self.timeline_id);
        cbor::text(out, REPLAY_CLASS);
        cbor::text(out, &self.profile_id);
        cbor::text(out, self.minimum_replay_claim.name());
    }
}

impl Record for ReplayRequestV1 {
    const MAX_BYTES: usize = MAX_RECORD_BYTES;
}

impl ReplayRequestV1 {
    /// The canonical bytes of the request array.
    ///
    /// # Errors
    /// [`RecordErrorV1::OutOfBounds`] or [`RecordErrorV1::TooLarge`].
    pub fn to_bytes(&self) -> Result<Vec<u8>, RecordErrorV1> {
        encode(self)
    }

    /// Read a request array back from its canonical bytes.
    ///
    /// # Errors
    /// [`RecordErrorV1::Corrupt`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, RecordErrorV1> {
        decode(bytes)
    }

    /// The digest that binds the whole request.
    ///
    /// # Errors
    /// The errors of [`ReplayRequestV1::to_bytes`].
    pub fn request_digest(&self) -> Result<[u8; 32], RecordErrorV1> {
        self.to_bytes()
            .map(|bytes| digest_of(&request_preimage(REPLAY_REQUEST_TAG, &bytes)))
    }
}

/// The request content record of a Replay, `RRC1`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReplayContentV1 {
    /// The canonical request.
    pub request: ReplayRequestV1,
    /// The request digest.
    pub request_digest: [u8; 32],
    /// The claim of the Timeline's record in the export.
    pub replay_claim: RequestedClaimV1,
}

impl Wire for ReplayContentV1 {
    fn read(reader: &mut Reader<'_>) -> Self {
        reader.array(5);
        reader.magic("RRC1");
        Self {
            request: ReplayRequestV1::read(reader),
            request_digest: reader.digest(),
            replay_claim: record_claim(reader),
        }
    }

    fn write(&self, out: &mut Vec<u8>) {
        put_header(out, "RRC1", 5);
        self.request.write(out);
        put_digest(out, &self.request_digest);
        cbor::text(out, self.replay_claim.name());
    }
}

impl Record for ReplayContentV1 {
    const MAX_BYTES: usize = MAX_RECORD_BYTES;
}

payload_methods!(ReplayContentV1);

impl ReplayContentV1 {
    /// Whether this content and `claim` are of one request.
    ///
    /// The request digest recomputes and every field both hold is equal. A
    /// pair that does not agree is corrupt.
    #[must_use]
    pub fn agrees_with(&self, claim: &ReplayClaimRecordV1) -> bool {
        all(&[
            self.request.request_digest() == Ok(self.request_digest),
            self.request.export_id == claim.export_id,
            self.request.timeline_id == claim.timeline_id,
            self.request.profile_id == claim.profile_id,
            self.request.minimum_replay_claim == claim.minimum_replay_claim,
        ])
    }
}

/// How a Replay ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReplayOutcomeV1 {
    /// The Replay ran to a verification result.
    Complete {
        /// The exact `VRR1` bytes.
        vrr1: Vec<u8>,
        /// The exact `DVR1` bytes the `VRR1` names, when the results differ.
        dvr1: Option<Vec<u8>>,
    },
    /// The Replay produced no verification result.
    Failed(FailureV1),
}

/// The result record of a Replay, `RRS1`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReplayResultRecordV1 {
    /// The claim Event this answers.
    pub claim_event_id: Ulid,
    /// How the Replay ended.
    pub outcome: ReplayOutcomeV1,
}

/// Whether `vrr1` is a `VRR1` and `dvr1` is exactly the `DVR1` it names.
///
/// The `VRR1` codec bounds that record far below the result record's limit.
fn embedded_records_agree(vrr1: &[u8], dvr1: Option<&[u8]>) -> bool {
    let report = dvr1
        .map(|bytes| {
            DivergenceReportV1::from_canonical_cbor(bytes).map(|report| report.report_digest)
        })
        .transpose();
    VerificationResultV1::from_canonical_cbor(vrr1)
        .is_ok_and(|result| report.is_ok_and(|report| report == result.divergence_report_digest))
}

impl Wire for ReplayResultRecordV1 {
    fn read(reader: &mut Reader<'_>) -> Self {
        reader.array(7);
        reader.magic("RRS1");
        let claim_event_id = reader.ulid();
        let state = reader.text();
        let vrr1 = reader.opt(byte_string);
        let dvr1 = reader.opt(byte_string);
        let failure = reader.opt(FailureV1::read);
        let outcome = match (state, vrr1, failure) {
            (COMPLETE, Some(vrr1), None) => {
                reader.require(embedded_records_agree(&vrr1, dvr1.as_deref()));
                ReplayOutcomeV1::Complete { vrr1, dvr1 }
            }
            (FAILED, None, Some(failure)) => {
                reader.require(dvr1.is_none());
                ReplayOutcomeV1::Failed(failure)
            }
            _ => {
                reader.require(false);
                ReplayOutcomeV1::Complete {
                    vrr1: Vec::new(),
                    dvr1,
                }
            }
        };
        Self {
            claim_event_id,
            outcome,
        }
    }

    fn write(&self, out: &mut Vec<u8>) {
        put_header(out, "RRS1", 7);
        put_ulid(out, &self.claim_event_id);
        match &self.outcome {
            ReplayOutcomeV1::Complete { vrr1, dvr1 } => {
                cbor::text(out, COMPLETE);
                cbor::bytes(out, vrr1);
                put_opt(out, dvr1.as_ref(), |out, dvr1| cbor::bytes(out, dvr1));
                put_null(out);
            }
            ReplayOutcomeV1::Failed(failure) => {
                cbor::text(out, FAILED);
                put_null(out);
                put_null(out);
                failure.write(out);
            }
        }
    }
}

impl Record for ReplayResultRecordV1 {
    const MAX_BYTES: usize = MAX_REPLAY_RESULT_BYTES;
}

payload_methods!(ReplayResultRecordV1);

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;

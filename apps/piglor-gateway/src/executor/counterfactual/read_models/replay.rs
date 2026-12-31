//! The read model of a Replay.

use pos_conformance::VerificationResultV1;
use pos_core::ErasureHostErrorV1;
use pos_runtime::ErasureExecutionHostV1;
use serde::Serialize;

use super::{
    claim_marker, hashed_provenance, mode_profile, says_erased, ClaimModeProfileV1,
    CounterfactualReadErrorV1, CounterfactualReadQueryV1, ProvenanceV1,
};
use crate::executor::counterfactual::{
    claim_run::WriteRefusalV1,
    commit::CommitErrorV1,
    host::{scan_requests, REQUEST_EVENT_TYPE},
    records::{
        is_replay_claim,
        replay::{ReplayOutcomeV1, ReplayResultRecordV1},
        FailureV1,
    },
    replay::{replay_records, ReplayInputErrorV1, ReplayRecordsV1, StoredReplayV1},
};

/// The kind as the provenance digest names it.
const PROVENANCE_KIND: &str = "replay";

/// The verification record of a completed Replay, in its served texts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ReplayVerificationV1 {
    pub(crate) reproducibility_class: String,
    pub(crate) verification_outcome: String,
    pub(crate) divergence_report_digest: Option<[u8; 32]>,
    pub(crate) result_digest: [u8; 32],
}

/// Where a Replay stands.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ReplayStateViewV1 {
    Admitted,
    Failed(FailureV1),
    Complete(ReplayVerificationV1),
}

/// One Replay as `getReplay` reads it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ReplayViewV1 {
    pub(crate) claim_event_id: ulid::Ulid,
    pub(crate) export_id: ulid::Ulid,
    pub(crate) timeline_id: ulid::Ulid,
    pub(crate) generation: u64,
    pub(crate) provenance_digest: [u8; 32],
    pub(crate) mode_profile: ClaimModeProfileV1,
    pub(crate) profile_id: String,
    pub(crate) profile_digest: [u8; 32],
    pub(crate) manifest_digest: [u8; 32],
    pub(crate) replay_claim: String,
    pub(crate) state: ReplayStateViewV1,
}

/// A claim its caller may read, with its records.
pub(crate) struct LocatedReplayV1 {
    pub(crate) replay: StoredReplayV1,
    records: ReplayRecordsV1,
    /// Whether the claim has its terminal marker.
    marked: bool,
}

const fn read_error(error: ReplayInputErrorV1) -> CounterfactualReadErrorV1 {
    match error {
        ReplayInputErrorV1::Erased => CounterfactualReadErrorV1::Deleted,
        ReplayInputErrorV1::Corrupt => CounterfactualReadErrorV1::Corrupt,
        ReplayInputErrorV1::Read(WriteRefusalV1::Stale) => {
            CounterfactualReadErrorV1::Host(ErasureHostErrorV1::ModeBindingStale)
        }
        ReplayInputErrorV1::Read(_) => {
            CounterfactualReadErrorV1::Host(ErasureHostErrorV1::RecoveryUnavailable)
        }
    }
}

/// The Replay claim `query` names, when it is the caller's and no erasure
/// reached its inputs.
///
/// # Errors
/// `NotFound` for no such claim or another caller's, `Deleted` for erased
/// inputs, `Corrupt` for a record that does not read and the store failures.
pub(crate) fn locate_replay(
    host: &mut ErasureExecutionHostV1,
    query: CounterfactualReadQueryV1,
) -> Result<LocatedReplayV1, CounterfactualReadErrorV1> {
    let scan = scan_requests(host).map_err(CommitErrorV1::from)?;
    let event = scan
        .events
        .iter()
        .find(|event| {
            event.id.inner() == query.claim_event_id
                && event.event_type.as_str() == REQUEST_EVENT_TYPE
                && is_replay_claim(event.payload.as_slice())
        })
        .ok_or(CounterfactualReadErrorV1::NotFound)?;
    let replay = StoredReplayV1::of(event).ok_or(CounterfactualReadErrorV1::Corrupt)?;
    if (replay.claim.principal_id, replay.claim.actor_entity_id)
        != (query.principal_id, query.actor)
    {
        return Err(CounterfactualReadErrorV1::NotFound);
    }
    let marker = claim_marker(&scan.events, event);
    if matches!(&marker, Ok(Some(marker)) if says_erased(marker)) {
        return Err(CounterfactualReadErrorV1::Deleted);
    }
    let records = replay_records(host, &replay).map_err(read_error)?;
    // A marked claim has its result, unless its inputs were erased.
    marker
        .and_then(|marker| {
            (marker.is_none() || records.result.is_some())
                .then_some(marker.is_some())
                .ok_or(CounterfactualReadErrorV1::Corrupt)
        })
        .map(|marked| LocatedReplayV1 {
            replay,
            records,
            marked,
        })
}

/// The served kebab-case text of a `VRR1` enum, which serializes in snake case.
fn wire_name(value: &impl Serialize) -> String {
    serde_json::to_value(value)
        .ok()
        .and_then(|value| value.as_str().map(|text| text.replace('_', "-")))
        .unwrap_or_default()
}

/// The claim and state a stored result gives.
fn ended_state(
    record: &ReplayResultRecordV1,
    admitted_claim: &str,
) -> Result<(String, ReplayStateViewV1), CounterfactualReadErrorV1> {
    match &record.outcome {
        ReplayOutcomeV1::Failed(failure) => Ok((
            admitted_claim.to_owned(),
            ReplayStateViewV1::Failed(failure.clone()),
        )),
        ReplayOutcomeV1::Complete { vrr1, .. } => VerificationResultV1::from_canonical_cbor(vrr1)
            .map_err(|_| CounterfactualReadErrorV1::Corrupt)
            .map(|result| {
                let verification = ReplayVerificationV1 {
                    reproducibility_class: wire_name(&result.reproducibility_class),
                    verification_outcome: wire_name(&result.verification_outcome),
                    divergence_report_digest: result.divergence_report_digest,
                    result_digest: result.result_digest,
                };
                (
                    wire_name(&result.replay_claim),
                    ReplayStateViewV1::Complete(verification),
                )
            }),
    }
}

/// Read the Replay `query` names.
///
/// # Errors
/// The errors of [`locate_replay`], and the failures of the mode binding read.
pub(crate) fn read_replay(
    host: &mut ErasureExecutionHostV1,
    query: CounterfactualReadQueryV1,
) -> Result<ReplayViewV1, CounterfactualReadErrorV1> {
    let LocatedReplayV1 {
        replay,
        records,
        marked,
    } = locate_replay(host, query)?;
    let admitted_claim = records.content.replay_claim.as_str();
    // A result without its marker is not reported: the run is not finished.
    let result = records.result.as_ref().filter(|_| marked);
    let ended = result.map_or_else(
        || Ok((admitted_claim.to_owned(), ReplayStateViewV1::Admitted)),
        |(record, _)| ended_state(record, admitted_claim),
    );
    mode_profile(host, replay.seq, replay.claim.mode_profile_digest)
        .and_then(|mode| ended.map(|ended| (mode, ended)))
        .map(|(mode, (replay_claim, state))| {
            let generation = 1 + u64::from(result.is_some());
            let digests = [result.map(|(_, bytes)| *blake3::hash(bytes).as_bytes())];
            let provenance_digest = hashed_provenance(&ProvenanceV1 {
                kind: PROVENANCE_KIND,
                principal_id: replay.claim.principal_id,
                actor_entity_id: replay.claim.actor_entity_id,
                claim_event_id: replay.claim_event_id,
                claim_digest: blake3::hash(&replay.payload).as_bytes(),
                request_digest: &records.content.request_digest,
                digests: &digests,
                mode,
            });
            ReplayViewV1 {
                claim_event_id: replay.claim_event_id,
                export_id: replay.claim.export_id,
                timeline_id: replay.claim.timeline_id,
                generation,
                provenance_digest,
                mode_profile: mode,
                profile_id: replay.claim.profile_id,
                profile_digest: replay.claim.profile_digest,
                manifest_digest: records.content.request.expected_manifest_digest,
                replay_claim,
                state,
            }
        })
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;

    #[test]
    fn a_read_refusal_keeps_its_cause() {
        for (refusal, host) in [
            (WriteRefusalV1::Stale, ErasureHostErrorV1::ModeBindingStale),
            (
                WriteRefusalV1::Refused,
                ErasureHostErrorV1::RecoveryUnavailable,
            ),
        ] {
            assert_eq!(
                read_error(ReplayInputErrorV1::Read(refusal)),
                CounterfactualReadErrorV1::Host(host)
            );
        }
    }

    #[test]
    fn an_undecodable_verification_result_is_damage() {
        let record = ReplayResultRecordV1 {
            claim_event_id: ulid::Ulid::nil(),
            outcome: ReplayOutcomeV1::Complete {
                vrr1: vec![0],
                dvr1: None,
            },
        };
        assert_eq!(
            ended_state(&record, "exact"),
            Err(CounterfactualReadErrorV1::Corrupt)
        );
    }
}

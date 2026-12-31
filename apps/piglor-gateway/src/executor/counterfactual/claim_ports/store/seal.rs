//! The Ensemble result step of a claim: read what it is built from, read the
//! measured values and append the record.

use std::collections::BTreeMap;

use pos_runtime::ErasureExecutionHostV1;

use super::GatewayClaimStoreV1;
use crate::executor::counterfactual::{
    claim_records::{
        append_ensemble_result, read_ensemble_result_record, read_member_results, refusal_of,
        ClaimRefV1,
    },
    claim_run::{ResultStepV1, WriteRefusalV1},
    commit::{stored_content, CommitErrorV1, StoredContentV1},
    ensemble_read::ReadStopV1,
    ensemble_result::{ensemble_result, MeasureReadingV1},
    records::{EnsemblePlanRecordV1, MemberResultV1, MemberStateV1},
};

/// The failure code of a read that meets an erased input other than the actor
/// root.
const INPUT_DELETED: &str = "input-deleted";
/// The failure code of a read that the store answered inconsistently.
const INCONSISTENT: &str = "internal-safe-failure";

/// The plan record and the member results of an Ensemble that has no result.
struct SourcesV1 {
    plan: EnsemblePlanRecordV1,
    results: BTreeMap<u8, MemberResultV1>,
}

const fn step_of(refusal: WriteRefusalV1) -> ResultStepV1 {
    match refusal {
        WriteRefusalV1::Erased => ResultStepV1::ActorErased,
        WriteRefusalV1::Stale => ResultStepV1::Stale,
        WriteRefusalV1::Refused => ResultStepV1::Unwritten,
    }
}

const fn content_refusal(error: CommitErrorV1) -> WriteRefusalV1 {
    match error {
        CommitErrorV1::Deleted => WriteRefusalV1::Erased,
        CommitErrorV1::Host(error) => refusal_of(error),
        _ => WriteRefusalV1::Refused,
    }
}

/// What the result is built from, or `None` when the claim has its result.
fn sources(
    host: &mut ErasureExecutionHostV1,
    claim: ClaimRefV1<'_>,
) -> Result<Option<SourcesV1>, WriteRefusalV1> {
    if read_ensemble_result_record(host, claim)?.is_some() {
        return Ok(None);
    }
    let content = stored_content(host, claim.entity, claim.record).map_err(content_refusal)?;
    let StoredContentV1::Ensemble(content) = content else {
        return Err(WriteRefusalV1::Refused);
    };
    let results = read_member_results(host, claim)?
        .into_iter()
        .map(|result| (result.member, result))
        .collect();
    Ok(Some(SourcesV1 {
        plan: content.plan,
        results,
    }))
}

impl GatewayClaimStoreV1<'_> {
    /// Append the claim's Ensemble result unless it has one; the step that
    /// stopped it otherwise.
    pub(super) async fn seal_ensemble(&self) -> Result<ResultStepV1, ResultStepV1> {
        let claim = self.claim().map_err(step_of)?;
        let claim_event_id = claim.claim_event_id;
        let found = self.on_claim(sources).await.map_err(step_of)?;
        if let Some(found) = found {
            let reading = self.read_measures(&found).await?;
            let record = ensemble_result(claim_event_id, &found.plan, &found.results, &reading)
                .ok_or(ResultStepV1::Unwritten)?;
            let ceiling = self.gateway.limits.max_events_per_timeline;
            self.on_claim(move |host, claim| {
                append_ensemble_result(host, claim, &record, ceiling)
            })
            .await
            .map_err(step_of)?;
        }
        self.gateway.counterfactual.result_written(claim_event_id);
        Ok(ResultStepV1::Written)
    }

    /// The measured values of every completed member; a request without
    /// measures reads nothing.
    async fn read_measures(&self, found: &SourcesV1) -> Result<MeasureReadingV1, ResultStepV1> {
        let mut values = BTreeMap::new();
        let completed = found
            .results
            .iter()
            .filter(|(_, result)| result.state == MemberStateV1::Complete);
        for (member, result) in completed.filter(|_| !found.plan.measures.is_empty()) {
            let cut = found.plan.parent_cut.seq;
            let read = self
                .gateway
                .member_values(result, &found.plan.measures, cut)
                .await;
            match read {
                Ok(read) => values.insert(*member, read),
                Err(stop) => return self.unread_measures(stop).await,
            };
        }
        Ok(MeasureReadingV1::Values(values))
    }

    /// What a stopped measure read leads to. An erased Fork input fails the
    /// measures; an erased actor root leaves nothing to write.
    async fn unread_measures(
        &self,
        stop: ReadStopV1,
    ) -> Result<MeasureReadingV1, ResultStepV1> {
        match stop {
            ReadStopV1::Unread => Err(ResultStepV1::Unwritten),
            ReadStopV1::Stale => Err(ResultStepV1::Stale),
            ReadStopV1::Held => Err(ResultStepV1::Held),
            ReadStopV1::Inconsistent => Ok(MeasureReadingV1::Failed(INCONSISTENT)),
            ReadStopV1::Erased => self
                .on_claim(read_member_results)
                .await
                .map(|_| MeasureReadingV1::Failed(INPUT_DELETED))
                .map_err(step_of),
        }
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;

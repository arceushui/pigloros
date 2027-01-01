//! The plan record of an Ensemble: its conditions, members and measures, and
//! the identifier and digest derived from them.

use pos_runtime::community_plugin_host::cbor;
use ulid::Ulid;

use super::{
    decode, digest_of, encode, put_digest, put_header, put_list, put_null, put_opt, put_uint,
    small, write_bytes, ConditionV1, EnsembleContentV1, EnsembleRequestV1, MeasureRequestV1, Named,
    ParentCutV1, Reader, Record, RecordErrorV1, ReplayTierV1, Wire, MAX_MEMBERS,
};

/// The largest payload of an Ensemble plan record.
pub const MAX_PLAN_RECORD_BYTES: usize = 65_536;

const PLAN_DOMAIN: &[u8] = b"PiglorOS.GatewayEnsemblePlanRecord.v1\0";
const ENSEMBLE_ID_CONTEXT: &str = "PiglorOS Gateway ReplicateEnsembleId v1";

/// Where a condition's reissued content comes from.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ReissueContentModeV1 {
    /// `recorded`.
    #[default]
    Recorded,
    /// `fresh`.
    Fresh,
}

impl Named for ReissueContentModeV1 {
    const TABLE: &'static [(&'static str, Self)] =
        &[("recorded", Self::Recorded), ("fresh", Self::Fresh)];
}

/// The tier of the parent Timeline an Ensemble forks.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ParentTierV1 {
    /// `live`.
    #[default]
    Live,
    /// `strict`.
    Strict,
}

impl Named for ParentTierV1 {
    const TABLE: &'static [(&'static str, Self)] =
        &[("live", Self::Live), ("strict", Self::Strict)];
}

/// One condition of a plan record, with its defaults filled in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnsembleConditionPlanV1 {
    /// The condition's label.
    pub label: String,
    /// The condition.
    pub condition: ConditionV1,
    /// The replicates of the condition, 1 to 16.
    pub replicates: u8,
    /// Where reissued content comes from.
    pub reissue_content_mode: ReissueContentModeV1,
    /// The complete members its statistics need, 1 to 16.
    pub min_complete: u8,
}

impl Wire for EnsembleConditionPlanV1 {
    fn read(reader: &mut Reader<'_>) -> Self {
        reader.array(5);
        Self {
            label: reader.label(),
            condition: reader.choice(),
            replicates: reader.count(),
            reissue_content_mode: reader.choice(),
            min_complete: reader.count(),
        }
    }

    fn write(&self, out: &mut Vec<u8>) {
        cbor::array(out, 5);
        cbor::text(out, &self.label);
        cbor::text(out, self.condition.name());
        put_uint(out, u64::from(self.replicates));
        cbor::text(out, self.reissue_content_mode.name());
        put_uint(out, u64::from(self.min_complete));
    }
}

/// One member of a plan record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EnsembleMemberPlanV1 {
    /// The digest of the member's plan.
    pub plan_digest: [u8; 32],
    /// Its condition.
    pub condition_index: u8,
    /// Its replicate within the condition.
    pub replicate_index: u8,
}

impl Wire for EnsembleMemberPlanV1 {
    fn read(reader: &mut Reader<'_>) -> Self {
        reader.array(4);
        let member = Self {
            plan_digest: reader.digest(),
            condition_index: reader.index(),
            replicate_index: reader.index(),
        };
        // The horizon bound is not yet set.
        reader.null();
        member
    }

    fn write(&self, out: &mut Vec<u8>) {
        cbor::array(out, 4);
        put_digest(out, &self.plan_digest);
        put_uint(out, u64::from(self.condition_index));
        put_uint(out, u64::from(self.replicate_index));
        put_null(out);
    }
}

/// The plan record of an Ensemble.
///
/// Its admission budget and segment snapshot are not yet set, so they encode
/// as null and only null decodes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnsemblePlanRecordV1 {
    /// The Ensemble's replicate identifier.
    pub replicate_ensemble_id: [u8; 32],
    /// The parent cut every member forks.
    pub parent_cut: ParentCutV1,
    /// The replay tier.
    pub tier: ReplayTierV1,
    /// One to sixteen conditions.
    pub conditions: Vec<EnsembleConditionPlanV1>,
    /// The index of the control condition.
    pub control: Option<u8>,
    /// Two to sixteen members in ordinal order.
    pub members: Vec<EnsembleMemberPlanV1>,
    /// The measures in request order.
    pub measures: Vec<MeasureRequestV1>,
    /// The tier of the parent Timeline.
    pub parent_tier: ParentTierV1,
}

impl Reader<'_> {
    /// A replicate or completion count, 1 to 16.
    fn count(&mut self) -> u8 {
        small(self.uint_in(1, u64::from(MAX_MEMBERS)))
    }

    /// The plan record a byte string holds.
    pub(super) fn plan_record(&mut self) -> EnsemblePlanRecordV1 {
        let decoded = decode::<EnsemblePlanRecordV1>(self.bytes()).ok();
        self.or_fail(decoded, EnsemblePlanRecordV1::empty())
    }
}

impl Wire for EnsemblePlanRecordV1 {
    fn read(reader: &mut Reader<'_>) -> Self {
        reader.array(12);
        reader.magic("ENP1");
        let record = Self {
            replicate_ensemble_id: reader.digest(),
            parent_cut: ParentCutV1::read(reader),
            tier: reader.choice(),
            conditions: reader.list(1, u64::from(MAX_MEMBERS)),
            control: reader.opt(Reader::index),
            members: reader.list(2, u64::from(MAX_MEMBERS)),
            measures: reader.measures(),
            parent_tier: reader.choice(),
        };
        reader.null();
        reader.null();
        reader.require(record.indices_in_range());
        record
    }

    fn write(&self, out: &mut Vec<u8>) {
        put_header(out, "ENP1", 12);
        put_digest(out, &self.replicate_ensemble_id);
        self.parent_cut.write(out);
        cbor::text(out, self.tier.name());
        put_list(out, &self.conditions);
        put_opt(out, self.control.as_ref(), |out, index| {
            put_uint(out, u64::from(*index));
        });
        put_list(out, &self.members);
        put_list(out, &self.measures);
        cbor::text(out, self.parent_tier.name());
        put_null(out);
        put_null(out);
    }
}

impl Record for EnsemblePlanRecordV1 {
    const MAX_BYTES: usize = MAX_PLAN_RECORD_BYTES;
}

payload_methods!(EnsemblePlanRecordV1);

/// The replicate identifier of the Ensemble of a request entity.
#[must_use]
pub fn replicate_ensemble_id(request_entity: Ulid) -> [u8; 32] {
    blake3::derive_key(ENSEMBLE_ID_CONTEXT, &request_entity.to_bytes())
}

impl EnsemblePlanRecordV1 {
    /// The record of no Ensemble, which a failed decode stands in for.
    const fn empty() -> Self {
        Self {
            replicate_ensemble_id: [0; 32],
            parent_cut: ParentCutV1 {
                timeline_id: Ulid::nil(),
                seq: 0,
            },
            tier: ReplayTierV1::Strict,
            conditions: Vec::new(),
            control: None,
            members: Vec::new(),
            measures: Vec::new(),
            parent_tier: ParentTierV1::Live,
        }
    }

    /// The record of a request with one run of each condition and no control,
    /// where `plan_digests` holds one plan digest per condition.
    #[must_use]
    pub fn launch(
        request: &EnsembleRequestV1,
        replicate_ensemble_id: [u8; 32],
        plan_digests: &[[u8; 32]],
    ) -> Self {
        let conditions = request.forks.iter().map(|fork| EnsembleConditionPlanV1 {
            label: fork.label.clone(),
            condition: fork.condition,
            replicates: 1,
            reissue_content_mode: ReissueContentModeV1::Recorded,
            min_complete: 1,
        });
        let members = (0..MAX_MEMBERS)
            .zip(plan_digests)
            .map(|(condition_index, plan_digest)| EnsembleMemberPlanV1 {
                plan_digest: *plan_digest,
                condition_index,
                replicate_index: 0,
            });
        Self {
            replicate_ensemble_id,
            parent_cut: request.parent_cut.clone(),
            tier: ReplayTierV1::of_profile(&request.profile_id),
            conditions: conditions.collect(),
            control: None,
            members: members.collect(),
            measures: request.measures.clone(),
            parent_tier: ParentTierV1::Live,
        }
    }

    /// The longest byte length the record of `request` can have, which needs
    /// none of its digests: every digest has a fixed width and the parent tier
    /// is counted with its longer text.
    #[must_use]
    pub fn admission_len(request: &EnsembleRequestV1) -> usize {
        let digests = vec![[0; 32]; request.forks.len()];
        let longest = Self {
            parent_tier: ParentTierV1::Strict,
            ..Self::launch(request, [0; 32], &digests)
        };
        write_bytes(&longest).len()
    }

    /// The plan digest of each member in ordinal order.
    #[must_use]
    pub fn plan_digests(&self) -> Vec<[u8; 32]> {
        self.members
            .iter()
            .map(|member| member.plan_digest)
            .collect()
    }

    /// The digest that binds the whole record.
    #[must_use]
    pub fn digest(&self) -> [u8; 32] {
        digest_of(&[PLAN_DOMAIN, &write_bytes(self)].concat())
    }

    fn indices_in_range(&self) -> bool {
        let conditions = self.conditions.len();
        let in_range = |index: u8| usize::from(index) < conditions;
        self.control.is_none_or(in_range)
            && self
                .members
                .iter()
                .all(|member| in_range(member.condition_index))
    }
}

impl EnsembleContentV1 {
    /// Whether the plan record is the one that the request and its member
    /// plan digests give under `request_entity`, with the stored digest.
    #[must_use]
    pub fn plan_is_intact(&self, request_entity: Ulid) -> bool {
        let expected = EnsemblePlanRecordV1::launch(
            &self.request,
            replicate_ensemble_id(request_entity),
            &self.plan.plan_digests(),
        );
        self.plan == expected && self.plan.digest() == self.ensemble_plan_digest
    }
}

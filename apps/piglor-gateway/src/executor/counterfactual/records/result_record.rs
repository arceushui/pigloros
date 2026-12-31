//! The result record of an Ensemble and its disclosed form.
//!
//! Every integer is a CBOR unsigned or negative integer; there are no floats.
//! A model set is a strictly ascending list of indices into the served models.

use pos_runtime::community_plugin_host::cbor;
use pos_runtime::counterfactual::intervention_value::intervention_value_cbor_v1;
use ulid::Ulid;

use super::{
    decode, digest_of, encode, is_code, is_domain_key, is_label, put_digest, put_header, put_list,
    put_null, put_opt, put_uint, put_ulid, small, write_bytes, ConditionV1, CounterfactualClaimV1,
    FailureV1, MemberStateV1, Named, PeopleAfterCutV1, Reader, Record, RecordErrorV1, ReplayTierV1,
    StopReasonV1, Wire, MAX_CONTENT_BYTES, MAX_MEASURES, MAX_MEMBERS,
};

const RESULT_DOMAIN: &[u8] = b"PiglorOS.EnsembleResult.v1\0";
/// The most served models of one Ensemble.
const MAX_SERVED_MODELS: u64 = 256;
/// The most blocks of one kind for one measure of one condition.
const MAX_BLOCKS: u64 = 18;
/// The most outcome types of a control check.
const MAX_OUTCOMES: u64 = 16;

/// Whether the statistics of one measure of one condition were computed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum MeasureStatusV1 {
    /// `computed`.
    #[default]
    Computed,
    /// `insufficient-members`.
    InsufficientMembers,
}

impl Named for MeasureStatusV1 {
    const TABLE: &'static [(&'static str, Self)] = &[
        ("computed", Self::Computed),
        ("insufficient-members", Self::InsufficientMembers),
    ];
}

/// Why a completed member has no value for a measure.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum UnavailableV1 {
    /// `out-of-range`.
    #[default]
    OutOfRange,
    /// `entity-absent`.
    EntityAbsent,
}

impl Named for UnavailableV1 {
    const TABLE: &'static [(&'static str, Self)] = &[
        ("out-of-range", Self::OutOfRange),
        ("entity-absent", Self::EntityAbsent),
    ];
}

impl MeasureStatusV1 {
    /// The wire text of the status.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        self.name()
    }
}

impl UnavailableV1 {
    /// The wire text of the reason.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        self.name()
    }
}

/// The people whose actions after the cut are held fixed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeopleWithheldV1 {
    /// How many.
    pub count: u64,
    /// From which Tick.
    pub from_tick: u64,
}

/// The first check slot the control did not reproduce.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NonHitV1 {
    /// The slot, a label.
    pub slot: String,
    /// The section, a domain key.
    pub section: Option<String>,
}

/// What the control's check found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ControlCheckV1 {
    /// The last checked Tick.
    pub through_tick: u64,
    /// The checked slots of each outcome type.
    pub outcomes: Vec<(String, u64)>,
    /// The first slot that was not reproduced.
    pub first_non_hit: Option<NonHitV1>,
    /// The tainted residents.
    pub tainted_residents: u64,
}

/// One measure of the Ensemble with its unit and conversion.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResultMeasureV1 {
    /// The state schema.
    pub state_schema_id: String,
    /// The measured entity.
    pub entity_id: Ulid,
    /// The measured field.
    pub field: String,
    /// The unit of every value.
    pub unit: String,
    /// The conversion that gave the values.
    pub conversion: String,
}

/// The order statistics of at least one value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StatsV1 {
    /// The smallest value.
    pub min: i64,
    /// The largest value.
    pub max: i64,
    /// Their sum.
    pub sum: i64,
    /// The nearest-rank quantiles at 10, 25, 50, 75 and 90 percent.
    pub quantiles: [i64; 5],
}

/// The values a block leaves out, by reason.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ExcludedV1 {
    /// Values beyond the bound of the conversion.
    pub out_of_range: u8,
    /// Entities that the member's run never projected.
    pub entity_absent: u8,
}

/// The statistics of one measure over one partition of a condition's members.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DistributionV1 {
    /// The replay label of the partition.
    pub label: ReplayTierV1,
    /// The model set, or `None` for the whole label partition.
    pub model_set: Option<Vec<u8>>,
    /// How many values the statistics cover.
    pub count: u8,
    /// The values left out.
    pub excluded: ExcludedV1,
    /// The statistics, absent exactly when `count` is zero.
    pub stats: Option<StatsV1>,
}

/// The paired differences of one measure against the control.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PairedV1 {
    /// The replay label.
    pub label: ReplayTierV1,
    /// The model sets of the condition and of the control.
    pub model_sets: Option<(Vec<u8>, Vec<u8>)>,
    /// The difference of each paired replicate.
    pub differences: Vec<(u8, i64)>,
    /// How many differences the statistics cover.
    pub count: u8,
    /// The pairs left out.
    pub excluded: ExcludedV1,
    /// The statistics, absent exactly when `count` is zero.
    pub stats: Option<StatsV1>,
}

/// One measure's blocks in one condition.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConditionMeasureV1 {
    /// The measure.
    pub measure_index: u8,
    /// Whether the statistics were computed.
    pub status: MeasureStatusV1,
    /// Whether the exclusion rate differs from the control's.
    pub exclusion_rate_differs_from_control: bool,
    /// The distributions.
    pub distributions: Vec<DistributionV1>,
    /// The paired differences.
    pub paired: Vec<PairedV1>,
}

/// One condition of the result.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResultConditionV1 {
    /// The condition's index.
    pub condition_index: u8,
    /// Its label.
    pub label: String,
    /// The condition.
    pub condition: ConditionV1,
    /// Whether its members share random numbers with the other conditions.
    pub common_random_numbers: bool,
    /// The provider change the condition makes.
    pub provider_change: Option<String>,
    /// The members that completed.
    pub complete_members: u8,
    /// The members that did not.
    pub excluded_members: u8,
    /// Whether the exclusion rate differs from the control's.
    pub exclusion_rate_differs_from_control: bool,
    /// Whether its members used different model sets.
    pub mixed_models: bool,
    /// The blocks of each measure.
    pub measures: Vec<ConditionMeasureV1>,
}

/// The value of one measure in one completed member.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MeasureValueV1 {
    /// The converted value and where it was observed.
    Observed {
        /// The value in millionths of the measure's base unit.
        value_micro: i64,
        /// The sequence of the Event that holds it.
        observed_seq: u64,
        /// Whether that Event is in the horizon Tick.
        observed_in_horizon_tick: bool,
    },
    /// The member has no value.
    Unavailable(UnavailableV1),
}

/// One member of the result.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResultMemberV1 {
    /// The member's ordinal.
    pub ordinal: u8,
    /// Its condition.
    pub condition_index: u8,
    /// Its replicate within the condition.
    pub replicate_index: u8,
    /// What it recomputed.
    pub counterfactual_claim: CounterfactualClaimV1,
    /// Whether it is the control's check run.
    pub control_check: bool,
    /// Its terminal state.
    pub state: MemberStateV1,
    /// The last committed Tick.
    pub reached_tick: Option<u64>,
    /// Why it did not complete.
    pub failure: Option<FailureV1>,
    /// Why it stopped before its horizon.
    pub stop_reason: Option<StopReasonV1>,
    /// The digest of its sealed result record, which is never disclosed.
    pub cfr1_digest: Option<[u8; 32]>,
    /// The models it was served by.
    pub model_set: Vec<u8>,
    /// The horizon bound it ran under.
    pub horizon_bound_ticks: Option<u64>,
    /// One value per measure for a completed member, else none.
    pub values: Vec<MeasureValueV1>,
}

/// Whether every measure was read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MeasuresOutcomeV1 {
    /// Every completed member has its values.
    Complete,
    /// No value and no statistic is reported, for the given reason.
    Failed(String),
}

/// The result record of an Ensemble.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnsembleResultRecordV1 {
    /// The claim the result ends.
    pub claim_event_id: Ulid,
    /// The replay tier.
    pub tier: ReplayTierV1,
    /// Whether the control's check run was recorded.
    pub control_check_recorded: bool,
    /// What happens to people's Events after the cut.
    pub people_after_cut: PeopleAfterCutV1,
    /// The people held fixed, present exactly when they are.
    pub people_withheld: Option<PeopleWithheldV1>,
    /// The control's check.
    pub control_check: Option<ControlCheckV1>,
    /// The served models in byte order.
    pub served_models: Vec<String>,
    /// The measures in request order.
    pub measures: Vec<ResultMeasureV1>,
    /// Whether the measures were read.
    pub measures_outcome: MeasuresOutcomeV1,
    /// The conditions by index.
    pub conditions: Vec<ResultConditionV1>,
    /// The members by ordinal.
    pub members: Vec<ResultMemberV1>,
}

fn put_int(out: &mut Vec<u8>, value: i64) {
    out.extend(intervention_value_cbor_v1(value));
}

fn put_text(out: &mut Vec<u8>, text: &str) {
    cbor::text(out, text);
}

fn put_optional_uint(out: &mut Vec<u8>, value: Option<&u64>) {
    put_opt(out, value, |out, value| put_uint(out, *value));
}

fn put_indices(out: &mut Vec<u8>, indices: &[u8]) {
    cbor::array(out, indices.len());
    for index in indices {
        put_uint(out, u64::from(*index));
    }
}

impl Reader<'_> {
    /// A count of members, 0 to 16.
    fn tally(&mut self) -> u8 {
        small(self.uint_in(0, u64::from(MAX_MEMBERS)))
    }

    fn model_set(&mut self) -> Vec<u8> {
        let count = self.array_in(0, u64::from(MAX_MEMBERS));
        let indices: Vec<u8> =
            std::iter::repeat_with(|| small(self.uint_in(0, u64::from(u8::MAX))))
                .take(count)
                .collect();
        self.require(indices.windows(2).all(|pair| pair[0] < pair[1]));
        indices
    }

    fn text_list(&mut self, max: u64, valid: fn(&str) -> bool) -> Vec<String> {
        let count = self.array_in(0, max);
        std::iter::repeat_with(|| self.checked_text(valid))
            .take(count)
            .collect()
    }

    /// A non-null statistics block, or none, which must agree with `count`.
    fn stats_of(&mut self, count: u8) -> Option<StatsV1> {
        let stats = self.opt(StatsV1::read);
        self.require(stats.is_some() == (count > 0));
        stats
    }
}

impl Wire for PeopleWithheldV1 {
    fn read(reader: &mut Reader<'_>) -> Self {
        reader.array(2);
        Self {
            count: reader.safe_uint(0),
            from_tick: reader.safe_uint(0),
        }
    }

    fn write(&self, out: &mut Vec<u8>) {
        cbor::array(out, 2);
        put_uint(out, self.count);
        put_uint(out, self.from_tick);
    }
}

impl Wire for (String, u64) {
    fn read(reader: &mut Reader<'_>) -> Self {
        reader.array(2);
        (reader.checked_text(is_domain_key), reader.safe_uint(0))
    }

    fn write(&self, out: &mut Vec<u8>) {
        cbor::array(out, 2);
        put_text(out, &self.0);
        put_uint(out, self.1);
    }
}

impl Wire for NonHitV1 {
    fn read(reader: &mut Reader<'_>) -> Self {
        reader.array(2);
        Self {
            slot: reader.label(),
            section: reader.opt(|reader| reader.checked_text(is_domain_key)),
        }
    }

    fn write(&self, out: &mut Vec<u8>) {
        cbor::array(out, 2);
        put_text(out, &self.slot);
        put_opt(out, self.section.as_ref(), |out, section| {
            put_text(out, section);
        });
    }
}

impl Wire for ControlCheckV1 {
    fn read(reader: &mut Reader<'_>) -> Self {
        reader.array(4);
        Self {
            through_tick: reader.safe_uint(0),
            outcomes: reader.list(0, MAX_OUTCOMES),
            first_non_hit: reader.opt(NonHitV1::read),
            tainted_residents: reader.safe_uint(0),
        }
    }

    fn write(&self, out: &mut Vec<u8>) {
        cbor::array(out, 4);
        put_uint(out, self.through_tick);
        put_list(out, &self.outcomes);
        put_opt(out, self.first_non_hit.as_ref(), |out, non_hit| {
            non_hit.write(out);
        });
        put_uint(out, self.tainted_residents);
    }
}

impl Wire for ResultMeasureV1 {
    fn read(reader: &mut Reader<'_>) -> Self {
        reader.array(5);
        Self {
            state_schema_id: reader.checked_text(is_domain_key),
            entity_id: reader.entity(),
            field: reader.checked_text(is_domain_key),
            unit: reader.checked_text(is_code),
            conversion: reader.checked_text(is_code),
        }
    }

    fn write(&self, out: &mut Vec<u8>) {
        cbor::array(out, 5);
        put_text(out, &self.state_schema_id);
        cbor::bytes(out, &self.entity_id.to_bytes());
        put_text(out, &self.field);
        put_text(out, &self.unit);
        put_text(out, &self.conversion);
    }
}

impl Wire for StatsV1 {
    fn read(reader: &mut Reader<'_>) -> Self {
        reader.array(8);
        Self {
            min: reader.int(),
            max: reader.int(),
            sum: reader.int(),
            quantiles: std::array::from_fn(|_| reader.int()),
        }
    }

    fn write(&self, out: &mut Vec<u8>) {
        cbor::array(out, 8);
        for value in [self.min, self.max, self.sum]
            .into_iter()
            .chain(self.quantiles)
        {
            put_int(out, value);
        }
    }
}

impl Wire for ExcludedV1 {
    fn read(reader: &mut Reader<'_>) -> Self {
        reader.array(2);
        Self {
            out_of_range: reader.tally(),
            entity_absent: reader.tally(),
        }
    }

    fn write(&self, out: &mut Vec<u8>) {
        cbor::array(out, 2);
        put_uint(out, u64::from(self.out_of_range));
        put_uint(out, u64::from(self.entity_absent));
    }
}

impl Wire for DistributionV1 {
    fn read(reader: &mut Reader<'_>) -> Self {
        reader.array(5);
        let label = reader.choice();
        let model_set = reader.opt(Reader::model_set);
        let count = reader.tally();
        Self {
            label,
            model_set,
            count,
            excluded: ExcludedV1::read(reader),
            stats: reader.stats_of(count),
        }
    }

    fn write(&self, out: &mut Vec<u8>) {
        cbor::array(out, 5);
        put_text(out, self.label.name());
        put_opt(out, self.model_set.as_ref(), |out, set| {
            put_indices(out, set);
        });
        put_uint(out, u64::from(self.count));
        self.excluded.write(out);
        put_opt(out, self.stats.as_ref(), |out, stats| stats.write(out));
    }
}

impl Wire for (u8, i64) {
    fn read(reader: &mut Reader<'_>) -> Self {
        reader.array(2);
        (reader.index(), reader.int())
    }

    fn write(&self, out: &mut Vec<u8>) {
        cbor::array(out, 2);
        put_uint(out, u64::from(self.0));
        put_int(out, self.1);
    }
}

impl Wire for PairedV1 {
    fn read(reader: &mut Reader<'_>) -> Self {
        reader.array(6);
        let label = reader.choice();
        let model_sets = reader.opt(|reader| {
            reader.array(2);
            (reader.model_set(), reader.model_set())
        });
        let differences = reader.list(0, u64::from(MAX_MEMBERS));
        let count = reader.tally();
        Self {
            label,
            model_sets,
            differences,
            count,
            excluded: ExcludedV1::read(reader),
            stats: reader.stats_of(count),
        }
    }

    fn write(&self, out: &mut Vec<u8>) {
        cbor::array(out, 6);
        put_text(out, self.label.name());
        put_opt(
            out,
            self.model_sets.as_ref(),
            |out, (condition, control)| {
                cbor::array(out, 2);
                put_indices(out, condition);
                put_indices(out, control);
            },
        );
        put_list(out, &self.differences);
        put_uint(out, u64::from(self.count));
        self.excluded.write(out);
        put_opt(out, self.stats.as_ref(), |out, stats| stats.write(out));
    }
}

impl Wire for ConditionMeasureV1 {
    fn read(reader: &mut Reader<'_>) -> Self {
        reader.array(5);
        Self {
            measure_index: reader.index(),
            status: reader.choice(),
            exclusion_rate_differs_from_control: reader.boolean(),
            distributions: reader.list(0, MAX_BLOCKS),
            paired: reader.list(0, MAX_BLOCKS),
        }
    }

    fn write(&self, out: &mut Vec<u8>) {
        cbor::array(out, 5);
        put_uint(out, u64::from(self.measure_index));
        put_text(out, self.status.name());
        cbor::boolean(out, self.exclusion_rate_differs_from_control);
        put_list(out, &self.distributions);
        put_list(out, &self.paired);
    }
}

impl Wire for ResultConditionV1 {
    fn read(reader: &mut Reader<'_>) -> Self {
        reader.array(10);
        Self {
            condition_index: reader.index(),
            label: reader.label(),
            condition: reader.choice(),
            common_random_numbers: reader.boolean(),
            provider_change: reader.opt(Reader::label),
            complete_members: reader.tally(),
            excluded_members: reader.tally(),
            exclusion_rate_differs_from_control: reader.boolean(),
            mixed_models: reader.boolean(),
            measures: reader.list(0, u64::from(MAX_MEASURES)),
        }
    }

    fn write(&self, out: &mut Vec<u8>) {
        cbor::array(out, 10);
        put_uint(out, u64::from(self.condition_index));
        put_text(out, &self.label);
        put_text(out, self.condition.name());
        cbor::boolean(out, self.common_random_numbers);
        put_opt(out, self.provider_change.as_ref(), |out, change| {
            put_text(out, change);
        });
        put_uint(out, u64::from(self.complete_members));
        put_uint(out, u64::from(self.excluded_members));
        cbor::boolean(out, self.exclusion_rate_differs_from_control);
        cbor::boolean(out, self.mixed_models);
        put_list(out, &self.measures);
    }
}

impl Wire for MeasureValueV1 {
    fn read(reader: &mut Reader<'_>) -> Self {
        if reader.array_in(1, 3) == 1 {
            return Self::Unavailable(reader.choice());
        }
        Self::Observed {
            value_micro: reader.int(),
            observed_seq: reader.safe_uint(0),
            observed_in_horizon_tick: reader.boolean(),
        }
    }

    fn write(&self, out: &mut Vec<u8>) {
        match self {
            Self::Observed {
                value_micro,
                observed_seq,
                observed_in_horizon_tick,
            } => {
                cbor::array(out, 3);
                put_int(out, *value_micro);
                put_uint(out, *observed_seq);
                cbor::boolean(out, *observed_in_horizon_tick);
            }
            Self::Unavailable(reason) => {
                cbor::array(out, 1);
                put_text(out, reason.name());
            }
        }
    }
}

impl ResultMemberV1 {
    /// Write the member, with its result digest only in the stored form.
    fn write_form(&self, out: &mut Vec<u8>, disclosed: bool) {
        cbor::array(out, if disclosed { 12 } else { 13 });
        put_uint(out, u64::from(self.ordinal));
        put_uint(out, u64::from(self.condition_index));
        put_uint(out, u64::from(self.replicate_index));
        put_text(out, self.counterfactual_claim.name());
        cbor::boolean(out, self.control_check);
        put_text(out, self.state.name());
        put_optional_uint(out, self.reached_tick.as_ref());
        put_opt(out, self.failure.as_ref(), |out, failure| {
            failure.write(out);
        });
        put_opt(out, self.stop_reason.as_ref(), |out, reason| {
            put_text(out, reason.name());
        });
        if !disclosed {
            put_opt(out, self.cfr1_digest.as_ref(), put_digest);
        }
        put_indices(out, &self.model_set);
        put_optional_uint(out, self.horizon_bound_ticks.as_ref());
        put_list(out, &self.values);
    }
}

impl Wire for ResultMemberV1 {
    fn read(reader: &mut Reader<'_>) -> Self {
        reader.array(13);
        Self {
            ordinal: reader.index(),
            condition_index: reader.index(),
            replicate_index: reader.index(),
            counterfactual_claim: reader.choice(),
            control_check: reader.boolean(),
            state: reader.choice(),
            reached_tick: reader.opt(|reader| reader.safe_uint(0)),
            failure: reader.opt(FailureV1::read),
            stop_reason: reader.opt(Reader::choice),
            cfr1_digest: reader.opt(Reader::digest),
            model_set: reader.model_set(),
            horizon_bound_ticks: reader.opt(|reader| reader.safe_uint(0)),
            values: reader.list(0, u64::from(MAX_MEASURES)),
        }
    }

    fn write(&self, out: &mut Vec<u8>) {
        self.write_form(out, false);
    }
}

impl Reader<'_> {
    fn measures_outcome(&mut self) -> MeasuresOutcomeV1 {
        self.array(2);
        match self.text() {
            "complete" => {
                self.null();
                MeasuresOutcomeV1::Complete
            }
            text => {
                self.require(text == "failed");
                MeasuresOutcomeV1::Failed(self.code())
            }
        }
    }
}

impl MeasuresOutcomeV1 {
    fn write(&self, out: &mut Vec<u8>) {
        cbor::array(out, 2);
        match self {
            Self::Complete => {
                put_text(out, "complete");
                put_null(out);
            }
            Self::Failed(code) => {
                put_text(out, "failed");
                put_text(out, code);
            }
        }
    }
}

impl EnsembleResultRecordV1 {
    /// Write the record as `ENR1`, or as `END1` without any result digest.
    fn write_form(&self, out: &mut Vec<u8>, disclosed: bool) {
        put_header(out, if disclosed { "END1" } else { "ENR1" }, 13);
        put_ulid(out, &self.claim_event_id);
        put_text(out, self.tier.name());
        cbor::boolean(out, self.control_check_recorded);
        put_text(out, self.people_after_cut.name());
        put_opt(out, self.people_withheld.as_ref(), |out, people| {
            people.write(out);
        });
        put_opt(out, self.control_check.as_ref(), |out, check| {
            check.write(out);
        });
        cbor::array(out, self.served_models.len());
        for model in &self.served_models {
            put_text(out, model);
        }
        put_list(out, &self.measures);
        self.measures_outcome.write(out);
        put_list(out, &self.conditions);
        if disclosed {
            cbor::array(out, self.members.len());
            for member in &self.members {
                member.write_form(out, true);
            }
        } else {
            put_list(out, &self.members);
        }
    }

    /// Whether the items that depend on one another agree.
    fn consistent(&self) -> bool {
        let held = self.people_after_cut == PeopleAfterCutV1::HeldFixed;
        let ordered = self.served_models.windows(2).all(|pair| pair[0] < pair[1]);
        let valued = self.members.iter().all(|member| {
            let expected = if member.state == MemberStateV1::Complete
                && self.measures_outcome == MeasuresOutcomeV1::Complete
            {
                self.measures.len()
            } else {
                0
            };
            member.values.len() == expected
        });
        self.people_withheld.is_some() == held && ordered && valued
    }

    /// The `END1` bytes of the record.
    #[must_use]
    pub fn disclosed_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.write_form(&mut out, true);
        out
    }

    /// The digest of the whole stored record.
    #[must_use]
    pub fn digest(&self) -> [u8; 32] {
        digest_of(&[RESULT_DOMAIN, &write_bytes(self)].concat())
    }
}

impl Wire for EnsembleResultRecordV1 {
    fn read(reader: &mut Reader<'_>) -> Self {
        reader.array(13);
        reader.magic("ENR1");
        let record = Self {
            claim_event_id: reader.ulid(),
            tier: reader.choice(),
            control_check_recorded: reader.boolean(),
            people_after_cut: reader.choice(),
            people_withheld: reader.opt(PeopleWithheldV1::read),
            control_check: reader.opt(ControlCheckV1::read),
            served_models: reader.text_list(MAX_SERVED_MODELS, is_label),
            measures: reader.list(0, u64::from(MAX_MEASURES)),
            measures_outcome: reader.measures_outcome(),
            conditions: reader.list(1, u64::from(MAX_MEMBERS)),
            members: reader.list(2, u64::from(MAX_MEMBERS)),
        };
        reader.require(record.consistent());
        record
    }

    fn write(&self, out: &mut Vec<u8>) {
        self.write_form(out, false);
    }
}

impl Record for EnsembleResultRecordV1 {
    const MAX_BYTES: usize = MAX_CONTENT_BYTES;
}

payload_methods!(EnsembleResultRecordV1);

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;

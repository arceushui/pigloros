mod cbor;
mod compute;
mod input;
mod quantization;

pub use quantization::{
    decode_quantization_input_v1, encode_quantization_result_v1, quantize_probability,
};

pub const METRIC_ALGORITHM_ID: &str = "pigloros.metric.binary-calibration";
pub const METRIC_ALGORITHM_MAJOR: u64 = 1;
pub const MAX_METRIC_RECORDS: u64 = 262_144;
pub const MAX_METRIC_IDENTIFIER_BYTES: usize = 64;
pub const MAX_QUANTIZATION_PATTERNS: u64 = 4_096;
pub const MAX_NESTING_DEPTH: usize = 16;
pub const MICROS_PER_UNIT: u32 = 1_000_000;

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum MetricErrorV1 {
    InvalidEncoding,
    UnsupportedVersion,
    UnsupportedAlgorithm,
    InvalidBinning,
    InconsistentLength,
    InvalidProbability,
    InvalidOutcome,
    InvalidIdentifier,
    DuplicatePrediction,
    NonCanonicalOrder,
    InvalidMinimum,
    ResourceLimit,
}

impl MetricErrorV1 {
    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            Self::InvalidEncoding => 0,
            Self::UnsupportedVersion => 1,
            Self::UnsupportedAlgorithm => 2,
            Self::InvalidBinning => 3,
            Self::InconsistentLength => 4,
            Self::InvalidProbability => 5,
            Self::InvalidOutcome => 6,
            Self::InvalidIdentifier => 7,
            Self::DuplicatePrediction => 8,
            Self::NonCanonicalOrder => 9,
            Self::InvalidMinimum => 10,
            Self::ResourceLimit => 11,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
#[error("{error:?} at {coordinate}")]
pub struct MetricFailureV1 {
    pub error: MetricErrorV1,
    pub coordinate: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MetricRecordStateV1 {
    Observed {
        outcome: bool,
        predictor_supplied: bool,
    },
    Pending,
    Redacted,
    Unavailable,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MetricRecordV1 {
    pub prediction_id: String,
    pub entity_id: String,
    pub probability_micros: u32,
    pub state: MetricRecordStateV1,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MetricInputV1 {
    bytes: Vec<u8>,
    minimum_scored_records: u32,
    records: Vec<MetricRecordV1>,
}

impl MetricInputV1 {
    /// # Errors
    /// Returns the first [`MetricFailureV1`] in section 4.6 decode order.
    pub fn decode(bytes: &[u8]) -> Result<Self, MetricFailureV1> {
        input::decode(bytes)
    }

    /// # Errors
    /// Returns the first [`MetricFailureV1`] of the encoded input, for example
    /// `NonCanonicalOrder` for unsorted records or `ResourceLimit` above 262,144 records.
    pub fn from_records(
        minimum_scored_records: u32,
        records: &[MetricRecordV1],
    ) -> Result<Self, MetricFailureV1> {
        input::decode(&input::encode(minimum_scored_records, records))
    }

    #[must_use]
    pub const fn as_bytes(&self) -> &[u8] {
        self.bytes.as_slice()
    }

    #[must_use]
    pub const fn minimum_scored_records(&self) -> u32 {
        self.minimum_scored_records
    }

    #[must_use]
    pub const fn records(&self) -> &[MetricRecordV1] {
        self.records.as_slice()
    }

    #[must_use]
    pub fn compute(&self) -> MetricResultV1 {
        compute::result_of(self)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MetricValuesV1 {
    pub brier: i64,
    pub crps: i64,
    pub ece: i64,
    pub population_avg_brier: i64,
    pub lift_vs_population_avg: i64,
    pub persistence_brier: i64,
    pub lift_vs_persistence: i64,
    pub personal_base_rate_brier: i64,
    pub lift_vs_personal_base_rate: i64,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ReliabilityBin {
    pub count: u64,
    pub probability_sum_micros: u64,
    pub positives: u64,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct MetricCountsV1 {
    pub record_count: u64,
    pub scored: u64,
    pub pending: u64,
    pub redacted: u64,
    pub unavailable: u64,
    pub predictor_supplied: u64,
    pub scored_entities: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MetricRedactionStateV1 {
    None,
    RedactedViews,
    EvidenceMissing,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MetricOutcomeV1 {
    Computed {
        values: MetricValuesV1,
        bins: Box<[ReliabilityBin; 10]>,
    },
    InsufficientSamples,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MetricResultV1 {
    pub input_digest: [u8; 32],
    pub counts: MetricCountsV1,
    pub minimum_scored_records: u32,
    pub redaction_state: MetricRedactionStateV1,
    pub outcome: MetricOutcomeV1,
}

impl MetricResultV1 {
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        compute::encode_result(self)
    }
}

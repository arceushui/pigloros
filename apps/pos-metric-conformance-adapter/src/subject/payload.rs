use std::collections::BTreeMap;

use ciborium::value::Value;
use pos_plugin_eval::{METRIC_ALGORITHM_ID, METRIC_ALGORITHM_MAJOR};
use pos_reference::evaluator::AttemptArtifact;
use serde::de::IgnoredAny;
use serde::Deserialize;

use super::{CONTRACT_VERSION, PROVIDER_ID, SCHEMA_ID};

const COMPOSITE_MAGIC: &str = "MCS1";
const MAX_SUBCASES: usize = 64;
const MAX_MEMBER_CEILING: u64 = 64 * 1024 * 1024;

pub(super) type MembersV1 = BTreeMap<String, Vec<u8>>;

#[derive(Clone, Copy, Deserialize, Eq, PartialEq)]
pub(super) enum OutputRecordV1 {
    #[serde(rename = "MTR1")]
    Metric,
    #[serde(rename = "MQR1")]
    Quantization,
}

impl OutputRecordV1 {
    pub(super) const fn name(self) -> &'static str {
        match self {
            Self::Metric => "MTR1",
            Self::Quantization => "MQR1",
        }
    }
}

#[derive(Eq, PartialEq)]
pub(super) enum OutcomeV1 {
    Result {
        record: OutputRecordV1,
        digest: String,
    },
    MetricError {
        code: u8,
        error: String,
        coordinate: String,
    },
    Denied,
    TransportRejection(String),
    ResourceLimit,
    IncompatibleContract,
    NoInput,
    EvaluatorOwned(&'static str),
}

pub(super) enum GateV1 {
    Capability(String),
    Network,
    Steps(u64),
    Contract { own: bool },
}

pub(super) enum InputV1 {
    Metric(Vec<u8>),
    Quantization(Vec<u8>),
    Oversized { length: usize, ceiling: u64 },
}

pub(super) enum StepV1 {
    EvaluatorOwned(&'static str),
    Subject {
        gate: Option<GateV1>,
        input: Option<InputV1>,
    },
}

pub(super) struct SubCaseV1 {
    pub(super) id: String,
    pub(super) expect: OutcomeV1,
    pub(super) step: StepV1,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PayloadText {
    schema: String,
    family: String,
    algorithm: AlgorithmText,
    subcases: Vec<SubCaseText>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AlgorithmText {
    id: String,
    major: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SubCaseText {
    id: String,
    #[serde(rename = "title")]
    _title: String,
    member: Option<MemberText>,
    expect: ExpectText,
    stimulus: Option<StimulusText>,
}

#[derive(Clone, Copy, Deserialize)]
enum RecordText {
    #[serde(rename = "MTI1")]
    Input,
    #[serde(rename = "MTQ1")]
    Quantization,
    #[serde(rename = "MTR1")]
    Result,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MemberText {
    record: RecordText,
    blake3: String,
    bytes: u64,
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
enum ExpectText {
    Result {
        record: OutputRecordV1,
        blake3: String,
        #[serde(rename = "pins")]
        _pins: Option<IgnoredAny>,
        #[serde(rename = "absent_marker")]
        _absent_marker: Option<String>,
    },
    MetricError {
        code: u8,
        error: String,
        first_coordinate: String,
    },
    Denied {
        #[serde(rename = "code_id")]
        _code_id: String,
        #[serde(rename = "output")]
        _output: (),
    },
    TransportRejection {
        error: String,
    },
    ResourceLimit {
        #[serde(rename = "code_id")]
        _code_id: String,
    },
    IncompatibleContract {
        #[serde(rename = "code_id")]
        _code_id: String,
    },
    ResultRejected {
        #[serde(rename = "code")]
        _code: u8,
        #[serde(rename = "error")]
        _error: String,
        #[serde(rename = "first_coordinate")]
        _first_coordinate: String,
    },
    GeneratorCheck {},
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ContractText {
    provider_id: String,
    contract_version: String,
}

impl ContractText {
    fn is_own(&self) -> bool {
        self.provider_id == PROVIDER_ID && self.contract_version == CONTRACT_VERSION
    }
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
enum StimulusText {
    CapabilityRequest {
        capability: String,
    },
    NetworkRequest {
        #[serde(rename = "execution_profile")]
        _execution_profile: String,
    },
    OversizedMember {
        bytes: u64,
        ceiling_bytes: u64,
        #[serde(rename = "fill")]
        _fill: String,
        #[serde(rename = "record")]
        _record: String,
    },
    ExecutionSteps {
        requested: u64,
        #[serde(rename = "maximum")]
        _maximum: u64,
    },
    ProviderContract {
        presented: ContractText,
        required: ContractText,
        allow_fallback: bool,
    },
    Recompute {
        #[serde(rename = "families")]
        _families: Vec<String>,
    },
    GeneratorCheck {
        #[serde(rename = "command")]
        _command: String,
    },
}

fn composite_members(bytes: &[u8]) -> Option<MembersV1> {
    let Ok(Value::Array(fields)) = ciborium::from_reader::<Value, _>(bytes) else {
        return None;
    };
    let [Value::Text(magic), Value::Integer(version), Value::Array(entries)] = fields.as_slice()
    else {
        return None;
    };
    if magic != COMPOSITE_MAGIC || u64::try_from(*version) != Ok(1) {
        return None;
    }
    let mut members = MembersV1::new();
    for entry in entries {
        let Value::Array(pair) = entry else {
            return None;
        };
        let [Value::Bytes(digest), Value::Bytes(member)] = pair.as_slice() else {
            return None;
        };
        let address = blake3::hash(member);
        let key = address.to_hex().to_string();
        let increasing = members
            .last_key_value()
            .is_none_or(|(previous, _)| previous < &key);
        if digest.as_slice() != address.as_bytes() || !increasing {
            return None;
        }
        members.insert(key, member.clone());
    }
    Some(members)
}

pub(super) fn find_composite(auxiliary: &[AttemptArtifact]) -> Option<MembersV1> {
    auxiliary
        .iter()
        .find_map(|artifact| composite_members(&artifact.bytes))
}

impl MemberText {
    fn resolve(&self, members: &MembersV1) -> Option<(RecordText, Vec<u8>)> {
        members
            .get(&self.blake3)
            .filter(|bytes| u64::try_from(bytes.len()) == Ok(self.bytes))
            .map(|bytes| (self.record, bytes.clone()))
    }
}

impl ExpectText {
    fn outcome(self) -> OutcomeV1 {
        match self {
            Self::Result { record, blake3, .. } => OutcomeV1::Result {
                record,
                digest: blake3,
            },
            Self::MetricError {
                code,
                error,
                first_coordinate,
            } => OutcomeV1::MetricError {
                code,
                error,
                coordinate: first_coordinate,
            },
            Self::Denied { .. } => OutcomeV1::Denied,
            Self::TransportRejection { error } => OutcomeV1::TransportRejection(error),
            Self::ResourceLimit { .. } => OutcomeV1::ResourceLimit,
            Self::IncompatibleContract { .. } => OutcomeV1::IncompatibleContract,
            Self::ResultRejected { .. } => OutcomeV1::EvaluatorOwned("result-rejected"),
            Self::GeneratorCheck {} => OutcomeV1::EvaluatorOwned("generator-check"),
        }
    }
}

fn subject_step(
    stimulus: Option<StimulusText>,
    member: Option<(RecordText, Vec<u8>)>,
) -> Option<StepV1> {
    let input = match member {
        None => None,
        Some((RecordText::Input, bytes)) => Some(InputV1::Metric(bytes)),
        Some((RecordText::Quantization, bytes)) => Some(InputV1::Quantization(bytes)),
        Some((RecordText::Result, _)) => return None,
    };
    let (gate, input) = match stimulus {
        None | Some(StimulusText::Recompute { .. } | StimulusText::GeneratorCheck { .. }) => {
            (None, input)
        }
        Some(StimulusText::CapabilityRequest { capability }) => {
            (Some(GateV1::Capability(capability)), input)
        }
        Some(StimulusText::NetworkRequest { .. }) => (Some(GateV1::Network), input),
        Some(StimulusText::ExecutionSteps { requested, .. }) => {
            (Some(GateV1::Steps(requested)), input)
        }
        Some(StimulusText::ProviderContract {
            presented,
            required,
            allow_fallback,
        }) => {
            if !required.is_own() || allow_fallback {
                return None;
            }
            let own = presented.is_own();
            (Some(GateV1::Contract { own }), input)
        }
        Some(StimulusText::OversizedMember {
            bytes,
            ceiling_bytes,
            ..
        }) => {
            let length = (ceiling_bytes <= MAX_MEMBER_CEILING)
                .then_some(bytes.min(ceiling_bytes.saturating_add(1)))
                .and_then(|length| usize::try_from(length).ok())?;
            let oversized = InputV1::Oversized {
                length,
                ceiling: ceiling_bytes,
            };
            (None, Some(oversized))
        }
    };
    Some(StepV1::Subject { gate, input })
}

impl SubCaseText {
    fn resolve(self, members: &MembersV1) -> Option<SubCaseV1> {
        let expect = self.expect.outcome();
        let member = self
            .member
            .as_ref()
            .map_or(Some(None), |member| member.resolve(members).map(Some))?;
        let step = match expect {
            OutcomeV1::EvaluatorOwned(kind) => Some(StepV1::EvaluatorOwned(kind)),
            OutcomeV1::Result { .. }
            | OutcomeV1::MetricError { .. }
            | OutcomeV1::Denied
            | OutcomeV1::TransportRejection(_)
            | OutcomeV1::ResourceLimit
            | OutcomeV1::IncompatibleContract
            | OutcomeV1::NoInput => subject_step(self.stimulus, member),
        }?;
        Some(SubCaseV1 {
            id: self.id,
            expect,
            step,
        })
    }
}

pub(super) fn parse(bytes: &[u8], family: &str, members: &MembersV1) -> Option<Vec<SubCaseV1>> {
    serde_json::from_slice::<PayloadText>(bytes)
        .ok()
        .filter(|payload| {
            payload.schema == SCHEMA_ID
                && payload.family == family
                && payload.algorithm.id == METRIC_ALGORITHM_ID
                && payload.algorithm.major == METRIC_ALGORITHM_MAJOR
                && (1..=MAX_SUBCASES).contains(&payload.subcases.len())
        })
        .and_then(|payload| {
            payload
                .subcases
                .into_iter()
                .map(|subcase| subcase.resolve(members))
                .collect()
        })
}

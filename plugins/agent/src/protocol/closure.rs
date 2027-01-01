//! `MAC1` and `MEE1`: the pinned model's files, and what ran them.

use super::sampling::{exponential_table_digest, DecodingParametersV1};
use super::wire::{
    canonical, domain_hash, is_ascending, record_start, text_of, write_bool, write_list,
    write_optional, Decoded, Fields,
};
use super::{write_array, write_bytes, write_text, write_uint, AgentDecisionError};
use ciborium::value::Value;

const CLOSURE_LIMIT: usize = 32_768;
const ENVIRONMENT_LIMIT: usize = 4096;
const TEXT_LIMIT: usize = 64;
const WEIGHT_NAME_LIMIT: usize = 128;
const MAX_WEIGHT_FILES: usize = 128;
const MAX_LICENCES: usize = 8;
const MIN_LABELS: u32 = 256;
const MAX_GPUS: usize = 16;
const MAX_LIBRARIES: usize = 32;
const MAX_INSTRUCTION_SETS: usize = 32;
const MAX_FIRMWARE: usize = 16;

const CLOSURE_MAGIC: [u8; 4] = *b"MAC1";
const ENVIRONMENT_MAGIC: [u8; 4] = *b"MEE1";
const CLOSURE_DOMAIN: &[u8] = b"PiglorOS.ModelArtifactClosure.v1\0";
const ENVIRONMENT_DOMAIN: &[u8] = b"PiglorOS.ModelExecutionEnvironment.v1\0";

/// Printable ASCII of 1 to `limit` bytes.
fn is_text(text: &str, limit: usize) -> bool {
    (1..=limit).contains(&text.len()) && text.bytes().all(|byte| (0x20..=0x7e).contains(&byte))
}

fn are_texts(texts: &[&str]) -> bool {
    texts.iter().all(|text| is_text(text, TEXT_LIMIT))
}

/// A file named by its size and the BLAKE3 digest of its bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SizedDigestV1 {
    pub size: u64,
    pub digest: [u8; 32],
}

impl SizedDigestV1 {
    fn write_elements(self, output: &mut Vec<u8>) {
        write_uint(output, self.size);
        write_bytes(output, &self.digest);
    }

    fn write(&self, output: &mut Vec<u8>) {
        write_array(output, 2);
        self.write_elements(output);
    }

    fn from_fields(fields: &mut Fields) -> Decoded<Self> {
        Ok(Self {
            size: fields.int()?,
            digest: fields.bytes()?,
        })
    }

    fn read(value: Value) -> Decoded<Self> {
        Self::from_fields(&mut Fields::of(value)?)
    }
}

/// One weight file, or shard, of a model.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WeightFileV1 {
    pub name: String,
    pub file: SizedDigestV1,
}

impl WeightFileV1 {
    pub(super) fn write(&self, output: &mut Vec<u8>) {
        write_array(output, 3);
        write_text(output, &self.name);
        self.file.write_elements(output);
    }

    fn read(value: Value) -> Decoded<Self> {
        let mut fields = Fields::of(value)?;
        Ok(Self {
            name: fields.text()?,
            file: SizedDigestV1::from_fields(&mut fields)?,
        })
    }
}

/// The prompt template and the two token bounds it sets.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PromptTemplateV1 {
    pub id: String,
    pub version: u32,
    pub file: SizedDigestV1,
    /// The most tokens a rendered decision prompt may have.
    pub prompt_token_bound: u32,
    /// The most tokens the full catalogue listing may have.
    pub catalogue_token_bound: u32,
}

impl PromptTemplateV1 {
    fn is_valid(&self) -> bool {
        is_text(&self.id, TEXT_LIMIT)
            && (1..=self.prompt_token_bound).contains(&self.catalogue_token_bound)
    }

    fn write(&self, output: &mut Vec<u8>) {
        write_array(output, 6);
        write_text(output, &self.id);
        write_uint(output, u64::from(self.version));
        self.file.write_elements(output);
        write_uint(output, u64::from(self.prompt_token_bound));
        write_uint(output, u64::from(self.catalogue_token_bound));
    }

    fn read(value: Value) -> Decoded<Self> {
        let mut fields = Fields::of(value)?;
        Ok(Self {
            id: fields.text()?,
            version: fields.int()?,
            file: SizedDigestV1::from_fields(&mut fields)?,
            prompt_token_bound: fields.int()?,
            catalogue_token_bound: fields.int()?,
        })
    }
}

/// The catalogue scoring grammar, with its table of one-token labels.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ScoringGrammarV1 {
    pub file: SizedDigestV1,
    pub label_count: u32,
}

impl ScoringGrammarV1 {
    fn write(self, output: &mut Vec<u8>) {
        write_array(output, 3);
        self.file.write_elements(output);
        write_uint(output, u64::from(self.label_count));
    }

    fn read(value: Value) -> Decoded<Self> {
        let mut fields = Fields::of(value)?;
        Ok(Self {
            file: SizedDigestV1::from_fields(&mut fields)?,
            label_count: fields.int()?,
        })
    }
}

/// The inference engine and its build.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InferenceEngineV1 {
    pub name: String,
    pub version: String,
    pub file: SizedDigestV1,
}

impl InferenceEngineV1 {
    fn write(&self, output: &mut Vec<u8>) {
        write_array(output, 4);
        write_text(output, &self.name);
        write_text(output, &self.version);
        self.file.write_elements(output);
    }

    fn read(value: Value) -> Decoded<Self> {
        let mut fields = Fields::of(value)?;
        Ok(Self {
            name: fields.text()?,
            version: fields.text()?,
            file: SizedDigestV1::from_fields(&mut fields)?,
        })
    }
}

/// The quantization scheme, with its file where it has one.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct QuantizationV1 {
    pub scheme: String,
    pub file: Option<SizedDigestV1>,
}

impl QuantizationV1 {
    fn write(&self, output: &mut Vec<u8>) {
        write_array(output, 2);
        write_text(output, &self.scheme);
        write_optional(output, self.file.as_ref(), SizedDigestV1::write);
    }

    fn read(value: Value) -> Decoded<Self> {
        let mut fields = Fields::of(value)?;
        Ok(Self {
            scheme: fields.text()?,
            file: fields.optional(SizedDigestV1::read)?,
        })
    }
}

/// The fields of a `MAC1` record.
///
/// The routine, the exponential table and the disabled engine features are
/// constants of the encoding.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ModelArtifactClosureFieldsV1 {
    pub model_name: String,
    pub model_version: String,
    /// Ascending by name.
    pub weights: Vec<WeightFileV1>,
    pub tokenizer: SizedDigestV1,
    pub prompt_template: PromptTemplateV1,
    pub scoring_grammar: ScoringGrammarV1,
    pub engine: InferenceEngineV1,
    /// The host code between the engine and the provider.
    pub adapter: SizedDigestV1,
    pub quantization: QuantizationV1,
    pub decoding: DecodingParametersV1,
    pub licences: Vec<SizedDigestV1>,
    pub notices: SizedDigestV1,
    pub sbom: SizedDigestV1,
}

impl ModelArtifactClosureFieldsV1 {
    fn texts_are_valid(&self) -> bool {
        are_texts(&[
            &self.model_name,
            &self.model_version,
            &self.engine.name,
            &self.engine.version,
            &self.quantization.scheme,
        ])
    }

    fn weights_are_valid(&self) -> bool {
        (1..=MAX_WEIGHT_FILES).contains(&self.weights.len())
            && self
                .weights
                .iter()
                .all(|weight| is_text(&weight.name, WEIGHT_NAME_LIMIT))
            && self
                .weights
                .windows(2)
                .all(|pair| pair[0].name < pair[1].name)
    }

    fn is_valid(&self) -> bool {
        self.texts_are_valid()
            && self.weights_are_valid()
            && self.prompt_template.is_valid()
            && self.scoring_grammar.label_count >= MIN_LABELS
            && (1..=MAX_LICENCES).contains(&self.licences.len())
    }
}

/// `MAC1`: everything about a pinned model that can change its weight vector.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ModelArtifactClosureV1(ModelArtifactClosureFieldsV1);

impl ModelArtifactClosureV1 {
    /// # Errors
    ///
    /// Returns [`AgentDecisionError::InconsistentModelRecord`] for a text,
    /// list or bound outside the record's limits.
    pub fn try_new(fields: ModelArtifactClosureFieldsV1) -> Result<Self, AgentDecisionError> {
        fields
            .is_valid()
            .then_some(Self(fields))
            .ok_or(AgentDecisionError::InconsistentModelRecord)
    }

    #[must_use]
    pub const fn fields(&self) -> &ModelArtifactClosureFieldsV1 {
        &self.0
    }

    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let fields = &self.0;
        let mut output = record_start(14, CLOSURE_MAGIC, 1);
        write_array(&mut output, 2);
        write_text(&mut output, &fields.model_name);
        write_text(&mut output, &fields.model_version);
        write_list(&mut output, &fields.weights, WeightFileV1::write);
        fields.tokenizer.write(&mut output);
        fields.prompt_template.write(&mut output);
        fields.scoring_grammar.write(&mut output);
        fields.engine.write(&mut output);
        fields.adapter.write(&mut output);
        fields.quantization.write(&mut output);
        // Routine 1: 24 fraction bits and a table of 4,096 entries.
        write_array(&mut output, 4);
        write_uint(&mut output, 1);
        write_uint(&mut output, 24);
        write_uint(&mut output, 4096);
        write_bytes(&mut output, &exponential_table_digest());
        write_array(&mut output, 3);
        write_uint(&mut output, u64::from(fields.decoding.temperature_milli));
        write_uint(&mut output, u64::from(fields.decoding.top_k));
        write_uint(&mut output, u64::from(fields.decoding.mode()));
        // Prefix caching, chunked prefill, speculative decoding, preemption
        // and unnamed batching are all off.
        write_array(&mut output, 5);
        for _ in 0..5 {
            write_bool(&mut output, false);
        }
        write_array(&mut output, 3);
        write_list(&mut output, &fields.licences, SizedDigestV1::write);
        fields.notices.write(&mut output);
        fields.sbom.write(&mut output);
        output
    }

    /// # Errors
    ///
    /// Returns [`AgentDecisionError`] for non-canonical input, another
    /// arithmetic or decoding mode, an enabled engine feature, or a field
    /// outside its limits.
    pub fn decode(input: &[u8]) -> Result<Self, AgentDecisionError> {
        let mut fields = Fields::open(input, CLOSURE_LIMIT)?;
        fields.header()?;
        let mut model = Fields::of(fields.value()?)?;
        let model_name = model.text()?;
        let model_version = model.text()?;
        let weights = fields.list(WeightFileV1::read)?;
        let tokenizer = fields.value().and_then(SizedDigestV1::read)?;
        let prompt_template = fields.value().and_then(PromptTemplateV1::read)?;
        let scoring_grammar = fields.value().and_then(ScoringGrammarV1::read)?;
        let engine = fields.value().and_then(InferenceEngineV1::read)?;
        let adapter = fields.value().and_then(SizedDigestV1::read)?;
        let quantization = fields.value().and_then(QuantizationV1::read)?;
        fields.value()?;
        let mut sampling = Fields::of(fields.value()?)?;
        let decoding = DecodingParametersV1 {
            temperature_milli: sampling.int()?,
            top_k: sampling.int()?,
        };
        fields.value()?;
        let mut references = Fields::of(fields.value()?)?;
        let closure = Self::try_new(ModelArtifactClosureFieldsV1 {
            model_name,
            model_version,
            weights,
            tokenizer,
            prompt_template,
            scoring_grammar,
            engine,
            adapter,
            quantization,
            decoding,
            licences: references.list(SizedDigestV1::read)?,
            notices: references.value().and_then(SizedDigestV1::read)?,
            sbom: references.value().and_then(SizedDigestV1::read)?,
        })?;
        canonical(input, closure, Self::encode)
    }

    #[must_use]
    pub fn digest(&self) -> [u8; 32] {
        domain_hash(CLOSURE_DOMAIN, &self.encode())
    }
}

/// One GPU model of a host, and how many it has.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GpuV1 {
    pub vendor: String,
    pub model: String,
    pub count: u16,
    pub driver_version: String,
}

impl GpuV1 {
    fn is_valid(&self) -> bool {
        self.count > 0 && are_texts(&[&self.vendor, &self.model, &self.driver_version])
    }

    fn write(&self, output: &mut Vec<u8>) {
        write_array(output, 4);
        write_text(output, &self.vendor);
        write_text(output, &self.model);
        write_uint(output, u64::from(self.count));
        write_text(output, &self.driver_version);
    }

    fn read(value: Value) -> Decoded<Self> {
        let mut fields = Fields::of(value)?;
        Ok(Self {
            vendor: fields.text()?,
            model: fields.text()?,
            count: fields.int()?,
            driver_version: fields.text()?,
        })
    }
}

/// A library or firmware component and its version.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ComponentVersionV1 {
    pub name: String,
    pub version: String,
}

impl ComponentVersionV1 {
    fn is_valid(&self) -> bool {
        are_texts(&[&self.name, &self.version])
    }

    fn write(&self, output: &mut Vec<u8>) {
        write_array(output, 2);
        write_text(output, &self.name);
        write_text(output, &self.version);
    }

    fn read(value: Value) -> Decoded<Self> {
        let mut fields = Fields::of(value)?;
        Ok(Self {
            name: fields.text()?,
            version: fields.text()?,
        })
    }
}

/// The compute stack and its version.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ComputeStackV1 {
    Absent,
    Cuda(String),
    Rocm(String),
}

impl ComputeStackV1 {
    const fn parts(&self) -> (u64, Option<&String>) {
        match self {
            Self::Absent => (0, None),
            Self::Cuda(version) => (1, Some(version)),
            Self::Rocm(version) => (2, Some(version)),
        }
    }

    fn write(&self, output: &mut Vec<u8>) {
        let (kind, version) = self.parts();
        write_array(output, 2);
        write_uint(output, kind);
        write_optional(output, version, |version, output| {
            write_text(output, version);
        });
    }

    fn read(value: Value) -> Decoded<Self> {
        let mut fields = Fields::of(value)?;
        let kind: u8 = fields.int()?;
        match (kind, fields.optional(text_of)?) {
            (0, None) => Ok(Self::Absent),
            (1, Some(version)) => Ok(Self::Cuda(version)),
            (2, Some(version)) => Ok(Self::Rocm(version)),
            _ => Err(AgentDecisionError::MalformedWire),
        }
    }
}

/// The host processor and the instruction sets actually dispatched.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProcessorV1 {
    pub vendor: String,
    pub model: String,
    pub instruction_sets: Vec<String>,
}

impl ProcessorV1 {
    fn is_valid(&self) -> bool {
        (1..=MAX_INSTRUCTION_SETS).contains(&self.instruction_sets.len())
            && are_texts(&[&self.vendor, &self.model])
            && self
                .instruction_sets
                .iter()
                .all(|name| is_text(name, TEXT_LIMIT))
            && is_ascending(&self.instruction_sets, |name, output| {
                write_text(output, name);
            })
    }

    fn write(&self, output: &mut Vec<u8>) {
        write_array(output, 3);
        write_text(output, &self.vendor);
        write_text(output, &self.model);
        write_list(output, &self.instruction_sets, |name, output| {
            write_text(output, name);
        });
    }

    fn read(value: Value) -> Decoded<Self> {
        let mut fields = Fields::of(value)?;
        Ok(Self {
            vendor: fields.text()?,
            model: fields.text()?,
            instruction_sets: fields.list(text_of)?,
        })
    }
}

/// How the engine's kernels stay deterministic.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum KernelModeV1 {
    /// Batch size 1.
    SingleRequest,
    /// A named batch-invariant kernel.
    BatchInvariant(String),
}

impl KernelModeV1 {
    const fn parts(&self) -> (u64, Option<&String>) {
        match self {
            Self::SingleRequest => (0, None),
            Self::BatchInvariant(kernel) => (1, Some(kernel)),
        }
    }

    fn write(&self, output: &mut Vec<u8>) {
        let (mode, kernel) = self.parts();
        write_array(output, 2);
        write_uint(output, mode);
        write_optional(output, kernel, |kernel, output| {
            write_text(output, kernel);
        });
    }

    fn read(value: Value) -> Decoded<Self> {
        let mut fields = Fields::of(value)?;
        let mode: u8 = fields.int()?;
        match (mode, fields.optional(text_of)?) {
            (0, None) => Ok(Self::SingleRequest),
            (1, Some(kernel)) => Ok(Self::BatchInvariant(kernel)),
            _ => Err(AgentDecisionError::MalformedWire),
        }
    }
}

/// The fields of a `MEE1` record.
///
/// Every list is ascending by its elements' bytes, without duplicates.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ModelExecutionEnvironmentFieldsV1 {
    /// Empty on a CPU profile.
    pub gpus: Vec<GpuV1>,
    pub compute: ComputeStackV1,
    pub libraries: Vec<ComponentVersionV1>,
    pub processor: ProcessorV1,
    pub firmware: Vec<ComponentVersionV1>,
    pub microcode: String,
    pub threads: u16,
    pub kernel: KernelModeV1,
}

fn are_components(components: &[ComponentVersionV1], limit: usize) -> bool {
    components.len() <= limit
        && components.iter().all(ComponentVersionV1::is_valid)
        && is_ascending(components, ComponentVersionV1::write)
}

impl ModelExecutionEnvironmentFieldsV1 {
    fn gpus_are_valid(&self) -> bool {
        self.gpus.len() <= MAX_GPUS
            && self.gpus.iter().all(GpuV1::is_valid)
            && is_ascending(&self.gpus, GpuV1::write)
    }

    fn texts_are_valid(&self) -> bool {
        let stack = self.compute.parts().1;
        let kernel = self.kernel.parts().1;
        is_text(&self.microcode, TEXT_LIMIT)
            && stack
                .into_iter()
                .chain(kernel)
                .all(|text| is_text(text, TEXT_LIMIT))
    }

    fn is_valid(&self) -> bool {
        self.threads > 0
            && self.texts_are_valid()
            && self.gpus_are_valid()
            && self.processor.is_valid()
            && are_components(&self.libraries, MAX_LIBRARIES)
            && are_components(&self.firmware, MAX_FIRMWARE)
    }
}

/// `MEE1`: the hardware and libraries an inference service measured at start.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ModelExecutionEnvironmentV1(ModelExecutionEnvironmentFieldsV1);

impl ModelExecutionEnvironmentV1 {
    /// # Errors
    ///
    /// Returns [`AgentDecisionError::InconsistentModelRecord`] for a field
    /// outside its limits, an unsorted list or a record over 4,096 bytes.
    pub fn try_new(fields: ModelExecutionEnvironmentFieldsV1) -> Result<Self, AgentDecisionError> {
        let valid = fields.is_valid();
        let environment = Self(fields);
        (valid && environment.encode().len() <= ENVIRONMENT_LIMIT)
            .then_some(environment)
            .ok_or(AgentDecisionError::InconsistentModelRecord)
    }

    #[must_use]
    pub const fn fields(&self) -> &ModelExecutionEnvironmentFieldsV1 {
        &self.0
    }

    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let fields = &self.0;
        let mut output = record_start(10, ENVIRONMENT_MAGIC, 1);
        write_list(&mut output, &fields.gpus, GpuV1::write);
        fields.compute.write(&mut output);
        write_list(&mut output, &fields.libraries, ComponentVersionV1::write);
        fields.processor.write(&mut output);
        write_list(&mut output, &fields.firmware, ComponentVersionV1::write);
        write_text(&mut output, &fields.microcode);
        write_uint(&mut output, u64::from(fields.threads));
        fields.kernel.write(&mut output);
        output
    }

    /// # Errors
    ///
    /// Returns [`AgentDecisionError`] for non-canonical input or a field
    /// outside its limits.
    pub fn decode(input: &[u8]) -> Result<Self, AgentDecisionError> {
        let mut fields = Fields::open(input, ENVIRONMENT_LIMIT)?;
        fields.header()?;
        let environment = Self::try_new(ModelExecutionEnvironmentFieldsV1 {
            gpus: fields.list(GpuV1::read)?,
            compute: fields.value().and_then(ComputeStackV1::read)?,
            libraries: fields.list(ComponentVersionV1::read)?,
            processor: fields.value().and_then(ProcessorV1::read)?,
            firmware: fields.list(ComponentVersionV1::read)?,
            microcode: fields.text()?,
            threads: fields.int()?,
            kernel: fields.value().and_then(KernelModeV1::read)?,
        })?;
        canonical(input, environment, Self::encode)
    }

    #[must_use]
    pub fn digest(&self) -> [u8; 32] {
        domain_hash(ENVIRONMENT_DOMAIN, &self.encode())
    }
}

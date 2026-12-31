//! The bound input of a model provider request and the check made against its recording.

use super::wire::{
    canonical, domain_hash, encoded, keyed_domain_hash, record_start, write_digests, write_entity,
    Decoded, Fields,
};
use super::{
    bytes, decode_array, decode_request_fields, derive_hash, write_array, write_bytes,
    write_request_fields, write_text, write_uint, AgentDecisionError, AgentDecisionRequestV1,
};
use ciborium::value::Value;
use pos_core::ids::EntityId;

const SLOT_LIMIT: usize = 32;
const INPUT_LIMIT: usize = 512;
pub(super) const REQUEST_V2_LIMIT: usize = 2048;
const CHECK_LIMIT: usize = 448;

const INPUT_MAGIC: [u8; 4] = *b"PIR1";
const REQUEST_V2_MAGIC: [u8; 4] = *b"PQR1";
const CHECK_MAGIC: [u8; 4] = *b"RCK1";

/// The registered name of a decision's sampling stream.
const DECISION_STREAM: &str = "pigloros.model.choice.v1";

const INPUT_DOMAIN: &[u8] = b"PiglorOS.ProviderInput.v1\0";
const CHECK_DOMAIN: &[u8] = b"PiglorOS.ReplayCheck.v1\0";
const FIXTURE_KEY_DOMAIN: &[u8] = b"PiglorOS.ProviderFixtureKey.v1\0";

/// What a model provider is asked for.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RequestKindV1 {
    Decision,
    Render,
}

impl RequestKindV1 {
    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            Self::Decision => 0,
            Self::Render => 1,
        }
    }

    const fn from_code(code: u8) -> Decoded<Self> {
        match code {
            0 => Ok(Self::Decision),
            1 => Ok(Self::Render),
            _ => Err(AgentDecisionError::MalformedWire),
        }
    }
}

/// `SLT1`: the Timeline-free address of one provider request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReplaySlotV1 {
    pub subject: EntityId,
    pub tick: u64,
    pub kind: RequestKindV1,
    pub ordinal: u16,
}

impl ReplaySlotV1 {
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        encoded(|output| self.write(output))
    }

    /// # Errors
    ///
    /// Returns [`AgentDecisionError::MalformedWire`] for any non-canonical input.
    pub fn decode(input: &[u8]) -> Result<Self, AgentDecisionError> {
        let slot = Fields::open(input, SLOT_LIMIT).and_then(Self::from_fields)?;
        canonical(input, slot, Self::encode)
    }

    pub(super) fn write(&self, output: &mut Vec<u8>) {
        write_array(output, 4);
        write_entity(output, self.subject);
        write_uint(output, self.tick);
        write_uint(output, u64::from(self.kind.code()));
        write_uint(output, u64::from(self.ordinal));
    }

    pub(super) fn read(value: Value) -> Decoded<Self> {
        Fields::of(value).and_then(Self::from_fields)
    }

    fn from_fields(mut fields: Fields) -> Decoded<Self> {
        Ok(Self {
            subject: fields.entity()?,
            tick: fields.int()?,
            kind: fields.int().and_then(RequestKindV1::from_code)?,
            ordinal: fields.int()?,
        })
    }
}

/// Which closure record a model configuration digest names.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConfigurationKindV1 {
    /// A local model artifact closure.
    Local,
    /// A hosted model closure.
    Hosted,
}

impl ConfigurationKindV1 {
    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            Self::Local => 0,
            Self::Hosted => 1,
        }
    }

    const fn from_code(code: u8) -> Decoded<Self> {
        match code {
            0 => Ok(Self::Local),
            1 => Ok(Self::Hosted),
            _ => Err(AgentDecisionError::MalformedWire),
        }
    }
}

/// The digest of the recorded model configuration, with its kind.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ModelConfigurationV1 {
    pub kind: ConfigurationKindV1,
    pub digest: [u8; 32],
}

impl ModelConfigurationV1 {
    fn write(self, output: &mut Vec<u8>) {
        write_uint(output, u64::from(self.kind.code()));
        write_bytes(output, &self.digest);
    }

    fn from_fields(fields: &mut Fields) -> Decoded<Self> {
        Ok(Self {
            kind: fields.int().and_then(ConfigurationKindV1::from_code)?,
            digest: fields.bytes()?,
        })
    }
}

/// The mode in which a run's provider attempts were made.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TierV1 {
    Live,
    Recorded,
    Strict,
}

impl TierV1 {
    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            Self::Live => 0,
            Self::Recorded => 1,
            Self::Strict => 2,
        }
    }

    const fn from_code(code: u8) -> Decoded<Self> {
        match code {
            0 => Ok(Self::Live),
            1 => Ok(Self::Recorded),
            2 => Ok(Self::Strict),
            _ => Err(AgentDecisionError::MalformedWire),
        }
    }
}

/// `PIR1`: everything a decision's answer depends on, known before the call.
///
/// A render has no `PIR1`, so a render slot is refused.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProviderInputV1 {
    /// The digest of the `PQR1` V1 request.
    pub request_v1_digest: [u8; 32],
    pub observation_digest: [u8; 32],
    pub state_digest: [u8; 32],
    pub content_root_digest: [u8; 32],
    pub prompt_digest: [u8; 32],
    pub configuration: ModelConfigurationV1,
    pub tier: TierV1,
    /// The run coordinate of the sampling stream.
    pub run_id: [u8; 16],
    /// The scheduler phase coordinate of the sampling stream.
    pub phase: u64,
    pub seed_draw: u64,
    pub slot: ReplaySlotV1,
    pub consent_answer_digest: [u8; 32],
}

impl ProviderInputV1 {
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut output = record_start(14, INPUT_MAGIC, 1);
        write_bytes(&mut output, &self.request_v1_digest);
        write_bytes(&mut output, &self.observation_digest);
        write_bytes(&mut output, &self.state_digest);
        write_bytes(&mut output, &self.content_root_digest);
        write_bytes(&mut output, &self.prompt_digest);
        self.configuration.write(&mut output);
        write_uint(&mut output, u64::from(self.tier.code()));
        self.write_sampling_coordinates(&mut output);
        write_uint(&mut output, self.seed_draw);
        self.slot.write(&mut output);
        write_bytes(&mut output, &self.consent_answer_digest);
        output
    }

    /// Writes `run_id`, tick, phase, agent and stream; the slot fixes all but two.
    fn write_sampling_coordinates(&self, output: &mut Vec<u8>) {
        write_array(output, 5);
        write_bytes(output, &self.run_id);
        write_uint(output, self.slot.tick);
        write_uint(output, self.phase);
        write_entity(output, self.slot.subject);
        write_array(output, 2);
        write_text(output, DECISION_STREAM);
        write_uint(output, u64::from(self.slot.ordinal));
    }

    /// # Errors
    ///
    /// Returns [`AgentDecisionError::MalformedWire`] for a render slot or any
    /// non-canonical input.
    pub fn decode(input: &[u8]) -> Result<Self, AgentDecisionError> {
        let decoded = Fields::open(input, INPUT_LIMIT).and_then(Self::from_fields)?;
        canonical(input, decoded, Self::encode)
    }

    #[must_use]
    pub fn digest(&self) -> [u8; 32] {
        domain_hash(INPUT_DOMAIN, &self.encode())
    }

    pub(super) fn read(value: Value) -> Decoded<Self> {
        Fields::of(value).and_then(Self::from_fields)
    }

    fn from_fields(mut fields: Fields) -> Decoded<Self> {
        fields.header()?;
        let request_v1_digest = fields.bytes()?;
        let observation_digest = fields.bytes()?;
        let state_digest = fields.bytes()?;
        let content_root_digest = fields.bytes()?;
        let prompt_digest = fields.bytes()?;
        let configuration = ModelConfigurationV1::from_fields(&mut fields)?;
        let tier = fields.int().and_then(TierV1::from_code)?;
        let mut coordinates = fields.value().and_then(Fields::of)?;
        let run_id = coordinates.bytes()?;
        coordinates.value()?;
        let phase = coordinates.int()?;
        let seed_draw = fields.int()?;
        let slot: ReplaySlotV1 = fields.value().and_then(ReplaySlotV1::read)?;
        if slot.kind != RequestKindV1::Decision {
            return Err(AgentDecisionError::MalformedWire);
        }
        Ok(Self {
            request_v1_digest,
            observation_digest,
            state_digest,
            content_root_digest,
            prompt_digest,
            configuration,
            tier,
            run_id,
            phase,
            seed_draw,
            slot,
            consent_answer_digest: fields.bytes()?,
        })
    }
}

/// `PQR1` V2: the V1 request fields and the digest of its `PIR1` record.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AgentDecisionRequestV2 {
    pub request: AgentDecisionRequestV1,
    pub provider_input_digest: [u8; 32],
}

impl AgentDecisionRequestV2 {
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut output = record_start(14, REQUEST_V2_MAGIC, 2);
        write_request_fields(&mut output, &self.request);
        write_bytes(&mut output, &self.provider_input_digest);
        output
    }

    /// # Errors
    ///
    /// Returns [`AgentDecisionError::MalformedWire`] for any non-canonical V2 input.
    pub fn decode(input: &[u8]) -> Result<Self, AgentDecisionError> {
        let values = decode_array(input, REQUEST_V2_LIMIT)?;
        let decoded = Self::read(&values)?;
        canonical(input, decoded, Self::encode)
    }

    /// The exact canonical request digest.
    #[must_use]
    pub fn hash(&self) -> [u8; 32] {
        derive_hash("pigloros.agent.request.v2", &self.encode())
    }

    /// Whether `input` is the record both digests of this request name.
    #[must_use]
    pub fn binds(&self, input: &ProviderInputV1) -> bool {
        let request_v1_digest = derive_hash(
            "pigloros.agent.request.v1",
            &self.request.encode_canonical(),
        );
        input.digest() == self.provider_input_digest && input.request_v1_digest == request_v1_digest
    }

    pub(super) fn read(values: &[Value]) -> Decoded<Self> {
        let request = values
            .get(2..13)
            .ok_or(AgentDecisionError::MalformedWire)
            .and_then(decode_request_fields)?;
        let provider_input_digest =
            bytes::<32>(values.get(13)).ok_or(AgentDecisionError::MalformedWire)?;
        Ok(Self {
            request,
            provider_input_digest,
        })
    }
}

/// The content root digest and the digests of its five sections, in section order.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ContentDigestsV1 {
    pub root: [u8; 32],
    /// Observations, memory, state, catalogue and act.
    pub sections: [[u8; 32]; 5],
}

/// `RCK1`: what a factual recording is compared by.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReplayCheckV1 {
    pub slot: ReplaySlotV1,
    pub content: ContentDigestsV1,
    pub render_digest: [u8; 32],
    pub closure: ModelConfigurationV1,
    pub catalogue_hash: [u8; 32],
    pub decoding_digest: [u8; 32],
    pub seed_draw: u64,
}

impl ReplayCheckV1 {
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut output = record_start(11, CHECK_MAGIC, 1);
        self.write_fields(&mut output);
        output
    }

    /// # Errors
    ///
    /// Returns [`AgentDecisionError::MalformedWire`] for any non-canonical input.
    pub fn decode(input: &[u8]) -> Result<Self, AgentDecisionError> {
        let decoded = Fields::open(input, CHECK_LIMIT).and_then(Self::from_fields)?;
        canonical(input, decoded, Self::encode)
    }

    #[must_use]
    pub fn digest(&self) -> [u8; 32] {
        domain_hash(CHECK_DOMAIN, &self.encode())
    }

    /// The `ProviderFixtureKeyV1` integrity tag over the request kind and the check.
    #[must_use]
    pub fn integrity_tag(&self, provenance_key: &[u8; 32]) -> [u8; 32] {
        let tagged = encoded(|output| {
            write_array(output, 10);
            write_uint(output, u64::from(self.slot.kind.code()));
            self.write_fields(output);
        });
        keyed_domain_hash(provenance_key, FIXTURE_KEY_DOMAIN, &tagged)
    }

    fn write_fields(&self, output: &mut Vec<u8>) {
        self.slot.write(output);
        write_bytes(output, &self.content.root);
        write_digests(output, &self.content.sections);
        write_bytes(output, &self.render_digest);
        self.closure.write(output);
        write_bytes(output, &self.catalogue_hash);
        write_bytes(output, &self.decoding_digest);
        write_uint(output, self.seed_draw);
    }

    pub(super) fn read(value: Value) -> Decoded<Self> {
        Fields::of(value).and_then(Self::from_fields)
    }

    fn from_fields(mut fields: Fields) -> Decoded<Self> {
        fields.header()?;
        let slot = fields.value().and_then(ReplaySlotV1::read)?;
        let root = fields.bytes()?;
        let mut digests = fields.value().and_then(Fields::of)?;
        let sections = [
            digests.bytes()?,
            digests.bytes()?,
            digests.bytes()?,
            digests.bytes()?,
            digests.bytes()?,
        ];
        Ok(Self {
            slot,
            content: ContentDigestsV1 { root, sections },
            render_digest: fields.bytes()?,
            closure: ModelConfigurationV1::from_fields(&mut fields)?,
            catalogue_hash: fields.bytes()?,
            decoding_digest: fields.bytes()?,
            seed_draw: fields.int()?,
        })
    }
}

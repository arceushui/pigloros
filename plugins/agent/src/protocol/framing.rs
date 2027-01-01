//! The digest framings a model provider request binds, and the consent answers
//! one of them covers.

use super::closure::WeightFileV1;
use super::model::ReplaySlotV1;
use super::wire::{
    bool_of, canonical, domain_hash, encoded, keyed_domain_hash, write_bool, write_entity,
    write_list, write_optional_digest, Decoded, Fields,
};
use super::{write_array, write_bytes, write_text, write_uint, AgentDecisionError};
use ciborium::value::Value;
use pos_core::ids::{EntityId, TimelineId};
use std::collections::BTreeSet;

const ANSWERS_LIMIT: usize = 30_723;
const MAX_ANSWERS: usize = 1024;

const OBSERVATION_DOMAIN: &[u8] = b"PiglorOS.ProviderInput.Observation.v1\0";
const STATE_DOMAIN: &[u8] = b"PiglorOS.ProviderInput.State.v1\0";
const PROMPT_DOMAIN: &[u8] = b"PiglorOS.ProviderInput.Prompt.v1\0";
const ANSWERS_DOMAIN: &[u8] = b"PiglorOS.ConsentAnswers.v1\0";
const RENDER_DOMAIN: &[u8] = b"PiglorOS.PromptRender.v1\0";
const CATALOGUE_DOMAIN: &[u8] = b"PiglorOS.ModelCatalogue.v1\0";
const LOADED_WEIGHTS_DOMAIN: &[u8] = b"PiglorOS.LoadedWeights.v1\0";
const GOAL_ASSIGNMENT_DOMAIN: &[u8] = b"PiglorOS.ResidentGoalAssignment.v1\0";

/// The `RSR1` record type under which the consent answers are sealed.
pub const CONSENT_ANSWERS_RECORD_TYPE: u16 = 1;

/// The observation digest, from the BLAKE3 of the `OBS1` bytes.
#[must_use]
pub fn observation_digest(provenance_key: &[u8; 32], obs1_hash: &[u8; 32]) -> [u8; 32] {
    keyed_domain_hash(provenance_key, OBSERVATION_DOMAIN, obs1_hash)
}

/// The state digest, from the BLAKE3 of the `RSS1` bytes.
#[must_use]
pub fn state_digest(provenance_key: &[u8; 32], rss1_hash: &[u8; 32]) -> [u8; 32] {
    keyed_domain_hash(provenance_key, STATE_DOMAIN, rss1_hash)
}

/// The keyed digest of a canonical prompt.
///
/// `key` is the provenance key, or the content digest key where the content has
/// read keys.
#[must_use]
pub fn prompt_digest(key: &[u8; 32], prompt: &str) -> [u8; 32] {
    keyed_domain_hash(key, PROMPT_DOMAIN, prompt.as_bytes())
}

/// The render digest of a decision's prompt.
#[must_use]
pub fn prompt_render_digest(
    template_id: &str,
    template_version: u32,
    renderer_code_hash: &[u8; 32],
) -> [u8; 32] {
    let item = encoded(|output| {
        write_array(output, 3);
        write_text(output, template_id);
        write_uint(output, u64::from(template_version));
        write_bytes(output, renderer_code_hash);
    });
    domain_hash(RENDER_DOMAIN, &item)
}

/// What the catalogue hash of a decision binds.
///
/// These name the static catalogue a room draws from and the documents whose
/// labels the prompt shows.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CatalogueBindingV1 {
    pub correlation_id: [u8; 16],
    pub act_table_version: u16,
    pub act_kinds: BTreeSet<u16>,
    /// The digest of the room's speech topics, if it has them.
    pub speech_topics: Option<[u8; 32]>,
    pub resident_goals: Option<[u8; 32]>,
    pub resident_memory_codes: Option<[u8; 32]>,
}

impl CatalogueBindingV1 {
    #[must_use]
    pub fn catalogue_hash(&self) -> [u8; 32] {
        let act_kinds: Vec<u16> = self.act_kinds.iter().copied().collect();
        let item = encoded(|output| {
            write_array(output, 6);
            write_bytes(output, &self.correlation_id);
            write_uint(output, u64::from(self.act_table_version));
            write_list(output, &act_kinds, |&kind, output| {
                write_uint(output, u64::from(kind));
            });
            write_optional_digest(output, self.speech_topics);
            write_optional_digest(output, self.resident_goals);
            write_optional_digest(output, self.resident_memory_codes);
        });
        domain_hash(CATALOGUE_DOMAIN, &item)
    }
}

/// The digest of the weight files an engine loaded.
#[must_use]
pub fn loaded_weights_digest(files: &[WeightFileV1]) -> [u8; 32] {
    let mut by_name: Vec<&WeightFileV1> = files.iter().collect();
    by_name.sort_by(|left, right| left.name.cmp(&right.name));
    let item = encoded(|output| {
        write_list(output, &by_name, |file, output| file.write(output));
    });
    domain_hash(LOADED_WEIGHTS_DOMAIN, &item)
}

/// The rank of a goal for a resident's first goals; the lowest are assigned.
#[must_use]
pub fn resident_goal_rank(resident: EntityId, code: u16) -> [u8; 32] {
    let mut bytes = resident.inner().to_bytes().to_vec();
    bytes.extend_from_slice(&code.to_be_bytes());
    domain_hash(GOAL_ASSIGNMENT_DOMAIN, &bytes)
}

/// The dedicated consent a person was asked about.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum ConsentModalityV1 {
    Remember = 16,
    ExternalProcessing = 32,
}

impl ConsentModalityV1 {
    #[must_use]
    pub const fn code(self) -> u8 {
        self as u8
    }

    fn from_code(code: u8) -> Decoded<Self> {
        [Self::Remember, Self::ExternalProcessing]
            .into_iter()
            .find(|modality| modality.code() == code)
            .ok_or(AgentDecisionError::MalformedWire)
    }
}

/// Whether one grant admitted one modality.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ConsentAnswerV1 {
    pub subject: EntityId,
    pub grant_seq: u64,
    pub modality: ConsentModalityV1,
    pub admitted: bool,
}

impl ConsentAnswerV1 {
    const fn order(&self) -> (EntityId, u64, ConsentModalityV1) {
        (self.subject, self.grant_seq, self.modality)
    }

    fn write(&self, output: &mut Vec<u8>) {
        write_array(output, 4);
        write_entity(output, self.subject);
        write_uint(output, self.grant_seq);
        write_uint(output, u64::from(self.modality.code()));
        write_bool(output, self.admitted);
    }

    fn read(value: Value) -> Decoded<Self> {
        let mut fields = Fields::of(value)?;
        Ok(Self {
            subject: fields.entity()?,
            grant_seq: fields.int()?,
            modality: fields.int().and_then(ConsentModalityV1::from_code)?,
            admitted: fields.value().and_then(bool_of)?,
        })
    }
}

/// The consent answers a request's content depended on.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ConsentAnswersV1(Vec<ConsentAnswerV1>);

impl ConsentAnswersV1 {
    /// Puts the answers in order of subject, grant and modality.
    ///
    /// # Errors
    ///
    /// Returns [`AgentDecisionError::InconsistentModelRecord`] for more than
    /// 1,024 answers, or one subject, grant and modality answered twice.
    pub fn try_new(mut answers: Vec<ConsentAnswerV1>) -> Result<Self, AgentDecisionError> {
        answers.sort_unstable_by_key(ConsentAnswerV1::order);
        let unique = answers
            .windows(2)
            .all(|pair| pair[0].order() != pair[1].order());
        (unique && answers.len() <= MAX_ANSWERS)
            .then_some(Self(answers))
            .ok_or(AgentDecisionError::InconsistentModelRecord)
    }

    #[must_use]
    pub fn answers(&self) -> &[ConsentAnswerV1] {
        &self.0
    }

    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        encoded(|output| write_list(output, &self.0, ConsentAnswerV1::write))
    }

    /// # Errors
    ///
    /// Returns [`AgentDecisionError`] for non-canonical input, which
    /// includes answers out of order.
    pub fn decode(input: &[u8]) -> Result<Self, AgentDecisionError> {
        let answers = Fields::open(input, ANSWERS_LIMIT)
            .and_then(|mut fields| fields.rest(ConsentAnswerV1::read))
            .and_then(Self::try_new)?;
        canonical(input, answers, Self::encode)
    }

    /// The consent answer digest a provider input binds.
    #[must_use]
    pub fn digest(&self, provenance_key: &[u8; 32]) -> [u8; 32] {
        keyed_domain_hash(provenance_key, ANSWERS_DOMAIN, &self.encode())
    }
}

/// The record id under which the answers of one slot are sealed.
#[must_use]
pub fn consent_answers_record_id(timeline_id: TimelineId, slot: ReplaySlotV1) -> Vec<u8> {
    encoded(|output| {
        write_array(output, 2);
        write_bytes(output, &timeline_id.inner().to_bytes());
        slot.write(output);
    })
}

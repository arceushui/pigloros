//! The result and local attempt records nested in a model decision record.

use super::choice::{ModelChoiceV1, ModelConfidenceV1, ProviderDecisionV2};
use super::model::RequestKindV1;
use super::recording::EmbeddedRecordV1;
use super::wire::{
    bytes_of, canonical, domain_hash, int_of, record_start, write_list, write_null, write_optional,
    write_optional_digest, Decoded, Fields,
};
use super::{write_array, write_bytes, write_uint, AgentDecisionError, DecisionNoActionCodeV1};
use ciborium::value::Value;
use std::num::NonZeroU32;

const ATTEMPT_LIMIT: usize = 256;
const MAX_ATTEMPTS: usize = 4;
const LOCAL_ATTEMPT_MAGIC: [u8; 4] = *b"LAR1";
const LOCAL_ATTEMPT_DOMAIN: &[u8] = b"PiglorOS.LocalAttempt.v1\0";

/// How one local attempt ended.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LocalAttemptOutcomeV1 {
    Answered = 0,
    EngineError = 1,
    OutOfMemory = 2,
    Late = 3,
    RefusedByHostCheck = 4,
}

impl LocalAttemptOutcomeV1 {
    const ALL: [Self; 5] = [
        Self::Answered,
        Self::EngineError,
        Self::OutOfMemory,
        Self::Late,
        Self::RefusedByHostCheck,
    ];

    #[must_use]
    pub const fn code(self) -> u8 {
        self as u8
    }

    fn from_code(code: u8) -> Decoded<Self> {
        Self::ALL
            .into_iter()
            .find(|outcome| outcome.code() == code)
            .ok_or(AgentDecisionError::MalformedWire)
    }

    /// The no-action outcome of a live decision whose last allowed attempt
    /// ended this way; an answer has none.
    #[must_use]
    pub const fn live_no_action(self) -> Option<DecisionNoActionCodeV1> {
        match self {
            Self::Answered => None,
            Self::EngineError | Self::OutOfMemory | Self::Late => {
                Some(DecisionNoActionCodeV1::ProviderUnavailable)
            }
            Self::RefusedByHostCheck => Some(DecisionNoActionCodeV1::ResponseValueInvalid),
        }
    }
}

/// The least `n` with `2^n` at least the scored tokens, so that no exact token
/// count is recorded.
#[must_use]
pub fn scoring_token_bucket(tokens: NonZeroU32) -> u8 {
    let bits = u32::BITS - (tokens.get() - 1).leading_zeros();
    u8::try_from(bits).unwrap_or(u8::MAX)
}

/// `LAR1`: one attempt of the local provider.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LocalAttemptRecordV1 {
    /// 0 to 3, in order without gaps within one decision record.
    pub ordinal: u8,
    pub outcome: LocalAttemptOutcomeV1,
    pub loaded_weights_digest: Option<[u8; 32]>,
    pub mee1_digest: [u8; 32],
    /// [`scoring_token_bucket`] of the scored tokens; `None` if nothing was scored.
    pub token_bucket: Option<u8>,
}

impl LocalAttemptRecordV1 {
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut output = record_start(7, LOCAL_ATTEMPT_MAGIC, 1);
        write_uint(&mut output, u64::from(self.ordinal));
        write_uint(&mut output, u64::from(self.outcome.code()));
        write_optional_digest(&mut output, self.loaded_weights_digest);
        write_bytes(&mut output, &self.mee1_digest);
        write_optional(&mut output, self.token_bucket, |bucket, output| {
            write_uint(output, u64::from(bucket));
        });
        output
    }

    /// # Errors
    ///
    /// Returns [`AgentDecisionError::MalformedWire`] for any non-canonical
    /// input or an ordinal above 3.
    pub fn decode(input: &[u8]) -> Result<Self, AgentDecisionError> {
        let record = Fields::open(input, ATTEMPT_LIMIT).and_then(Self::from_fields)?;
        canonical(input, record, Self::encode)
    }

    #[must_use]
    pub fn digest(&self) -> [u8; 32] {
        domain_hash(LOCAL_ATTEMPT_DOMAIN, &self.encode())
    }

    fn write(&self, output: &mut Vec<u8>) {
        output.extend(self.encode());
    }

    /// Whether the attempt ran on what a record reports as used.
    fn ran_on(&self, loaded_weights_digest: [u8; 32], mee1_digest: [u8; 32]) -> bool {
        self.mee1_digest == mee1_digest
            && self
                .loaded_weights_digest
                .is_none_or(|loaded| loaded == loaded_weights_digest)
    }

    fn read(value: Value) -> Decoded<Self> {
        Fields::of(value).and_then(Self::from_fields)
    }

    fn from_fields(mut fields: Fields) -> Decoded<Self> {
        fields.header()?;
        let ordinal: u8 = fields.int()?;
        if usize::from(ordinal) >= MAX_ATTEMPTS {
            return Err(AgentDecisionError::MalformedWire);
        }
        Ok(Self {
            ordinal,
            outcome: fields.int().and_then(LocalAttemptOutcomeV1::from_code)?,
            loaded_weights_digest: fields.optional(bytes_of)?,
            mee1_digest: fields.bytes()?,
            token_bucket: fields.optional(int_of)?,
        })
    }
}

/// Whether a record holds a value that its outcome may or may not have.
#[derive(Clone, Copy)]
enum Presence {
    Required,
    Absent,
    Either,
}

impl Presence {
    const fn admits(self, present: bool) -> bool {
        match self {
            Self::Required => present,
            Self::Absent => !present,
            Self::Either => true,
        }
    }
}

/// Why a model request led to no choice or no words.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ModelNoActionV2 {
    /// Codes 1 to 9.
    Provider(DecisionNoActionCodeV1),
    PromptContentInvalid,
    GateBlocked,
    ConsentChangedBeforeSend,
    ConsentChangedBeforeCommit {
        consent_position: u64,
    },
    PromptTooLarge,
    /// Renders only.
    PresentationOnly,
    /// Renders only.
    ContentCheck,
    TargetCap,
    ExchangeClosed,
}

impl ModelNoActionV2 {
    /// The host's reasons that carry no value.
    const HOST: [Self; 8] = [
        Self::PromptContentInvalid,
        Self::GateBlocked,
        Self::ConsentChangedBeforeSend,
        Self::PromptTooLarge,
        Self::PresentationOnly,
        Self::ContentCheck,
        Self::TargetCap,
        Self::ExchangeClosed,
    ];

    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            Self::Provider(code) => code.code(),
            Self::PromptContentInvalid => 10,
            Self::GateBlocked => 11,
            Self::ConsentChangedBeforeSend => 12,
            Self::ConsentChangedBeforeCommit { .. } => 13,
            Self::PromptTooLarge => 14,
            Self::PresentationOnly => 15,
            Self::ContentCheck => 16,
            Self::TargetCap => 17,
            Self::ExchangeClosed => 18,
        }
    }

    /// The position of the consent change, which only reason 13 records.
    #[must_use]
    pub const fn consent_position(self) -> Option<u64> {
        match self {
            Self::ConsentChangedBeforeCommit { consent_position } => Some(consent_position),
            _ => None,
        }
    }

    fn from_wire(code: u8, consent_position: Option<u64>) -> Option<Self> {
        DecisionNoActionCodeV1::from_code(u64::from(code))
            .map(Self::Provider)
            .or_else(|| Self::HOST.into_iter().find(|reason| reason.code() == code))
            .or_else(|| {
                consent_position
                    .map(|consent_position| Self::ConsentChangedBeforeCommit { consent_position })
                    .filter(|reason| reason.code() == code)
            })
    }

    fn write(self, output: &mut Vec<u8>) {
        write_uint(output, u64::from(self.code()));
        write_optional(output, self.consent_position(), |position, output| {
            write_uint(output, position);
        });
    }

    fn read(fields: &mut Fields) -> Decoded<Self> {
        let code = fields.int()?;
        let consent_position = fields.optional(int_of)?;
        Self::from_wire(code, consent_position).ok_or(AgentDecisionError::MalformedWire)
    }

    const fn is_render_only(self) -> bool {
        matches!(self, Self::PresentationOnly | Self::ContentCheck)
    }

    /// Whether the request reached a provider.
    const fn provider_presence(self) -> Presence {
        match self {
            Self::Provider(DecisionNoActionCodeV1::ProviderUnavailable)
            | Self::ConsentChangedBeforeCommit { .. } => Presence::Either,
            Self::PromptContentInvalid
            | Self::ConsentChangedBeforeSend
            | Self::PromptTooLarge
            | Self::PresentationOnly => Presence::Absent,
            _ => Presence::Required,
        }
    }

    /// Whether a decision with this reason records a digest of refused bytes.
    const fn refused_bytes_presence(self) -> Presence {
        match self {
            Self::Provider(DecisionNoActionCodeV1::ResponseTooLarge) => Presence::Either,
            Self::Provider(
                DecisionNoActionCodeV1::ResponseMalformed
                | DecisionNoActionCodeV1::ResponseVersionUnsupported
                | DecisionNoActionCodeV1::ResponseValueInvalid,
            ) => Presence::Required,
            _ => Presence::Absent,
        }
    }
}

/// How a model decision ended.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DecisionOutcomeV2 {
    Chosen {
        choice: ModelChoiceV1,
        confidence: ModelConfidenceV1,
    },
    NoAction(ModelNoActionV2),
}

impl DecisionOutcomeV2 {
    /// The `PDP1` response these fields rebuild, for an outcome that is the
    /// provider's own answer.
    #[must_use]
    pub fn rebuilt_response(&self) -> Option<ProviderDecisionV2> {
        match self {
            Self::Chosen { choice, confidence } => Some(ProviderDecisionV2::Answer {
                choice: choice.clone(),
                confidence: *confidence,
            }),
            Self::NoAction(ModelNoActionV2::Provider(DecisionNoActionCodeV1::ProviderNoAction)) => {
                Some(ProviderDecisionV2::NoAction)
            }
            Self::NoAction(_) => None,
        }
    }

    /// Whether `response_digest` is what this outcome records.
    fn admits_digest(&self, response_digest: Option<[u8; 32]>) -> bool {
        match self {
            Self::NoAction(reason)
                if *reason
                    != ModelNoActionV2::Provider(DecisionNoActionCodeV1::ProviderNoAction) =>
            {
                reason
                    .refused_bytes_presence()
                    .admits(response_digest.is_some())
            }
            _ => {
                let response = self.rebuilt_response();
                response_digest == response.map(|response| response.response_digest())
            }
        }
    }

    fn write(&self, output: &mut Vec<u8>) {
        match self {
            Self::Chosen { choice, confidence } => {
                write_array(output, 3);
                write_uint(output, 0);
                choice.write(output);
                confidence.write(output);
            }
            Self::NoAction(reason) => {
                write_array(output, 3);
                write_uint(output, 1);
                reason.write(output);
            }
        }
    }

    fn read(value: Value) -> Decoded<Self> {
        let mut fields = Fields::of(value)?;
        let tag: u8 = fields.int()?;
        if tag == 0 {
            Ok(Self::Chosen {
                choice: fields.value().and_then(ModelChoiceV1::read)?,
                confidence: ModelConfidenceV1::read(&mut fields)?,
            })
        } else {
            ModelNoActionV2::read(&mut fields).map(Self::NoAction)
        }
    }
}

/// What the content check saw of the words a render made.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MadeWordsV2 {
    /// 0 for 0 to 63 bytes, then `n` for `64 * 2^(n-1)` to `64 * 2^n - 1`.
    pub length_bucket: u8,
    pub check_code: u8,
}

/// How a render ended.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RenderOutcomeV2 {
    Words {
        artifact_digest: [u8; 32],
        made: MadeWordsV2,
    },
    Withheld {
        reason: ModelNoActionV2,
        /// `None` where no words were made.
        made: Option<MadeWordsV2>,
    },
}

impl RenderOutcomeV2 {
    fn write(self, output: &mut Vec<u8>) {
        match self {
            Self::Words {
                artifact_digest,
                made,
            } => {
                write_array(output, 4);
                write_uint(output, 0);
                write_bytes(output, &artifact_digest);
                write_uint(output, u64::from(made.length_bucket));
                write_uint(output, u64::from(made.check_code));
            }
            Self::Withheld { reason, made } => {
                write_array(output, 5);
                write_uint(output, 1);
                reason.write(output);
                let Some(made) = made else {
                    write_null(output);
                    write_null(output);
                    return;
                };
                write_uint(output, u64::from(made.length_bucket));
                write_uint(output, u64::from(made.check_code));
            }
        }
    }

    fn read(value: Value) -> Decoded<Self> {
        let mut fields = Fields::of(value)?;
        let tag: u8 = fields.int()?;
        if tag == 0 {
            return Ok(Self::Words {
                artifact_digest: fields.bytes()?,
                made: MadeWordsV2 {
                    length_bucket: fields.int()?,
                    check_code: fields.int()?,
                },
            });
        }
        let reason = ModelNoActionV2::read(&mut fields)?;
        let length_bucket: Option<u8> = fields.optional(int_of)?;
        let check_code: Option<u8> = fields.optional(int_of)?;
        Ok(Self::Withheld {
            reason,
            made: length_bucket
                .zip(check_code)
                .map(|(length_bucket, check_code)| MadeWordsV2 {
                    length_bucket,
                    check_code,
                }),
        })
    }
}

/// How the request of one slot ended.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ProviderOutcomeV2 {
    Decision(DecisionOutcomeV2),
    Render(RenderOutcomeV2),
}

impl ProviderOutcomeV2 {
    #[must_use]
    pub const fn kind(&self) -> RequestKindV1 {
        match self {
            Self::Decision(_) => RequestKindV1::Decision,
            Self::Render(_) => RequestKindV1::Render,
        }
    }

    const fn reason(&self) -> Option<ModelNoActionV2> {
        match self {
            Self::Decision(DecisionOutcomeV2::NoAction(reason))
            | Self::Render(RenderOutcomeV2::Withheld { reason, .. }) => Some(*reason),
            Self::Decision(DecisionOutcomeV2::Chosen { .. })
            | Self::Render(RenderOutcomeV2::Words { .. }) => None,
        }
    }

    /// Whether this can be the result of a local attempt that ended `last`: a
    /// choice or words need an answer, and a decision tells a refused host
    /// check from an unavailable provider.
    fn can_follow(&self, last: LocalAttemptOutcomeV1) -> bool {
        let refused = last == LocalAttemptOutcomeV1::RefusedByHostCheck;
        match self {
            Self::Decision(DecisionOutcomeV2::NoAction(ModelNoActionV2::Provider(code))) => {
                match code {
                    DecisionNoActionCodeV1::ProviderUnavailable => !refused,
                    DecisionNoActionCodeV1::ResponseValueInvalid => refused,
                    _ => true,
                }
            }
            _ => self.reason().is_some() || last == LocalAttemptOutcomeV1::Answered,
        }
    }

    /// Whether this is the result of `last`, the last local attempt, on what
    /// the record reports as used. A choice or words need an attempt.
    fn is_result_of(
        &self,
        last: Option<&LocalAttemptRecordV1>,
        loaded_weights_digest: [u8; 32],
        mee1_digest: [u8; 32],
    ) -> bool {
        last.map_or_else(
            || self.reason().is_some(),
            |last| last.ran_on(loaded_weights_digest, mee1_digest) && self.can_follow(last.outcome),
        )
    }

    fn admits_digest(&self, response_digest: Option<[u8; 32]>) -> bool {
        match self {
            Self::Decision(outcome) => {
                !self.reason().is_some_and(ModelNoActionV2::is_render_only)
                    && outcome.admits_digest(response_digest)
            }
            Self::Render(_) => response_digest.is_none(),
        }
    }

    fn write(&self, output: &mut Vec<u8>) {
        match self {
            Self::Decision(outcome) => outcome.write(output),
            Self::Render(outcome) => outcome.write(output),
        }
    }

    fn read(kind: u8, value: Value) -> Decoded<Self> {
        if kind == RequestKindV1::Decision.code() {
            DecisionOutcomeV2::read(value).map(Self::Decision)
        } else {
            RenderOutcomeV2::read(value).map(Self::Render)
        }
    }
}

/// What a provider reports it used, with the attempts made on it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ProviderReportV2 {
    Local {
        /// Set only for a decision whose outcome is a choice.
        weight_vector_digest: Option<[u8; 32]>,
        loaded_weights_digest: [u8; 32],
        mee1_digest: [u8; 32],
        attempts: Vec<LocalAttemptRecordV1>,
    },
    Hosted {
        served_model_digest: Option<[u8; 32]>,
        public_model_id: Option<[u8; 32]>,
        /// `HAR1` records, whose layout the hosted provider defines.
        attempts: Vec<EmbeddedRecordV1>,
    },
}

impl ProviderReportV2 {
    fn fits(&self, outcome: &ProviderOutcomeV2) -> bool {
        let confidence = match outcome {
            ProviderOutcomeV2::Decision(DecisionOutcomeV2::Chosen { confidence, .. }) => {
                Some(*confidence)
            }
            _ => None,
        };
        match self {
            Self::Local {
                weight_vector_digest,
                loaded_weights_digest,
                mee1_digest,
                attempts,
            } => {
                weight_vector_digest.is_some() == confidence.is_some()
                    && confidence.is_none_or(|confidence| confidence.get() > 0)
                    && attempts.len() <= MAX_ATTEMPTS
                    && attempts
                        .iter()
                        .zip(0..)
                        .all(|(attempt, ordinal)| attempt.ordinal == ordinal)
                    && outcome.is_result_of(attempts.last(), *loaded_weights_digest, *mee1_digest)
            }
            Self::Hosted { attempts, .. } => {
                attempts.len() <= MAX_ATTEMPTS
                    && attempts
                        .iter()
                        .all(|attempt| attempt.as_bytes().len() <= ATTEMPT_LIMIT)
            }
        }
    }

    fn write(&self, output: &mut Vec<u8>) {
        match self {
            Self::Local {
                weight_vector_digest,
                loaded_weights_digest,
                mee1_digest,
                ..
            } => {
                write_array(output, 4);
                write_uint(output, 0);
                write_optional_digest(output, *weight_vector_digest);
                write_bytes(output, loaded_weights_digest);
                write_bytes(output, mee1_digest);
            }
            Self::Hosted {
                served_model_digest,
                public_model_id,
                ..
            } => {
                write_array(output, 3);
                write_uint(output, 1);
                write_optional_digest(output, *served_model_digest);
                write_optional_digest(output, *public_model_id);
            }
        }
    }

    fn write_attempts(&self, output: &mut Vec<u8>) {
        match self {
            Self::Local { attempts, .. } => {
                write_list(output, attempts, LocalAttemptRecordV1::write);
            }
            Self::Hosted { attempts, .. } => {
                write_list(output, attempts, EmbeddedRecordV1::write);
            }
        }
    }

    fn read(value: Value, attempts: Value) -> Decoded<Self> {
        let mut fields = Fields::of(value)?;
        let mut attempts = Fields::of(attempts)?;
        let kind: u8 = fields.int()?;
        if kind == 0 {
            Ok(Self::Local {
                weight_vector_digest: fields.optional(bytes_of)?,
                loaded_weights_digest: fields.bytes()?,
                mee1_digest: fields.bytes()?,
                attempts: attempts.rest(LocalAttemptRecordV1::read)?,
            })
        } else {
            Ok(Self::Hosted {
                served_model_digest: fields.optional(bytes_of)?,
                public_model_id: fields.optional(bytes_of)?,
                attempts: attempts.rest(EmbeddedRecordV1::read)?,
            })
        }
    }
}

/// `result`: how a request ended and what its provider reports.
///
/// The record's attempt records are kept with the report, because they are
/// its provider's.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProviderResultV2 {
    pub outcome: ProviderOutcomeV2,
    /// `None` when no request was handed to a provider.
    pub provider: Option<ProviderReportV2>,
}

impl ProviderResultV2 {
    /// Whether the record of a slot of `kind` may hold this result.
    pub(super) fn agrees(&self, kind: RequestKindV1, response_digest: Option<[u8; 32]>) -> bool {
        let presence = self
            .outcome
            .reason()
            .map_or(Presence::Required, ModelNoActionV2::provider_presence);
        self.outcome.kind() == kind
            && self.outcome.admits_digest(response_digest)
            && presence.admits(self.provider.is_some())
            && self
                .provider
                .as_ref()
                .is_none_or(|provider| provider.fits(&self.outcome))
    }

    pub(super) fn write(&self, output: &mut Vec<u8>) {
        write_array(output, 3);
        write_uint(output, u64::from(self.outcome.kind().code()));
        self.outcome.write(output);
        write_optional(output, self.provider.as_ref(), ProviderReportV2::write);
    }

    pub(super) fn write_attempts(&self, output: &mut Vec<u8>) {
        let Some(provider) = &self.provider else {
            write_array(output, 0);
            return;
        };
        provider.write_attempts(output);
    }

    pub(super) fn read(result: Value, attempts: Value) -> Decoded<Self> {
        let mut fields = Fields::of(result)?;
        let kind: u8 = fields.int()?;
        Ok(Self {
            outcome: fields
                .value()
                .and_then(|value| ProviderOutcomeV2::read(kind, value))?,
            provider: fields.optional(|value| ProviderReportV2::read(value, attempts))?,
        })
    }
}

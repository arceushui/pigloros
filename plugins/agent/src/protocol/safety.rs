//! `PAP1`, `ASB1` and what the policy in force lets a model resident do.

use super::choice::WAIT_ACT_KIND;
use super::wire::{
    bool_of, bytes_of, canonical, domain_hash, record_start, write_bool, write_entity,
    write_optional_digest, Decoded, Fields,
};
use super::{write_bytes, write_uint, AgentDecisionError};
use pos_core::ids::EntityId;

const POLICY_LIMIT: usize = 64;
const BLOCKED_LIMIT: usize = 128;
/// Every bit of the participant categories and of the consent scope.
const POLICY_BITS: u8 = 0x0F;
const CATEGORY_AI: u8 = 2;
const SCOPE_ACT: u8 = 8;

const POLICY_MAGIC: [u8; 4] = *b"PAP1";
const BLOCKED_MAGIC: [u8; 4] = *b"ASB1";

const POLICY_DOMAIN: &[u8] = b"PiglorOS.AiParticipationPolicy.v1\0";

const INCONSISTENT: AgentDecisionError = AgentDecisionError::InconsistentModelRecord;

/// When AI participants are disclosed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DisclosureModeV1 {
    Always = 0,
    OnJoin = 1,
    OwnerConfiguredWithNotice = 2,
}

impl DisclosureModeV1 {
    fn from_code(code: u8) -> Decoded<Self> {
        [Self::Always, Self::OnJoin, Self::OwnerConfiguredWithNotice]
            .into_iter()
            .find(|mode| *mode as u8 == code)
            .ok_or(AgentDecisionError::MalformedWire)
    }
}

/// The fields of an AI participation policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AiParticipationPolicyFieldsV1 {
    /// Bits: 1 human, 2 ai, 4 hybrid, 8 private assistant.
    pub participant_categories: u8,
    pub disclosure_mode: DisclosureModeV1,
    /// Bits: 1 observe, 2 advise, 4 propose, 8 act.
    pub consent_scope: u8,
    pub influence_measurement: bool,
    pub policy_version: u32,
}

/// `PAP1`: who may take part in a room and how far.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AiParticipationPolicyV1(AiParticipationPolicyFieldsV1);

impl AiParticipationPolicyV1 {
    /// # Errors
    ///
    /// Returns [`AgentDecisionError::InconsistentModelRecord`] for a category
    /// or scope bit that version 1 does not name.
    pub fn try_new(fields: AiParticipationPolicyFieldsV1) -> Result<Self, AgentDecisionError> {
        let named = fields.participant_categories | fields.consent_scope;
        (named <= POLICY_BITS)
            .then_some(Self(fields))
            .ok_or(INCONSISTENT)
    }

    #[must_use]
    pub const fn fields(&self) -> &AiParticipationPolicyFieldsV1 {
        &self.0
    }

    /// The record's first `length` elements without the hash.
    fn unhashed(&self, length: usize) -> Vec<u8> {
        let fields = &self.0;
        let mut output = record_start(length, POLICY_MAGIC, 1);
        write_uint(&mut output, u64::from(fields.participant_categories));
        write_uint(&mut output, fields.disclosure_mode as u64);
        write_uint(&mut output, u64::from(fields.consent_scope));
        write_bool(&mut output, fields.influence_measurement);
        write_uint(&mut output, u64::from(fields.policy_version));
        output
    }

    /// The hash over the seven elements before it.
    #[must_use]
    pub fn policy_hash(&self) -> [u8; 32] {
        domain_hash(POLICY_DOMAIN, &self.unhashed(7))
    }

    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut output = self.unhashed(8);
        write_bytes(&mut output, &self.policy_hash());
        output
    }

    /// # Errors
    ///
    /// Returns [`AgentDecisionError`] for non-canonical input, which includes
    /// a wrong hash, or a field version 1 does not name.
    pub fn decode(input: &[u8]) -> Result<Self, AgentDecisionError> {
        let mut fields = Fields::open(input, POLICY_LIMIT)?;
        fields.header()?;
        let policy = Self::try_new(AiParticipationPolicyFieldsV1 {
            participant_categories: fields.int()?,
            disclosure_mode: fields.int().and_then(DisclosureModeV1::from_code)?,
            consent_scope: fields.int()?,
            influence_measurement: fields.value().and_then(bool_of)?,
            policy_version: fields.int()?,
        })?;
        canonical(input, policy, Self::encode)
    }
}

/// Whether the policy in force lets a model resident take an act of `act_kind`.
///
/// `wait` is always allowed. Every other act changes the shared Timeline, so it
/// needs the `ai` category and the `act` scope, and no policy allows none.
#[must_use]
pub fn resident_may_take(policy: Option<&AiParticipationPolicyV1>, act_kind: u16) -> bool {
    act_kind == WAIT_ACT_KIND
        || policy.is_some_and(|policy| {
            policy.0.participant_categories & CATEGORY_AI != 0
                && policy.0.consent_scope & SCOPE_ACT != 0
        })
}

/// Why the safety gate blocked.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SafetyBlockReasonV1 {
    ScopeNotGranted = 1,
    CategoryNotAllowed = 2,
    UnconfirmedExternalEffect = 3,
    /// The policy in force, or the lack of one, leaves only `wait`.
    PolicyLeavesOnlyWait = 4,
}

impl SafetyBlockReasonV1 {
    fn from_code(code: u8) -> Decoded<Self> {
        [
            Self::ScopeNotGranted,
            Self::CategoryNotAllowed,
            Self::UnconfirmedExternalEffect,
            Self::PolicyLeavesOnlyWait,
        ]
        .into_iter()
        .find(|reason| *reason as u8 == code)
        .ok_or(AgentDecisionError::MalformedWire)
    }
}

/// The fields of a safety block.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SafetyBlockedFieldsV1 {
    pub agent: EntityId,
    pub tick: u64,
    pub catalogue_hash: [u8; 32],
    pub reason: SafetyBlockReasonV1,
    /// The blocked decision record's hash; none where no decision was made.
    pub record_hash: Option<[u8; 32]>,
}

/// `ASB1`: the payload of `ai.safety_blocked.v1`, which names no target.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SafetyBlockedV1(SafetyBlockedFieldsV1);

impl SafetyBlockedV1 {
    /// # Errors
    ///
    /// Returns [`AgentDecisionError::InconsistentModelRecord`] unless the
    /// record hash is absent exactly where the policy leaves only `wait`.
    pub fn try_new(fields: SafetyBlockedFieldsV1) -> Result<Self, AgentDecisionError> {
        let only_wait = fields.reason == SafetyBlockReasonV1::PolicyLeavesOnlyWait;
        (only_wait == fields.record_hash.is_none())
            .then_some(Self(fields))
            .ok_or(INCONSISTENT)
    }

    #[must_use]
    pub const fn fields(&self) -> &SafetyBlockedFieldsV1 {
        &self.0
    }

    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let fields = &self.0;
        let mut output = record_start(7, BLOCKED_MAGIC, 1);
        write_entity(&mut output, fields.agent);
        write_uint(&mut output, fields.tick);
        write_bytes(&mut output, &fields.catalogue_hash);
        write_uint(&mut output, fields.reason as u64);
        write_optional_digest(&mut output, fields.record_hash);
        output
    }

    /// # Errors
    ///
    /// Returns [`AgentDecisionError`] for non-canonical or inconsistent input.
    pub fn decode(input: &[u8]) -> Result<Self, AgentDecisionError> {
        let mut fields = Fields::open(input, BLOCKED_LIMIT)?;
        fields.header()?;
        let blocked = Self::try_new(SafetyBlockedFieldsV1 {
            agent: fields.entity()?,
            tick: fields.int()?,
            catalogue_hash: fields.bytes()?,
            reason: fields.int().and_then(SafetyBlockReasonV1::from_code)?,
            record_hash: fields.optional(bytes_of)?,
        })?;
        canonical(input, blocked, Self::encode)
    }
}

//! `PAP1`, `ASB1` and what a policy lets a model resident do.

use pos_core::ids::EntityId;
use pos_plugin_agent::protocol::safety::{
    resident_may_take, AiParticipationPolicyFieldsV1, AiParticipationPolicyV1, DisclosureModeV1,
    SafetyBlockReasonV1, SafetyBlockedFieldsV1, SafetyBlockedV1,
};
use pos_plugin_agent::protocol::AgentDecisionError;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use SafetyBlockReasonV1::{
    CategoryNotAllowed, PolicyLeavesOnlyWait, ScopeNotGranted, UnconfirmedExternalEffect,
};

const INCONSISTENT: AgentDecisionError = AgentDecisionError::InconsistentModelRecord;
const MALFORMED: AgentDecisionError = AgentDecisionError::MalformedWire;

fn golden(name: &str) -> Vec<u8> {
    let vectors: BTreeMap<String, String> =
        serde_json::from_str(include_str!("vectors/resident/vectors.json")).unwrap_or_default();
    let text = vectors.get(name).cloned().unwrap_or_default();
    assert!(!text.is_empty(), "no vector {name}");
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap_or_default())
        .collect()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut text, byte| {
        assert!(write!(text, "{byte:02x}").is_ok());
        text
    })
}

/// The entity whose 16 bytes count up from 0x10, as the Python model's does.
fn agent() -> EntityId {
    let mut bytes = [0_u8; 16];
    for (byte, value) in bytes.iter_mut().zip(0x10..) {
        *byte = value;
    }
    EntityId::from_ulid(ulid::Ulid::from(bytes))
}

const fn policy_fields() -> AiParticipationPolicyFieldsV1 {
    AiParticipationPolicyFieldsV1 {
        participant_categories: 3,
        disclosure_mode: DisclosureModeV1::Always,
        consent_scope: 9,
        influence_measurement: true,
        policy_version: 7,
    }
}

fn policy(
    fields: AiParticipationPolicyFieldsV1,
) -> Result<AiParticipationPolicyV1, AgentDecisionError> {
    AiParticipationPolicyV1::try_new(fields)
}

#[test]
fn a_policy_has_the_golden_bytes_and_hash() -> Result<(), AgentDecisionError> {
    let record = policy(policy_fields())?;
    let bytes = record.encode();
    assert_eq!(hex(&bytes), hex(&golden("policy")));
    assert!(bytes.ends_with(&record.policy_hash()));
    assert_eq!(record.fields(), &policy_fields());
    assert_eq!(AiParticipationPolicyV1::decode(&bytes), Ok(record));
    for disclosure_mode in [
        DisclosureModeV1::OnJoin,
        DisclosureModeV1::OwnerConfiguredWithNotice,
    ] {
        let record = policy(AiParticipationPolicyFieldsV1 {
            disclosure_mode,
            ..policy_fields()
        })?;
        assert_eq!(
            AiParticipationPolicyV1::decode(&record.encode()),
            Ok(record)
        );
    }
    Ok(())
}

#[test]
fn a_policy_names_no_bit_past_the_fourth() {
    let widest = AiParticipationPolicyFieldsV1 {
        participant_categories: 15,
        consent_scope: 15,
        ..policy_fields()
    };
    assert!(policy(widest).is_ok());
    let categories = AiParticipationPolicyFieldsV1 {
        participant_categories: 16,
        ..policy_fields()
    };
    let scope = AiParticipationPolicyFieldsV1 {
        consent_scope: 16,
        ..policy_fields()
    };
    let both = AiParticipationPolicyFieldsV1 {
        consent_scope: 16,
        ..categories
    };
    for fields in [categories, scope, both] {
        assert_eq!(policy(fields), Err(INCONSISTENT));
    }
}

#[test]
fn a_changed_policy_is_refused() {
    let bytes = golden("policy");
    // The disclosure mode is the byte after the categories.
    let mut unknown_mode = bytes.clone();
    unknown_mode[8] = 3;
    let mut wrong_hash = bytes.clone();
    if let Some(last) = wrong_hash.last_mut() {
        *last ^= 1;
    }
    let mut trailing = bytes;
    trailing.push(0);
    for changed in [unknown_mode, wrong_hash, trailing] {
        assert_eq!(AiParticipationPolicyV1::decode(&changed), Err(MALFORMED));
    }
}

#[test]
fn only_an_ai_category_with_the_act_scope_allows_more_than_wait() -> Result<(), AgentDecisionError>
{
    for participant_categories in 0..16 {
        for consent_scope in 0..16 {
            let record = policy(AiParticipationPolicyFieldsV1 {
                participant_categories,
                consent_scope,
                ..policy_fields()
            })?;
            let acts = participant_categories & 2 == 2 && consent_scope & 8 == 8;
            assert!(resident_may_take(Some(&record), 0));
            for kind in 1..=7 {
                assert_eq!(resident_may_take(Some(&record), kind), acts);
            }
        }
    }
    assert!(resident_may_take(None, 0));
    assert!((1..=7).all(|kind| !resident_may_take(None, kind)));
    Ok(())
}

const fn blocked_fields(
    agent: EntityId,
    reason: SafetyBlockReasonV1,
    record_hash: Option<[u8; 32]>,
) -> SafetyBlockedFieldsV1 {
    SafetyBlockedFieldsV1 {
        agent,
        tick: 9,
        catalogue_hash: [0x21; 32],
        reason,
        record_hash,
    }
}

#[test]
fn a_safety_block_has_the_golden_bytes() -> Result<(), AgentDecisionError> {
    let scope = blocked_fields(agent(), ScopeNotGranted, Some([0x22; 32]));
    let only_wait = SafetyBlockedFieldsV1 {
        tick: 10,
        ..blocked_fields(agent(), PolicyLeavesOnlyWait, None)
    };
    for (fields, vector) in [(scope, "blocked_scope"), (only_wait, "blocked_only_wait")] {
        let record = SafetyBlockedV1::try_new(fields)?;
        assert_eq!(hex(&record.encode()), hex(&golden(vector)));
        assert_eq!(record.fields(), &fields);
        assert_eq!(SafetyBlockedV1::decode(&record.encode()), Ok(record));
    }
    for reason in [CategoryNotAllowed, UnconfirmedExternalEffect] {
        let record = SafetyBlockedV1::try_new(SafetyBlockedFieldsV1 { reason, ..scope })?;
        assert_eq!(SafetyBlockedV1::decode(&record.encode()), Ok(record));
    }
    Ok(())
}

#[test]
fn a_safety_block_names_a_record_exactly_where_a_decision_was_made() {
    let without = blocked_fields(agent(), ScopeNotGranted, None);
    let with = blocked_fields(agent(), PolicyLeavesOnlyWait, Some([0x22; 32]));
    for fields in [without, with] {
        assert_eq!(SafetyBlockedV1::try_new(fields), Err(INCONSISTENT));
    }
}

#[test]
fn an_unknown_reason_is_refused() {
    let mut bytes = golden("blocked_only_wait");
    // The reason is the byte before the null record hash.
    let reason = bytes.len() - 2;
    for code in [0, 5] {
        bytes[reason] = code;
        assert_eq!(SafetyBlockedV1::decode(&bytes), Err(MALFORMED));
    }
}

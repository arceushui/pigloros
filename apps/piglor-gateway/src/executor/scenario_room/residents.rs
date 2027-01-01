//! What admission checks of a room's model resident members: its resident
//! rules, its documents and the bounds of one resident's decision content.

use std::collections::{BTreeMap, BTreeSet};

use pos_core::{Event, Hash};
use pos_plugin_agent::resident::{
    documents::{check_templates, goal_rules, memory_rules, topic_codes},
    rules::{CatalogueSizeV1, ResidentAdmissionError, ResidentRulesV1},
};
use pos_runtime::{
    RoomDocumentKindV1, RoomParticipantKindV1, ScenarioRoomDescriptorV1, ScenarioRoomErrorV1,
    ScenarioRoomInputV1,
};

use super::{RoomDocumentTextsV1, RoomResult, RoomStoreErrorV1};

/// The Plugin whose rules give a room model residents.
const RESIDENT_PLUGIN_ID: &str = "agent";

/// The digest a descriptor names a document by.
pub(super) fn document_digest(bytes: &[u8]) -> Hash {
    Hash::from_bytes(*blake3::hash(bytes).as_bytes())
}

/// The bytes of the document with `digest` among the document Events `held`.
pub(super) fn held_document(held: &[Event], digest: Hash) -> Option<&[u8]> {
    held.iter()
        .map(|event| event.payload.as_slice())
        .find(|bytes| document_digest(bytes) == digest)
}

/// The topics of a document that parses as `kind`; only a topic list has any.
fn parse(kind: RoomDocumentKindV1, bytes: &[u8]) -> Result<BTreeSet<u16>, ResidentAdmissionError> {
    let none = BTreeSet::new;
    match kind {
        RoomDocumentKindV1::ResidentGoals => goal_rules(bytes).map(|_| none()),
        RoomDocumentKindV1::ResidentMemoryCodes => memory_rules(bytes).map(|_| none()),
        RoomDocumentKindV1::SpeechTopics => topic_codes(bytes),
        RoomDocumentKindV1::SpeechTemplates => check_templates(bytes).map(|()| none()),
    }
}

/// The resident rules of a room, `None` where they give it no residents.
fn resident_rules(
    input: &ScenarioRoomInputV1,
) -> Result<Option<ResidentRulesV1>, ResidentAdmissionError> {
    let values: BTreeMap<String, i64> = input
        .rules
        .iter()
        .map(|rule| (rule.rule_id.clone(), rule.value_micro))
        .collect();
    ResidentRulesV1::admit(RESIDENT_PLUGIN_ID, &values, input.resident_agents().count())
}

/// The counts of a room that bound one resident's decision content.
fn catalogue_size(input: &ScenarioRoomInputV1, topics: usize) -> CatalogueSizeV1 {
    let count = |kind: RoomParticipantKindV1| {
        input
            .participants
            .iter()
            .filter(|participant| participant.kind == kind)
            .count()
    };
    let people_and_agents =
        count(RoomParticipantKindV1::Persona) + count(RoomParticipantKindV1::Agent);
    CatalogueSizeV1 {
        participants: input.participants.len(),
        targets: people_and_agents.saturating_sub(1),
        societies: count(RoomParticipantKindV1::Society),
        topics,
    }
}

/// Check the model resident members of an admitted revision and return the
/// documents to store with it.
///
/// `listed` says whether the request listed its residents, `sent` holds the
/// documents it carries and `held` the document Events of the room.
///
/// A room with model residents is not saved while the inference service cannot
/// be reached to count their records, and there is no such service yet.
pub(super) fn admit_residents(
    descriptor: &ScenarioRoomDescriptorV1,
    listed: bool,
    sent: &RoomDocumentTextsV1,
    held: &[Event],
) -> RoomResult<Vec<Vec<u8>>> {
    let input = descriptor.input();
    let rules = resident_rules(input)?;
    if listed && rules.is_none() {
        return Err(ScenarioRoomErrorV1::ResidentList.into());
    }
    let digests = input.model_residents.documents;
    let spoken = [
        RoomDocumentKindV1::SpeechTopics,
        RoomDocumentKindV1::SpeechTemplates,
    ];
    if rules.is_some() && spoken.into_iter().any(|kind| digests.get(kind).is_none()) {
        return Err(ResidentAdmissionError::DocumentMissing.into());
    }
    let mismatched = RoomDocumentKindV1::ALL.into_iter().any(|kind| {
        sent.get(kind)
            .is_some_and(|bytes| digests.get(kind) != Some(document_digest(bytes)))
    });
    if mismatched {
        return Err(ResidentAdmissionError::DocumentInvalid.into());
    }
    let mut topics = BTreeSet::new();
    let mut added = Vec::new();
    for kind in RoomDocumentKindV1::ALL {
        let Some(digest) = digests.get(kind) else {
            continue;
        };
        let stored = held_document(held, digest);
        let bytes = stored
            .or_else(|| sent.get(kind))
            .ok_or(ResidentAdmissionError::DocumentMissing)?;
        topics.extend(parse(kind, bytes)?);
        if stored.is_none() {
            added.push(bytes.to_vec());
        }
    }
    match rules {
        Some(rules) if input.resident_agents().next().is_some() => {
            rules.admit_catalogue(catalogue_size(input, topics.len()))?;
            Err(RoomStoreErrorV1::InferenceUnavailable)
        }
        _ => Ok(added),
    }
}

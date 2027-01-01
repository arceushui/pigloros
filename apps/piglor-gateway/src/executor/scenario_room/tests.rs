//! The Scenario Room store command on a bound in-memory host (#1398).

use pos_core::{ErasureRecoveryLimitsV1, GatewayModeBindingHostV1, GatewayModeProfileRefV1};
use pos_runtime::{RoomParticipantKindV1, RoomParticipantV1, RoomPluginRefV1, RoomRuleV1};
use pos_store::StoreConfig;

use super::*;
use crate::mode_profile::test_bound_host;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const GOVERNANCE: &str = "01JC0GATEWAYW90G0VERN00001";
const PERSONA: &str = "01JC0GATEWAYF1XTVREACT0R00";
/// The golden GMP1 digests `scripts/check_gateway_contract.py` pins.
const LOCAL_DIGEST: &str = "26d6c7e75b11df673a1ef2d3210733b4ca431648eab0b9ae93bf4a6f6e69da3f";
const AIR_GAPPED_DIGEST: &str = "455883a475edbf5cc24907a03e6e46a476ceec6227ecdb8429999646dac447e5";

fn entity(text: &str) -> Result<EntityId, ulid::DecodeError> {
    ulid::Ulid::from_string(text).map(EntityId::from_ulid)
}

fn host(bound: bool) -> Result<ErasureExecutionHostV1, Box<dyn std::error::Error>> {
    let mut host = ErasureExecutionHostV1::open_verified_empty(
        StoreConfig::Memory,
        ErasureRecoveryLimitsV1::compiled_maximum(),
    )?;
    if bound {
        drop(test_bound_host(&mut host, GatewayModeProfileIdV1::Local));
    }
    Ok(host)
}

fn admission() -> Result<RoomAdmissionV1, ulid::DecodeError> {
    Ok(RoomAdmissionV1 {
        actor: None,
        catalogue: crate::scenario_room::room_catalogue(),
        governance_record: Some(entity(GOVERNANCE)?),
        max_events: 16,
        max_timelines: 16,
        host_timelines: crate::host_timelines::HostTimelinesV1::new(None),
    })
}

fn input(value_micro: i64) -> Result<ScenarioRoomInputV1, ulid::DecodeError> {
    Ok(ScenarioRoomInputV1 {
        schema_version: 1,
        tick_duration_ms: 100,
        max_ticks: 600,
        scheduler_seed: [4; 32],
        scheduler_policy: 0,
        intervention_policy: 1,
        plugins: vec![RoomPluginRefV1 {
            plugin_id: "gateway-world-actions".to_owned(),
            version: "0.1.0".to_owned(),
        }],
        rules: vec![RoomRuleV1 {
            rule_id: "gateway-world-actions.impulse.scale".to_owned(),
            value_micro,
        }],
        participants: vec![RoomParticipantV1 {
            entity_id: entity(PERSONA)?,
            kind: RoomParticipantKindV1::Persona,
        }],
        initial_conditions: Vec::new(),
        governance_ref: entity(GOVERNANCE)?,
        privacy_export_ref: entity(GOVERNANCE)?,
        resident_key_backup: None,
        model_residents: pos_runtime::RoomResidentsV1::default(),
    })
}

const fn claim(key: u8, digest: u8) -> RoomClaimV1 {
    RoomClaimV1 {
        key: [key; 32],
        request_digest: [digest; 32],
    }
}

fn create(
    host: &mut ErasureExecutionHostV1,
    key: u8,
    digest: u8,
    value_micro: i64,
    admission: &RoomAdmissionV1,
) -> Result<RoomResult<RoomOutcomeV1>, ulid::DecodeError> {
    Ok(run_room_operation(
        host,
        RoomOperationV1::Create {
            claim: claim(key, digest),
            input: Box::new(input(value_micro)?),
            documents: RoomDocumentTextsV1::default(),
        },
        admission,
    ))
}

fn derive_with(
    host: &mut ErasureExecutionHostV1,
    key: u8,
    room_id: EntityId,
    parent_revision: u64,
    input: ScenarioRoomInputV1,
    admission: &RoomAdmissionV1,
) -> RoomResult<RoomOutcomeV1> {
    run_room_operation(
        host,
        RoomOperationV1::Derive {
            claim: claim(key, 9),
            room_id,
            parent_revision,
            input: Box::new(input),
            documents: RoomDocumentTextsV1::default(),
        },
        admission,
    )
}

fn derive(
    host: &mut ErasureExecutionHostV1,
    key: u8,
    room_id: EntityId,
    parent_revision: u64,
    value_micro: i64,
) -> Result<RoomResult<RoomOutcomeV1>, Box<dyn std::error::Error>> {
    Ok(derive_with(
        host,
        key,
        room_id,
        parent_revision,
        input(value_micro)?,
        &admission()?,
    ))
}

fn read(
    host: &mut ErasureExecutionHostV1,
    room_id: EntityId,
    revision: u64,
) -> Result<RoomResult<RoomOutcomeV1>, Box<dyn std::error::Error>> {
    Ok(run_room_operation(
        host,
        RoomOperationV1::Read { room_id, revision },
        &admission()?,
    ))
}

/// The stored revision of an outcome and whether it just committed.
fn stored_of(outcome: &RoomOutcomeV1) -> (bool, &StoredRoomRevisionV1) {
    match outcome {
        RoomOutcomeV1::Committed(stored) => (true, stored),
        RoomOutcomeV1::Existing(stored) => (false, stored),
    }
}

/// `(committed, room, revision)` of an outcome.
fn shape(outcome: &RoomOutcomeV1) -> (bool, EntityId, u64) {
    let (committed, stored) = stored_of(outcome);
    (
        committed,
        stored.descriptor.room_id(),
        stored.descriptor.revision().get(),
    )
}

/// The value of a room result, or its refusal as a test error.
fn ok<T>(result: RoomResult<T>) -> Result<T, String> {
    result.map_err(|error| format!("{error:?}"))
}

fn refusal<T>(result: RoomResult<T>) -> String {
    result
        .err()
        .map_or_else(String::new, |error| format!("{error:?}"))
}

#[test]
fn a_room_is_created_retried_derived_and_read() -> TestResult {
    let mut host = host(true)?;
    let admission = admission()?;
    let created = ok(create(&mut host, 1, 1, 250_000, &admission)?)?;
    let (committed, stored) = stored_of(&created);
    assert!(committed);
    assert_eq!(stored.descriptor.revision().get(), 1);
    assert_eq!(stored.seq.as_u64(), 1);
    assert_eq!(stored.produced_under.0, GatewayModeProfileIdV1::Local);
    assert_eq!(stored.produced_under.2.get(), 1);
    // The served descriptor is exactly the stored payload's JSON.
    assert_eq!(
        crate::scenario_room::revision_json(stored)["descriptor"],
        serde_json::from_slice::<serde_json::Value>(stored.descriptor.payload())?
    );
    let room = stored.descriptor.room_id();
    // An exact retry returns the room; the same key with another request
    // is a conflict.
    assert_eq!(
        shape(&ok(create(&mut host, 1, 1, 250_000, &admission)?)?),
        (false, room, 1)
    );
    assert_eq!(
        refusal(create(&mut host, 1, 2, 250_000, &admission)?),
        "IdempotencyConflict"
    );
    // Revision 2 commits from the head; then its ADR-041 section 7
    // duplicate, an exact retry and a stale proposal.
    assert_eq!(
        shape(&ok(derive(&mut host, 2, room, 1, 500_000)?)?),
        (true, room, 2)
    );
    assert_eq!(
        shape(&ok(derive(&mut host, 2, room, 1, 500_000)?)?),
        (false, room, 2)
    );
    assert_eq!(
        shape(&ok(derive(&mut host, 3, room, 1, 500_000)?)?),
        (false, room, 2)
    );
    assert_eq!(
        refusal(derive(&mut host, 4, room, 1, 750_000)?),
        "StaleParent"
    );
    // A stale proposal claims nothing: the same key may then derive anew.
    assert_eq!(
        shape(&ok(derive(&mut host, 4, room, 2, 750_000)?)?),
        (true, room, 3)
    );
    // Content equal to the head's is still a new revision.
    assert_eq!(
        shape(&ok(derive(&mut host, 5, room, 3, 750_000)?)?),
        (true, room, 4)
    );
    for revision in 1..=4 {
        assert_eq!(
            shape(&ok(read(&mut host, room, revision)?)?),
            (false, room, revision)
        );
    }
    for revision in [0, 5] {
        assert_eq!(refusal(read(&mut host, room, revision)?), "NotFound");
    }
    assert_eq!(refusal(derive(&mut host, 6, room, 9, 1)?), "NotFound");
    assert_eq!(
        refusal(derive(&mut host, 6, EntityId::new(), 1, 1)?),
        "NotFound"
    );
    Ok(())
}

#[test]
fn a_repeat_under_a_makers_lost_key_is_deleted_for_the_maker_only() -> TestResult {
    let mut host = host(true)?;
    let maker = entity(PERSONA)?;
    let made_by = |actor| {
        admission().map(|admission| RoomAdmissionV1 {
            actor: Some(actor),
            ..admission
        })
    };
    let own = made_by(maker)?;
    ok(create(&mut host, 1, 1, 5, &own)?)?;
    host.assign_test_person_key(maker)
        .and_then(|()| host.destroy_test_person_key(maker))
        .map_err(|error| format!("{error:?}"))?;
    let other = made_by(EntityId::new())?;
    assert_eq!(refusal(create(&mut host, 1, 1, 5, &other)?), "NotFound");
    assert_eq!(refusal(create(&mut host, 1, 1, 5, &own)?), "Deleted");
    Ok(())
}

#[test]
fn a_claim_finishes_its_interrupted_room() -> TestResult {
    let mut host = host(true)?;
    let admission = admission()?;
    // A claim whose room Timeline exists without its revision (an attempt
    // the host interrupted) is finished in that Timeline.
    let causation = ok(claim_request(
        &mut host,
        &claim(2, 2),
        &admission,
        ClaimPlace::Requests,
        |_| Ok(()),
    ))?;
    let room = EntityId::from_ulid(causation.inner());
    let timeline = ok(create_root(
        &mut host,
        &room_timeline_name(room),
        admission.actor,
        &admission,
    ))?;
    let finished = ok(create(&mut host, 2, 2, 2, &admission)?)?;
    let (committed, stored) = stored_of(&finished);
    assert!(committed);
    assert_eq!(
        (stored.timeline, stored.descriptor.room_id()),
        (timeline.id(), room)
    );
    // A claim with no Timeline yet creates it.
    let causation = ok(claim_request(
        &mut host,
        &claim(3, 3),
        &admission,
        ClaimPlace::Requests,
        |_| Ok(()),
    ))?;
    assert_eq!(
        shape(&ok(create(&mut host, 3, 3, 3, &admission)?)?),
        (true, EntityId::from_ulid(causation.inner()), 1)
    );
    Ok(())
}

#[test]
fn admission_refusals_commit_nothing() -> TestResult {
    let mut host = host(true)?;
    let mut ungoverned = admission()?;
    ungoverned.governance_record = None;
    assert_eq!(
        refusal(create(&mut host, 1, 1, 1, &ungoverned)?),
        "GovernanceUnknown"
    );
    ungoverned.governance_record = Some(EntityId::new());
    assert_eq!(
        refusal(create(&mut host, 1, 1, 1, &ungoverned)?),
        "GovernanceUnknown"
    );
    let unbundled = RoomAdmissionV1 {
        catalogue: ScenarioRoomCatalogueV1::default(),
        ..admission()?
    };
    assert_eq!(
        refusal(create(&mut host, 1, 1, 1, &unbundled)?),
        "Room(PluginNotBundled)"
    );
    // None of the refusals claimed the key: it creates a room now.
    let (_, room, _) = shape(&ok(create(&mut host, 1, 1, 1, &admission()?)?)?);
    let mut invalid = input(1)?;
    invalid.tick_duration_ms = 0;
    assert_eq!(
        refusal(derive_with(&mut host, 2, room, 1, invalid, &admission()?)),
        "Room(InvalidField(TickDurationMs))"
    );
    let mut ungoverned = input(1)?;
    ungoverned.governance_ref = EntityId::new();
    assert_eq!(
        refusal(derive_with(
            &mut host,
            2,
            room,
            1,
            ungoverned,
            &admission()?
        )),
        "GovernanceUnknown"
    );
    assert_eq!(
        shape(&ok(derive(&mut host, 2, room, 1, 1)?)?),
        (true, room, 2)
    );
    Ok(())
}

#[test]
fn every_ceiling_refuses_before_the_claim() -> TestResult {
    for (max_timelines, max_events, expected) in [
        (0, 16, "TimelineCeiling"),
        (1, 16, "TimelineCeiling"),
        (16, 0, "EventCeiling"),
    ] {
        let mut host = host(true)?;
        let limited = RoomAdmissionV1 {
            max_events,
            max_timelines,
            ..admission()?
        };
        assert_eq!(
            refusal(create(&mut host, 1, 1, 1, &limited)?),
            expected,
            "{max_timelines} {max_events}"
        );
        // Nothing was claimed: the host has no Timeline yet, and an
        // unlimited host creates under the same key.
        assert!(
            ok(host_timelines(&mut host))?.is_empty(),
            "{max_timelines} {max_events}"
        );
        assert!(shape(&ok(create(&mut host, 1, 1, 1, &admission()?)?)?).0);
    }
    // A room at its Event ceiling refuses a derive before the claim, and
    // the request Timeline at its ceiling refuses a new claim.
    let mut host = host(true)?;
    let one = RoomAdmissionV1 {
        max_events: 1,
        ..admission()?
    };
    let (_, room, _) = shape(&ok(create(&mut host, 1, 1, 1, &one)?)?);
    assert_eq!(
        refusal(derive_with(&mut host, 2, room, 1, input(2)?, &one)),
        "EventCeiling"
    );
    assert_eq!(refusal(create(&mut host, 3, 3, 3, &one)?), "EventCeiling");
    // A derive needs room for its claim and its revision: a room of one
    // revision under a two-Event ceiling refuses it before the claim.
    let mut host = self::host(true)?;
    let two_events = RoomAdmissionV1 {
        max_events: 2,
        ..admission()?
    };
    let created = ok(create(&mut host, 5, 5, 5, &two_events)?)?;
    let (_, stored) = stored_of(&created);
    let (room, timeline) = (stored.descriptor.room_id(), stored.timeline);
    assert_eq!(
        refusal(derive_with(&mut host, 6, room, 1, input(6)?, &two_events)),
        "EventCeiling"
    );
    assert_eq!(ok(read_all(&mut host, timeline))?.len(), 1);
    // The host's root ceiling also refuses a room's own Timeline.
    let mut host = self::host(true)?;
    let two = RoomAdmissionV1 {
        max_timelines: 2,
        ..admission()?
    };
    ok(claim_request(
        &mut host,
        &claim(4, 4),
        &two,
        ClaimPlace::Requests,
        |_| Ok(()),
    ))?;
    drop(ok(create_root(&mut host, "other", None, &two))?);
    // The claim already exists, so its retry runs no headroom check and
    // meets the ceiling when it creates the room's Timeline.
    assert_eq!(
        refusal(create(&mut host, 4, 4, 4, &two)?),
        "TimelineCeiling"
    );
    Ok(())
}

/// ADR-136 §4a: the host Timelines (here the Consent Timeline and an
/// Erasure Host Timeline) are outside the root-Timeline ceiling, so a host
/// with a ceiling of two still holds the request Timeline and one room.
#[test]
fn host_timelines_are_outside_the_room_root_ceiling() -> TestResult {
    let mut host = host(true)?;
    let erasure_host = TimelineId::new();
    {
        let mut commands = host.command_sender()?;
        commands.open_root_timeline(
            pos_local_erasure_loader::local_principal::local_principal_consent_timeline(),
            "consent",
        )?;
        commands.open_root_timeline(erasure_host, "erasure host")?;
    }
    let two = RoomAdmissionV1 {
        max_timelines: 2,
        host_timelines: crate::host_timelines::HostTimelinesV1::new(Some(erasure_host)),
        ..admission()?
    };
    let created = ok(create(&mut host, 1, 1, 1, &two)?)?;
    let (committed, stored) = stored_of(&created);
    assert!(committed);
    let room = host
        .read_sender()?
        .timeline(stored.timeline)?
        .ok_or("the room's Timeline is recorded")?;
    assert!(room.meta.owner.is_none());
    assert_eq!(
        refusal(create(&mut host, 2, 2, 2, &two)?),
        "TimelineCeiling"
    );
    // Without the exemption the same host is already at its ceiling.
    let counted = RoomAdmissionV1 {
        max_timelines: 2,
        ..admission()?
    };
    let mut host = self::host(true)?;
    host.command_sender()?
        .open_root_timeline(erasure_host, "erasure host")?;
    host.command_sender()?.create_timeline("client")?;
    assert_eq!(
        refusal(create(&mut host, 3, 3, 3, &counted)?),
        "TimelineCeiling"
    );
    Ok(())
}

#[test]
fn an_unbound_store_refuses_before_anything_commits() -> TestResult {
    let mut host = host(false)?;
    assert_eq!(
        refusal(create(&mut host, 1, 1, 1, &admission()?)?),
        "ModeUnavailable"
    );
    assert_eq!(
        refusal(derive(&mut host, 1, EntityId::new(), 1, 1)?),
        "ModeUnavailable"
    );
    assert!(ok(host_timelines(&mut host))?.is_empty());
    Ok(())
}

fn reference(
    id: &str,
    digest: &str,
) -> Result<GatewayModeProfileRefV1, Box<dyn std::error::Error>> {
    let mut bytes = [0; 32];
    for (byte, pair) in bytes.iter_mut().zip(digest.as_bytes().chunks_exact(2)) {
        *byte = u8::from_str_radix(std::str::from_utf8(pair)?, 16)?;
    }
    Ok(GatewayModeProfileRefV1::try_new(id, bytes)?)
}

#[test]
fn a_revision_keeps_the_mode_its_commit_was_produced_under() -> TestResult {
    let mut host = host(true)?;
    let (_, room, _) = shape(&ok(create(&mut host, 1, 1, 1, &admission()?)?)?);
    let permit = GatewayModeBindingHostV1::new().authorize_migration(
        reference("gateway-mode-local-v1", LOCAL_DIGEST)?,
        reference("gateway-mode-air-gapped-v1", AIR_GAPPED_DIGEST)?,
    )?;
    let migrated = host.gateway_mode_binding().migrate_mode(permit)?;
    assert_eq!(migrated.binding_epoch().get(), 2);
    let first = ok(read(&mut host, room, 1)?)?;
    let (_, stored) = stored_of(&first);
    assert_eq!(
        (stored.produced_under.0, stored.produced_under.2.get()),
        (GatewayModeProfileIdV1::Local, 1)
    );
    let second = ok(derive(&mut host, 2, room, 1, 2)?)?;
    let (_, stored) = stored_of(&second);
    assert_eq!(
        (stored.produced_under.0, stored.produced_under.2.get()),
        (GatewayModeProfileIdV1::AirGapped, 2)
    );
    Ok(())
}

#[test]
fn a_revision_identity_is_never_appended_twice() -> TestResult {
    let mut host = host(true)?;
    let admission = admission()?;
    let created = ok(create(&mut host, 1, 1, 1, &admission)?)?;
    let (_, stored) = stored_of(&created);
    let again = append_revision(
        &mut host,
        stored.timeline,
        &stored.descriptor,
        stored.event_id,
        &admission,
    );
    assert_eq!(refusal(again), format!("{:?}", identity_reused()));
    Ok(())
}

/// A host refusal is the room's store failure: a room whose Timeline holds
/// an Event past the revision read bounds cannot be read.
#[test]
fn a_host_refusal_is_a_store_failure() -> TestResult {
    let mut host = host(true)?;
    let created = ok(create(&mut host, 1, 1, 1, &admission()?)?)?;
    let (_, stored) = stored_of(&created);
    host.command_sender()?.append(
        stored.timeline,
        &[EventDraft::new(
            EntityId::new(),
            Kind::new("x".repeat(ROOM_REVISION_EVENT_TYPE.len() + 1)),
            CanonicalBytes::from_vec(Vec::new()),
        )],
    )?;
    assert_eq!(
        refusal(read(&mut host, stored.descriptor.room_id(), 1)?),
        format!(
            "{:?}",
            RoomStoreErrorV1::Store(host_error_to_core(ErasureHostErrorV1::AdapterFailure))
        )
    );
    Ok(())
}

/// A room command that expires before the worker runs it answers that its
/// deadline passed.
#[test]
fn an_expired_room_command_replies() -> TestResult {
    let (reply, receiver) = oneshot::channel();
    crate::executor::expire_command(crate::executor::Command::Action(Box::new(
        ScenarioRoomCommandV1 {
            operation: RoomOperationV1::Read {
                room_id: EntityId::new(),
                revision: 1,
            },
            admission: admission()?,
            reply,
        },
    )));
    assert!(matches!(
        receiver.blocking_recv()?,
        Err(StoreExecutorError::DeadlineExceeded)
    ));
    let (reply, receiver) = oneshot::channel();
    crate::executor::expire_command(crate::executor::Command::Action(Box::new(
        RoomDocumentCommandV1 {
            room_id: EntityId::new(),
            revision: 1,
            kind: RoomDocumentKindV1::SpeechTopics,
            actor: None,
            reply,
        },
    )));
    assert!(matches!(
        receiver.blocking_recv()?,
        Err(StoreExecutorError::DeadlineExceeded)
    ));
    Ok(())
}

#[test]
fn a_refused_consent_authority_is_unavailable_to_a_room_client() {
    let refusal = CoreError::ConsentAuthority(pos_core::ConsentAuthorityErrorV1::Quarantined);
    let problem = crate::problem::ProblemV1::from(RoomStoreErrorV1::Store(refusal));
    assert_eq!(
        problem.status(),
        axum::http::StatusCode::SERVICE_UNAVAILABLE
    );
}

/// The index of each document kind in [`RoomDocumentKindV1::ALL`].
const GOALS: usize = 0;
const MEMORY: usize = 1;
const TOPICS: usize = 2;
const TEMPLATES: usize = 3;

/// A document and its BLAKE3 in hex.
type Document = (String, String);

/// The minimal documents of the independent generator, by kind.
fn golden() -> Result<[Document; 4], Box<dyn std::error::Error>> {
    let vectors: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../../plugins/agent/tests/vectors/room_documents/vectors.json"
    ))?;
    let mut golden: [Document; 4] = Default::default();
    for (entry, kind) in golden.iter_mut().zip(RoomDocumentKindV1::ALL) {
        let member = |name: &'static str| {
            let text = vectors[kind.name()][name].as_str();
            text.ok_or("a vector member")
        };
        *entry = (member("document")?.to_owned(), member("blake3")?.to_owned());
    }
    Ok(golden)
}

/// `document` with the digest a descriptor names it by.
fn named_by_its_bytes(document: String) -> Document {
    let digest = blake3::hash(document.as_bytes()).to_hex().to_string();
    (document, digest)
}

/// `input` naming the documents of `named`.
fn naming(
    mut input: ScenarioRoomInputV1,
    documents: &[Document; 4],
    named: &[usize],
) -> Result<ScenarioRoomInputV1, &'static str> {
    let members =
        std::array::from_fn(|kind| named.contains(&kind).then(|| documents[kind].1.as_str()));
    input.model_residents.documents =
        pos_runtime::RoomDocumentDigestsV1::from_members(members).ok_or("a digest")?;
    Ok(input)
}

/// The texts of the documents of `sent`.
fn sending(documents: &[Document; 4], sent: &[usize]) -> RoomDocumentTextsV1 {
    RoomDocumentTextsV1::new(std::array::from_fn(|kind| {
        sent.contains(&kind).then(|| documents[kind].0.clone())
    }))
}

/// A room of the `agent` Plugin with `personas`, `agents` and one society,
/// under the `agent.resident_*` counts of `rules`.
fn agent_room(
    personas: usize,
    agents: usize,
    rules: &[(&str, i64)],
) -> Result<ScenarioRoomInputV1, ulid::DecodeError> {
    let participant = |kind| RoomParticipantV1 {
        entity_id: EntityId::new(),
        kind,
    };
    let mut room = input(1)?;
    room.plugins = vec![RoomPluginRefV1 {
        plugin_id: "agent".to_owned(),
        version: "0.1.0".to_owned(),
    }];
    room.rules = rules
        .iter()
        .map(|&(name, count)| RoomRuleV1 {
            rule_id: format!("agent.resident_{name}"),
            value_micro: count * 1_000_000,
        })
        .collect();
    room.participants = std::iter::repeat_with(|| participant(RoomParticipantKindV1::Persona))
        .take(personas)
        .chain(std::iter::repeat_with(|| participant(RoomParticipantKindV1::Agent)).take(agents))
        .chain([participant(RoomParticipantKindV1::Society)])
        .collect();
    Ok(room)
}

/// `room` listing its first agent as its one resident.
fn listing_one_agent(mut room: ScenarioRoomInputV1) -> ScenarioRoomInputV1 {
    let first = room
        .participants
        .iter()
        .find(|participant| participant.kind == RoomParticipantKindV1::Agent)
        .map(|participant| participant.entity_id);
    room.model_residents.listed = first.map(|agent| vec![agent]);
    room
}

const fn create_of(
    key: u8,
    input: Box<ScenarioRoomInputV1>,
    documents: RoomDocumentTextsV1,
) -> RoomOperationV1 {
    RoomOperationV1::Create {
        claim: claim(key, key),
        input,
        documents,
    }
}

const fn derive_of(
    key: u8,
    room_id: EntityId,
    parent_revision: u64,
    input: Box<ScenarioRoomInputV1>,
    documents: RoomDocumentTextsV1,
) -> RoomOperationV1 {
    RoomOperationV1::Derive {
        claim: claim(key, key),
        room_id,
        parent_revision,
        input,
        documents,
    }
}

/// The committed revision of `operation`: its room, Timeline and sequence.
fn committed_by(
    host: &mut ErasureExecutionHostV1,
    operation: RoomOperationV1,
    admission: &RoomAdmissionV1,
) -> Result<(EntityId, TimelineId, u64), String> {
    let outcome = ok(run_room_operation(host, operation, admission))?;
    let (committed, stored) = stored_of(&outcome);
    assert!(committed);
    Ok((
        stored.descriptor.room_id(),
        stored.timeline,
        stored.seq.as_u64(),
    ))
}

/// The text of a document of a revision, or the refusal of its read.
fn document_of(
    host: &mut ErasureExecutionHostV1,
    room_id: EntityId,
    revision: u64,
    kind: usize,
) -> String {
    match room_document(host, room_id, revision, RoomDocumentKindV1::ALL[kind]) {
        Ok(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
        Err(error) => format!("{error:?}"),
    }
}

#[test]
fn a_revision_stores_the_documents_it_brings() -> TestResult {
    let mut host = host(true)?;
    let admission = admission()?;
    let golden = golden()?;
    let spoken = [TOPICS, TEMPLATES];
    let all = [GOALS, MEMORY, TOPICS, TEMPLATES];
    let first = naming(input(1)?, &golden, &spoken)?;
    let create = create_of(1, Box::new(first.clone()), sending(&golden, &spoken));
    let (room, timeline, seq) = committed_by(&mut host, create, &admission)?;
    // The two documents, then the revision.
    assert_eq!(seq, 3);
    assert_eq!(document_of(&mut host, room, 1, TOPICS), golden[TOPICS].0);
    assert_eq!(
        document_of(&mut host, room, 1, TEMPLATES),
        golden[TEMPLATES].0
    );
    assert_eq!(document_of(&mut host, room, 1, GOALS), "NotFound");
    assert_eq!(document_of(&mut host, room, 2, TOPICS), "NotFound");
    // An exact retry appends nothing.
    let retry = create_of(1, Box::new(first.clone()), sending(&golden, &spoken));
    let again = ok(run_room_operation(&mut host, retry, &admission))?;
    assert_eq!(shape(&again), (false, room, 1));
    // A digest the room already holds needs no document: a claim and the
    // revision.
    let keep = derive_of(2, room, 1, Box::new(first), RoomDocumentTextsV1::default());
    assert_eq!(committed_by(&mut host, keep, &admission)?.2, 5);
    // A new digest brings its document: a claim, the document, the revision.
    let grown = naming(input(1)?, &golden, &[GOALS, TOPICS, TEMPLATES])?;
    let add = derive_of(3, room, 2, Box::new(grown), sending(&golden, &[GOALS]));
    assert_eq!(committed_by(&mut host, add, &admission)?.2, 8);
    assert_eq!(document_of(&mut host, room, 3, GOALS), golden[GOALS].0);
    assert_eq!(document_of(&mut host, room, 3, TOPICS), golden[TOPICS].0);
    assert_eq!(document_of(&mut host, room, 2, GOALS), "NotFound");
    // A document the room holds is not stored again.
    let full = naming(input(1)?, &golden, &all)?;
    let resent = sending(&golden, &[GOALS, MEMORY]);
    let add = derive_of(4, room, 3, Box::new(full), resent);
    assert_eq!(committed_by(&mut host, add, &admission)?.2, 11);
    assert_eq!(document_of(&mut host, room, 4, MEMORY), golden[MEMORY].0);
    assert_eq!(ok(read_all(&mut host, timeline))?.len(), 11);
    assert_eq!(
        document_of(&mut host, EntityId::new(), 1, TOPICS),
        "NotFound"
    );
    Ok(())
}

#[test]
fn a_document_that_is_missing_or_wrong_commits_nothing() -> TestResult {
    let mut host = host(true)?;
    let admission = admission()?;
    let golden = golden()?;
    let refused = |host: &mut ErasureExecutionHostV1,
                   input: ScenarioRoomInputV1,
                   documents: RoomDocumentTextsV1| {
        let create = create_of(1, Box::new(input), documents);
        refusal(run_room_operation(host, create, &admission))
    };
    let topics = naming(input(1)?, &golden, &[TOPICS])?;
    assert_eq!(
        refused(&mut host, topics.clone(), RoomDocumentTextsV1::default()),
        "Resident(DocumentMissing)"
    );
    // A document the descriptor does not name.
    assert_eq!(
        refused(&mut host, input(1)?, sending(&golden, &[TOPICS])),
        "Resident(DocumentInvalid)"
    );
    // A document whose bytes have another digest.
    let mut other = golden.clone();
    other[TOPICS].1 = golden[GOALS].1.clone();
    assert_eq!(
        refused(
            &mut host,
            naming(input(1)?, &other, &[TOPICS])?,
            sending(&golden, &[TOPICS]),
        ),
        "Resident(DocumentInvalid)"
    );
    // Bytes that match their digest but are not the canonical document.
    let mut spaced = golden.clone();
    spaced[TOPICS] = named_by_its_bytes(golden[TOPICS].0.replacen(':', ": ", 1));
    assert_eq!(
        refused(
            &mut host,
            naming(input(1)?, &spaced, &[TOPICS])?,
            sending(&spaced, &[TOPICS]),
        ),
        "Resident(DocumentInvalid)"
    );
    // A document of another kind.
    let mut swapped = golden;
    swapped[TEMPLATES] = swapped[TOPICS].clone();
    assert_eq!(
        refused(
            &mut host,
            naming(input(1)?, &swapped, &[TEMPLATES])?,
            sending(&swapped, &[TEMPLATES]),
        ),
        "Resident(DocumentInvalid)"
    );
    assert!(ok(host_timelines(&mut host))?.is_empty());
    // A derive is refused the same way, before its claim.
    let create = create_of(1, Box::new(input(1)?), RoomDocumentTextsV1::default());
    let (room, timeline, _) = committed_by(&mut host, create, &admission)?;
    let derive = derive_of(2, room, 1, Box::new(topics), RoomDocumentTextsV1::default());
    assert_eq!(
        refusal(run_room_operation(&mut host, derive, &admission)),
        "Resident(DocumentMissing)"
    );
    assert_eq!(ok(read_all(&mut host, timeline))?.len(), 1);
    Ok(())
}

#[test]
fn a_resident_list_needs_rules_that_give_residents() -> TestResult {
    let mut host = host(true)?;
    let admission = admission()?;
    let one = listing_one_agent(agent_room(1, 2, &[])?);
    // Listing its only agent lists every agent.
    let every = listing_one_agent(agent_room(1, 1, &[("tier_max", 0)])?);
    for room in [one.clone(), every] {
        let create = create_of(1, Box::new(room), RoomDocumentTextsV1::default());
        assert_eq!(
            refusal(run_room_operation(&mut host, create, &admission)),
            "Room(ResidentList)"
        );
    }
    let create = create_of(1, Box::new(input(1)?), RoomDocumentTextsV1::default());
    let (room, _, _) = committed_by(&mut host, create, &admission)?;
    let derive = derive_of(2, room, 1, Box::new(one), RoomDocumentTextsV1::default());
    assert_eq!(
        refusal(run_room_operation(&mut host, derive, &admission)),
        "Room(ResidentList)"
    );
    Ok(())
}

/// Two residents at most, a commit distance and room for their inputs.
const RESIDENT_RULES: [(&str, i64); 3] = [
    ("commit_distance", 2),
    ("forwarded_inputs_max", 20),
    ("tier_max", 2),
];

#[test]
fn a_room_with_residents_is_not_saved_without_an_inference_service() -> TestResult {
    let mut host = host(true)?;
    let admission = admission()?;
    let golden = golden()?;
    let spoken = [TOPICS, TEMPLATES];
    let refused =
        |host: &mut ErasureExecutionHostV1, room: ScenarioRoomInputV1, kinds: &[usize]| {
            naming(room, &golden, kinds).map(|room| {
                let create = create_of(1, Box::new(room), sending(&golden, kinds));
                refusal(run_room_operation(host, create, &admission))
            })
        };
    let residents = agent_room(1, 2, &RESIDENT_RULES)?;
    for kinds in [&[] as &[usize], &[TOPICS], &[TEMPLATES]] {
        assert_eq!(
            refused(&mut host, residents.clone(), kinds)?,
            "Resident(DocumentMissing)",
            "{kinds:?}"
        );
    }
    assert_eq!(
        refused(&mut host, residents, &spoken)?,
        "InferenceUnavailable"
    );
    let three = agent_room(1, 3, &RESIDENT_RULES)?;
    assert_eq!(
        refused(&mut host, three.clone(), &spoken)?,
        "Resident(TierExceeded)"
    );
    // One listed agent of three fits the tier.
    assert_eq!(
        refused(&mut host, listing_one_agent(three), &spoken)?,
        "InferenceUnavailable"
    );
    let unbounded = agent_room(1, 1, &[("tier_max", 1)])?;
    assert_eq!(
        refused(&mut host, unbounded, &spoken)?,
        "Resident(RuleMissing)"
    );
    assert!(ok(host_timelines(&mut host))?.is_empty());
    // A room whose rules give residents but which lists no agent has none.
    let empty = naming(agent_room(1, 0, &RESIDENT_RULES)?, &golden, &spoken)?;
    let create = create_of(1, Box::new(empty), sending(&golden, &spoken));
    let (room, timeline, _) = committed_by(&mut host, create, &admission)?;
    // Adding residents is refused before the claim.
    let grown = naming(agent_room(1, 1, &RESIDENT_RULES)?, &golden, &spoken)?;
    let derive = derive_of(2, room, 1, Box::new(grown), RoomDocumentTextsV1::default());
    assert_eq!(
        refusal(run_room_operation(&mut host, derive, &admission)),
        "InferenceUnavailable"
    );
    assert_eq!(ok(read_all(&mut host, timeline))?.len(), 3);
    Ok(())
}

/// A topic list of `count` topics.
fn topic_list(count: u16) -> String {
    let topics = (1..=count)
        .map(|code| format!(r#"{{"code":{code},"label":"t"}}"#))
        .collect::<Vec<_>>()
        .join(",");
    format!(r#"{{"schema":"pigloros.speech-topics.v1","topics":[{topics}]}}"#)
}

/// With 2 personas, 18 agents and one society each resident has 19 targets;
/// under the default rules its never dropped content takes 16,740 bytes plus
/// 1,425 per topic, so 34 topics fit 65,536 bytes and 35 do not.
#[test]
fn the_catalogue_bound_counts_people_agents_and_topics() -> TestResult {
    let mut host = host(true)?;
    let admission = admission()?;
    let rules = [
        ("commit_distance", 2),
        ("forwarded_inputs_max", 20),
        ("tier_max", 18),
    ];
    for (count, expected) in [
        (34, "InferenceUnavailable"),
        (35, "Resident(CatalogueTooLarge)"),
    ] {
        let mut documents = golden()?;
        documents[TOPICS] = named_by_its_bytes(topic_list(count));
        let spoken = [TOPICS, TEMPLATES];
        let room = naming(agent_room(2, 18, &rules)?, &documents, &spoken)?;
        let create = create_of(1, Box::new(room), sending(&documents, &spoken));
        assert_eq!(
            refusal(run_room_operation(&mut host, create, &admission)),
            expected,
            "{count}"
        );
    }
    Ok(())
}

#[test]
fn documents_count_under_the_event_ceiling() -> TestResult {
    let mut host = host(true)?;
    let golden = golden()?;
    let spoken = [TOPICS, TEMPLATES];
    let limited = |max_events| {
        admission().map(|admission| RoomAdmissionV1 {
            max_events,
            ..admission
        })
    };
    let first = naming(input(1)?, &golden, &spoken)?;
    let create = || create_of(1, Box::new(first.clone()), sending(&golden, &spoken));
    // Two documents and the revision need three Events.
    assert_eq!(
        refusal(run_room_operation(&mut host, create(), &limited(2)?)),
        "EventCeiling"
    );
    assert!(ok(host_timelines(&mut host))?.is_empty());
    let (room, timeline, _) = committed_by(&mut host, create(), &limited(3)?)?;
    // A derive with one new document adds three Events: its claim, the
    // document and the revision.
    let grown = naming(input(1)?, &golden, &[GOALS, TOPICS, TEMPLATES])?;
    let add = || {
        let grown = Box::new(grown.clone());
        derive_of(2, room, 1, grown, sending(&golden, &[GOALS]))
    };
    assert_eq!(
        refusal(run_room_operation(&mut host, add(), &limited(5)?)),
        "EventCeiling"
    );
    assert_eq!(ok(read_all(&mut host, timeline))?.len(), 3);
    assert_eq!(committed_by(&mut host, add(), &limited(6)?)?.2, 6);
    Ok(())
}

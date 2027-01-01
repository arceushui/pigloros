use std::{fmt::Debug, io::Write as _};

use pos_core::{
    CanonicalBytes, ConsentAuthority, ConsentAuthorityOriginV1, ConsentQuarantineCauseV1,
    ErasureRecoveryLimitsV1, EventDraft, Kind, TimelineId,
};
use pos_runtime::{
    ErasureCoordinatorCompositionV1, RoomParticipantKindV1, RoomParticipantV1, RoomPluginRefV1,
    ScenarioRoomInputV1,
};
use pos_store::StoreConfig;
use ulid::Ulid;

use super::*;
use crate::{
    executor::scenario_room::{
        run_room_operation, RoomAdmissionV1, RoomClaimV1, RoomOperationV1, RoomOutcomeV1,
        StoredRoomRevisionV1,
    },
    host_timelines::HostTimelinesV1,
    mode_profile::{test_bound_host, GatewayModeProfileIdV1},
    scenario_room::revision_provenance_digest_v1,
};

const PARENT: u128 = 0x07;

pub fn must<T, E: Debug>(result: Result<T, E>) -> T {
    result.unwrap_or_else(|error| {
        drop(writeln!(
            std::io::stderr().lock(),
            "fixture failure: {error:?}"
        ));
        std::panic::resume_unwind(Box::new(format!("{error:?}")))
    })
}

#[must_use]
pub fn parent() -> TimelineId {
    TimelineId::from_ulid(Ulid::from(PARENT))
}

fn input() -> ScenarioRoomInputV1 {
    let governance = EntityId::from_ulid(Ulid::from(0x60_u128));
    ScenarioRoomInputV1 {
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
        rules: Vec::new(),
        participants: vec![RoomParticipantV1 {
            entity_id: EntityId::from_ulid(Ulid::from(0x52_u128)),
            kind: RoomParticipantKindV1::Persona,
        }],
        initial_conditions: Vec::new(),
        governance_ref: governance,
        privacy_export_ref: governance,
        resident_key_backup: None,
        model_residents: pos_runtime::RoomResidentsV1::default(),
    }
}

/// Commit one room, answering its claim reference and expected values.
fn create_room(
    host: &mut ErasureExecutionHostV1,
    participants: Vec<RoomParticipantV1>,
) -> (RoomRevisionRefV1, Box<StoredRoomRevisionV1>) {
    let input = ScenarioRoomInputV1 {
        participants,
        ..input()
    };
    let admission = RoomAdmissionV1 {
        actor: None,
        catalogue: crate::scenario_room::room_catalogue(),
        governance_record: Some(input.governance_ref),
        max_events: 16,
        max_timelines: 16,
        host_timelines: HostTimelinesV1::new(None),
    };
    let operation = RoomOperationV1::Create {
        claim: RoomClaimV1 {
            key: [1; 32],
            request_digest: [0; 32],
        },
        input: Box::new(input),
        documents: crate::executor::scenario_room::RoomDocumentTextsV1::default(),
    };
    let outcome = must(run_room_operation(host, operation, &admission));
    let stored = must(match outcome {
        RoomOutcomeV1::Committed(stored) => Ok(stored),
        RoomOutcomeV1::Existing(_) => Err("the room existed"),
    });
    let provenance =
        revision_provenance_digest_v1(&stored.descriptor.descriptor_hash(), stored.event_id);
    let reference = RoomRevisionRefV1 {
        room_id: stored.descriptor.room_id().inner(),
        revision: stored.descriptor.revision().get(),
        provenance_digest: *must(blake3::Hash::from_hex(provenance)).as_bytes(),
    };
    (reference, stored)
}

/// Open or reopen a host over `config`.
#[must_use]
pub fn open_host(config: StoreConfig) -> ErasureExecutionHostV1 {
    must(ErasureExecutionHostV1::open_with_authority(
        config,
        &ErasureCoordinatorCompositionV1::closed(),
        ErasureRecoveryLimitsV1::compiled_maximum(),
    ))
}

/// A host with a room and a parent Timeline of two Events.
pub struct Sources {
    pub host: ErasureExecutionHostV1,
    pub room: RoomRevisionRefV1,
    pub room_timeline: TimelineId,
    pub descriptor_hash: [u8; 32],
    pub composition_hash: [u8; 32],
}

impl Sources {
    #[must_use]
    pub fn over(config: StoreConfig) -> Self {
        Self::on(open_host(config))
    }

    /// The room and parent written through `host`.
    #[must_use]
    pub fn on(host: ErasureExecutionHostV1) -> Self {
        Self::of(host, input().participants)
    }

    /// [`Self::on`] with a room of `participants`.
    #[must_use]
    pub fn of(host: ErasureExecutionHostV1, participants: Vec<RoomParticipantV1>) -> Self {
        Self::in_mode(host, participants, GatewayModeProfileIdV1::Local)
    }

    /// [`Self::of`] on a store bound to `mode`.
    #[must_use]
    pub fn in_mode(
        mut host: ErasureExecutionHostV1,
        participants: Vec<RoomParticipantV1>,
        mode: GatewayModeProfileIdV1,
    ) -> Self {
        drop(test_bound_host(&mut host, mode));
        let (room, stored) = create_room(&mut host, participants);
        let draft = EventDraft::new(
            EntityId::from_ulid(Ulid::from(0x0e_u128)),
            Kind::new("world.observed"),
            CanonicalBytes::from_vec(vec![1]),
        );
        let mut commands = must(host.command_sender());
        must(commands.open_root_timeline(parent(), "parent"));
        must(commands.append(parent(), &[draft.clone(), draft]));
        Self {
            host,
            room,
            room_timeline: stored.timeline,
            descriptor_hash: *stored.descriptor.descriptor_hash().as_bytes(),
            composition_hash: *stored.descriptor.plugin_composition_hash().as_bytes(),
        }
    }

    /// Append a second room revision Event that does not decode.
    pub fn append_undecodable_revision(&mut self) {
        let draft = EventDraft::new(
            EntityId::from_ulid(Ulid::from(0x0e_u128)),
            Kind::new("room.revision.v1"),
            CanonicalBytes::from_vec(vec![1]),
        );
        let mut commands = must(self.host.command_sender());
        must(commands.append(self.room_timeline, &[draft]));
    }

    pub fn chain_hash(&mut self, seq: u64) -> [u8; 32] {
        let mut reads = must(self.host.read_sender());
        *must(reads.export_chain_hash_at(parent(), Seq::from_u64(seq))).as_bytes()
    }

    fn load(&mut self, seq: u64) -> Result<CommitSourcesV1, CommitSourcesErrorV1> {
        let cut = ParentCutV1 {
            timeline_id: Ulid::from(PARENT),
            seq,
        };
        load_commit_sources(&mut self.host, &self.room, &cut)
    }
}

fn participant_scope(allows_set: bool) -> RoomScopeV1 {
    let participant = EntityId::from_ulid(Ulid::from(0x52_u128));
    RoomScopeV1::new([participant.to_string()], allows_set)
}

#[test]
fn only_the_set_bit_permits_an_intervention_value() {
    for (policy, allows_set) in [(0, false), (1, true), (2, false), (3, true)] {
        let mut given = input();
        given.intervention_policy = policy;
        assert_eq!(room_scope(&given), participant_scope(allows_set));
    }
}

fn assert_values(mut sources: Sources) {
    let first = sources.chain_hash(1);
    let second = sources.chain_hash(2);
    assert_ne!(first, second);
    let expected = CommitSourcesV1 {
        room: RoomSourcesV1 {
            room_id: EntityId::from_ulid(sources.room.room_id),
            max_ticks: 600,
            intervention_policy: 1,
            descriptor_hash: sources.descriptor_hash,
            scheduler_seed: [4; 32],
            plugin_composition_hash: sources.composition_hash,
            plugins: input().plugins,
            scope: participant_scope(true),
            participants: input().participants,
        },
        parent_cut_digest: first,
    };
    assert_eq!(sources.load(1), Ok(expected.clone()));
    let later = CommitSourcesV1 {
        parent_cut_digest: second,
        ..expected
    };
    assert_eq!(sources.load(2), Ok(later));
}

#[test]
fn the_values_come_from_the_room_revision_and_the_cut() {
    assert_values(Sources::over(StoreConfig::Memory));
}

#[test]
fn the_values_read_over_sqlite() {
    assert_values(Sources::over(StoreConfig::SqliteInMemory));
}

#[test]
fn another_digest_revision_or_room_is_not_found() {
    let mut sources = Sources::over(StoreConfig::Memory);
    let room = sources.room.clone();
    let others = [
        RoomRevisionRefV1 {
            provenance_digest: [9; 32],
            ..room.clone()
        },
        RoomRevisionRefV1 {
            revision: 2,
            ..room.clone()
        },
        RoomRevisionRefV1 {
            room_id: Ulid::from(1_u128),
            ..room
        },
    ];
    for other in others {
        sources.room = other;
        assert_eq!(
            sources.load(1),
            Err(CommitSourcesErrorV1::Room(RoomSourcesErrorV1::NotFound))
        );
    }
}

#[test]
fn an_erased_parent_keeps_its_cause() {
    let mut sources = Sources::over(StoreConfig::Memory);
    sources.host.freeze_timeline_for_test(parent());
    let frozen = ConsentSnapshotReadErrorV1::Read(ErasureHostErrorV1::AccessFrozen);
    assert_eq!(sources.load(1), Err(CommitSourcesErrorV1::Parent(frozen)));
}

#[test]
fn a_room_read_failure_keeps_its_cause() {
    let errors = [
        ErasureHostErrorV1::RecoveryUnavailable,
        ErasureHostErrorV1::AccessFrozen,
        ErasureHostErrorV1::StaleGeneration,
        ErasureHostErrorV1::AuthorizationDenied,
        ErasureHostErrorV1::Conflict,
        ErasureHostErrorV1::AdapterFailure,
        ErasureHostErrorV1::ModeBindingStale,
    ];
    assert_eq!(errors.len(), ErasureHostErrorV1::COUNT);
    for error in errors {
        let reads = [
            ConsentSnapshotReadErrorV1::Host(error),
            ConsentSnapshotReadErrorV1::Read(error),
        ];
        for read in reads {
            assert_eq!(
                RoomSourcesErrorV1::from(read),
                RoomSourcesErrorV1::Host(error)
            );
        }
    }
    let busy = ConsentAuthorityErrorV1::Busy;
    assert_eq!(
        RoomSourcesErrorV1::from(FencedReadErrorV1::Authority(busy)),
        RoomSourcesErrorV1::Authority(busy)
    );
}

// The erasure gate refuses a Timeline it has not classified before the store
// reads it, so a missing parent and a cut above the head fail differently.
#[test]
fn a_missing_parent_or_a_cut_above_the_head_fails_the_read() {
    let cuts = [
        (
            Ulid::from(0x99_u128),
            1,
            ErasureHostErrorV1::RecoveryUnavailable,
        ),
        (Ulid::from(PARENT), 3, ErasureHostErrorV1::AdapterFailure),
    ];
    for (timeline_id, seq, error) in cuts {
        let failed = ConsentSnapshotReadErrorV1::Read(error);
        for config in [StoreConfig::Memory, StoreConfig::SqliteInMemory] {
            let mut sources = Sources::over(config);
            let cut = ParentCutV1 { timeline_id, seq };
            assert_eq!(
                load_commit_sources(&mut sources.host, &sources.room, &cut),
                Err(CommitSourcesErrorV1::Parent(failed))
            );
        }
    }
}

#[test]
fn an_undecodable_room_revision_is_unreadable() {
    for config in [StoreConfig::Memory, StoreConfig::SqliteInMemory] {
        let mut sources = Sources::over(config);
        sources.append_undecodable_revision();
        sources.room.revision = 2;
        assert_eq!(
            load_room_sources(&mut sources.host, &sources.room),
            Err(RoomSourcesErrorV1::Unreadable)
        );
    }
}

// The room read is bounded to the room Event type, so an Event of a longer type
// makes the read itself fail.
#[test]
fn a_room_read_the_store_fails_keeps_the_host_cause() {
    for config in [StoreConfig::Memory, StoreConfig::SqliteInMemory] {
        let mut sources = Sources::over(config);
        let draft = EventDraft::new(
            EntityId::from_ulid(Ulid::from(0x0e_u128)),
            Kind::new("room.revision.v1.oversized"),
            CanonicalBytes::from_vec(vec![1]),
        );
        let mut commands = must(sources.host.command_sender());
        must(commands.append(sources.room_timeline, &[draft]));
        assert_eq!(
            load_room_sources(&mut sources.host, &sources.room),
            Err(RoomSourcesErrorV1::Host(ErasureHostErrorV1::AdapterFailure))
        );
    }
}

#[test]
fn a_room_read_the_authority_refuses_keeps_the_refusal() {
    let mut sources = Sources::over(StoreConfig::Memory);
    let authority = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
    authority.quarantine(ConsentQuarantineCauseV1::Unknown);
    sources.host.bind_consent_read_authority(authority);
    let refused = ConsentAuthorityErrorV1::Quarantined;
    assert_eq!(
        load_room_sources(&mut sources.host, &sources.room),
        Err(RoomSourcesErrorV1::Authority(refused))
    );
}

#[test]
fn a_refused_revision_is_missing_or_unreadable() {
    assert_eq!(
        RoomSourcesErrorV1::from(RoomStoreErrorV1::NotFound),
        RoomSourcesErrorV1::NotFound
    );
    assert_eq!(
        RoomSourcesErrorV1::from(RoomStoreErrorV1::EventCeiling),
        RoomSourcesErrorV1::Unreadable
    );
}

// An erasure of its maker freezes a room, so a frozen room reads as erased.
#[test]
fn a_frozen_room_reads_as_erased() {
    let mut sources = Sources::over(StoreConfig::Memory);
    sources.host.freeze_timeline_for_test(sources.room_timeline);
    assert_eq!(
        sources.load(1),
        Err(CommitSourcesErrorV1::Room(RoomSourcesErrorV1::Erased))
    );
}

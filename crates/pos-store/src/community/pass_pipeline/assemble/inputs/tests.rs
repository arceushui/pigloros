//! The Replay recording, the record names and the extractor's input over a
//! real Reserved pass.

use pos_core::community_lifecycle::{CommunityArtifactKindV1, CommunityLifecycleErrorV1 as Error};
use pos_core::{
    ArtifactChildEdgeV1, ArtifactDataClassV1, ArtifactOptionalityV1, ArtifactRegistrationFieldsV1,
    ArtifactRegistrationV1, ArtifactTransitionRuleV1, ErasureArtifactClassV1, Hash,
};

use super::super::candidate::tests::{finishing, supplied};
use super::CommunityFinishBatchSuppliedV1;
use crate::community::extractor::{CommunityArtifactRecordInputV1, CommunityRetainedRecordV1};
use crate::community::pass_candidate::CommunityCandidateRecordV1;
use crate::community::pass_publish::tests::OPERATION;
use crate::community::{CommunityCommitRecordNameV1, CommunityRecordProducerV1};
use crate::community_initialization_fixture::{hash, target, Fallible};

type TestResult = Fallible<()>;

fn batch<'a>(
    records: &'a [CommunityArtifactRecordInputV1<'a>],
    retained: &'a [CommunityRetainedRecordV1],
    closure_index: &'a [Hash],
    reserve_registered: &'a [Hash],
) -> CommunityFinishBatchSuppliedV1<'a> {
    CommunityFinishBatchSuppliedV1 {
        owner_binding_digest: hash(0x21),
        records,
        retained,
        closure_index,
        reserve_registered,
    }
}

fn registration() -> Fallible<ArtifactRegistrationV1> {
    ArtifactRegistrationV1::new(ArtifactRegistrationFieldsV1 {
        artifact_class: ErasureArtifactClassV1::TimelineReplay,
        artifact_digest: hash(0x51),
        owner_reference: hash(0x52),
        data_class: ArtifactDataClassV1::PrivateSubjectData,
        optionality: ArtifactOptionalityV1::Required,
        transition_rule: ArtifactTransitionRuleV1::Remove,
        required_key_roles: vec![],
        key_dependencies: vec![],
        child_artifacts: vec![],
    })
    .map_err(|_| "a registration".into())
}

fn kept() -> CommunityRetainedRecordV1 {
    CommunityRetainedRecordV1 {
        magic: *b"CSR1",
        digest: hash(0x41),
        edge: ArtifactChildEdgeV1 {
            artifact_class: ErasureArtifactClassV1::TimelineReplay,
            artifact_digest: hash(0x41),
            registration_address: hash(0x42),
            required: true,
        },
    }
}

#[test]
fn the_recording_is_the_crr1_over_the_admitted_annotation_plan() -> TestResult {
    finishing(|case, parts, steps| {
        let members = parts.members(steps);
        let domain = &mut case.domain.world.domain;
        let finish = domain.assemble_finish(&supplied(parts, &members, &[]))?;
        let recording = finish.recording(domain)?;
        assert_eq!(recording.magic(), *b"CRR1");
        assert!(recording.kind() == CommunityArtifactKindV1::ReplayReceiptOrRoot);
        let input = finish.seal_input();
        let plan = domain.plan_annotations(&input)?;
        domain.stage_seal(&input, recording.logical_digest(), &plan)?;
        Ok(())
    })
}

#[test]
fn every_record_has_a_name_in_batch_order_and_the_recording_is_last() -> TestResult {
    finishing(|case, parts, steps| {
        let members = parts.members(steps);
        let domain = &case.domain.world.domain;
        let finish = domain.assemble_finish(&supplied(parts, &members, &[]))?;
        let recording = finish.recording(domain)?;
        let names = finish.record_names(&recording);
        let request = domain
            .pass_reservation(target(), OPERATION)
            .ok_or("a reservation")?
            .request_digest;
        let other = hash(0xee);
        let records: Vec<&CommunityCandidateRecordV1> =
            finish.candidate().records().chain([&recording]).collect();
        assert_eq!(names.len(), records.len());
        for (name, record) in names.iter().zip(&records) {
            let length = record.bytes().len() as u64;
            let rebuilt = |length, producer, request| {
                CommunityCommitRecordNameV1::new(
                    record.magic(),
                    record.logical_digest(),
                    length,
                    (producer, request),
                )
            };
            assert!(*name == rebuilt(length, record.producer(), request));
            assert!(*name != rebuilt(length + 1, record.producer(), request));
            let rebound = *name == rebuilt(length, record.producer(), other);
            assert_eq!(
                rebound,
                record.producer() != CommunityRecordProducerV1::Request
            );
        }
        assert_eq!(records.last().map(|record| record.magic()), Some(*b"CRR1"));
        assert!(names
            .iter()
            .enumerate()
            .all(|(at, name)| names.iter().skip(at + 1).all(|other| other != name)));
        Ok(())
    })
}

#[test]
fn the_extractor_input_carries_the_reserve_and_the_candidate() -> TestResult {
    finishing(|case, parts, steps| {
        let members = parts.members(steps);
        let domain = &mut case.domain.world.domain;
        let finish = domain.assemble_finish(&supplied(parts, &members, &[]))?;
        domain
            .selected_views
            .get_mut(&target())
            .ok_or("a selected view")?
            .head_digest = hash(0x77);
        domain
            .pass_states
            .get_mut(&target())
            .ok_or("a pass state")?
            .head = hash(0x77);
        let record = domain
            .pass_reservation(target(), OPERATION)
            .ok_or("a reservation")?;
        let held = domain.pass_record(target(), OPERATION).ok_or("a record")?;
        let (kept, closure, registered) = ([kept()], [hash(0x31), hash(0x32)], [hash(0x33)]);
        let ard1 = registration()?;
        let records = [CommunityArtifactRecordInputV1 {
            object: b"object",
            registration: &ard1,
        }];
        let input =
            domain.finish_batch_input(&finish, &batch(&records, &kept, &closure, &registered))?;
        assert_eq!(input.records.len(), 1);
        assert_eq!(input.records[0].object, b"object");
        assert_eq!(*input.records[0].registration, ard1);
        assert_eq!(input.retained.len(), 1);
        assert_eq!(input.retained[0].magic, *b"CSR1");
        assert_eq!(input.retained[0].digest, hash(0x41));
        assert_eq!(input.retained[0].edge.artifact_digest, hash(0x41));
        assert_eq!(input.retained[0].edge.registration_address, hash(0x42));
        assert!(input.retained[0].edge.required);
        assert_eq!(
            input.retained[0].edge.artifact_class,
            ErasureArtifactClassV1::TimelineReplay
        );
        assert_eq!(input.closure_index, [hash(0x31), hash(0x32)]);
        assert_eq!(input.reserve_registered, [hash(0x33)]);
        assert_eq!(input.store_incarnation, domain.store_incarnation());
        assert!(input.pass_key == record.pass_key);
        assert_eq!(input.producer_ordinal, record.native_producer_ordinal);
        assert_eq!(input.profile_digest, record.profile_digest);
        assert_eq!(input.owner_binding_digest, hash(0x21));
        assert_eq!(input.scope_cover_digest, held.reserved.csb1_digest);
        assert_eq!(input.provenance_digest, held.reserved.cpv1_digest);
        assert_eq!(input.authorization_digest, hash(71));
        assert_eq!(input.graph_root, finish.candidate().graph_root());
        assert_eq!(input.selected_head, finish.candidate().selected_head());
        assert_eq!(input.current_head, hash(0x77));
        assert_ne!(input.current_head, input.expected_head);
        assert_eq!(input.expected_head, record.predecessor_head_digest);
        Ok(())
    })
}

#[test]
fn a_timeline_with_no_selected_head_has_no_extractor_input() -> TestResult {
    finishing(|case, parts, steps| {
        let members = parts.members(steps);
        let domain = &mut case.domain.world.domain;
        let finish = domain.assemble_finish(&supplied(parts, &members, &[]))?;
        domain.selected_views.remove(&target());
        assert_eq!(
            domain
                .finish_batch_input(&finish, &batch(&[], &[], &[], &[]))
                .err(),
            Some(Error::EvidenceUnavailable)
        );
        Ok(())
    })
}

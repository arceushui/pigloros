//! The Replay recording, the record names and the extractor's input over a
//! real Reserved pass.

use pos_core::community_lifecycle::{CommunityArtifactKindV1, CommunityLifecycleErrorV1 as Error};

use super::super::candidate::tests::{finishing, supplied};
use super::CommunityFinishBatchSuppliedV1;
use crate::community::pass_publish::tests::OPERATION;
use crate::community::{CommunityCommitRecordNameV1, CommunityRecordProducerV1};
use crate::community_initialization_fixture::{hash, target, Fallible};

type TestResult = Fallible<()>;

fn batch<'a>() -> CommunityFinishBatchSuppliedV1<'a> {
    CommunityFinishBatchSuppliedV1 {
        owner_binding_digest: hash(0x21),
        records: &[],
        retained: &[],
        closure_index: &[],
        reserve_registered: &[],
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
        let last = CommunityCommitRecordNameV1::new(
            *b"CRR1",
            recording.logical_digest(),
            recording.bytes().len() as u64,
            (CommunityRecordProducerV1::Request, request),
        );
        assert_eq!(names.len(), finish.candidate().records().count() + 1);
        assert!(names.last() == Some(&last));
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
        let record = domain
            .pass_reservation(target(), OPERATION)
            .ok_or("a reservation")?;
        let held = domain.pass_record(target(), OPERATION).ok_or("a record")?;
        let input = domain.finish_batch_input(&finish, &batch())?;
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
            domain.finish_batch_input(&finish, &batch()).err(),
            Some(Error::EvidenceUnavailable)
        );
        Ok(())
    })
}
